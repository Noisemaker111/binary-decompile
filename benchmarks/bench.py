#!/usr/bin/env python3
"""Times binary-decompile against Java Ghidra headless, GNU binutils and llvm-pdbutil on the same inputs.

`rounds` decompiles a whole program with both tools in short resumable steps. `bulk` has both tools produce the whole set (every
type, every symbol) and counts what each wrote; `targeted` times one
question, where the other tool may only be able to answer by dumping everything.

    python3 -I benchmarks/bench.py --tool PATH --ghidra GHIDRA_DIR --pe GAME.exe --pdb GAME.pdb \\
        --out results.json ELF...

GHIDRA_DIR is an unpacked Ghidra release (the one with support/analyzeHeadless). Runs of the two
tools being compared alternate, so both see the same machine load; medians and p95 are reported
with every raw sample. For Java Ghidra "import" is import plus auto-analysis into a new project and
"analyzed" reuses that project. Separately, the OS file cache is "warm" (one unrecorded run first)
or "cold" (every file the tool reads is evicted before each run, and the eviction is checked); a row
never compares a cold run with a warm one. Targeted timings all use a warm OS cache.
"""
import argparse, ctypes, hashlib, json, math, os, platform, re, select, shutil, statistics, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))


class Secs(float):
    """Wall seconds that remember the CPU seconds (user and system, children included) spent."""
    def __new__(cls, wall, cpu):
        self = super().__new__(cls, wall)
        self.cpu = cpu
        return self


def run(argv, stdin=None):
    """Wall seconds, peak RSS (MB, largest single process) and stdout of one command."""
    # GNU time reports the peak: a child forked straight from this script would inherit its size.
    with tempfile.NamedTemporaryFile("r") as peak:
        start = time.perf_counter()
        done = subprocess.run(["/usr/bin/time", "-f", "%M %U %S", "-o", peak.name, *argv],
                              input=(stdin or "").encode(), capture_output=True)
        seconds = time.perf_counter() - start
        if done.returncode != 0:
            sys.exit(f"{argv}: exit {done.returncode}: {done.stderr[-2000:]!r}")
        rss, user, system = peak.read().split()[-3:]
        return Secs(seconds, float(user) + float(system)), int(rss) / 1024, done.stdout.decode(errors="replace")


def summary(samples):
    """samples: (seconds, peak MB) pairs."""
    times = sorted(s for s, _ in samples)
    return {
        "n": len(times),
        "median_s": statistics.median(times),
        "p95_s": times[math.ceil(0.95 * len(times)) - 1],
        "peak_mb": max(m for _, m in samples),
        "cpu_s": statistics.median(s.cpu for s, _ in samples),
        "samples_s": [round(t, 5) for t in times],
    }


def paired(commands, runs):
    """Alternates the commands `runs` times after one unrecorded pass."""
    for argv in commands.values():
        run(argv)
    samples = {name: [] for name in commands}
    for _ in range(runs):
        for name, argv in commands.items():
            seconds, peak, _ = run(argv)
            samples[name].append((seconds, peak))
    return {name: summary(s) for name, s in samples.items()}


def functions(tool, binary, extra):
    listed = run([tool, "symbols", binary, *extra, "--json"])[2]
    return {s["rva"]: s for s in json.loads(listed) if s["kind"] == "func"}


def instructions(tool, binary, extra, objdump, base, rva, size):
    """Instruction start addresses of one function from both disassemblers."""
    ours = run([tool, "disasm", binary, *extra, f"{rva:#x}", "--json"])[2]
    theirs = run([objdump, "-d", "--insn-width=16", f"--start-address={base + rva:#x}",
                  f"--stop-address={base + rva + size:#x}", binary])[2]
    mine = [i for i in json.loads(ours)["instructions"]]
    other = []
    for line in theirs.splitlines():
        head, colon, _ = line.strip().partition(":")
        if colon and head and all(c in "0123456789abcdef" for c in head):
            other.append(int(head, 16) - base)
    return [i["rva"] for i in mine], other


class Ghidra:
    def __init__(self, directory, work, binary):
        self.headless = os.path.join(directory, "support", "analyzeHeadless")
        self.work, self.binary = work, binary
        self.name = os.path.basename(binary)

    def script(self, rvas, repeats, tag):
        addrs = os.path.join(self.work, tag + ".rva")
        out = os.path.join(self.work, tag + ".out")
        with open(addrs, "w") as f:
            f.write("".join(f"{r:x}\n" for r in rvas))
        return ["-scriptPath", HERE, "-postScript", "Decompile.java", addrs, out, str(repeats)], out

    def cold(self, project, rva):
        post, out = self.script([rva], 1, "cold")
        os.makedirs(project)
        seconds, peak, _ = run([self.headless, project, "p", "-import", self.binary, *post])
        assert open(out).read().split()[1] == "1", "Ghidra could not decompile " + hex(rva)
        return seconds, peak

    def warm(self, project, rvas, repeats, tag):
        post, out = self.script(rvas, repeats, tag)
        seconds, peak, _ = run([self.headless, project, "p", "-process", self.name,
                                "-noanalysis", "-readOnly", *post])
        rows = [line.split() for line in open(out)]
        return seconds, peak, [(int(a, 16), ok == "1", float(ms) / 1000) for a, ok, ms in rows]


def batch_seconds(tool, binary, extra, rvas, runs):
    lines = "".join(f"decompile {r:#x}\n" for r in rvas)
    out = []
    for _ in range(runs):
        seconds, peak, stdout = run([tool, "batch", binary, *extra], lines)
        assert stdout.count('"ok":true') == len(rvas), stdout[-500:]
        out.append((seconds, peak))
    return out


def bench_elf(args, binary, work, result):
    tool = args.tool
    funcs = functions(tool, binary, [])
    by_size = sorted(funcs, key=lambda r: (funcs[r]["size"], r))
    # Not hand-picked: the functions at these size percentiles.
    picks = {name: by_size[int(q * (len(by_size) - 1))] for name, q in
             (("median", 0.50), ("p90", 0.90), ("p99", 0.99))}
    row = result[os.path.basename(binary)] = {
        "bytes": os.path.getsize(binary), "functions": len(funcs),
        "picks": {k: {"rva": hex(v), "size": funcs[v]["size"], "name": funcs[v]["name"]} for k, v in picks.items()},
    }
    named = funcs[picks["p90"]]["name"]
    row["symbols"] = paired({"binary-decompile": [tool, "symbols", binary, "--filter", named],
                             "nm | grep": ["sh", "-c", 'nm -D -S --defined-only "$0" | grep -i -F -- "$1"', binary, named]},
                            args.runs)
    rva, size = picks["p90"], funcs[picks["p90"]]["size"]
    row["disasm"] = paired({
        "binary-decompile": [tool, "disasm", binary, f"{rva:#x}"],
        "objdump": [args.objdump, "-d", "--insn-width=16", f"--start-address={rva:#x}", f"--stop-address={rva + size:#x}", binary],
    }, args.runs)
    row["disasm_same_instructions"] = {}
    for name, at in picks.items():
        ours, theirs = instructions(tool, binary, [], args.objdump, 0, at, funcs[at]["size"])
        row["disasm_same_instructions"][name] = {"count": len(ours), "same": ours == theirs}

    ghidra = Ghidra(args.ghidra, work, binary)
    print(f"{binary}: Java Ghidra import and analysis x{args.cold_runs}", file=sys.stderr, flush=True)
    cold = []
    for i in range(args.cold_runs):
        project = os.path.join(work, f"project{i}")
        cold.append(ghidra.cold(project, picks["median"]))
        if i:
            shutil.rmtree(project)
    row["java_cold"] = summary(cold)
    project = os.path.join(work, "project0")

    # One query, one process: the way a script or an agent asks.
    row["decompile_one_shot"] = {}
    for name, at in picks.items():
        print(f"{binary}: one-shot {name}", file=sys.stderr, flush=True)
        ours, theirs = [], []
        for _ in range(args.runs_slow):
            seconds, peak, _ = run([tool, "decompile", binary, f"{at:#x}"])
            ours.append((seconds, peak))
            seconds, peak, rows = ghidra.warm(project, [at], 1, "one")
            assert rows[0][1], "Ghidra could not decompile " + hex(at)
            theirs.append((seconds, peak))
        row["decompile_one_shot"][name] = {"binary-decompile": summary(ours), "java": summary(theirs)}

    # Already running: the same functions through one decompiler process on each side.
    import random
    random.seed(7)
    sample = random.sample(sorted(funcs), min(args.throughput, len(funcs)))
    _, _, rows = ghidra.warm(project, sample, 1, "many")
    java_ok = {r for r, ok, _ in rows if ok}
    lines = "".join(f"decompile {r:#x}\n" for r in sample)
    with tempfile.NamedTemporaryFile("w", delete=False) as f:
        f.write(lines)
    ours_ok, totals = set(), []
    for _ in range(3):
        done = subprocess.run([tool, "batch", binary], input=lines, capture_output=True, text=True)
        ours_ok = {r for r, line in zip(sample, done.stdout.splitlines()) if json.loads(line)["ok"]}
    both = [r for r in sample if r in java_ok and r in ours_ok]
    for _ in range(3):
        _, _, rows = ghidra.warm(project, both, 1, "tp")
        java_s = sum(s for _, _, s in rows)
        start_up = batch_seconds(tool, binary, [], both[:1], 1)[0][0]
        ours_s = batch_seconds(tool, binary, [], both, 1)[0][0] - start_up
        totals.append({"java_ms_per_function": 1000 * java_s / len(both),
                       "binary_decompile_ms_per_function": 1000 * ours_s / (len(both) - 1)})
    row["resident"] = {"asked": len(sample), "java_ok": len(java_ok), "binary_decompile_ok": len(ours_ok),
                       "compared": len(both), "rounds": totals}
    shutil.rmtree(project)


def bench_pe(args, work, result):
    tool, exe, pdb = args.tool, args.pe, args.pdb
    extra = ["--pdb", pdb]
    funcs = functions(tool, exe, extra)
    by_name = {s["name"]: r for r, s in funcs.items()}
    picks = {name: by_name[name] for name in
             ("AActor::Destroy", "AActor::Tick", "UCharacterMovementComponent::PhysWalking")}
    row = result["pe"] = {
        "exe_bytes": os.path.getsize(exe), "pdb_bytes": os.path.getsize(pdb), "functions": len(funcs),
        "picks": {k: {"rva": hex(v), "size": funcs[v]["size"]} for k, v in picks.items()},
    }
    print("PE: symbols", file=sys.stderr, flush=True)
    row["symbols"] = paired({
        "binary-decompile": [tool, "symbols", pdb, "--filter", "PhysWalking"],
        "llvm-pdbutil": ["sh", "-c", f'"{args.pdbutil}" dump -publics "$0" | grep -c PhysWalking', pdb],
    }, args.runs_slow)
    print("PE: struct", file=sys.stderr, flush=True)
    row["struct"] = {}
    for name in ("AActor", "UCharacterMovementComponent"):
        row["struct"][name] = paired({"binary-decompile": [tool, "struct", pdb, name]}, args.runs)["binary-decompile"]
    row["struct_llvm_pdbutil_dump_types"] = paired(
        {"llvm-pdbutil": [args.pdbutil, "dump", "-types", pdb]}, 3)["llvm-pdbutil"]

    import parity
    lists, bits, classes = parity.read_llvm(pdb, args.pdbutil)
    row["struct_offsets"] = {}
    for name in ("AActor", "UCharacterMovementComponent"):
        cls = next(c for c in classes.values()
                   if c["name"] == name and not c.get("forward") and c.get("fields") in lists)
        ours = json.loads(run([tool, "struct", pdb, name, "--json"])[2])[0]
        got = sorted((f["name"], f["offset"], f["bit"], f["bits"]) for f in ours["fields"]
                     if f["kind"] == "member" and f["from"] == ours["name"])
        row["struct_offsets"][name] = {"size": ours["size"], "own_members": len(got),
                                       "matches_llvm": ours["size"] == cls["size"] and got == parity.expected(lists, bits, cls)}

    base = 0x140000000
    rva, size = picks["AActor::Tick"], funcs[picks["AActor::Tick"]]["size"]
    print("PE: disasm", file=sys.stderr, flush=True)
    row["disasm"] = paired({
        "binary-decompile": [tool, "disasm", exe, *extra, f"{rva:#x}"],
        "objdump": [args.objdump, "-d", "--insn-width=16", f"--start-address={base + rva:#x}",
                         f"--stop-address={base + rva + size:#x}", exe],
    }, args.runs)
    row["disasm_same_instructions"] = {}
    for name, at in picks.items():
        ours, theirs = instructions(tool, exe, extra, args.objdump, base, at, funcs[at]["size"])
        row["disasm_same_instructions"][name] = {"count": len(ours), "same": ours == theirs}

    row["decompile"] = {}
    for name, at in picks.items():
        print(f"PE: decompile {name}", file=sys.stderr, flush=True)
        one, six = [], []
        for _ in range(args.runs_slow):
            seconds, peak, text = run([tool, "decompile", exe, *extra, f"{at:#x}"])
            one.append((seconds, peak))
            six.append(batch_seconds(tool, exe, extra, [at] * 6, 1)[0])
        lone = batch_seconds(tool, exe, extra, [at], args.runs_slow)
        resident = (statistics.median(s for s, _ in six) - statistics.median(s for s, _ in lone)) / 5
        row["decompile"][name] = {"one_shot": summary(one), "resident_extra_s": resident,
                                  "c_lines": text.count("\n"),
                                  "warnings": text.count("WARNING:")}


# ---- Bulk: the same whole set from both tools ----

LIBC = ctypes.CDLL(None, use_errno=True)


def files_under(paths):
    for path in paths:
        if os.path.isdir(path):
            for base, _, names in os.walk(path):
                for name in names:
                    yield os.path.join(base, name)
        elif path:
            yield os.path.realpath(path)


def evict(paths):
    """Drops the files' pages from the OS cache. Pages another process has mapped stay."""
    for path in files_under(paths):
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError:
            continue
        try:
            os.fdatasync(fd)
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        except OSError:
            pass
        finally:
            os.close(fd)


def resident(path):
    """Fraction of a file's pages in the OS cache (mincore)."""
    size = os.path.getsize(path)
    page = os.sysconf("SC_PAGE_SIZE")
    LIBC.mmap.restype = ctypes.c_void_p
    LIBC.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
    LIBC.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
    LIBC.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    with open(path, "rb") as f:
        at = LIBC.mmap(None, size, 1, 1, f.fileno(), 0)
        vec = (ctypes.c_ubyte * ((size + page - 1) // page))()
        assert LIBC.mincore(at, size, vec) == 0
        LIBC.munmap(at, size)
    return sum(v & 1 for v in vec) / len(vec)


def tree_pss_kb(root):
    """Proportional memory of a process and everything it started."""
    total, todo = 0, [root]
    while todo:
        pid = todo.pop()
        try:
            for task in os.listdir(f"/proc/{pid}/task"):
                with open(f"/proc/{pid}/task/{task}/children") as f:
                    todo += map(int, f.read().split())
            with open(f"/proc/{pid}/smaps_rollup") as f:
                total += next(int(line.split()[1]) for line in f if line.startswith("Pss:"))
        except (OSError, StopIteration):
            pass
    return total


def stream(argv, log, fifo=None):
    """Runs a tool whose log arrives on stdout (or on `fifo`): wall seconds, seconds to the first
    byte of the log, and peak memory of the whole process tree sampled every 100 ms."""
    with open(log, "wb") as out, tempfile.TemporaryFile() as err, tempfile.NamedTemporaryFile("r") as used:
        argv = ["/usr/bin/time", "-f", "%U %S", "-o", used.name, *argv]
        if fifo:
            if os.path.exists(fifo):
                os.unlink(fifo)
            os.mkfifo(fifo)
            read = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
        start = time.perf_counter()
        child = subprocess.Popen(argv, stdout=subprocess.DEVNULL if fifo else subprocess.PIPE, stderr=err)
        if not fifo:
            read = child.stdout.fileno()
            os.set_blocking(read, False)
        first, peak, sampled, ended = None, 0, 0.0, False
        while True:
            ready = select.select([read], [], [], 0.05)[0]
            chunk = b""
            if ready:
                try:
                    chunk = os.read(read, 1 << 20)
                except BlockingIOError:
                    pass
            now = time.perf_counter()
            if chunk:
                first = first or now - start
                out.write(chunk)
            if now - sampled > 0.1:
                peak, sampled = max(peak, tree_pss_kb(child.pid)), now
            if not chunk:
                if ended:
                    break
                if child.poll() is not None:
                    ended = True
        seconds = time.perf_counter() - start
        if fifo:
            os.close(read)
            os.unlink(fifo)
        if child.returncode != 0:
            err.seek(0)
            sys.exit(f"{argv}: exit {child.returncode}: {err.read()[-3000:]!r}")
        cpu = sum(float(v) for v in used.read().split()[-2:])
    return {"wall_s": seconds, "cpu_s": cpu, "first_output_s": first, "peak_mb": peak / 1024}


def rows(samples):
    times = sorted(s["wall_s"] for s in samples)
    return {
        "n": len(times),
        "median_s": statistics.median(times),
        "p95_s": times[math.ceil(0.95 * len(times)) - 1],
        "first_output_median_s": statistics.median(s["first_output_s"] for s in samples),
        "peak_mb": max(s["peak_mb"] for s in samples),
        "cpu_s": statistics.median(s["cpu_s"] for s in samples),
        "samples_s": [round(t, 4) for t in times],
    }


def timed(argv, log):
    """One single-process command writing its log to a file: exact peak RSS from GNU time."""
    with tempfile.NamedTemporaryFile("r") as peak, open(log, "wb") as out:
        start = time.perf_counter()
        done = subprocess.run(["/usr/bin/time", "-f", "%M %U %S", "-o", peak.name, *argv], stdout=out, stderr=subprocess.PIPE)
        seconds = time.perf_counter() - start
        if done.returncode != 0:
            sys.exit(f"{argv}: exit {done.returncode}: {done.stderr[-2000:]!r}")
        rss, user, system = peak.read().split()[-3:]
        return Secs(seconds, float(user) + float(system)), int(rss) / 1024


def paired_dump(tools, work, runs, cold_runs):
    """tools: name -> (argv, files it reads). Alternates them, warm cache then cold."""
    out = {}
    for cache, count in (("warm", runs), ("cold", cold_runs)):
        samples = {name: [] for name in tools}
        cached = {name: 0.0 for name in tools}
        if cache == "warm":
            for name, (argv, _) in tools.items():
                timed(argv, os.path.join(work, name + ".log"))
        for i in range(count):
            order = list(tools) if i % 2 == 0 else list(tools)[::-1]
            for name in order:
                argv, reads = tools[name]
                if cache == "cold":
                    evict(reads)
                    cached[name] = max(cached[name], resident(reads[-1]))
                samples[name].append(timed(argv, os.path.join(work, name + ".log")))
        out[cache] = {name: summary(s) for name, s in samples.items()}
        if cache == "cold":
            out["cold_input_still_cached"] = cached
    return out


def lines_and_bytes(path):
    with open(path, "rb") as f:
        data = f.read()
    return {"lines": data.count(b"\n"), "bytes": len(data), "warnings": data.count(b"WARNING:")}


def library(path):
    """The binary and the LLVM or binutils libraries it loads."""
    listed = subprocess.run(["ldd", path], capture_output=True, text=True).stdout.split()
    return [path, *[p for p in listed if p.startswith("/") and ("LLVM" in p or "libbfd" in p)]]


def bulk_types(args, work):
    log = lambda name: os.path.join(work, name + ".log")
    out = paired_dump({
        "binary-decompile": ([args.tool, "struct", args.pdb], [args.tool, args.pdb]),
        "llvm-pdbutil": ([args.pdbutil, "dump", "-types", args.pdb], [*library(args.pdbutil), args.pdb]),
    }, work, args.runs_bulk, args.runs_slow)
    ours = set()
    definitions = 0
    with open(log("binary-decompile"), errors="replace") as f:
        start = True
        for line in f:
            if start and line != "\n":
                definitions += 1
                ours.add(line.rstrip("\n").split(" ", 1)[1].rsplit("  // size ", 1)[0])
            start = line == "\n"
    head = re.compile(r"\| LF_(CLASS|STRUCTURE|UNION|ENUM|INTERFACE) \[size = \d+\] `(.*)`$")
    theirs, forward, pending = set(), 0, None
    with open(log("llvm-pdbutil"), errors="replace") as f:
        for line in f:
            m = head.search(line.rstrip("\n"))
            if m:
                if pending is not None:
                    theirs.add(pending)
                pending = m[2]
            elif pending is not None and "forward ref" in line:
                pending, forward = None, forward + 1
    if pending is not None:
        theirs.add(pending)
    out["output"] = {name: lines_and_bytes(log(name)) for name in ("binary-decompile", "llvm-pdbutil")}
    out["equal_work"] = {"binary_decompile_definitions": definitions, "class_names_llvm_defines": len(theirs),
                         "missing_from_binary_decompile": len(theirs - ours)}
    return out


SYMBOL_LINE = re.compile(r"^0x([0-9a-f]+)\s+0x[0-9a-f]+\s+(?:func|data|label)\s+(.*)$")


def our_symbols(path):
    by_rva = {}
    count = 0
    with open(path, errors="replace") as f:
        for line in f:
            m = SYMBOL_LINE.match(line.rstrip("\n"))
            count += 1
            by_rva.setdefault(int(m[1], 16), set()).update(m[2].split("  "))
    return by_rva, count


def bulk_pdb_symbols(args, work):
    log = lambda name: os.path.join(work, name + ".log")
    out = paired_dump({
        "binary-decompile": ([args.tool, "symbols", args.pdb], [args.tool, args.pdb]),
        "llvm-pdbutil": ([args.pdbutil, "dump", "-publics", args.pdb], [*library(args.pdbutil), args.pdb]),
    }, work, args.runs_bulk, args.runs_slow)
    ours, count = our_symbols(log("binary-decompile"))
    headers = run([args.pdbutil, "dump", "-section-headers", args.pdb])[2]
    bases = [int(x, 16) for x in re.findall(r"([0-9A-Fa-f]+) virtual address", headers)]
    publics, missing, name = 0, 0, None
    with open(log("llvm-pdbutil"), errors="replace") as f:
        for line in f:
            m = re.search(r"S_PUB32 \[size = \d+\] `(.*)`$", line.rstrip("\n"))
            if m:
                name = m[1]
                continue
            a = re.search(r"addr = (\d+):(\d+)", line)
            if a and name is not None:
                publics += 1
                seg, off = int(a[1]), int(a[2])
                names = ours.get(bases[seg - 1] + off, set()) if 0 < seg <= len(bases) else set()
                missing += name not in names
                name = None
    out["output"] = {n: lines_and_bytes(log(n)) for n in ("binary-decompile", "llvm-pdbutil")}
    out["equal_work"] = {"binary_decompile_symbols": count, "llvm_publics": publics,
                         "publics_missing_from_binary_decompile": missing}
    return out


def bulk_elf_symbols(args, binary, work):
    log = lambda name: os.path.join(work, name + ".log")
    out = paired_dump({
        "binary-decompile": ([args.tool, "symbols", binary], [args.tool, binary]),
        "nm": (["nm", "-S", "--defined-only", binary], [*library(shutil.which("nm")), binary]),
        "nm -C": (["nm", "-C", "-S", "--defined-only", binary], [*library(shutil.which("nm")), binary]),
    }, work, args.runs_bulk, args.runs_slow)
    ours, count = our_symbols(log("binary-decompile"))
    listed, missing = 0, 0
    for line in run(["nm", "--defined-only", binary])[2].splitlines():
        value, _, name = line.split(" ", 2)
        listed += 1
        have = ours.get(int(value, 16), set())
        missing += name not in have and name.split("@")[0] not in have
    out["output"] = {n: lines_and_bytes(log(n)) for n in ("binary-decompile", "nm", "nm -C")}
    out["equal_work"] = {"binary_decompile_symbols": count, "nm_symbols": listed,
                         "nm_symbols_missing_from_binary_decompile": missing}
    return out


JAVA_HEADER = r"^// \S.*  [0-9a-f]{8,}$"


def count(path, pattern):
    with open(path, errors="replace") as f:
        return sum(1 for line in f if re.match(pattern, line))


def decompile_rounds(args):
    """Every function of one program from both tools, plus one 90th-percentile function asked for
    alone. Work is done in rounds kept in `--work`; a run stops before `--budget` seconds would be
    passed and the next run resumes. `binary` or `binary.dll:binary.pdb`."""
    binary, _, pdb = args.elf[0].partition(":")
    work = os.path.abspath(args.work)
    os.makedirs(work, exist_ok=True)
    state_path = os.path.join(work, "state.json")
    state = {"done": [], "samples": {}, "seconds": {}}
    if os.path.exists(state_path):
        with open(state_path) as f:
            state = json.load(f)
    else:
        os.makedirs(os.path.join(work, "inputs"))
        for path in filter(None, (binary, pdb)):
            private_copy(path, work)
    # A PE's PDB sits beside it, where Java Ghidra looks for it too.
    binary = os.path.join(work, "inputs", os.path.basename(os.path.realpath(binary)))
    pdb = pdb and os.path.join(work, "inputs", os.path.basename(os.path.realpath(pdb)))
    name = os.path.basename(binary)
    log = lambda n: os.path.join(work, n)
    kit = os.path.expanduser("~/.cache/binary-decompile/ghidra-12.2")
    java = [os.path.dirname(os.path.dirname(os.path.realpath(shutil.which("java")))), args.ghidra]
    headless = os.path.join(args.ghidra, "support", "analyzeHeadless")
    rvas, fifo, project = log("functions.rva"), log("java.fifo"), log("project")
    post = ["-scriptPath", HERE, "-postScript", "DumpAll.java", rvas, fifo]
    extra = ["--pdb", pdb] if pdb else []
    ours = [args.tool, "decompile", binary, *extra]
    ghidra = Ghidra(args.ghidra, work, binary)
    header = r"^// .*  rva 0x[0-9a-f]+  size 0x"

    def add(key, sample):
        state["samples"].setdefault(key, []).append(sample)

    def first():
        stream(ours, log("ours.c"))
        with open(log("ours.c"), errors="replace") as f:
            listed = [m[1] for m in (re.match(r"^// .*  rva 0x([0-9a-f]+)  size 0x", line) for line in f) if m]
        with open(rvas, "w") as f:
            f.write("".join(r + "\n" for r in listed))
        shutil.rmtree(project, ignore_errors=True)
        if args.project:
            # An analysis made earlier; its import is then not timed here.
            shutil.copytree(args.project, project)
            stream([headless, project, "p", "-process", name, "-noanalysis", "-readOnly", *post], log("java.c"), fifo)
        else:
            os.makedirs(project)
            add("warm java import", stream([headless, project, "p", "-import", binary, *post], log("java.c"), fifo))
        funcs = functions(args.tool, binary, extra)
        by_size = sorted((int(r, 16) for r in listed), key=lambda r: (funcs[r]["size"], r))
        at = by_size[int(0.9 * (len(by_size) - 1))]
        state["p90"] = {"rva": at, "size": funcs[at]["size"], "name": funcs[at]["name"]}
        state["functions_asked"] = len(listed)

    def turn(cache, who):
            if cache == "cold":
                evict([args.tool, kit, binary, pdb] if who == "ours"
                      else [*java, project, os.path.expanduser("~/.config/ghidra"), binary, pdb])
                state.setdefault("cold_input_still_cached", {})[who] = resident(pdb or binary)
            argv = ours if who == "ours" else [headless, project, "p", "-process", name, "-noanalysis", "-readOnly", *post]
            add(f"{cache} {'binary-decompile' if who == 'ours' else 'java analyzed'}",
                stream(argv, log(who + ".c" if who == "ours" else "java.c"), None if who == "ours" else fifo))

    def one(i):
        at = state["p90"]["rva"]
        for who in (["ours", "java"] if i % 2 == 0 else ["java", "ours"]):
            if who == "ours":
                seconds, peak, _ = run([args.tool, "decompile", binary, *extra, f"{at:#x}"])
            else:
                seconds, peak, done = ghidra.warm(project, [at], 1, "one")
                assert done[0][1], "Ghidra could not decompile " + hex(at)
            add("one " + who, {"wall_s": seconds, "cpu_s": seconds.cpu, "peak_mb": peak, "first_output_s": seconds})

    rounds = [("import", first)]
    rounds += [(f"one {i}", lambda i=i: one(i)) for i in range(args.cold_runs)]
    # Each step is one run of one tool; the order within a pair flips every round.
    rounds += [(f"{c}-{w} {i}", lambda c=c, w=w: turn(c, w)) for c in ("warm", "cold")
               for i in range(args.cold_runs) for w in (("ours", "java") if i % 2 == 0 else ("java", "ours"))]
    started, ran = time.perf_counter(), False
    for label, step in rounds:
        if label in state["done"]:
            continue
        kind = label.split()[0]
        expected = state["seconds"].get(kind, 60)
        # Always at least one step per run, or a slow one would never start.
        if ran and time.perf_counter() - started + 1.2 * expected > args.budget:
            break
        print(f"{name}: {label}", file=sys.stderr, flush=True)
        at = time.perf_counter()
        step()
        state["seconds"][kind] = time.perf_counter() - at
        state["done"].append(label)
        ran = True
        with open(state_path, "w") as f:
            json.dump(state, f)
        write_rounds(args, state, work, binary, pdb, header)
    left = [label for label, _ in rounds if label not in state["done"]]
    print(f"{name}: {len(left)} round(s) left" if left else f"{name}: complete", file=sys.stderr)


def write_rounds(args, state, work, binary, pdb, header):
    log = lambda n: os.path.join(work, n)

    def digest(path):
        with open(path, "rb") as f:
            return {"name": os.path.basename(path), "sha256": hashlib.file_digest(f, "sha256").hexdigest()}

    out = {"binary": os.path.basename(binary), "functions_asked": state["functions_asked"], "p90": state["p90"],
           "commit": run(["git", "-C", HERE, "rev-parse", "HEAD"])[2].strip(),
           "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "command": "python3 -I benchmarks/bench.py --section rounds " + os.path.basename(binary),
           "machine": {"cpu": next(l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")),
                       "ram_gb": round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30),
                       "kernel": platform.release(), "load": os.getloadavg()},
           "inputs": [digest(p) for p in (args.tool, binary, pdb) if p],
           "output": {"binary-decompile": lines_and_bytes(log("ours.c")), "java": lines_and_bytes(log("java.c"))},
           "functions_written": {"binary-decompile": count(log("ours.c"), header), "java": count(log("java.c"), JAVA_HEADER)},
           # Functions Java Ghidra has no name for: nearly all of them when it did not load the PDB.
           "java_unnamed_functions": count(log("java.c"), r"^// FUN_"),
           "cold_input_still_cached": state.get("cold_input_still_cached", {})}
    for key, samples in state["samples"].items():
        cache, tool = key.split(" ", 1)
        out.setdefault(cache, {})[tool] = rows(samples)
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1)


def private_copy(path, work):
    """A copy no other process has mapped, so a cold run really reads it from disk."""
    into = os.path.join(work, "inputs")
    os.makedirs(into, exist_ok=True)
    return shutil.copy(os.path.realpath(path), os.path.join(into, os.path.basename(path)))


def bench_bulk(args, work, result, save):
    out = result.setdefault("bulk", {})
    args = argparse.Namespace(**vars(args))
    args.pdb = args.pdb and private_copy(args.pdb, work)
    args.symtab = args.symtab and private_copy(args.symtab, work)
    args.elf = [private_copy(b, work) for b in args.elf]
    if args.pdb and "types" in args.bulk:
        print("bulk: every type", file=sys.stderr, flush=True)
        out["types"] = bulk_types(args, work)
        save()
    if args.pdb and "symbols" in args.bulk:
        print("bulk: every PDB symbol", file=sys.stderr, flush=True)
        out["pdb_symbols"] = bulk_pdb_symbols(args, work)
        save()
    if args.symtab and "symbols" in args.bulk:
        print("bulk: every ELF symbol", file=sys.stderr, flush=True)
        out["elf_symbols"] = {"binary": os.path.basename(args.symtab), "bytes": os.path.getsize(args.symtab),
                              **bulk_elf_symbols(args, os.path.realpath(args.symtab), work)}
        save()


# ---- Targeted: one question ----

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", default=shutil.which("binary-decompile"))
    ap.add_argument("--ghidra", required=True)
    ap.add_argument("--pe")
    ap.add_argument("--pdb")
    ap.add_argument("--out", required=True)
    ap.add_argument("--runs", type=int, default=20)
    ap.add_argument("--runs-slow", type=int, default=7)
    ap.add_argument("--cold-runs", type=int, default=3)
    ap.add_argument("--throughput", type=int, default=200)
    ap.add_argument("--objdump", default=shutil.which("objdump"))
    ap.add_argument("--pdbutil", default=shutil.which("llvm-pdbutil") or shutil.which("llvm-pdbutil-18"))
    ap.add_argument("--section", choices=["bulk", "targeted", "rounds", "all"], default="all")
    ap.add_argument("--bulk", default="types,symbols", help="which bulk dumps to time")
    ap.add_argument("--symtab", help="ELF with a full symbol table, for the whole symbol dump")
    ap.add_argument("--runs-bulk", type=int, default=10)
    ap.add_argument("--work", help="rounds: folder that keeps the Java project and the samples so far")
    ap.add_argument("--project", help="rounds: a Java Ghidra project that already holds the analyzed binary")
    ap.add_argument("--budget", type=float, default=280, help="rounds: stop before this many seconds")
    ap.add_argument("elf", nargs="*")
    args = ap.parse_args()
    if args.section == "rounds":
        decompile_rounds(args)
        return

    cpu = next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), "?")
    result = {"machine": {
        "cpu": cpu, "threads": os.cpu_count(), "kernel": platform.release(),
        "ram_gb": round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30),
        "load_at_start": os.getloadavg(),
        "java": subprocess.run(["java", "-version"], capture_output=True, text=True).stderr.splitlines()[0],
        "objdump": run([args.objdump, "--version"])[2].split("\n")[0],
        "llvm_pdbutil": " ".join(run([args.pdbutil, "--version"])[2].split()[:6]),
        "nm": run(["nm", "--version"])[2].split("\n")[0],
    }}

    def digest(path):
        with open(path, "rb") as f:
            return {"name": os.path.basename(path), "sha256": hashlib.file_digest(f, "sha256").hexdigest()}

    inputs = [args.tool, args.pe, args.pdb, args.symtab, *args.elf]
    result["inputs"] = [digest(os.path.realpath(p)) for p in inputs if p]
    result["commit"] = run(["git", "-C", HERE, "rev-parse", "HEAD"])[2].strip()
    result["command"] = "python3 -I benchmarks/bench.py " + " ".join(os.path.basename(a) if a.startswith("/") else a for a in sys.argv[1:])
    result["captured_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def save():
        result["machine"]["load_at_end"] = os.getloadavg()
        with open(args.out, "w") as f:
            json.dump(result, f, indent=1)

    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as work:
        if args.section != "targeted":
            bench_bulk(args, work, result, save)
        if args.section == "bulk":
            return
        if args.pe:
            bench_pe(args, work, result)
            save()
        for binary in args.elf:
            sub = os.path.join(work, os.path.basename(binary))
            os.makedirs(sub)
            bench_elf(args, os.path.realpath(binary), sub, result)
            save()


if __name__ == "__main__":
    main()
