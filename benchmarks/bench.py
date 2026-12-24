#!/usr/bin/env python3
"""Times binary-decompile against Java Ghidra headless, GNU binutils and llvm-pdbutil on the same inputs.

    python3 -I benchmarks/bench.py --tool PATH --ghidra GHIDRA_DIR --pe GAME.exe --pdb GAME.pdb \\
        --out results.json ELF...

GHIDRA_DIR is an unpacked Ghidra release (the one with support/analyzeHeadless). Runs of the two
tools being compared alternate, so both see the same machine load; medians and p95 are reported
with every raw sample. "cold" for Java Ghidra is import plus auto-analysis into a new project;
"warm" reuses the analyzed project. The OS file cache is warm for everything.
"""
import argparse, json, math, os, platform, shutil, statistics, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))


def run(argv, stdin=None):
    """Wall seconds, peak RSS (MB, largest single process) and stdout of one command."""
    # GNU time reports the peak: a child forked straight from this script would inherit its size.
    with tempfile.NamedTemporaryFile("r") as peak:
        start = time.perf_counter()
        done = subprocess.run(["/usr/bin/time", "-f", "%M", "-o", peak.name, *argv],
                              input=(stdin or "").encode(), capture_output=True)
        seconds = time.perf_counter() - start
        if done.returncode != 0:
            sys.exit(f"{argv}: exit {done.returncode}: {done.stderr[-2000:]!r}")
        return seconds, int(peak.read().split()[-1]) / 1024, done.stdout.decode(errors="replace")


def summary(samples):
    """samples: (seconds, peak MB) pairs."""
    times = sorted(s for s, _ in samples)
    return {
        "n": len(times),
        "median_s": statistics.median(times),
        "p95_s": times[math.ceil(0.95 * len(times)) - 1],
        "peak_mb": max(m for _, m in samples),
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
                             "nm": ["nm", "-D", "-S", "--defined-only", binary]}, args.runs)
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
    ap.add_argument("elf", nargs="*")
    args = ap.parse_args()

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

    def save():
        result["machine"]["load_at_end"] = os.getloadavg()
        with open(args.out, "w") as f:
            json.dump(result, f, indent=1)

    with tempfile.TemporaryDirectory() as work:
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
