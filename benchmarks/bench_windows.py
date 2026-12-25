#!/usr/bin/env python3
"""Windows x86-64 paired benchmarks for binary-decompile.

Measures wall time, total process-tree CPU time, and process-tree peak RAM via Windows Job Objects
(`QueryInformationJobObject`), using paired alternating warm-cache rounds (reversing order on odd
rounds). Windows page-cache eviction requires elevated privileges and is not performed here; all
timings are explicitly warm OS cache.

Usage (each section stays under ~90 s; `--section physx` is resumable one round at a time):
    python -I benchmarks/bench_windows.py --section physx --step bulk-round \\
        --dll PhysX3Common_x64.dll --pdb PhysX3Common_x64.pdb --ghidra GHIDRA_DIR \\
        --work TEMP_DIR --out benchmarks/results/windows-physx.json
    python -I benchmarks/bench_windows.py --section physx --step one \\
        --dll PhysX3Common_x64.dll --pdb PhysX3Common_x64.pdb --ghidra GHIDRA_DIR \\
        --work TEMP_DIR --out benchmarks/results/windows-physx.json
    python -I benchmarks/bench_windows.py --section pdb --exe ShooterGame.exe \\
        --pdb ShooterGame.pdb --out benchmarks/results/windows-pdb.json
"""
import argparse, ctypes, ctypes.wintypes as wt, datetime, hashlib, json, math, os, platform, re
import shutil, statistics, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))

# ---- Windows Job Object process-tree accounting ----

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
JobObjectBasicAccountingInformation = 1
JobObjectExtendedLimitInformation = 9


class LARGE_INTEGER(ctypes.Structure):
    _fields_ = [("QuadPart", ctypes.c_longlong)]


class JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("TotalUserTime", LARGE_INTEGER),
        ("TotalKernelTime", LARGE_INTEGER),
        ("ThisPeriodTotalUserTime", LARGE_INTEGER),
        ("ThisPeriodTotalKernelTime", LARGE_INTEGER),
        ("TotalPageFaultCount", wt.DWORD),
        ("TotalProcesses", wt.DWORD),
        ("ActiveProcesses", wt.DWORD),
        ("TotalTerminatedProcesses", wt.DWORD),
    ]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", LARGE_INTEGER),
        ("PerJobUserTimeLimit", LARGE_INTEGER),
        ("LimitFlags", wt.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wt.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wt.DWORD),
        ("SchedulingClass", wt.DWORD),
    ]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
    )]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


k32.CreateJobObjectW.restype = wt.HANDLE
k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wt.LPCWSTR]
k32.AssignProcessToJobObject.restype = wt.BOOL
k32.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
k32.QueryInformationJobObject.restype = wt.BOOL
k32.QueryInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
k32.CloseHandle.restype = wt.BOOL
k32.CloseHandle.argtypes = [wt.HANDLE]


def run_job(argv, stdout_path=None, env=None):
    """Run argv inside a Windows Job Object; return dict(wall_s, cpu_s, peak_mb)."""
    job = k32.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    out_f = open(stdout_path, "wb") if stdout_path else None
    try:
        start = time.perf_counter()
        proc = subprocess.Popen(
            argv,
            stdout=out_f if out_f else subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=env,
        )
        k32.AssignProcessToJobObject(job, int(proc._handle))
        _, stderr = proc.communicate()
        wall_s = time.perf_counter() - start
        if proc.returncode != 0:
            sys.exit(f"{argv}: exit {proc.returncode}: {stderr[-2000:]!r}")
        basic = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
        ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        ret = wt.DWORD()
        k32.QueryInformationJobObject(job, JobObjectBasicAccountingInformation, ctypes.byref(basic), ctypes.sizeof(basic), ctypes.byref(ret))
        k32.QueryInformationJobObject(job, JobObjectExtendedLimitInformation, ctypes.byref(ext), ctypes.sizeof(ext), ctypes.byref(ret))
        cpu_s = (basic.TotalUserTime.QuadPart + basic.TotalKernelTime.QuadPart) / 1e7
        peak_mb = max(ext.PeakJobMemoryUsed, ext.PeakProcessMemoryUsed) / (1024 * 1024)
        return {"wall_s": wall_s, "cpu_s": cpu_s, "peak_mb": peak_mb}
    finally:
        if out_f:
            out_f.close()
        k32.CloseHandle(job)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def git_commit():
    r = subprocess.run(["git", "-C", os.path.dirname(HERE), "rev-parse", "HEAD"], capture_output=True, text=True)
    return r.stdout.strip()


def machine_info():
    cpu = platform.processor()
    try:
        ps = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "(Get-CimInstance Win32_Processor | Select-Object -First 1).Name"],
            capture_output=True, text=True, timeout=10,
        )
        if ps.returncode == 0 and ps.stdout.strip():
            cpu = ps.stdout.strip()
    except Exception:
        pass
    ram_gb = 0
    try:
        ps = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "[math]::Round((Get-CimInstance Win32_OperatingSystem).TotalVisibleMemorySize/1MB)"],
            capture_output=True, text=True, timeout=10,
        )
        if ps.returncode == 0 and ps.stdout.strip():
            ram_gb = int(ps.stdout.strip())
    except Exception:
        pass
    queue_len = 0
    try:
        ps = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "(Get-CimInstance Win32_PerfFormattedData_PerfOS_System).ProcessorQueueLength"],
            capture_output=True, text=True, timeout=10,
        )
        if ps.returncode == 0 and ps.stdout.strip():
            queue_len = int(ps.stdout.strip())
    except Exception:
        pass
    return {
        "cpu": cpu,
        "threads": os.cpu_count(),
        "ram_gb": ram_gb,
        "os": f"Windows {platform.version()}",
        "processor_queue_length": queue_len,
    }


def summarize(samples):
    walls = sorted(s["wall_s"] for s in samples)
    return {
        "n": len(walls),
        "median_s": round(statistics.median(walls), 4),
        "p95_s": round(walls[math.ceil(0.95 * len(walls)) - 1], 4),
        "cpu_s": round(statistics.median(s["cpu_s"] for s in samples), 3),
        "peak_mb": round(max(s["peak_mb"] for s in samples), 2),
        "samples_s": [round(s["wall_s"], 4) for s in samples],
    }


def output_stats(path, is_java=False):
    with open(path, "rb") as f:
        data = f.read()
    funcs = len(re.findall(rb"^// \S.*  [0-9a-f]{8,}\r?$" if is_java else rb"^// .*  rva 0x[0-9a-f]+  size 0x", data, re.M))
    res = {"funcs": funcs, "lines": data.count(b"\n"), "bytes": len(data), "warnings": data.count(b"WARNING:")}
    if is_java:
        res["unnamed"] = len(re.findall(rb"^// FUN_", data, re.M))
    return res


def section_physx(args):
    work = os.path.abspath(args.work)
    os.makedirs(work, exist_ok=True)
    state_path = os.path.join(work, "win-state.json")
    state = json.load(open(state_path)) if os.path.exists(state_path) else {
        "bulk_ours": [], "bulk_java": [], "one_ours": [], "one_java": [], "java_import": None,
    }
    env = os.environ.copy()
    if args.java_home:
        env["JAVA_HOME"] = args.java_home
        env["PATH"] = os.path.join(args.java_home, "bin") + os.pathsep + env.get("PATH", "")

    headless = os.path.join(args.ghidra, "support", "analyzeHeadless.bat")
    proj = os.path.join(work, "ghidra-proj")
    rvas_file = os.path.join(work, "functions.rva")
    ours_c = os.path.join(work, "ours-win.c")
    java_c = os.path.join(work, "java-win.c")
    p90_rva = "109ed0"  # RayRTreeCallback<0,1>::processResults (same p90 function as Linux bulk-physx.json)
    p90_file = os.path.join(work, "p90.rva")
    p90_out = os.path.join(work, "p90.out")
    with open(p90_file, "w") as f:
        f.write(p90_rva + "\n")

    ours_cmd = [args.tool, "decompile", args.dll, "--pdb", args.pdb]
    java_cmd = [headless, proj, "p", "-process", os.path.basename(args.dll), "-noanalysis", "-readOnly",
                "-scriptPath", HERE, "-postScript", "DumpAll.java", rvas_file, java_c]
    ours_one = [args.tool, "decompile", args.dll, "--pdb", args.pdb, "0x" + p90_rva]
    java_one = [headless, proj, "p", "-process", os.path.basename(args.dll), "-noanalysis", "-readOnly",
                "-scriptPath", HERE, "-postScript", "Decompile.java", p90_file, p90_out, "1"]

    if args.import_s is not None:
        state["java_import"] = args.import_s

    if args.step == "bulk-round":
        r = len(state["bulk_ours"])
        order = ("ours", "java") if r % 2 == 0 else ("java", "ours")
        print(f"=== PhysX bulk round {r + 1} order={order} ===", flush=True)
        for who in order:
            if who == "ours":
                m = run_job(ours_cmd, stdout_path=ours_c, env=env)
                state["bulk_ours"].append(m)
                print(f"  binary-decompile: wall={m['wall_s']:.3f}s cpu={m['cpu_s']:.2f}s peak={m['peak_mb']:.1f}MB", flush=True)
            else:
                m = run_job(java_cmd, env=env)
                state["bulk_java"].append(m)
                print(f"  java analyzed:    wall={m['wall_s']:.3f}s cpu={m['cpu_s']:.2f}s peak={m['peak_mb']:.1f}MB", flush=True)
        with open(state_path, "w") as f:
            json.dump(state, f, indent=1)
    elif args.step == "one":
        run_job(ours_one, env=env)
        run_job(java_one, env=env)
        state["one_ours"], state["one_java"] = [], []
        for r in range(args.rounds):
            order = ("ours", "java") if r % 2 == 0 else ("java", "ours")
            for who in order:
                if who == "ours":
                    m = run_job(ours_one, env=env)
                    state["one_ours"].append(m)
                    print(f"  one r{r+1} ours: {m['wall_s']:.4f}s", flush=True)
                else:
                    m = run_job(java_one, env=env)
                    assert open(p90_out).read().split()[1] == "1"
                    state["one_java"].append(m)
                    print(f"  one r{r+1} java: {m['wall_s']:.4f}s", flush=True)
        with open(state_path, "w") as f:
            json.dump(state, f, indent=1)

    if state["bulk_ours"] and state["bulk_java"]:
        o_stats = output_stats(ours_c, is_java=False)
        j_stats = output_stats(java_c, is_java=True)
        result = {
            "platform": "windows-x86_64",
            "binary": os.path.basename(args.dll),
            "functions_asked": o_stats["funcs"],
            "p90": {"rva": int(p90_rva, 16), "size": 1714, "name": "RayRTreeCallback<0,1>::processResults"},
            "commit": git_commit(),
            "captured_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "command": "python -I benchmarks/bench_windows.py --section physx ...",
            "cache_note": "warm OS cache only; Windows page-cache eviction requires elevated privileges and was not performed",
            "machine": machine_info(),
            "inputs": [
                {"name": os.path.basename(args.tool), "sha256": sha256_file(args.tool)},
                {"name": os.path.basename(args.dll), "sha256": sha256_file(args.dll)},
                {"name": os.path.basename(args.pdb), "sha256": sha256_file(args.pdb)},
            ],
            "output": {
                "binary-decompile": {"lines": o_stats["lines"], "bytes": o_stats["bytes"], "warnings": o_stats["warnings"]},
                "java": {"lines": j_stats["lines"], "bytes": j_stats["bytes"], "warnings": j_stats["warnings"]},
            },
            "functions_written": {"binary-decompile": o_stats["funcs"], "java": j_stats["funcs"]},
            "java_unnamed_functions": j_stats["unnamed"],
            "warm": {
                "java_import_s": state["java_import"],
                "binary-decompile": summarize(state["bulk_ours"]),
                "java analyzed": summarize(state["bulk_java"]),
            },
        }
        if state["one_ours"] and state["one_java"]:
            result["one"] = {
                "ours": summarize(state["one_ours"]),
                "java": summarize(state["one_java"]),
            }
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w") as f:
            json.dump(result, f, indent=1)
            f.write("\n")
        print(f"Wrote {args.out}", flush=True)


def section_pdb(args):
    work = tempfile.mkdtemp(prefix="bd-win-pdb-")
    try:
        ours_types = os.path.join(work, "ours-types.log")
        llvm_types = os.path.join(work, "llvm-types.log")
        ours_syms = os.path.join(work, "ours-syms.log")
        llvm_syms = os.path.join(work, "llvm-syms.log")

        def paired_two(a_cmd, a_out, b_cmd, b_out, rounds):
            run_job(a_cmd, stdout_path=a_out)
            run_job(b_cmd, stdout_path=b_out)
            sa, sb = [], []
            for r in range(rounds):
                if r % 2 == 0:
                    sa.append(run_job(a_cmd, stdout_path=a_out))
                    sb.append(run_job(b_cmd, stdout_path=b_out))
                else:
                    sb.append(run_job(b_cmd, stdout_path=b_out))
                    sa.append(run_job(a_cmd, stdout_path=a_out))
                print(f"  round {r+1}: ours={sa[-1]['wall_s']:.3f}s llvm={sb[-1]['wall_s']:.3f}s", flush=True)
            return summarize(sa), summarize(sb)

        print("=== Paired types dump (ShooterGame.pdb) ===", flush=True)
        t_ours, t_llvm = paired_two(
            [args.tool, "struct", args.pdb], ours_types,
            [args.pdbutil, "dump", "-types", args.pdb], llvm_types,
            args.rounds,
        )
        print("=== Paired symbols dump (ShooterGame.pdb) ===", flush=True)
        s_ours, s_llvm = paired_two(
            [args.tool, "symbols", args.pdb], ours_syms,
            [args.pdbutil, "dump", "-publics", args.pdb], llvm_syms,
            args.rounds,
        )
        print("=== Single-query warm timings (ShooterGame.exe + ShooterGame.pdb) ===", flush=True)
        singles = {}
        queries = {
            "struct AActor": [args.tool, "struct", args.pdb, "AActor"],
            "symbols PhysWalking": [args.tool, "symbols", args.pdb, "--filter", "PhysWalking"],
            "decompile AActor::Destroy": [args.tool, "decompile", args.exe, "--pdb", args.pdb, "AActor::Destroy"],
            "decompile AActor::Tick": [args.tool, "decompile", args.exe, "--pdb", args.pdb, "AActor::Tick"],
            "decompile PhysWalking": [args.tool, "decompile", args.exe, "--pdb", args.pdb, "UCharacterMovementComponent::PhysWalking"],
        }
        for name, cmd in queries.items():
            run_job(cmd)  # warm
            samples = [run_job(cmd) for _ in range(args.rounds)]
            singles[name] = summarize(samples)
            print(f"  {name}: median={singles[name]['median_s']:.3f}s", flush=True)

        result = {
            "platform": "windows-x86_64",
            "exe": os.path.basename(args.exe),
            "exe_bytes": os.path.getsize(args.exe),
            "pdb": os.path.basename(args.pdb),
            "pdb_bytes": os.path.getsize(args.pdb),
            "commit": git_commit(),
            "captured_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "command": "python -I benchmarks/bench_windows.py --section pdb ...",
            "cache_note": "warm OS cache only; Windows page-cache eviction requires elevated privileges and was not performed",
            "machine": machine_info(),
            "inputs": [
                {"name": os.path.basename(args.tool), "sha256": sha256_file(args.tool)},
                {"name": os.path.basename(args.exe), "sha256": sha256_file(args.exe)},
                {"name": os.path.basename(args.pdb), "sha256": sha256_file(args.pdb)},
            ],
            "types": {"binary-decompile": t_ours, "llvm-pdbutil": t_llvm},
            "symbols": {"binary-decompile": s_ours, "llvm-pdbutil": s_llvm},
            "single_queries": singles,
        }
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w") as f:
            json.dump(result, f, indent=1)
            f.write("\n")
        print(f"Wrote {args.out}", flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--section", choices=("physx", "pdb"), required=True)
    ap.add_argument("--step", choices=("bulk-round", "one"), default="bulk-round")
    ap.add_argument("--tool", default=shutil.which("binary-decompile"))
    ap.add_argument("--pdbutil", default=shutil.which("llvm-pdbutil"))
    ap.add_argument("--dll")
    ap.add_argument("--exe")
    ap.add_argument("--pdb", required=True)
    ap.add_argument("--ghidra")
    ap.add_argument("--java-home")
    ap.add_argument("--work")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--import-s", type=float)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    if args.section == "physx":
        section_physx(args)
    else:
        section_pdb(args)


if __name__ == "__main__":
    main()
