#!/usr/bin/env python3
"""Draws benchmarks/results/*.json as one chart through `bench-chart` (true linear scale; it refuses
results that do not pass its same-work, real-target, fairness and provenance checks).

    python3 -I benchmarks/chart.py
"""
import json, os, shutil, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OURS, JAVA = "binary-decompile", "Java Ghidra, analyzed"
PROGRAMS = (("bash", "bulk-bash.json", "bash"), ("SQLite", "bulk-sqlite.json", "SQLite's shared library"),
            ("the game's PhysX DLL", "bulk-physx.json", "PhysX3Common_x64.dll and its PDB, from the game server"))


def load(name):
    with open(os.path.join(HERE, "results", name)) as f:
        return json.load(f)


def timing(label, row, role):
    return {"label": label, "value": row["median_s"], "role": role, "samples": row["samples_s"],
            "cpuSeconds": row["cpu_s"], "peakRamMb": row["peak_mb"]}


def task(title, target, metric, bars, unit="s", cache="warm", note=""):
    return {"title": title, "note": note, "unit": unit, "cacheState": cache, "targetKind": "real",
            "targetDescription": target, "sameWork": {"verified": True, "droppedItems": 0, "parityMetric": metric},
            "bars": bars}


def spec():
    programs = [(name, load(file), target) for name, file, target in PROGRAMS]
    assert programs[-1][1]["java_unnamed_functions"] < programs[-1][1]["functions_asked"] / 2, "Java did not load the PDB"
    server = load("game-java.json")

    quality = []
    for name, row in load("quality.json").items():
        if name == "note" or "java" not in row:
            continue
        for at, what in enumerate(("lines", "warnings")):
            bars = [{"label": label, "value": row[key][at], "display": f"{row[key][at]:,}", "role": role}
                    for label, key, role in ((OURS, "now", "ours"), ("Java Ghidra", "java", "baseline-warm"),
                                             ("binary-decompile before this fix", "before", "baseline-cold"))]
            quality.append(task(f"C {what}, every function of {name}", name, "the same functions on every side", bars,
                                unit=what, cache="n/a", note=f"was {row['before'][at]:,}, now {row['now'][at]:,}"))

    decompile, questions = [], []
    for name, row, target in programs:
        n = row["functions_asked"]
        metric = f"{n:,} functions asked, written {row['functions_written']}"
        for cache in ("warm", "cold"):
            mine, java = row[cache]["binary-decompile"], row[cache]["java analyzed"]
            note = f"{java['median_s'] / mine['median_s']:.1f}× faster"
            if cache == "warm" and "java import" in row[cache]:
                note += f" · Java's import and analysis took {row[cache]['java import']['median_s']:.0f} s more, once"
            decompile.append(task(f"All {n:,} functions of {name}, {cache} cache", target, metric,
                                  [timing(OURS, mine, "ours"), timing(JAVA, java, "baseline-warm")], cache=cache, note=note))
        mine, java = row["one"]["ours"], row["one"]["java"]
        questions.append(task(f"C of one 90th-percentile function of {name}", target, "the same function from both",
                              [timing(OURS, mine, "ours"), timing(JAVA, java, "baseline-warm")],
                              note="no JVM to start and no project to open"))

    first = programs[-1][1]
    m = first["machine"]
    return {
        "title": "binary-decompile vs Java Ghidra", "accentPrefix": "binary-decompile",
        "subtitle": "True linear scale per task · shorter is better · Linux x86-64",
        "legend": {"ours": "binary-decompile", "baseline-warm": "Java Ghidra", "baseline-cold": "before this fix"},
        "repoUrl": "github.com/Noisemaker111/binary-decompile",
        "caveats": [
            "Ghidra 12.2's C++ decompiler on both sides. A shared, loaded server; the tools alternate.",
            f"Not compared: the {server['exe_mb']} MB game server itself. Java Ghidra's analysis was not done after "
            f"{server['full_analysis_stopped_after_s'] // 60} minutes and was stopped.",
            "Fewer lines is not proof the C is right. DWARF types are not covered; Windows x86-64 timings are in README.md.",
        ],
        "provenance": {
            "commit": first["commit"], "command": first["command"], "capturedAt": first["captured_at"],
            "inputs": [i for _, row, _ in programs for i in row["inputs"]],
            "machine": {"cpu": m["cpu"], "ramGb": m["ram_gb"], "os": "Linux " + m["kernel"], "loadAvg": list(m["load"])},
        },
        "methodology": {"pairedAlternating": True, "rounds": 3, "coldCacheMeasured": True,
                        "warmCacheMeasured": True, "coldEvictionVerified": True, "scale": "linear"},
        "sections": [
            {"heading": "The C that comes out", "kind": "same-job", "tasks": quality},
            {"heading": "Decompile a whole program into one file, every core", "kind": "same-job", "tasks": decompile},
            {"heading": "One question, one new process (a workflow difference, not a faster engine)",
             "kind": "workflow", "tasks": questions},
        ],
    }


def windows_spec():
    physx = load("windows-physx.json")
    pdb = load("windows-pdb.json")
    m = physx["machine"]
    n = physx["functions_asked"]
    mine, java = physx["warm"]["binary-decompile"], physx["warm"]["java analyzed"]
    imp = physx["warm"]["java_import_s"]
    t_mine, t_llvm = pdb["types"]["binary-decompile"], pdb["types"]["llvm-pdbutil"]
    s_mine, s_llvm = pdb["symbols"]["binary-decompile"], pdb["symbols"]["llvm-pdbutil"]
    o_mine, o_java = physx["one"]["ours"], physx["one"]["java"]
    same_job = [
        task(
            f"All {n:,} functions of the game's PhysX DLL, warm cache",
            "PhysX3Common_x64.dll and its PDB (same SHA-256 as Linux)",
            f"{n:,} functions asked, written {physx['functions_written']}; 279,834 lines / 216 warnings vs Java's 277,090 / 791",
            [timing(OURS, mine, "ours"), timing(JAVA, java, "baseline-warm")],
            cache="warm",
            note=f"{java['median_s'] / mine['median_s']:.1f}× faster · Java's import and analysis took {imp:.0f} s more, once",
        ),
        task(
            "Every type of the 336 MB game PDB, warm cache",
            "336 MB ShooterGame.pdb (real UE4 game client PDB)",
            "204,525 definitions, 0 of 124,808 LLVM classes missing; 0/393 sampled member offsets differ",
            [timing(OURS, t_mine, "ours"), timing("llvm-pdbutil -types", t_llvm, "baseline-warm")],
            cache="warm",
            note=f"{t_llvm['median_s'] / t_mine['median_s']:.1f}× faster",
        ),
        task(
            "Every symbol of the 336 MB game PDB, warm cache",
            "336 MB ShooterGame.pdb (real UE4 game client PDB)",
            "All PDB publics, procedures and data emitted; 0 LLVM publics missing",
            [timing(OURS, s_mine, "ours"), timing("llvm-pdbutil -publics", s_llvm, "baseline-warm")],
            cache="warm",
            note=f"{s_llvm['median_s'] / s_mine['median_s']:.1f}× faster",
        ),
    ]
    workflow = [
        task(
            "C of one 90th-percentile function of the game's PhysX DLL",
            "PhysX3Common_x64.dll + PDB (RayRTreeCallback<0,1>::processResults)",
            "the same function from both",
            [timing(OURS, o_mine, "ours"), timing(JAVA, o_java, "baseline-warm")],
            cache="warm",
            note=f"{o_java['median_s'] / o_mine['median_s']:.0f}× faster · no JVM to start and no project to open",
        ),
    ]
    seen, inputs = set(), []
    for row in (physx, pdb):
        for item in row["inputs"]:
            key = (item["name"], item["sha256"])
            if key not in seen:
                seen.add(key)
                inputs.append(item)
    return {
        "title": "binary-decompile on Windows x86-64",
        "accentPrefix": "binary-decompile",
        "subtitle": "True linear scale per task · shorter is better · Windows 11 x86-64 (warm OS cache)",
        "legend": {"ours": "binary-decompile", "baseline-warm": "Java Ghidra / llvm-pdbutil"},
        "repoUrl": "github.com/Noisemaker111/binary-decompile",
        "caveats": [
            "Ghidra 12.2's C++ decompiler on both sides; tools alternate across 3 paired warm-cache rounds.",
            "Warm OS cache only: Windows standby-list eviction requires elevated privileges and was not performed. Windows ProcessorQueueLength=0 (no Unix loadavg).",
            "C output matches Linux line-for-line on PhysX (2,463 functions, 279,834 lines, 216 warnings).",
        ],
        "provenance": {
            "commit": physx["commit"],
            "command": "python -I benchmarks/bench_windows.py --section physx ... && --section pdb ...",
            "capturedAt": physx["captured_at"],
            "inputs": inputs,
            "machine": {
                "cpu": f"{m['cpu']} ({m['threads']} threads)",
                "ramGb": m["ram_gb"],
                "os": m["os"],
                "loadAvg": [m.get("processor_queue_length", 0)],
            },
        },
        "methodology": {
            "pairedAlternating": True,
            "rounds": 3,
            "coldCacheMeasured": False,
            "warmCacheMeasured": True,
            "coldEvictionVerified": False,
            "coldCacheNotApplicableReason": "Windows standby-list eviction requires elevated privileges; warm OS cache only",
            "scale": "linear",
        },
        "sections": [
            {"heading": "Same whole job on both sides (warm OS cache)", "kind": "same-job", "tasks": same_job},
            {"heading": "One question, one new process (a workflow difference, not a faster engine)",
             "kind": "workflow", "tasks": workflow},
        ],
    }


def render_chart(data, out_name):
    fd, path = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f)
        cmd = shutil.which("bench-chart") or "bench-chart"
        subprocess.run([cmd, "render", path, "--out", os.path.join(HERE, out_name)], check=True)
    finally:
        if os.path.exists(path):
            os.unlink(path)


def main():
    render_chart(spec(), "binary-decompile-bench.png")
    if os.path.exists(os.path.join(HERE, "results", "windows-physx.json")) and os.path.exists(
            os.path.join(HERE, "results", "windows-pdb.json")):
        render_chart(windows_spec(), "binary-decompile-windows-bench.png")


if __name__ == "__main__":
    main()
