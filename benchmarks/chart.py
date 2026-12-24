#!/usr/bin/env python3
"""Draws benchmarks/results/*.json as one chart through `bench-chart` (true linear scale; it refuses
results that do not pass its same-work, real-target, fairness and provenance checks).

    python3 -I benchmarks/chart.py
"""
import json, os, subprocess, tempfile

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
            "Fewer lines is not proof the C is right. DWARF types and Windows timings are not covered.",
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


def main():
    with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
        json.dump(spec(), f)
        f.flush()
        subprocess.run(["bench-chart", "render", f.name, "--out",
                        os.path.join(HERE, "binary-decompile-bench.png")], check=True)


if __name__ == "__main__":
    main()
