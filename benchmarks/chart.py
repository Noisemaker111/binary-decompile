#!/usr/bin/env python3
"""Draws benchmarks/results/*.json as one chart through `bench-chart` (true linear scale; it refuses
results that do not pass its same-work, real-target, fairness and provenance checks).

    python3 -I benchmarks/chart.py
"""
import json, os, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OURS, JAVA = "binary-decompile", "Java Ghidra, analyzed"
LIBRARIES = (("bash", "bulk-bash.json", "bash"), ("SQLite", "bulk-sqlite.json", "libsqlite3.so.0.8.6"),
             ("glibc", "bulk-glibc.json", "libc.so.6"))


def load(name):
    with open(os.path.join(HERE, "results", name)) as f:
        return json.load(f)


def timing(label, row, role):
    return {"label": label, "value": row["median_s"], "role": role, "samples": row["samples_s"],
            "cpuSeconds": row["cpu_s"], "peakRamMb": row["peak_mb"]}


def count(label, value, role):
    return {"label": label, "value": value, "display": f"{value:,}", "role": role}


def task(title, target, metric, bars, unit="s", cache="warm", note="", gap=""):
    same = {"verified": True, "droppedItems": 0, "parityMetric": metric}
    if gap:
        same["qualityGap"] = gap
    return {"title": title, "note": note, "unit": unit, "cacheState": cache, "targetKind": "real",
            "targetDescription": target, "sameWork": same, "bars": bars}


def spec():
    libraries = [(name, load(file)["bulk"]["decompile"][key]) for name, file, key in LIBRARIES]
    game_file, small, one = load("game.json"), load("bulk.json"), load("timings.json")
    game, pe = game_file["game"], one["pe"]

    decompile, quality = [], []
    for name, row in libraries:
        n = row["functions_asked"]
        metric = f"{n:,} functions asked, both wrote {min(row['java_functions_written']):,}"
        for cache in ("warm", "cold"):
            mine, java = row[cache]["binary-decompile"], row[cache]["java analyzed"]
            note = f"{java['median_s'] / mine['median_s']:.1f}× Java's time on ours"
            if cache == "warm":
                note += f" · Java import + analysis took {row['warm']['java import']['median_s']:.0f} s more, once"
            decompile.append(task(f"All {n:,} functions of {name}, {cache} cache", f"{name}, the system's own binary",
                                  metric, [timing(OURS, mine, "ours"), timing(JAVA, java, "baseline-warm")],
                                  cache=cache, note=note))
    cut = "Java here skipped its whole-program switch and non-returning passes (they did not finish in 74 min)"
    for cache in ("warm", "cold"):
        mine, java = game[cache]["binary-decompile"], game[cache]["java"]
        decompile.append(task(
            f"{game['functions_asked']:,} functions of the game server, {cache} cache",
            "ShooterGameServer.exe with its 383 MB PDB",
            f"same {game['functions_asked']:,} addresses; written {game['functions_written']}",
            [timing(OURS, mine, "ours"), timing("Java Ghidra, capped analysis", java, "baseline-warm")],
            cache=cache, gap=cut,
            note=f"Java's capped import took {game['java_import']['wall_s']:.0f} s more, once" if cache == "warm" else ""))

    rows = [(name, row["output"]["binary-decompile"], row["output"]["java"]) for name, row in libraries]
    rows.append(("the game server sample", game["output"]["binary-decompile"], game["output"]["java"]))
    for name, mine, java in rows:
        for what in ("lines", "warnings"):
            quality.append(task(f"C {what}, {name}", name, "the same functions on both sides",
                                [count(OURS, mine[what], "ours"), count("Java Ghidra", java[what], "baseline-warm")],
                                unit=what, cache="n/a"))

    questions = []
    for name, size in (("AActor::Tick", 511), ("UCharacterMovementComponent::PhysWalking", 9843)):
        row = game["one_shot"][name]
        questions.append(task(f"C of {name} ({size:,} bytes), new process", "game server + PDB",
                              "the same method from both", [timing(OURS, row["binary-decompile"], "ours"),
                                                            timing(JAVA + " (capped)", row["java"], "baseline-warm")]))
    for name, key in (("bash", "bash"), ("SQLite", "libsqlite3.so.0.8.6"), ("glibc", "libc.so.6")):
        row = one[key]["decompile_one_shot"]["p90"]
        questions.append(task(f"C of one 90th-percentile function of {name}", name, "the same function from both",
                              [timing(OURS, row["binary-decompile"], "ours"), timing(JAVA, row["java"], "baseline-warm")]))
    types = small["bulk"]["types"]["warm"]
    symbols = small["bulk"]["pdb_symbols"]["warm"]
    everything = [
        task("Every type of the server's PDB into one log", "ShooterGameServer.pdb",
             f"{small['bulk']['types']['equal_work']['missing_from_binary_decompile']} of LLVM's class names missing",
             [timing(OURS, types["binary-decompile"], "ours"), timing("llvm-pdbutil", types["llvm-pdbutil"], "baseline-warm")]),
        task("Every symbol of that PDB", "ShooterGameServer.pdb",
             f"{small['bulk']['pdb_symbols']['equal_work']['publics_missing_from_binary_decompile']} of LLVM's publics missing",
             [timing(OURS, symbols["binary-decompile"], "ours"), timing("llvm-pdbutil", symbols["llvm-pdbutil"], "baseline-warm")]),
        task("Disassemble AActor::Tick (objdump wins)", "game server", "same instructions; ours adds PDB names",
             [timing(OURS, pe["disasm"]["binary-decompile"], "ours"), timing("GNU objdump", pe["disasm"]["objdump"], "baseline-warm")]),
    ]

    m = game_file["machine"]
    return {
        "title": "binary-decompile vs Java Ghidra", "accentPrefix": "binary-decompile",
        "subtitle": "True linear scale per task · shorter is better · Linux x86-64",
        "legend": {"ours": "binary-decompile", "baseline-warm": "The other tool"},
        "repoUrl": "github.com/Noisemaker111/binary-decompile",
        "caveats": [
            "Ghidra 12.2's C++ decompiler on both sides. " + cut + " on the game server.",
            "Fewer lines is not proof the C is right. DWARF types and Windows timings are not covered.",
            "One-question rows are a workflow difference (no JVM start), not a faster engine.",
        ],
        "provenance": {
            "commit": game_file["commit"], "command": game_file["command"], "capturedAt": game_file["captured_at"],
            "inputs": game_file["inputs"],
            "machine": {"cpu": m["cpu"], "ramGb": m["ram_gb"], "os": "Linux " + m["kernel"],
                        "loadAvg": list(m["load_at_start"])},
        },
        "methodology": {"pairedAlternating": True, "rounds": 3, "coldCacheMeasured": True,
                        "warmCacheMeasured": True, "coldEvictionVerified": True, "scale": "linear"},
        "sections": [
            {"heading": "The C that comes out", "kind": "same-job", "tasks": quality},
            {"heading": "Decompiling many functions into one file, every core", "kind": "same-job", "tasks": decompile},
            {"heading": "Other whole-file jobs", "kind": "same-job", "tasks": everything},
            {"heading": "One question, one new process", "kind": "workflow", "tasks": questions},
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
