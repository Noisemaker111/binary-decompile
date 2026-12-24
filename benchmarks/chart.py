#!/usr/bin/env python3
"""Draws benchmarks/results/*.json as one PNG.

    python3 -I benchmarks/chart.py --chrome PATH_TO_CHROMIUM [--out benchmarks/binary-decompile-bench.png]

PATH_TO_CHROMIUM is any Chromium or headless shell; it only rasterizes the SVG built here.
"""
import argparse, html, json, math, os, statistics, subprocess, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
W = 1600
SURFACE, PANEL, LINE, GRID = "#0d1117", "#10161f", "#30363d", "#21262d"
TEXT, SOFT, MUTED = "#f0f6fc", "#c9d1d9", "#8b949e"
OURS, OTHER, GREEN = "#3987e5", "#59636e", "#7ee787"
SANS = "'Nimbus Sans', 'Liberation Sans', Helvetica, Arial, sans-serif"
MONO = "'DejaVu Sans Mono', ui-monospace, Menlo, Consolas, monospace"


def load(name):
    with open(os.path.join(HERE, "results", name)) as f:
        return json.load(f)


def took(seconds):
    if seconds >= 100:
        return f"{seconds:.0f} s"
    if seconds >= 1:
        return f"{seconds:.1f} s"
    ms = 1000 * seconds
    if seconds < 0.001:
        us = 1e6 * seconds
        return f"{us:.0f} µs" if us >= 10 else f"{us:.2f} µs" if us < 1 else f"{us:.1f} µs"
    return f"{ms:.0f} ms" if ms >= 10 else f"{ms:.1f} ms"


class Svg:
    def __init__(self):
        self.parts, self.y = [], 0

    def text(self, x, y, value, size=20, fill=SOFT, weight=400, anchor="start", family=SANS):
        self.parts.append(f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" font-weight="{weight}" '
                          f'fill="{fill}" text-anchor="{anchor}">{html.escape(value)}</text>')

    def rect(self, x, y, w, h, fill, rx=0, stroke="none"):
        self.parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}"/>')

    def panel(self, height, title, note):
        self.rect(32, self.y, W - 64, height, PANEL, 14, GRID)
        self.text(60, self.y + 44, title, 26, TEXT, 700)
        self.text(60, self.y + 74, note, 18, MUTED)

    def bars(self, top, groups, low, high):
        """groups: (heading, [(label, seconds, ours, extra)]). One log axis for the panel."""
        left, right = 560, W - 260
        rows = sum(len(b) for _, b in groups)
        height = rows * 30 + len(groups) * 34

        def x(v):
            return left + (right - left) * math.log10(v / low) / math.log10(high / low)

        tick = low
        while tick <= high * 1.001:
            self.parts.append(f'<line x1="{x(tick)}" x2="{x(tick)}" y1="{top}" y2="{top + height}" stroke="{GRID}"/>')
            self.text(x(tick), top + height + 22, took(tick).replace(".0 ", " "), 15, MUTED, anchor="middle", family=MONO)
            tick *= 10
        y = top
        for heading, bars in groups:
            self.text(60, y + 22, heading, 19, TEXT, 700)
            y += 34
            for label, seconds, ours, extra in bars:
                self.text(left - 16, y + 17, label, 17, SOFT if ours else MUTED, anchor="end")
                end = x(seconds)
                r = 4
                self.parts.append(f'<path d="M{left} {y + 3}H{end - r}q{r} 0 {r} {r}v{18 - 2 * r}q0 {r} -{r} {r}H{left}z" '
                                  f'fill="{OURS if ours else OTHER}"/>')
                self.text(end + 10, y + 18, took(seconds), 17, TEXT if ours else SOFT, 700 if ours else 400, family=MONO)
                if extra:
                    self.text(end + 10 + 11 * len(took(seconds)) + 6, y + 18, extra, 15, MUTED)
                y += 30
        return height + 30


def build():
    t, bulk, code, correct, parity = (load(n) for n in
        ("timings.json", "bulk.json", "bulk-decompile.json", "correctness.json", "parity.json"))
    linux = [("bash", "bash"), ("libsqlite3.so.0.8.6", "SQLite"), ("libc.so.6", "glibc")]
    med = lambda row: row["median_s"]
    b, pe = bulk["bulk"], t["pe"]
    s = Svg()
    s.text(56, 78, "binary-decompile", 52, TEXT, 700)
    s.text(56, 120, "Symbols, types and Ghidra-decompiled C from the command line, no Java. Written in Blood.", 23, SOFT)
    s.text(56, 156, "Median wall time on Linux, shorter is better. Time axes are logarithmic.", 19, GREEN, family=MONO)
    s.y = 184

    groups = []
    for key, other, title in (("types", "llvm-pdbutil", "Every type of a 336 MB PDB"),
                              ("pdb_symbols", "llvm-pdbutil", "Every symbol of that PDB"),
                              ("elf_symbols", "nm -C", "Every symbol of node, demangled")):
        for cache in ("warm", "cold"):
            mine, theirs = b[key][cache]["binary-decompile"], b[key][cache][other]
            bars = [("binary-decompile", med(mine), True, f"{mine['peak_mb']:.0f} MB peak"),
                    (other, med(theirs), False, f"{theirs['peak_mb']:.0f} MB")]
            if key == "elf_symbols":
                bars.append(("nm, mangled names (beats us)", med(b[key][cache]["nm"]), False, ""))
            groups.append((f"{title}  ·  {cache} cache", bars))
    height = 96 + len(groups) * 34 + sum(len(g[1]) for g in groups) * 30 + 52
    s.panel(height, "Dump everything: the same items from both tools",
            "One big log to search. Nothing either tool's list names is missing from ours; the text format differs.")
    s.bars(s.y + 96, groups, 0.1, 100)
    s.y += height + 20

    groups = []
    for key, name in (("bash", "bash"), ("libsqlite3.so.0.8.6", "SQLite")):
        row = code["bulk"]["decompile"][key]
        for cache in ("warm", "cold"):
            r = row[cache]
            groups.append((f"All {row['functions_asked']:,} functions of {name}  ·  {cache} cache", [
                ("binary-decompile", med(r["binary-decompile"]), True, f"{r['binary-decompile']['peak_mb'] / 1024:.1f} GB peak"),
                ("Java Ghidra, already analyzed", med(r["java analyzed"]), False, f"{r['java analyzed']['peak_mb'] / 1024:.1f} GB"),
                ("Java Ghidra, import + analysis + dump", med(r["java import"]), False, ""),
            ]))
    height = 96 + len(groups) * (34 + 90) + 52
    s.panel(height, "Decompile a whole program into one file",
            "Same function list on every core. Java Ghidra analyzes the whole program, so its C is often better.")
    s.bars(s.y + 96, groups, 1, 1000)
    s.y += height + 20

    groups = []
    for key, name in linux:
        run = t[key]["decompile_one_shot"]["p90"]
        groups.append((f"C of one function of {name}", [
            ("binary-decompile", med(run["binary-decompile"]), True, ""),
            ("Java Ghidra, already analyzed", med(run["java"]), False, ""),
        ]))
    groups += [
        ("Layout of one class in the 336 MB PDB", [
            ("binary-decompile struct AActor", med(pe["struct"]["AActor"]), True, ""),
            ("llvm-pdbutil, which can only dump all", med(pe["struct_llvm_pdbutil_dump_types"]), False, ""),
        ]),
        ("Find a symbol in it", [
            ("binary-decompile symbols --filter", med(pe["symbols"]["binary-decompile"]), True, ""),
            ("llvm-pdbutil dump -publics | grep", med(pe["symbols"]["llvm-pdbutil"]), False, ""),
        ]),
        ("Disassemble one function (objdump wins)", [
            ("binary-decompile disasm, with PDB names", med(pe["disasm"]["binary-decompile"]), True, ""),
            ("GNU objdump, no PDB names", med(pe["disasm"]["objdump"]), False, ""),
        ]),
    ]
    height = 96 + len(groups) * (34 + 60) + 52
    s.panel(height, "Ask one question (not the same work on both sides)",
            "What one answer costs, in a new process. This is a workflow difference, not an engine speedup.")
    s.bars(s.y + 96, groups, 0.01, 100)
    s.y += height + 20

    hook = load("runtime-hook.json")
    cases = [("delivered", "end_to_end_us", 1e-6, "Event with two arguments, hook to reader"),
             ("delivered", "target_ns", 1e-9, "Time taken from the hooked thread, event sent"),
             ("filtered", "target_ns", 1e-9, "Time taken from the hooked thread, call filtered out")]
    groups = [(title, [(label, hook[case][key][metric]["median"] * unit, key == "RuntimeHook", "")
                       for key, label in (("RuntimeHook", "runtime-hook"), ("FridaTuned", "Frida, tuned (native filter, batched)"),
                                          ("Frida", "Frida, usual JavaScript hook"))])
              for case, metric, unit, title in cases]
    height = 96 + 3 * (34 + 90) + 52
    s.panel(height, "Companion tool: runtime-hook (live function hooks) against Frida 17.32.3",
            "Same work per call, no call or event lost, 9 alternating rounds on its own test program. Not yet tried on a real game.")
    s.bars(s.y + 96, groups, 1e-7, 1e-4)
    s.y += height + 20

    elf = [r for r in correct if not r["binary"].endswith(".exe")]
    game = next(r for r in correct if r["binary"].endswith(".exe"))
    elf_ins = sum(v["instructions"] for k, v in parity["sleigh"].items() if not k.endswith(".exe"))
    game_ins = parity["sleigh"]["ShooterGame.exe"]
    tiles = [
        (f"{sum(r['ok'] for r in elf):,} / {sum(r['asked'] for r in elf):,}", "every function of bash, SQLite", "and glibc returned C"),
        (f"{game['ok']:,} / {game['asked']:,}", "random game-binary", "functions returned C"),
        (f"{(elf_ins + game_ins['instructions']) / 1e6:.1f} M", "instructions decoded like Ghidra;", f"{game_ins['differ']} over-length ones refused"),
        (f"{parity['layouts']['members']:,}", "struct member offsets equal", "to llvm-pdbutil’s, 0 differ"),
    ]
    s.panel(214, "Does it work", "Returned C is not proof the C is right; read the decompiler’s warnings as you would in Ghidra.")
    for i, (big, a, b_) in enumerate(tiles):
        x = 60 + i * 375
        s.text(x, s.y + 134, big, 40, TEXT, 700)
        s.text(x, s.y + 166, a, 18, MUTED)
        s.text(x, s.y + 190, b_, 18, MUTED)
    s.y += 234

    m = t["machine"]
    notes = [
        "Xeon E3-1270 v6 (4 cores / 8 threads), 62 GB, Linux 6.8. A shared, busy server: load average 12–26 while timing; the tools alternate.",
        "Ghidra 12.2, OpenJDK 25, GNU binutils 2.42, llvm-pdbutil 18.1.3. Cold runs read private copies checked to be out of the OS cache.",
        "Windows builds are not part of these numbers. Not supported: DWARF types (Linux binaries get generic types). x86-64 only.",
        "Scripts and raw samples: github.com/Noisemaker111/binary-decompile/tree/main/benchmarks",
    ]
    for line in notes:
        s.text(56, s.y + 18, line, 17, MUTED)
        s.y += 27
    s.y += 20
    assert m["cpu"].endswith("3.80GHz"), "the footnote describes another machine than the results"
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{s.y}" viewBox="0 0 {W} {s.y}">'
            f'<rect width="{W}" height="{s.y}" fill="{SURFACE}"/>{"".join(s.parts)}</svg>'), s.y


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--chrome", required=True)
    ap.add_argument("--out", default=os.path.join(HERE, "binary-decompile-bench.png"))
    args = ap.parse_args()
    svg, height = build()
    with tempfile.TemporaryDirectory() as work:
        page = os.path.join(work, "chart.html")
        with open(page, "w") as f:
            f.write(f'<!doctype html><meta charset="utf-8"><body style="margin:0">{svg}</body>')
        subprocess.run([args.chrome, "--headless", "--no-sandbox", "--hide-scrollbars", "--force-device-scale-factor=1.5",
                        f"--window-size={W},{height}", f"--screenshot={os.path.abspath(args.out)}", "file://" + page],
                       check=True, capture_output=True)


if __name__ == "__main__":
    main()
