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
    t, correct, parity, hook = (load(n) for n in
                                ("timings.json", "correctness.json", "parity.json", "runtime-hook.json"))
    linux = [("bash", "bash"), ("libsqlite3.so.0.8.6", "SQLite"), ("libc.so.6", "glibc")]
    med = lambda row: row["median_s"]
    s = Svg()
    s.text(56, 78, "binary-decompile", 52, TEXT, 700)
    s.text(56, 120, "Ghidra’s C++ decompiler from the command line, no Java. Written in Blood. Tested on Linux only.", 23, SOFT)
    s.text(56, 156, "Median wall time, shorter is better. Time axes are logarithmic.", 19, GREEN, family=MONO)
    s.y = 184

    groups = []
    for key, name in linux:
        row = t[key]
        pick = row["picks"]["p90"]
        run = row["decompile_one_shot"]["p90"]
        ours, java = run["binary-decompile"], run["java"]
        groups.append((f"{name}  ·  {pick['name']}, {pick['size']} bytes", [
            ("binary-decompile", med(ours), True, f"{ours['peak_mb']:.0f} MB peak"),
            ("Java Ghidra headless, already analyzed", med(java), False, f"{java['peak_mb']:.0f} MB"),
            ("Java Ghidra headless, first time (import + analysis)", med(row["java_cold"]), False, ""),
        ]))
    height = 96 + 3 * (34 + 90) + 52
    s.panel(height, "Ask one question, run one command",
            "Decompile one function in a new process (90th percentile by size, not hand-picked). 7 paired runs; first time: 3.")
    s.bars(s.y + 96, groups, 0.01, 1000)
    s.y += height + 20

    groups = []
    for key, name in linux:
        r = t[key]["resident"]
        ours = statistics.median(x["binary_decompile_ms_per_function"] for x in r["rounds"]) / 1000
        java = statistics.median(x["java_ms_per_function"] for x in r["rounds"]) / 1000
        groups.append((name, [("binary-decompile batch", ours, True, ""),
                              ("Java Ghidra, already running", java, False, "")]))
    height = 96 + 3 * (34 + 60) + 52
    s.panel(height, "Already running: about the same",
            "Time per function, same 200 random functions, both warm. Java Ghidra also has whole-program analysis, so its C is often richer.")
    s.bars(s.y + 96, groups, 0.01, 1000)
    s.y += height + 20

    pe = t["pe"]
    dec = pe["decompile"]
    sizes = pe["picks"]
    groups = [
        ("Decompile to C, one command", [
            (f"AActor::Destroy  ({sizes['AActor::Destroy']['size']} bytes)", med(dec["AActor::Destroy"]["one_shot"]), True, ""),
            (f"AActor::Tick  ({sizes['AActor::Tick']['size']} bytes)", med(dec["AActor::Tick"]["one_shot"]), True, ""),
            (f"PhysWalking  ({sizes['UCharacterMovementComponent::PhysWalking']['size']:,} bytes)",
             med(dec["UCharacterMovementComponent::PhysWalking"]["one_shot"]), True, "1,607 lines of C"),
        ]),
        ("Struct layout with every offset", [
            ("binary-decompile struct AActor", med(pe["struct"]["AActor"]), True, ""),
            ("llvm-pdbutil dump -types (dumps every type)", med(pe["struct_llvm_pdbutil_dump_types"]), False, ""),
        ]),
        ("Find a symbol", [
            ("binary-decompile symbols", med(pe["symbols"]["binary-decompile"]), True, ""),
            ("llvm-pdbutil dump -publics | grep", med(pe["symbols"]["llvm-pdbutil"]), False, ""),
        ]),
        ("Disassemble one function (objdump wins)", [
            ("binary-decompile disasm, with PDB names", med(pe["disasm"]["binary-decompile"]), True, ""),
            ("GNU objdump, no PDB names", med(pe["disasm"]["objdump"]), False, ""),
        ]),
    ]
    height = 96 + 4 * 34 + 9 * 30 + 52
    s.panel(height, "A large Windows game binary: 82 MB exe + 336 MB PDB",
            f"{pe['functions']:,} functions. Java Ghidra was not timed on this one, so it has no bar.")
    s.bars(s.y + 96, groups, 0.01, 100)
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
    for i, (big, a, b) in enumerate(tiles):
        x = 60 + i * 375
        s.text(x, s.y + 134, big, 40, TEXT, 700)
        s.text(x, s.y + 166, a, 18, MUTED)
        s.text(x, s.y + 190, b, 18, MUTED)
    s.y += 234

    ns, ms = hook["ns_per_call"], hook["ms"]
    us = lambda k: f"{ns[k]['median'] / 1000:.2f} µs"
    tiles = [
        (us("entry event"), "added per hooked call", "(event on entry)"),
        (us("entry and return"), "entry and return value", "per call"),
        (us("one memory read"), "when the hook also reads", "one value from memory"),
        (f"{ms['attach to a running process']['median']:.0f} ms", "attach to a running process;", f"hook in {ms['install a hook']['median']:.0f} ms, out in {ms['remove it']['median']:.0f} ms"),
    ]
    s.panel(214, "Companion tool: runtime-hook (live function hooks)",
            "Against its own small test program on Linux, 9 rounds. Not yet tried on a real game or real Windows.")
    for i, (big, a, b) in enumerate(tiles):
        x = 60 + i * 375
        s.text(x, s.y + 134, big, 40, TEXT, 700)
        s.text(x, s.y + 166, a, 18, MUTED)
        s.text(x, s.y + 190, b, 18, MUTED)
    s.y += 234

    m = t["machine"]
    notes = [
        "Xeon E3-1270 v6 (4 cores / 8 threads), 62 GB, Linux 6.8. A shared, busy server: load average 3–15 while timing, about 13 for runtime-hook.",
        "Ghidra 12.2, OpenJDK 25, GNU objdump 2.42, llvm-pdbutil 18.1.3. radare2 and rizin not installed, so not compared. OS file cache warm.",
        "Not tried: a Windows build of binary-decompile. Not supported: DWARF types (Linux binaries get generic types). x86-64 only.",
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
