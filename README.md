# binary-decompile

Symbols, C++ struct layouts, disassembly and Ghidra-decompiled C for x86-64 PE and ELF binaries,
from the command line, with no Java. It is written in [Blood](https://github.com/anomalyco/blood)
and drives Ghidra's native C++ `decompile` program directly.

```console
$ binary-decompile struct Game.pdb FVector
class FVector  // size 0xc (12)
  0x000     +0x4     float X;
  0x004     +0x4     float Y;
  0x008     +0x4     float Z;

$ binary-decompile decompile /usr/bin/bash readline
$ binary-decompile decompile Game.exe --pdb Game.pdb UWorld::SpawnActor

# Leave the name off for everything, as one file to search.
$ binary-decompile struct Game.pdb > types.log
$ binary-decompile symbols Game.pdb > symbols.log
$ binary-decompile decompile Game.exe --pdb Game.pdb > code.c
```

## Commands

| Command | What it prints |
| --- | --- |
| `symbols <bin\|pdb> [--pdb FILE] [--filter TEXT] [--limit N]` | RVA, size, kind, demangled name and the decorated name when it differs; no filter lists every symbol; the filter ignores case |
| `struct <pdb> [TypeName]` | size and every member's byte offset, base classes included; enum values; no name prints every definition |
| `decompile <bin> [--pdb FILE] [name\|0xRVA]...` | C from Ghidra's decompiler, every function when none is named; more than 16 names use every core; `--type-depth N` (default 2) sets how far structs are expanded |
| `disasm <bin> [--pdb FILE] <name\|0xRVA> [--count N]` | instructions with call, global and string names |
| `batch <bin> [--pdb FILE]` | one command per stdin line, one JSON reply per line |
| `pcode` | p-code of `hexaddr hexbytes` stdin lines (what the SLEIGH check compares) |
| `setup` | fetches Ghidra's decompiler, x86-64 specs and non-returning function lists |

`--json` gives JSON from the single commands, not the whole-file dumps.

The dumps use every core. `decompile` with no name runs one decompiler process per core and writes
functions in address order as they finish. A function it cannot decompile is named on stderr and in
a comment where its code would be, the rest still print, and the exit status is non-zero.

A PE binary needs `--pdb` for function names beyond its exports. A PDB that was not produced with
that binary is refused. ELF names come from the symbol table and PLT.

Without a whole-program analysis pass, the tool reads what the decompiler needs from the code as it
goes:

- Functions that never return: Ghidra's name lists, the PDB's flag, and any function none of whose
  paths reaches a return (trap instructions and calls to other such functions included).
- Tail calls: a jump into another function, or through an import slot, is a call and a return.
- Imported C library functions in an ELF get their C signatures (`libc_protos.blood`, generated
  from the system headers by `tools/libc_protos.py`).
- Function bounds of stripped ELF code come from its unwind records (`.eh_frame`).

Nothing is guessed: an unknown name, an ambiguous one, a data symbol given to `decompile`, or
anything the decompiler asks for that cannot be answered ends in an error that says so. Read the
`WARNING` comments the decompiler leaves in its C (unreachable blocks removed, unrecovered jump
tables and so on).

### Batch

Lines are `decompile X`, `disasm X`, `symbols TEXT` or `struct Name`. One program load and one
decompiler process serve them all, so it is the fast way to ask many questions.

```console
$ printf 'struct FVector\ndecompile 0x1234\n' | binary-decompile batch Game.exe --pdb Game.pdb
{"ok":true,"query":"struct FVector","result":[...]}
{"ok":true,"query":"decompile 0x1234","result":{"name":...,"signature":...,"code":...,"warnings":[]}}
```

A failed line replies `{"ok":false,"query":...,"error":...}`; the rest still run and the exit
status is non-zero.

## Install

Linux x86-64 and Windows x86-64. Needs Blood `v0.0.19` and clang (plus libstdc++ on Linux) to
build; `curl`, `sha256sum` and `unzip` on Linux, or built-in `curl.exe` and PowerShell on Windows,
for `setup`.

```sh
blood build --release -o ~/.local/bin/binary-decompile
binary-decompile setup
```

On Windows:

```powershell
blood build --release -o "$env:USERPROFILE\.local\bin\binary-decompile.exe"
binary-decompile setup
```

`setup` downloads the official Ghidra 12.2 release (570 MB), checks its SHA-256 and keeps the seven
files needed in `~/.cache/binary-decompile/ghidra-12.2`. `BINARY_DECOMPILE_GHIDRA` points the tool
at another folder holding them.

## Limits

- x86-64 only (Linux and Windows).
- DWARF is not read, so ELF functions decompile with generic types (the C library's imports aside).
- Offsets reached through virtual bases are not computed.
- No whole-program analysis: no cross-references, and functions without a symbol or unwind record
  have no known extent.
- There is no per-function time limit. On the 80 MB game server with its PDB, a few generated
  functions (a 69 KB `Z_Construct_UClass_...`) keep Ghidra's decompiler busy for minutes each, so a
  dump of the whole server is not practical yet. A run you kill can leave that decompiler process
  working until it finishes the function.

## Checks

```sh
blood test                                                    # builds a fixture as PE+PDB and as ELF
tools/sleigh-parity.sh /usr/bin/bash                          # p-code against Ghidra's C++ SLEIGH
python3 -I tools/parity.py Game.exe Game.pdb --sample 3000    # layouts against llvm-pdbutil
```

`blood test` needs `setup`, `clang-18`, `lld-link-18` and `g++`. `door` ([door.json](door.json)) runs `blood check --all-errors`, diff/leak checks, and doc sync before landing on `main`.

Last measured:

- Returned C: all 1,898 functions of `bash`, 1,453 of SQLite, 2,317 of glibc, 2,463 of the game's
  PhysX DLL, and 1,999 of 2,000 random functions of the game server (one fails with `PTRSUB off of
  non structured pointer type`). Returned C is not proof that it is right.
- Decoding: 902,002 instructions of `bash`, SQLite and glibc give the same text and p-code as Ghidra;
  of 14.3 million in the game binary, 2 differ (16-byte encodings, longer than x86 allows, which
  this tool refuses).
- Layouts: 44,039 members of 2,296 classes from the game PDB match `llvm-pdbutil`.

## The C, against Java Ghidra

Lines / `WARNING` comments in the C of every function. Java Ghidra 12.2 runs its whole-program
analysis first; this tool has none.

| Program | `binary-decompile` | Java Ghidra |
| --- | --- | --- |
| `bash` | 92,021 / 1,244 | 96,863 / 1,456 |
| SQLite | 72,702 / 431 | 75,391 / 482 |
| glibc | 103,719 / 1,515 | 110,322 / 1,666 |
| The game's PhysX DLL with its PDB | 279,834 / 216 | 277,088 / 791 |

Spot diffs of functions in these libraries read alike. The differences that remain: Java writes
`long` and `DAT_` where this tool writes `longlong` and `uRam`, and it can name a callee's
parameters where this tool only knows them for PDB functions and C library imports.

## Speed

![Benchmarks (Linux x86-64)](benchmarks/binary-decompile-bench.png)

### Linux x86-64

Measured on a shared, loaded Xeon E3-1270 v6 (8 threads). Three alternating rounds; a cold run
reads private copies checked to be out of the OS cache. Raw samples are in
[benchmarks/results](benchmarks/results).

| Job (median, warm / cold cache) | `binary-decompile` | Java Ghidra, already analyzed |
| --- | --- | --- |
| All 1,898 functions of `bash` | 22 / 18 s, 0.3 GB | 33 / 40 s, 1.0 GB |
| All 1,453 functions of SQLite | 16 / 38 s, 0.4 GB | 30 / 50 s, 1.1 GB |
| All 2,463 functions of the PhysX DLL | 45 / 72 s, 0.3 GB | 66 / 104 s, 1.0 GB; import and analysis 188 s once |
| C of one 90th-percentile function of each | 0.08 to 0.15 s | 7.6 to 15 s |

**The game server itself (80 MB exe, 383 MB PDB) has no head-to-head.** Java Ghidra's analysis was
stopped unfinished after 74 minutes; a run capped at 20 minutes ended before it had applied the
PDB's names, so its timings compare different work and are not published. This tool needs no
analysis: the C of `AActor::Destroy`, `AActor::Tick` and `PhysWalking` there takes 0.24, 0.34 and
3.0 s.

Other jobs, measured before this change on the game client's 336 MB PDB (the code they run is the
same):

| Job (warm / cold) | `binary-decompile` | The other tool |
| --- | --- | --- |
| Every type of the PDB | 1.8 / 1.6 s | `llvm-pdbutil dump -types`: 16.3 / 16.8 s |
| Every symbol of that PDB | 0.94 / 1.49 s | `llvm-pdbutil dump -publics`: 1.26 / 1.67 s |
| Every symbol of `node` (127 MB ELF), demangled | 0.47 / 0.61 s | `nm -C`: 0.79 / 1.07 s; `nm` without demangling 0.43 / 0.53 s, **faster than us** |
| Layout of `AActor` | 0.17 s | `llvm-pdbutil` has to dump all types: 18 s |
| Disassemble one function | 0.23 s, with PDB names | GNU `objdump`, without them: 0.08 s, **faster than us** |

### Windows x86-64

![Benchmarks (Windows x86-64)](benchmarks/binary-decompile-windows-bench.png)

Measured on Windows 11 (AMD Ryzen 9 3900X, 24 threads, 64 GB RAM). Three paired alternating rounds,
warm OS cache only (Windows standby-list eviction requires elevated privileges and was not run).
Raw samples are in [benchmarks/results/windows-physx.json](benchmarks/results/windows-physx.json)
and [benchmarks/results/windows-pdb.json](benchmarks/results/windows-pdb.json).

On the exact same PhysX DLL + PDB as Linux (identical SHA-256), Windows `binary-decompile.exe`
emits the exact same 2,463 functions, 279,834 C lines and 216 warnings (against Java Ghidra's
2,463 functions, 277,090 lines and 791 warnings) with zero crashes and 0/1,894 member-offset
differences against `llvm-pdbutil` (0/393 sampled member-offset differences and 0 of 124,808
classes missing on the 336 MB game PDB).

| Job (median, warm cache) | `binary-decompile.exe` | The other tool |
| --- | --- | --- |
| All 2,463 functions of the PhysX DLL + PDB | 29.7 s, 1.25 GB (24 workers) | Java Ghidra, analyzed: 43.9 s, 2.27 GB; import and analysis 131 s once |
| C of one 90th-percentile PhysX function | 0.26 s, 29 MB | Java Ghidra, analyzed: 11.2 s, 2.27 GB |
| Every type of the 336 MB game PDB | 0.71 s, 395 MB | `llvm-pdbutil dump -types`: 9.06 s, 284 MB |
| Every symbol of the 336 MB game PDB | 0.47 s, 317 MB | `llvm-pdbutil dump -publics`: 0.69 s, 144 MB |
| Layout of `AActor` / symbols `--filter PhysWalking` | 0.13 s / 0.15 s | `llvm-pdbutil` dumps all types in 9.06 s |
| C of `AActor::Destroy`, `AActor::Tick`, `PhysWalking` (82 MB exe + 336 MB PDB) | 0.37, 0.42, 5.27 s | not timed with Java Ghidra |

To repeat it on Linux (needs GNU `time`, `llvm-pdbutil`, Java, an unpacked Ghidra release and, for the
chart, `bench-chart`). Each `rounds` run stops inside its `--budget` and the next one resumes:

```sh
B="python3 -I benchmarks/bench.py --tool binary-decompile --ghidra ghidra_12.2_PUBLIC"
$B --section rounds --work r-bash --out benchmarks/results/bulk-bash.json /usr/bin/bash
$B --section rounds --work r-physx --out benchmarks/results/bulk-physx.json Some.dll:Some.pdb
$B --section bulk --bulk types,symbols --pe Game.exe --pdb Game.pdb --symtab "$(which node)" \
    --out benchmarks/results/bulk.json
python3 -I benchmarks/chart.py
```

On Windows:

```powershell
python -I benchmarks/bench_windows.py --section physx --step bulk-round --dll PhysX3Common_x64.dll --pdb PhysX3Common_x64.pdb --ghidra GHIDRA_DIR --work TEMP_DIR --out benchmarks/results/windows-physx.json
python -I benchmarks/bench_windows.py --section physx --step one --dll PhysX3Common_x64.dll --pdb PhysX3Common_x64.pdb --ghidra GHIDRA_DIR --work TEMP_DIR --out benchmarks/results/windows-physx.json
python -I benchmarks/bench_windows.py --section pdb --exe ShooterGame.exe --pdb ShooterGame.pdb --out benchmarks/results/windows-pdb.json
python -I benchmarks/chart.py
```

## License and credit

MIT ([LICENSE](LICENSE)). The decompiler and processor specs are
[Ghidra](https://github.com/NationalSecurityAgency/ghidra)'s (Apache 2.0), fetched by `setup` and
not included here. The instruction decoder and decompiler protocol code follow Ghidra's C++
sources; [NOTICE](NOTICE) lists those files.
