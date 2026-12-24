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
| `decompile <bin> [--pdb FILE] [name\|0xRVA]...` | C from Ghidra's decompiler, every function when none is named; `--type-depth N` (default 2) sets how far structs are expanded |
| `disasm <bin> [--pdb FILE] <name\|0xRVA> [--count N]` | instructions with call, global and string names |
| `batch <bin> [--pdb FILE]` | one command per stdin line, one JSON reply per line |
| `pcode` | p-code of `hexaddr hexbytes` stdin lines (what the SLEIGH check compares) |
| `setup` | fetches Ghidra's decompiler and x86-64 specs |

`--json` gives JSON from the single commands, not the whole-file dumps.

The dumps use every core. `decompile` with no name runs one decompiler process per core and writes
functions in address order as they finish. A function it cannot decompile is named on stderr and in
a comment where its code would be, the rest still print, and the exit status is non-zero.

A PE binary needs `--pdb` for function names beyond its exports. A PDB that was not produced with
that binary is refused. ELF names come from the symbol table and PLT.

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

`setup` downloads the official Ghidra 12.2 release (570 MB), checks its SHA-256 and keeps the five
files needed in `~/.cache/binary-decompile/ghidra-12.2`. `BINARY_DECOMPILE_GHIDRA` points the tool
at another folder holding them.

## Limits

- x86-64 only (Linux and Windows).
- DWARF is not read, so ELF functions decompile with generic types.
- Offsets reached through virtual bases are not computed.
- No whole-program analysis: no cross-references, and functions without a symbol or unwind record
  have no known extent.

## Checks

```sh
blood test                                                    # builds a fixture as PE+PDB and as ELF
tools/sleigh-parity.sh /usr/bin/bash                          # p-code against Ghidra's C++ SLEIGH
python3 -I tools/parity.py Game.exe Game.pdb --sample 3000    # layouts against llvm-pdbutil
```

`blood test` needs `setup`, `clang-18`, `lld-link-18` and `g++`.

Last measured:

- Returned C: all 1,898 functions of `bash` and 1,453 of SQLite, 2,311 of 2,317 in glibc (the six
  `vfscanf` wrappers fail on a tail call), and 999 of 1,000 random functions of a large game binary.
  Returned C is not proof that it is right; many carry decompiler warnings.
- Decoding: 902,002 instructions of those three libraries give the same text and p-code as Ghidra;
  of 14.3 million in the game binary, 2 differ (16-byte encodings, longer than x86 allows, which
  this tool refuses).
- Layouts: 39,677 members of 3,000 classes from the game PDB match `llvm-pdbutil`.

## Speed

![Benchmarks](benchmarks/binary-decompile-bench.png)

Median wall time on Linux (Windows has not been timed), on a shared Xeon E3-1270 v6 (8 threads), load average 3 to 15.

| One command, new process | `binary-decompile` | Java Ghidra 12.2 headless |
| --- | --- | --- |
| Decompile a 90th-percentile function of `bash`, SQLite, glibc | 96–135 ms, 26 MB | 9.7–13.2 s, 520 MB (project already analyzed) |
| The first time (import and analysis) | the same | 114–218 s |

Once both are running (`batch` against a Ghidra script that stays up), 200 random functions take
about the same per function: 34–62 ms against 32–75 ms. Java Ghidra has whole-program analysis,
so its C is often richer.

| Large game binary (82 MB, 336 MB PDB) | Median |
| --- | --- |
| `decompile`, 105 and 511 byte methods | 224 and 255 ms |
| `decompile`, 9,843 byte method (1,607 lines of C) | 4.9 s |
| `struct AActor` (`llvm-pdbutil dump -types`: 8.8 s) | 83 ms |
| `symbols --filter` (`llvm-pdbutil dump -publics`: 742 ms) | 121 ms |
| `disasm` (GNU `objdump`, without PDB names: 48 ms) | 117 ms |

To repeat it (needs GNU `time` and `objdump`, `llvm-pdbutil`, Java and an unpacked Ghidra release):

```sh
python3 -I benchmarks/bench.py --tool binary-decompile --ghidra ghidra_12.2_PUBLIC \
    --pe Game.exe --pdb Game.pdb --out benchmarks/results/timings.json /usr/bin/bash
python3 -I benchmarks/correctness.py /usr/bin/bash
python3 -I benchmarks/chart.py --chrome chromium
```

## License and credit

MIT ([LICENSE](LICENSE)). The decompiler and processor specs are
[Ghidra](https://github.com/NationalSecurityAgency/ghidra)'s (Apache 2.0), fetched by `setup` and
not included here. The instruction decoder and decompiler protocol code follow Ghidra's C++
sources; [NOTICE](NOTICE) lists those files.
