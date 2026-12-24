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

`blood test` needs `setup`, `clang-18`, `lld-link-18` and `g++`. `door` ([door.json](door.json)) runs `blood check --all-errors`, diff/leak checks, and doc sync before landing on `main`.

Last measured:

- Returned C: all 1,898 functions of `bash` and 1,453 of SQLite, 2,311 of 2,317 in glibc (the six
  `vfscanf` wrappers fail on a tail call), and 999 of 1,000 random functions of a large game binary.
  Returned C is not proof that it is right; many carry decompiler warnings.
- Decoding: 902,002 instructions of those three libraries give the same text and p-code as Ghidra;
  of 14.3 million in the game binary, 2 differ (16-byte encodings, longer than x86 allows, which
  this tool refuses).
- Layouts: 44,039 members of 2,296 classes from the game PDB match `llvm-pdbutil`.

## Speed

![Benchmarks](benchmarks/binary-decompile-bench.png)

Linux only (Windows has not been timed), on a shared Xeon E3-1270 v6 (8 threads) with load average
12 to 26. Both tools alternate, so they see the same load. A cold run reads private copies of the
inputs that were checked to be out of the OS cache; system libraries stay cached for both. Raw
samples are in [benchmarks/results](benchmarks/results).
The chart's last panel is [runtime-hook](https://github.com/Noisemaker111/runtime-hook) against
Frida, measured by that repository's `scripts/bench_frida.py`.

### The same whole job on both sides

Median wall time, warm cache / cold cache.

| Job | `binary-decompile` | The other tool |
| --- | --- | --- |
| Every type of a 336 MB PDB | 1.8 / 1.6 s, 431 MB | `llvm-pdbutil dump -types`: 16.3 / 16.8 s, 425 MB |
| Every symbol of that PDB | 0.94 / 1.49 s, 462 MB | `llvm-pdbutil dump -publics`: 1.26 / 1.67 s, 206 MB |
| Every symbol of `node` (127 MB ELF), demangled | 0.47 / 0.61 s, 132 MB | `nm -C`: 0.79 / 1.07 s, 135 MB |
| The same without demangling | it always demangles | `nm`: 0.43 / 0.53 s, **faster than us** |
| C of all 1,898 functions of `bash` | 38 / 36 s, 0.5 GB | Java Ghidra, already analyzed: 46 / 47 s, 1.1 GB; with import: 191 / 167 s |
| C of all 1,453 functions of SQLite | 26 / 26 s, 0.5 GB | Java Ghidra, already analyzed: 43 / 48 s, 1.1 GB; with import: 139 / 137 s |

The outputs hold the same items, not the same text:

- Types: every class name LLVM sees defined is in our dump (none missing). We print each class's
  laid-out fields and offsets (60 MB); LLVM prints every raw record, methods included (447 MB).
- Symbols: none of LLVM's 216,046 publics or `nm`'s 141,807 symbols is missing from ours. We also
  list procedures and data from the PDB (284,350 lines).
- C: both wrote every function asked for. Java Ghidra analyzes the whole program first, and its C is
  shorter (97,000 lines of `bash` against 148,000) and often better.
- The first C arrives after 0.2 s, against 13 to 15 s for Java Ghidra on an analyzed project and two
  to three minutes with import.

The decompiler engine is Ghidra's in both, so once everything is loaded the per-function speed is
close: over 200 functions, 61 to 77 ms against 68 to 94 (`bash`), 44 to 55 against 50 to 74
(SQLite), and 36 to 43 against 21 to 35 (glibc, where Java Ghidra is faster).

### One question

Here the two tools do not do the same work: this is what it costs to get one answer.

| Question | `binary-decompile` | Otherwise |
| --- | --- | --- |
| C of one 90th-percentile function of `bash`, SQLite, glibc | 0.10 to 0.17 s | Java Ghidra, already analyzed: 12 to 36 s |
| Layout of `AActor` | 0.17 s | `llvm-pdbutil` has to dump all types: 18 s |
| PDB symbols containing `PhysWalking` | 0.27 s | `llvm-pdbutil dump -publics \| grep`: 1.9 s |
| ELF symbols containing a name | 5 to 8 ms | `nm -D \| grep`: 57 to 97 ms |
| C of a 105, 511 and 9,843 byte method of the game binary | 0.56, 0.41, 7.2 s | not timed with Java Ghidra |
| Disassemble one function | 0.23 s, with PDB names | GNU `objdump`, without them: 0.08 s, **faster than us** |

To repeat it (needs GNU `time`, `nm` and `objdump`, `llvm-pdbutil`, Java and an unpacked Ghidra
release):

```sh
B="python3 -I benchmarks/bench.py --tool binary-decompile --ghidra ghidra_12.2_PUBLIC"
$B --section bulk --bulk types,symbols --pe Game.exe --pdb Game.pdb --symtab "$(which node)" \
    --out benchmarks/results/bulk.json
$B --section bulk --bulk decompile --cold-runs 3 --out benchmarks/results/bulk-decompile.json /usr/bin/bash
$B --section targeted --pe Game.exe --pdb Game.pdb --out benchmarks/results/timings.json /usr/bin/bash
python3 -I benchmarks/chart.py --chrome chromium
```

## License and credit

MIT ([LICENSE](LICENSE)). The decompiler and processor specs are
[Ghidra](https://github.com/NationalSecurityAgency/ghidra)'s (Apache 2.0), fetched by `setup` and
not included here. The instruction decoder and decompiler protocol code follow Ghidra's C++
sources; [NOTICE](NOTICE) lists those files.
