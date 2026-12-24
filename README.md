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
```

## Commands

| Command | What it prints |
| --- | --- |
| `symbols <bin\|pdb> [--pdb FILE] [--filter TEXT] [--limit N]` | RVA, size, kind and demangled name; the filter ignores case |
| `struct <pdb> <TypeName>` | size and every member's byte offset, base classes included; enum values |
| `decompile <bin> [--pdb FILE] <name\|0xRVA>...` | C from Ghidra's decompiler; `--type-depth N` (default 2) sets how far structs are expanded |
| `disasm <bin> [--pdb FILE] <name\|0xRVA> [--count N]` | instructions with call, global and string names |
| `batch <bin> [--pdb FILE]` | one command per stdin line, one JSON reply per line |
| `pcode` | p-code of `hexaddr hexbytes` stdin lines (what the SLEIGH check compares) |
| `setup` | fetches Ghidra's decompiler and x86-64 specs |

`--json` gives JSON from the single commands.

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

Measured while building it:

- Decoding: all 241,709 instructions of `/usr/bin/bash` give the same text and p-code as Ghidra.
- Layouts: 2,296 classes with 44,039 members from a large game PDB match `llvm-pdbutil`.
- Robustness: 300 random functions of a large game binary all decompiled; 73 of them carry
  decompiler warnings, mostly removed unreachable blocks.

## Speed

On a busy 8-core machine (load average 30 to 50), so expect variation:

| Query | Time | Peak memory |
| --- | --- | --- |
| `decompile /usr/bin/bash readline` | 0.2–0.8 s | 26 MB |
| the same in Java Ghidra, project already analyzed | 45 s | 550 MB |
| the same in Java Ghidra, first run (import and analysis) | 449 s | 1.7 GB |
| `disasm`, large game binary and PDB | 0.15–0.3 s | |
| `struct`, large game PDB | 0.4–0.7 s | 150 MB |
| `decompile`, a mid-sized method of a large game binary | 0.8–2.4 s | 230 MB |
| `decompile`, a very large method of the same | 1.4–3.6 s | 310 MB |

Very large methods can take more than one second on a loaded machine. The largest one timed used
about 0.6 s of CPU; its time on a quiet machine has not been measured. `batch` loads the binary and
PDB once for many questions.

## License and credit

MIT ([LICENSE](LICENSE)). The decompiler and processor specs are
[Ghidra](https://github.com/NationalSecurityAgency/ghidra)'s (Apache 2.0), fetched by `setup` and
not included here. The instruction decoder and decompiler protocol code follow Ghidra's C++
sources; [NOTICE](NOTICE) lists those files.
