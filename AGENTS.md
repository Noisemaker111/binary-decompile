# binary-decompile

A Blood CLI that reads PE/ELF/PDB itself and drives Ghidra's native `decompile` program. Usage,
limits and checks are in `README.md`; keep it true in the same commit as a behaviour change.

- Run `blood test` after edits (`blood guide` for the language). It needs `binary-decompile setup`.
- Fail loudly. An answer the decompiler asks for is either exact or an error naming what was
  missing; never a stub or a guess.
- No Java. The only C is `demangle.c` (the C++ runtime's demangler).

## Where things are

- `image.blood` PE/ELF; `pdb.blood`, `tpi.blood`, `types.blood` PDB and types; `demangle.blood`.
- `dump.blood` what `struct`, `symbols` and `decompile` print when nothing is named.
- `sla.blood`, `sleigh.blood` instruction decoding and p-code from Ghidra's `x86-64.sla`.
- `decompile.blood` the decompiler process; `serve.blood` its questions; `ptypes.blood`,
  `proto.blood` types and prototypes as it wants them; `pipe.blood`, `marshal.blood`, `ids.blood`
  the wire format (the reference is Ghidra's `Features/Decompiler/src/decompile/cpp`).

## Checking a change

- Decoder: `tools/sleigh-parity.sh <binary>` must say identical.
- Types or PDB reading: `tools/parity.py` against a real PDB must report no differences.
- Protocol: decompile a few hundred functions of a real binary through `batch`; every reply `ok`.
