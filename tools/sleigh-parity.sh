#!/bin/sh
# Every instruction of a binary decoded by `binary-decompile pcode` and by Ghidra's C++ SLEIGH must
# match, text and p-code.   tools/sleigh-parity.sh <binary> [path/to/binary-decompile]
# Needs `binary-decompile setup` (for its download), unzip, g++, zlib headers and llvm-objdump.
set -eu
bin=$1
tool=${2:-binary-decompile}
cache="${HOME}/.cache/binary-decompile"
here=$(cd "$(dirname "$0")" && pwd)
objdump=$(command -v llvm-objdump || command -v llvm-objdump-18)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cpp=ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp
mkdir -p "$work/src"
unzip -q -j "$cache/dl/ghidra_12.2.zip" "$cpp/*.cc" "$cpp/*.hh" "$cpp/*.h" -d "$work/src"
for f in xml marshal space float address pcoderaw translate opcodes globalcontext sleigh pcodeparse \
    pcodecompile sleighbase slghsymbol slghpatexpress slghpattern semantics context slaformat \
    compression filemanage loadimage; do
    echo "$work/src/$f.cc"
done > "$work/files"
# shellcheck disable=SC2046
g++ -O2 -std=c++17 -I"$work/src" "$here/sleigh_oracle.cc" $(cat "$work/files") -lz -o "$work/oracle"
"$objdump" -d "$bin" | awk '
    /^ *[0-9a-f]+: ([0-9a-f][0-9a-f] )+/ {
        addr = $1; sub(":", "", addr); bytes = ""
        for (i = 2; i <= NF && $i ~ /^[0-9a-f][0-9a-f]$/; i++) bytes = bytes $i
        # A lock prefix split off on its own is not an instruction.
        if (bytes != "f0") print addr, bytes
    }' > "$work/in"
"$work/oracle" "$cache/ghidra-12.2/x86-64.sla" < "$work/in" > "$work/ghidra.txt"
"$tool" pcode < "$work/in" > "$work/ours.txt"
echo "$(wc -l < "$work/in") instructions, $(wc -l < "$work/ours.txt") output lines"
if cmp -s "$work/ghidra.txt" "$work/ours.txt"; then
    echo "identical to Ghidra's C++ SLEIGH"
else
    diff "$work/ghidra.txt" "$work/ours.txt" | head -20
    exit 1
fi
