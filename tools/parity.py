#!/usr/bin/env python3
"""Checks `binary-decompile struct` against LLVM's reading of the same PDB.

    python3 -I tools/parity.py <binary> <pdb> [--sample N] [--tool PATH]

For N classes the PDB defines, the size and every member a class declares itself (name, byte
offset, bit position) must match `llvm-pdbutil dump -types`. Exits 1 on any difference.
"""
import argparse, collections, json, random, re, shutil, subprocess, sys, tempfile

HEAD = re.compile(r"^\s*(0x[0-9A-F]+) \| (LF_\w+) \[size = \d+\](?: `(.*)`)?$")
MEMBER = re.compile(r"- LF_MEMBER \[name = `(.*)`, Type = (0x[0-9A-F]+).*?, offset = (\d+),")
FIELDS = re.compile(r"field list: (0x[0-9A-F]+)")
SIZE = re.compile(r"sizeof (\d+)")
NEXT = re.compile(r"continuation = (0x[0-9A-F]+)|LF_INDEX (?:type = )?(0x[0-9A-F]+)")
BITS = re.compile(r"type = .*?, bit offset = (\d+), # bits = (\d+)")


def read_llvm(pdb, tool):
    lists, bits, classes = {}, {}, {}
    out = tempfile.TemporaryFile("w+")
    subprocess.run([tool, "dump", "-types", pdb], stdout=out, check=True)
    out.seek(0)
    kind = index = name = None
    for line in out:
        head = HEAD.match(line.rstrip("\n"))
        if head:
            index, kind, name = int(head[1], 16), head[2], head[3]
            if kind == "LF_FIELDLIST":
                lists[index] = ([], [])
            continue
        if kind == "LF_FIELDLIST":
            m = MEMBER.search(line)
            if m:
                lists[index][0].append((m[1], int(m[2], 16), int(m[3])))
            c = NEXT.search(line)
            if c:
                lists[index][1].append(int(c[1] or c[2], 16))
        elif kind == "LF_BITFIELD":
            b = BITS.search(line)
            if b:
                bits[index] = (int(b[1]), int(b[2]))
        elif kind in ("LF_CLASS", "LF_STRUCTURE", "LF_UNION"):
            c = classes.setdefault(index, {"name": name, "kind": kind})
            f, s = FIELDS.search(line), SIZE.search(line)
            if f:
                c["fields"] = int(f[1], 16)
            if "forward ref" in line:
                c["forward"] = True
            if s:
                c["size"] = int(s[1])
    return lists, bits, classes


def expected(lists, bits, cls):
    members, todo = [], [cls["fields"]]
    while todo:
        own, more = lists[todo.pop()]
        members += own
        todo += more
    return sorted((n, off, *bits.get(ti, (0, 0))) for n, ti, off in members)


def check_dump(args, classes, picked):
    """The whole-PDB dump names every class LLVM sees defined, and prints each sampled one exactly
    as asking for it by name does."""
    done = subprocess.run([args.tool, "struct", args.pdb], capture_output=True, text=True, errors="replace")
    if done.returncode != 0:
        sys.exit(f"dump failed: {done.stderr[-2000:]}")
    blocks = collections.defaultdict(list)
    for block in done.stdout.split("\n\n"):
        if block:
            name = block.split("\n", 1)[0].split(" ", 1)[1].rsplit("  // size ", 1)[0]
            blocks[name].append(block.rstrip("\n"))
    defined = {c["name"] for c in classes.values() if not c.get("forward")}
    missing = sorted(defined - set(blocks))
    differ = []
    for name in picked[:args.dump_sample]:
        one = subprocess.run([args.tool, "struct", args.pdb, name], capture_output=True, text=True, errors="replace")
        if one.stdout.rstrip("\n") != "\n\n// another definition with the same name\n".join(blocks[name]):
            differ.append(name)
    print(f"dump: {sum(map(len, blocks.values()))} definitions, {len(defined)} class names LLVM defines, "
          f"{len(missing)} missing, {len(differ)} of {min(len(picked), args.dump_sample)} sampled differ")
    return missing[:5] + differ[:5]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("pdb")
    ap.add_argument("--sample", type=int, default=2000)
    ap.add_argument("--dump-sample", type=int, default=200, help="classes compared between dump and lookup")
    ap.add_argument("--min-members", type=int, default=0, help="only classes declaring at least this many")
    ap.add_argument("--tool", default=shutil.which("binary-decompile"))
    ap.add_argument("--llvm", default=shutil.which("llvm-pdbutil") or shutil.which("llvm-pdbutil-18"))
    args = ap.parse_args()

    lists, bits, classes = read_llvm(args.pdb, args.llvm)
    by_name = collections.defaultdict(list)
    for c in classes.values():
        if not c.get("forward") and c.get("fields") in lists:
            by_name[c["name"]].append(c)
    # A name with one definition has one right answer.
    names = sorted(
        n for n, v in by_name.items()
        if len(v) == 1 and "<unnamed" not in n and len(lists[v[0]["fields"]][0]) >= args.min_members
    )
    random.seed(1)
    picked = random.sample(names, min(args.sample, len(names)))

    run = subprocess.run(
        [args.tool, "batch", args.binary, "--pdb", args.pdb],
        input="".join(f"struct {n}\n" for n in picked),
        capture_output=True, text=True,
    )
    replies = [json.loads(line) for line in run.stdout.splitlines()]
    if len(replies) != len(picked):
        sys.exit(f"{len(replies)} replies for {len(picked)} requests: {run.stderr[-2000:]}")

    bad, compared = [], 0
    for name, reply in zip(picked, replies):
        cls = by_name[name][0]
        if not reply["ok"]:
            bad.append((name, reply["error"]))
            continue
        row = reply["result"][0]
        got = sorted(
            (f["name"], f["offset"], f["bit"], f["bits"])
            for f in row["fields"]
            if f["kind"] == "member" and f["from"] == row["name"]
        )
        # A class that inherits its own name (template recursion) lists the base's members too.
        if any(f["kind"] == "base" and f["name"] == row["name"] for f in row["fields"]):
            continue
        want = expected(lists, bits, cls)
        compared += len(want)
        if row["size"] != cls["size"] or got != want:
            bad.append((name, f"size {row['size']} vs {cls['size']}; "
                              f"only ours {sorted(set(got) - set(want))[:3]}; only LLVM {sorted(set(want) - set(got))[:3]}"))

    print(f"{len(picked)} classes, {compared} members compared, {len(bad)} differ")
    for name, why in bad[:20]:
        print(f"  {name}: {why}")
    wrong = check_dump(args, classes, picked)
    for name in wrong:
        print(f"  dump: {name}")
    sys.exit(1 if bad or wrong else 0)


if __name__ == "__main__":
    main()
