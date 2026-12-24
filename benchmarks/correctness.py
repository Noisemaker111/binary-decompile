#!/usr/bin/env python3
"""Decompiles many functions of each binary through `batch` and counts what comes back.

    python3 -I benchmarks/correctness.py --tool PATH [--sample N] BINARY[:PDB] ...

Every function is taken unless --sample picks N of them (seed 7). Failures are listed by address.
"""
import argparse, json, random, subprocess, time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", default="binary-decompile")
    ap.add_argument("--sample", type=int, default=0)
    ap.add_argument("--out")
    ap.add_argument("targets", nargs="+")
    args = ap.parse_args()
    results = []
    for target in args.targets:
        binary, _, pdb = target.partition(":")
        extra = ["--pdb", pdb] if pdb else []
        listed = subprocess.run([args.tool, "symbols", binary, *extra, "--json"],
                                capture_output=True, text=True, check=True)
        funcs = {s["rva"]: s for s in json.loads(listed.stdout) if s["kind"] == "func"}
        picked = sorted(funcs)
        if args.sample and args.sample < len(picked):
            random.seed(7)
            picked = random.sample(picked, args.sample)
        start = time.monotonic()
        run = subprocess.run([args.tool, "batch", binary, *extra], capture_output=True, text=True,
                             input="".join(f"decompile {rva:#x}\n" for rva in picked))
        seconds = time.monotonic() - start
        replies = [json.loads(line) for line in run.stdout.splitlines()]
        failed = [{"rva": hex(rva), "name": funcs[rva]["name"], "error": r["error"]}
                  for rva, r in zip(picked, replies) if not r["ok"]]
        no_body = sum(1 for r in replies if r["ok"] and "{" not in r["result"]["code"])
        row = {"binary": binary.rsplit("/", 1)[-1], "functions": len(funcs), "asked": len(picked),
               "replies": len(replies), "ok": len(replies) - len(failed), "ok_without_body": no_body,
               "with_warnings": sum(1 for r in replies if r["ok"] and "WARNING:" in r["result"]["code"]),
               "seconds": round(seconds, 1), "failed": failed}
        results.append(row)
        print(json.dumps(row), flush=True)
    if args.out:
        json.dump(results, open(args.out, "w"), indent=1)


if __name__ == "__main__":
    main()
