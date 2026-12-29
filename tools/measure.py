"""Scan many skill folders with one version of the scanner and record the traffic light of each.

Usage: python3 -I tools/measure.py --code CHECKOUT --out RESULT.json [--jobs N] FOLDER [...]

       python3 -I tools/measure.py --code CHECKOUT --out RESULT.json --lookalikes set1|benign

Every folder below FOLDER that contains a SKILL.md is scanned on its own. With --lookalikes the harmless
folders from tests/lookalikes.py are built in a temporary place and scanned instead. CHECKOUT is a checkout of
this repository, so two versions can be compared on the same folders:

    git worktree add ../sgh-0.1 22c5326
    python3 -I tools/measure.py --code ../sgh-0.1 --out old.json corpus/
    python3 -I tools/measure.py --code .          --out new.json corpus/

The folders are only read. Nothing in them is executed.
"""
import argparse
import json
import multiprocessing
import os
import sys
import tempfile
import time

_scan = None


def _init(code):
    global _scan
    sys.dont_write_bytecode = True
    sys.path.insert(0, code)
    from skillgatehouse.scanner import ScanOptions, scan_path
    _scan = lambda p: scan_path(p, ScanOptions())  # noqa: E731


def _one(path):
    t = time.perf_counter()
    try:
        res = _scan(path)
    except Exception as e:  # a crash is a result too
        return {"path": path, "verdict": "ERROR", "error": "%s: %s" % (type(e).__name__, e), "seconds": time.perf_counter() - t, "findings": []}
    sec = time.perf_counter() - t
    found = [[f.rule_id, f.severity.label, f.file, f.line, f.title] for f in res.findings if f.severity.label in ("medium", "high", "critical")]
    return {"path": path, "verdict": res.verdict.label.upper(), "seconds": sec, "findings": found}


def skill_dirs(root):
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d != ".git")
        if "SKILL.md" in fn:
            yield dp


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--code", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    ap.add_argument("--lookalikes", choices=("set1", "benign"))
    ap.add_argument("folders", nargs="*")
    a = ap.parse_args(argv)
    if bool(a.folders) == bool(a.lookalikes):
        ap.error("give either folders or --lookalikes")
    traits = {}
    with tempfile.TemporaryDirectory(prefix="sgh-measure-") as tmp:
        if a.lookalikes:
            sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests"))
            import lookalikes
            traits = lookalikes.build(tmp, lookalikes.SET1 if a.lookalikes == "set1" else lookalikes.BENIGN)
            paths = [os.path.join(tmp, n) for n in traits]
        else:
            paths = [p for r in a.folders for p in skill_dirs(os.path.abspath(r))]
        with multiprocessing.get_context("spawn").Pool(a.jobs, _init, (os.path.abspath(a.code),)) as pool:
            rows = list(pool.imap(_one, paths, chunksize=2))
    for r in rows:
        if a.lookalikes:
            r["path"] = os.path.basename(r["path"])
            r["traits"] = traits[r["path"]]
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(rows, fh, indent=1)
    count = {}
    for r in rows:
        count[r["verdict"]] = count.get(r["verdict"], 0) + 1
    secs = sorted(r["seconds"] for r in rows) or [0.0]
    print("%d skills  %s  median %.3f s  mean %.3f s" % (len(rows), "  ".join("%s %d" % kv for kv in sorted(count.items())),
                                                         secs[len(secs) // 2], sum(secs) / len(secs)))


if __name__ == "__main__":
    main()
