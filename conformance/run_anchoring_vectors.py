#!/usr/bin/env python3
"""Run conformance/anchoring-vectors.json against the Python anchoring module.

The TypeScript suite runs the same file against `verifyAnchoring`. Both must
agree on `ok`, on the error and on each of the three checks.

    python3 conformance/run_anchoring_vectors.py
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "implementations", "python"))

from anchoring import verify_anchoring  # noqa: E402


def main():
    data = json.load(open(os.path.join(HERE, "anchoring-vectors.json")))
    vectors = data["vectors"]
    failures = 0
    print(f"{'vector':32} {'ok':>6}  {'checks (header/merkle/message)':32} errors")
    for v in vectors:
        r = verify_anchoring(v["anchoring"], v.get("evidence"), v.get("namespace_root"))
        c = r["checks"]
        good = r["ok"] == v["ok"]
        if good and "error" in v:
            good = any(v["error"] in e for e in r["errors"])
        if good and "checks" in v:
            good = all(c[k] == val for k, val in v["checks"].items())
        if not good:
            failures += 1
        marks = "/".join("y" if c[k] else "n" for k in ("block_header", "merkle_root", "proof_message"))
        first = r["errors"][0] if r["errors"] else "—"
        print(f"{v['name']:32} {str(r['ok']):>6}  {marks:32} {first[:60]}")
    print()
    if failures:
        print(f"FAILED: {failures} vector(s) disagree with the expected verdict")
        return 1
    print(f"PASS: {len(vectors)}/{len(vectors)} anchoring vectors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
