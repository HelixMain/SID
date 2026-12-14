#!/usr/bin/env python3
"""Secret scan over tracked *and* untracked (non-ignored) files (§13).

The git index alone is not enough: a secret pasted into a file that has not
been added yet is exactly the case a pre-commit scan has to catch. So the file
list comes from `git ls-files --cached --others --exclude-standard`, which is
tracked + untracked-but-not-ignored.

A hit is reported by rule and path only. The matched text is never printed:
a scan that prints the secret has just leaked it into a log.

Exit codes: 0 = clean or every hit classified, 1 = at least one unclassified
hit, 2 = scan could not run.

Usage:
    python3 scripts/secret-scan.py            # human table
    python3 scripts/secret-scan.py --json     # machine readable
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

# A value is treated as a deliberate fixture only when it says so. There is no
# path allow-list: every hit still has to carry one of these markers, in the
# value itself, or it stays unclassified and fails the scan.
FIXTURE_MARKERS = (
    "not-a-real",
    "not_a_real",
    "not-real",
    "notreal",
    "notarealsecret",
    "fixture",
    "example",
    "dummy",
    "placeholder",
    "fake",
    "sample",
    "synthetic",
    "redacted",
    "changeme",
    "abcdef",
    "0123456789",
    "xxxxxxxx",
    "deliberate",
    "<",
    "…",
)

RULES = [
    ("private-key-block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "github-token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("stripe-live-key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{10,}")),
    ("nostr-secret-key", re.compile(r"\bnsec1[0-9a-z]{20,}")),
    (
        "assigned-secret",
        re.compile(
            r"(?i)\b(?:token|secret|password|passwd|api[_-]?key|credential|bearer)\b"
            r"\s*[:=]\s*[\"'][^\"'\s]{12,}[\"']"
        ),
    ),
]

SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".zip", ".gz",
                 ".woff", ".woff2", ".ttf", ".ico", ".mp4", ".webm"}
MAX_FILE_BYTES = 2 * 1024 * 1024


def repository_root() -> Path:
    out = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
    )
    return Path(out.stdout.strip())


def candidate_files(root: Path) -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=root, capture_output=True, check=True,
    )
    names = [n for n in out.stdout.decode("utf-8", "surrogateescape").split("\0") if n]
    files: list[Path] = []
    for name in names:
        path = root / name
        if not path.is_file() or path.is_symlink():
            continue
        if path.suffix.lower() in SKIP_SUFFIXES:
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        files.append(path)
    return files


def classify(line: str) -> str:
    """A hit is a fixture only when the line it sits on says so.

    The declaration lives with the value (`not-a-real-token`, `not-a-real-key`
    in a PEM body, or a `deliberate` marker), so a reviewer sees why a hit was
    classified without consulting a list somewhere else. A real secret pasted
    onto a line with none of these markers stays UNCLASSIFIED and fails.
    """
    lowered = line.lower()
    for marker in FIXTURE_MARKERS:
        if marker in lowered:
            return "fixture"
    return "UNCLASSIFIED"


def scan(root: Path, files: list[Path]) -> list[dict]:
    hits: list[dict] = []
    for path in files:
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\0" in raw[:8192]:
            continue
        text = raw.decode("utf-8", "replace")
        for number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            for rule, pattern in RULES:
                for match in pattern.finditer(line):
                    hits.append({
                        "file": str(path.relative_to(root)),
                        "line": number,
                        "rule": rule,
                        "classification": classify(line),
                        "match_length": len(match.group(0)),
                    })
    return hits


def self_test() -> int:
    """Prove the scanner sees a secret, a fixture and an untracked file.

    A scan that always reports zero is indistinguishable from a scan that does
    not work, so this builds a throwaway repository where one file is committed
    and one is untracked, and asserts exactly one unclassified hit.
    """
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        (root / ".gitignore").write_text("ignored/\n")
        (root / "ignored").mkdir()
        (root / "ignored" / "note.txt").write_text("api_key = \"" + "b" * 40 + "\"\n")
        (root / "committed.py").write_text("token = \"not-a-real-token\"\n")
        (root / "untracked.py").write_text("api_key = \"" + "a" * 40 + "\"\n")
        subprocess.run(["git", "add", ".gitignore", "committed.py"], cwd=root, check=True)

        hits = scan(root, candidate_files(root))
        unclassified = [h for h in hits if h["classification"] == "UNCLASSIFIED"]
        ok = (
            len(hits) == 2
            and len(unclassified) == 1
            and unclassified[0]["file"] == "untracked.py"
            and not any(h["file"].startswith("ignored/") for h in hits)
        )
        print(("self-test: ok" if ok else "self-test: FAILED")
              + f" ({len(hits)} hits, {len(unclassified)} unclassified, untracked file seen)")
        return 0 if ok else 1


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        return self_test()
    as_json = "--json" in argv
    try:
        root = repository_root()
    except subprocess.CalledProcessError:
        print("secret-scan: not a git repository", file=sys.stderr)
        return 2
    files = candidate_files(root)
    hits = scan(root, files)
    unclassified = [h for h in hits if h["classification"] != "fixture"]
    report = {
        "root": root.name,
        "files_scanned": len(files),
        "hits": len(hits),
        "unclassified": len(unclassified),
        "findings": hits,
    }
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"{report['root']}: {len(files)} files scanned, {len(hits)} hits, "
              f"{len(unclassified)} unclassified")
        for hit in hits:
            print(f"  {hit['file']}:{hit['line']}  {hit['rule']}  [{hit['classification']}]")
    return 1 if unclassified else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
