#!/usr/bin/env python3
"""Regenerate `conformance/anchoring-vectors.json`.

The vectors carry a synthetic Bitcoin block (header + txids) so the bitcoin
hashing in `anchoring.py` / `anchoring.ts` is checked against fixed material
instead of against itself. The header and txids are fake on purpose: the rules
under test are the hash and merkle constructions, not the chain.

    python3 conformance/gen_anchoring_vectors.py
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "implementations", "python"))

from anchoring import block_hash_from_header, merkle_root  # noqa: E402

# 80-byte header: version, prev hash, merkle root, time, bits, nonce. Values are
# arbitrary but fixed; only the hashing rule matters here.
HEADER = (
    "01000000"                                   # version
    + "00" * 32                                  # previous block hash
    + "11" * 32                                  # merkle root field
    + "5f3a2b67"                                 # time
    + "ffff001d"                                 # bits
    + "a1b2c3d4"                                 # nonce
)
TXIDS = [
    "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
    "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098",
    "9b0fc92260312ce44e74ef369f5c66bbb85848f2eddd5a7a1cde251e54ccfdd5",
]
BLOCK_HASH = block_hash_from_header(HEADER)
ROOT = merkle_root(TXIDS)

ANCHORING = {
    "schema": "minipae_anchor_ref/1",
    "agent_pubkey": "npub1k4v0n2qm8z7rj9ce3xhp5dswuy6ta4lgf2e9h8j3n7c5s1p0wq6v8xz2m",
    "anchor_root": ROOT,
    "anchor_digest": "c1b2a3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
    "mode": "internal",
    "ots": {
        "state": "confirmed",
        "commitment": "0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098",
        "calendar": "alice.btc.calendar.opentimestamps.org",
        "block_height": 975400,
        "block_hash": BLOCK_HASH,
        "merkle_root": ROOT,
        "verified_at": "2026-12-14T09:12:44Z",
    },
}

EVIDENCE = {"header_hex": HEADER, "txids": TXIDS, "proof_message": ROOT}

PENDING = {
    **{k: v for k, v in ANCHORING.items() if k != "ots"},
    "ots": {
        "state": "pending",
        "commitment": ANCHORING["ots"]["commitment"],
        "calendar": ANCHORING["ots"]["calendar"],
        "block_height": None,
        "block_hash": None,
        "merkle_root": ROOT,
        "verified_at": None,
    },
}

OTHER_ROOT = "ab" * 32

VECTORS = [
    {
        "name": "confirmed-accepted",
        "anchoring": ANCHORING,
        "evidence": EVIDENCE,
        "ok": True,
        "checks": {"block_header": True, "merkle_root": True, "proof_message": True},
    },
    {
        "name": "confirmed-no-evidence",
        "anchoring": ANCHORING,
        "evidence": None,
        "ok": False,
        "error": "anchor evidence is required",
        "checks": {"block_header": False, "merkle_root": False, "proof_message": False},
    },
    {
        "name": "tampered-header",
        "anchoring": ANCHORING,
        "evidence": {**EVIDENCE, "header_hex": HEADER[:-8] + "deadbeef"},
        "ok": False,
        "error": "does not match the block header",
        "checks": {"block_header": False, "merkle_root": True, "proof_message": True},
    },
    {
        "name": "tampered-merkle",
        "anchoring": {
            **ANCHORING,
            "anchor_root": OTHER_ROOT,
            "ots": {**ANCHORING["ots"], "merkle_root": OTHER_ROOT},
        },
        "evidence": {**EVIDENCE, "proof_message": OTHER_ROOT},
        "ok": False,
        "error": "root recomputed from txids",
        "checks": {"block_header": True, "merkle_root": False, "proof_message": True},
    },
    {
        "name": "tampered-proof-message",
        "anchoring": ANCHORING,
        "evidence": {**EVIDENCE, "proof_message": OTHER_ROOT},
        "ok": False,
        "error": "proof_message does not equal the anchored root",
        "checks": {"block_header": True, "merkle_root": True, "proof_message": False},
    },
    {
        "name": "pending-refused",
        "anchoring": PENDING,
        "evidence": EVIDENCE,
        "ok": False,
        "error": "must be confirmed before the three checks can pass",
        "checks": {"block_header": False, "merkle_root": False, "proof_message": False},
    },
    {
        "name": "namespace-root-mode-mismatch",
        "anchoring": {**ANCHORING, "mode": "sid_namespace_root"},
        "evidence": EVIDENCE,
        "namespace_root": "7d1e5c9b3a8f2e6d4c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d",
        "ok": False,
        "error": "does not equal memory.namespace_root",
        "checks": {"block_header": True, "merkle_root": True, "proof_message": True},
    },
    {
        "name": "namespace-root-mode-match",
        "anchoring": {**ANCHORING, "mode": "sid_namespace_root", "anchor_root": ROOT},
        "evidence": EVIDENCE,
        "namespace_root": ROOT,
        "ok": True,
        "checks": {"block_header": True, "merkle_root": True, "proof_message": True},
    },
]

OUT = {
    "note": (
        "Anchor-reference vectors for implementations/python/anchoring.py and "
        "implementations/typescript/src/anchoring.ts. Both must return the same "
        "ok, the same error and the same three checks. The block is synthetic: "
        "only the header/merkle construction is under test."
    ),
    "block": {"header_hex": HEADER, "txids": TXIDS, "block_hash": BLOCK_HASH, "merkle_root": ROOT},
    "vectors": VECTORS,
}

with open(os.path.join(HERE, "anchoring-vectors.json"), "w") as f:
    json.dump(OUT, f, indent=2)
    f.write("\n")

print(f"header {HEADER[:16]}… ({len(HEADER) // 2} bytes)")
print(f"block hash {BLOCK_HASH}")
print(f"merkle root {ROOT}")
print(f"{len(VECTORS)} vectors written")
