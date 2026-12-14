#!/usr/bin/env python3
"""Minipae anchor reference (`minipae_anchor_ref/1`) — the SID consumer side.

A SID certificate already records the *claim* of an anchor in `time`
(`anchored`, `ots_proof`, `ots_status`, `clock_source`). That claim is not
evidence: the proof that the certificate existed before a Bitcoin block is
Minipae's, and the certificate must name it without copying it.

The optional top-level `anchoring` block is that name:

    "anchoring": {
      "schema": "minipae_anchor_ref/1",
      "agent_pubkey": "npub1… | hex",
      "anchor_root": "<64-hex>",
      "anchor_digest": "<64-hex>",
      "mode": "internal" | "sid_namespace_root",
      "ots": {
        "state": "pending" | "confirmed",
        "commitment": "…",
        "calendar": "…",
        "block_height": 975400 | null,
        "block_hash": "<64-hex>" | null,
        "merkle_root": "<64-hex>" | null,
        "verified_at": "2026-12-14T…Z" | null
      }
    }

Two levels, on purpose, because the two answer different questions:

`validate_anchoring()` — data-only self-consistency, enforced by `verify_sid()`
for every certificate that carries the block. No network, no corpus, no clock.

`verify_anchoring()` — the three Bitcoin checks, run only when the caller hands
over the raw evidence (block header, the block's txids, the exact message the
OTS proof commits to). Refuses (`ok: False`) when the evidence is missing or
malformed: an anchor that cannot be re-checked is not "probably fine", it is
unverified.

Rules that must hold for `anchored: true` to be legal:
  1. header hashes to `ots.block_hash` (double SHA-256, display order),
  2. `ots.merkle_root` equals the root recomputed from the block's txids,
  3. the proof message equals that root.
A `pending` anchor is never published as an anchor: `time.anchored` stays
false, `time.ots_proof` stays empty, `time.ots_status` never reads "complete".
"""
from __future__ import annotations

import hashlib
import re

ANCHOR_SCHEMA = "minipae_anchor_ref/1"
MODES = ("internal", "sid_namespace_root")
STATES = ("pending", "confirmed")

HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def sha256d(b: bytes) -> bytes:
    """Bitcoin's double SHA-256."""
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def block_hash_from_header(header_hex: str) -> str:
    """Block hash in display order (byte-reversed) for an 80-byte header hex."""
    raw = bytes.fromhex(header_hex)
    if len(raw) != 80:
        raise ValueError("block header must be 80 bytes (160 hex characters)")
    return sha256d(raw)[::-1].hex()


def merkle_root(txids) -> str:
    """Bitcoin merkle root in display order from txids in display order.

    Leaves are the raw txids, the odd node at a level is duplicated, and every
    pair is hashed as `sha256d(left || right)` over internal byte order.
    """
    if not txids:
        raise ValueError("merkle root needs at least one txid")
    level = []
    for t in txids:
        if not isinstance(t, str) or not HEX64.match(t):
            raise ValueError(f"txid must be 64-hex: {t!r}")
        level.append(bytes.fromhex(t)[::-1])
    while len(level) > 1:
        if len(level) % 2:
            level = level + [level[-1]]
        level = [sha256d(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0][::-1].hex()


def validate_anchoring(anchoring, namespace_root=None):
    """Data-only rules. Returns a list of error strings (empty = consistent)."""
    errors = []
    add = errors.append
    if not isinstance(anchoring, dict):
        return ["anchoring must be an object"]

    if anchoring.get("schema") != ANCHOR_SCHEMA:
        add(f'anchoring.schema must be "{ANCHOR_SCHEMA}"')
    if not isinstance(anchoring.get("agent_pubkey"), str) or not anchoring["agent_pubkey"]:
        add("anchoring.agent_pubkey must be a non-empty string")
    root = anchoring.get("anchor_root")
    if not isinstance(root, str) or not HEX64.match(root):
        add("anchoring.anchor_root must be 64-hex")
    digest = anchoring.get("anchor_digest")
    if not isinstance(digest, str) or not HEX64.match(digest):
        add("anchoring.anchor_digest must be 64-hex")
    mode = anchoring.get("mode")
    if mode not in MODES:
        add("anchoring.mode must be internal|sid_namespace_root")

    ots = anchoring.get("ots")
    if not isinstance(ots, dict):
        add("anchoring.ots is required")
        return errors

    state = ots.get("state")
    if state not in STATES:
        add("anchoring.ots.state must be pending|confirmed")
    for k in ("commitment", "calendar"):
        if not isinstance(ots.get(k), str) or not ots[k]:
            add(f"anchoring.ots.{k} must be a non-empty string")

    merkle = ots.get("merkle_root")
    if state == "confirmed":
        if not _is_int(ots.get("block_height")) or ots["block_height"] < 0:
            add("anchoring.ots.block_height must be a non-negative integer when state = confirmed")
        if not isinstance(ots.get("block_hash"), str) or not HEX64.match(ots["block_hash"]):
            add("anchoring.ots.block_hash must be 64-hex when state = confirmed")
        if not isinstance(merkle, str) or not HEX64.match(merkle):
            add("anchoring.ots.merkle_root must be 64-hex when state = confirmed")
        if not isinstance(ots.get("verified_at"), str) or not ots["verified_at"]:
            add("anchoring.ots.verified_at is required when state = confirmed")

    # The OTS proof commits to one message; the blocked root is what the
    # certificate names. They cannot be two different roots.
    if isinstance(merkle, str) and isinstance(root, str) and merkle != root:
        add("anchoring.ots.merkle_root does not equal anchoring.anchor_root")

    if mode == "sid_namespace_root":
        if not isinstance(namespace_root, str) or not HEX64.match(namespace_root):
            add("anchoring.mode = sid_namespace_root requires a 64-hex memory.namespace_root")
        elif isinstance(root, str) and root != namespace_root:
            add("anchoring.anchor_root does not equal memory.namespace_root")

    return errors


def verify_anchoring(anchoring, evidence, namespace_root=None):
    """`validate_anchoring` plus the three Bitcoin checks.

    `evidence` = {"header_hex", "txids", "proof_message"} — the raw material
    Minipae's verifier used. Missing or unparseable evidence is a refusal, not
    a pass: `checks` reports which of the three could be proven.
    """
    errors = validate_anchoring(anchoring, namespace_root)
    checks = {"block_header": False, "merkle_root": False, "proof_message": False}

    ots = anchoring.get("ots") if isinstance(anchoring, dict) else None
    ots = ots if isinstance(ots, dict) else {}
    if ots.get("state") != "confirmed":
        errors.append("anchoring.ots.state must be confirmed before the three checks can pass")
        return {"ok": False, "errors": errors, "checks": checks}
    if not isinstance(evidence, dict):
        errors.append("anchor evidence is required: block header, txids and proof message")
        return {"ok": False, "errors": errors, "checks": checks}

    header_hex = evidence.get("header_hex")
    if not isinstance(header_hex, str):
        errors.append("anchor evidence.header_hex is required")
    else:
        try:
            got = block_hash_from_header(header_hex)
        except ValueError as e:
            errors.append(f"anchor evidence.header_hex is unusable: {e}")
        else:
            if ots.get("block_hash") == got:
                checks["block_header"] = True
            else:
                errors.append("anchoring.ots.block_hash does not match the block header")

    txids = evidence.get("txids")
    try:
        got_root = merkle_root(txids)
    except ValueError as e:
        errors.append(f"anchor evidence.txids are unusable: {e}")
    else:
        if isinstance(ots.get("merkle_root"), str) and got_root == ots["merkle_root"]:
            checks["merkle_root"] = True
        else:
            errors.append("anchoring.ots.merkle_root does not match the root recomputed from txids")

    msg = evidence.get("proof_message")
    root = anchoring.get("anchor_root") if isinstance(anchoring, dict) else None
    if not isinstance(msg, str) or not HEX64.match(msg):
        errors.append("anchor evidence.proof_message must be 64-hex")
    elif isinstance(ots.get("merkle_root"), str) and msg == ots["merkle_root"] and msg == root:
        checks["proof_message"] = True
    else:
        errors.append("anchor evidence.proof_message does not equal the anchored root")

    return {"ok": not errors, "errors": errors, "checks": checks}
