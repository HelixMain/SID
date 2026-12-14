/**
 * anchoring.ts — Minipae anchor reference (`minipae_anchor_ref/1`), SID side.
 *
 * Mirrors `implementations/python/anchoring.py` rule for rule. The optional
 * top-level `anchoring` block names the proof a certificate is anchored to
 * without copying it into `time`:
 *
 *   schema, agent_pubkey, anchor_root, anchor_digest,
 *   mode: "internal" | "sid_namespace_root",
 *   ots: { state: "pending" | "confirmed", commitment, calendar,
 *          block_height, block_hash, merkle_root, verified_at }
 *
 * `validateAnchoring()` is data-only and runs from `verifySid()`.
 * `verifyAnchoring()` adds the three Bitcoin checks and refuses when the raw
 * evidence (header, txids, proof message) is missing.
 */
import { createHash } from "crypto";

export const ANCHOR_SCHEMA = "minipae_anchor_ref/1";
export const ANCHOR_MODES = ["internal", "sid_namespace_root"] as const;
export const ANCHOR_STATES = ["pending", "confirmed"] as const;

const HEX64 = /^[0-9a-f]{64}$/;

function sha256d(b: Buffer): Buffer {
  return createHash("sha256").update(createHash("sha256").update(b).digest()).digest();
}

function isHex64(v: any): boolean {
  return typeof v === "string" && HEX64.test(v);
}

/** Block hash in display order (byte-reversed) for an 80-byte header hex. */
export function blockHashFromHeader(headerHex: string): string {
  const raw = Buffer.from(headerHex, "hex");
  if (!/^[0-9a-fA-F]*$/.test(headerHex) || raw.length !== 80)
    throw new Error("block header must be 80 bytes (160 hex characters)");
  return sha256d(raw).reverse().toString("hex");
}

/** Bitcoin merkle root in display order from txids in display order. */
export function merkleRoot(txids: any): string {
  if (!Array.isArray(txids) || txids.length === 0)
    throw new Error("merkle root needs at least one txid");
  let level: Buffer[] = txids.map((t: any) => {
    if (!isHex64(t)) throw new Error(`txid must be 64-hex: ${String(t)}`);
    return Buffer.from(t, "hex").reverse();
  });
  while (level.length > 1) {
    if (level.length % 2) level = level.concat([level[level.length - 1]]);
    const next: Buffer[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(sha256d(Buffer.concat([level[i], level[i + 1]])));
    level = next;
  }
  return level[0].reverse().toString("hex");
}

/** Data-only rules. Returns a list of error strings (empty = consistent). */
export function validateAnchoring(anchoring: any, namespaceRoot?: string | null): string[] {
  const errors: string[] = [];
  const add = (e: string) => errors.push(e);
  if (!anchoring || typeof anchoring !== "object" || Array.isArray(anchoring)) {
    return ["anchoring must be an object"];
  }

  if (anchoring.schema !== ANCHOR_SCHEMA) add(`anchoring.schema must be "${ANCHOR_SCHEMA}"`);
  if (typeof anchoring.agent_pubkey !== "string" || !anchoring.agent_pubkey)
    add("anchoring.agent_pubkey must be a non-empty string");
  if (!isHex64(anchoring.anchor_root)) add("anchoring.anchor_root must be 64-hex");
  if (!isHex64(anchoring.anchor_digest)) add("anchoring.anchor_digest must be 64-hex");
  if (!ANCHOR_MODES.includes(anchoring.mode))
    add("anchoring.mode must be internal|sid_namespace_root");

  const ots = anchoring.ots;
  if (!ots || typeof ots !== "object" || Array.isArray(ots)) {
    add("anchoring.ots is required");
    return errors;
  }

  if (!ANCHOR_STATES.includes(ots.state)) add("anchoring.ots.state must be pending|confirmed");
  for (const k of ["commitment", "calendar"]) {
    if (typeof ots[k] !== "string" || !ots[k]) add(`anchoring.ots.${k} must be a non-empty string`);
  }

  if (ots.state === "confirmed") {
    if (!Number.isInteger(ots.block_height) || ots.block_height < 0)
      add("anchoring.ots.block_height must be a non-negative integer when state = confirmed");
    if (!isHex64(ots.block_hash)) add("anchoring.ots.block_hash must be 64-hex when state = confirmed");
    if (!isHex64(ots.merkle_root))
      add("anchoring.ots.merkle_root must be 64-hex when state = confirmed");
    if (typeof ots.verified_at !== "string" || !ots.verified_at)
      add("anchoring.ots.verified_at is required when state = confirmed");
  }

  // The OTS proof commits to one message; the anchored root is what the
  // certificate names. They cannot be two different roots.
  if (typeof ots.merkle_root === "string" && typeof anchoring.anchor_root === "string" &&
      ots.merkle_root !== anchoring.anchor_root)
    add("anchoring.ots.merkle_root does not equal anchoring.anchor_root");

  if (anchoring.mode === "sid_namespace_root") {
    if (!isHex64(namespaceRoot))
      add("anchoring.mode = sid_namespace_root requires a 64-hex memory.namespace_root");
    else if (typeof anchoring.anchor_root === "string" && anchoring.anchor_root !== namespaceRoot)
      add("anchoring.anchor_root does not equal memory.namespace_root");
  }

  return errors;
}

export interface AnchorEvidence {
  header_hex?: string;
  txids?: string[];
  proof_message?: string;
}

export interface AnchorVerdict {
  ok: boolean;
  errors: string[];
  checks: { block_header: boolean; merkle_root: boolean; proof_message: boolean };
}

/** `validateAnchoring` plus the three Bitcoin checks. Fails closed. */
export function verifyAnchoring(
  anchoring: any,
  evidence: AnchorEvidence | null | undefined,
  namespaceRoot?: string | null,
): AnchorVerdict {
  const errors = validateAnchoring(anchoring, namespaceRoot);
  const checks = { block_header: false, merkle_root: false, proof_message: false };

  const ots = anchoring && typeof anchoring === "object" && anchoring.ots ? anchoring.ots : {};
  if (ots.state !== "confirmed") {
    errors.push("anchoring.ots.state must be confirmed before the three checks can pass");
    return { ok: false, errors, checks };
  }
  if (!evidence || typeof evidence !== "object") {
    errors.push("anchor evidence is required: block header, txids and proof message");
    return { ok: false, errors, checks };
  }

  if (typeof evidence.header_hex !== "string") {
    errors.push("anchor evidence.header_hex is required");
  } else {
    try {
      const got = blockHashFromHeader(evidence.header_hex);
      if (ots.block_hash === got) checks.block_header = true;
      else errors.push("anchoring.ots.block_hash does not match the block header");
    } catch (e: any) {
      errors.push(`anchor evidence.header_hex is unusable: ${e.message}`);
    }
  }

  try {
    const got = merkleRoot(evidence.txids);
    if (typeof ots.merkle_root === "string" && got === ots.merkle_root) checks.merkle_root = true;
    else errors.push("anchoring.ots.merkle_root does not match the root recomputed from txids");
  } catch (e: any) {
    errors.push(`anchor evidence.txids are unusable: ${e.message}`);
  }

  const msg = evidence.proof_message;
  const root = anchoring && typeof anchoring === "object" ? anchoring.anchor_root : undefined;
  if (!isHex64(msg)) errors.push("anchor evidence.proof_message must be 64-hex");
  else if (typeof ots.merkle_root === "string" && msg === ots.merkle_root && msg === root)
    checks.proof_message = true;
  else errors.push("anchor evidence.proof_message does not equal the anchored root");

  return { ok: errors.length === 0, errors, checks };
}
