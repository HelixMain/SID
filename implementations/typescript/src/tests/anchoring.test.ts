/**
 * Minipae anchor reference (`minipae_anchor_ref/1`) — SID side.
 *
 * Pins the contract Minipae's proof has to satisfy before a certificate may
 * claim `anchored: true`: the block header hashes to ots.block_hash, the merkle
 * root recomputes from the txids, and the proof message equals that root. A
 * pending anchor is refused, and it is never published as an anchor.
 *
 * The same vectors run against the Python implementation:
 *   python3 conformance/run_anchoring_vectors.py
 */
export {};

const { test } = require("node:test");
const assert = require("node:assert/strict");
const s = require("../sid");
const a = require("../anchoring");
const Ajv = require("ajv/dist/2020");
const addFormats = require("ajv-formats");

const schema = require("../../../../schema/sid.schema.json");
const minimal = require("../../../../conformance/fixtures/minimal-sid.json");
const full = require("../../../../conformance/fixtures/full-sid.json");
const vectors = require("../../../../conformance/anchoring-vectors.json");

const ajv = new Ajv({ strict: false });
addFormats(ajv);
const validate = ajv.compile(schema);
const clone = (x: any): any => JSON.parse(JSON.stringify(x));
const fmt = (errors: string[]): string => errors.join("; ");

const CONFIRMED = vectors.vectors.find((v: any) => v.name === "confirmed-accepted").anchoring;
const PENDING = vectors.vectors.find((v: any) => v.name === "pending-refused").anchoring;
const EVIDENCE = vectors.block; // header_hex, txids, block_hash, merkle_root

test("conformance vectors: the same verdicts the Python implementation must give", () => {
  for (const v of vectors.vectors) {
    const r = a.verifyAnchoring(v.anchoring, v.evidence, v.namespace_root);
    assert.equal(r.ok, v.ok, `${v.name}: expected ok=${v.ok}, got ${fmt(r.errors)}`);
    if (v.error) {
      assert.ok(
        r.errors.some((e: string) => e.includes(v.error)),
        `${v.name}: expected "${v.error}" in ${fmt(r.errors)}`,
      );
    }
    if (v.checks) assert.deepEqual(r.checks, v.checks, `${v.name}: checks`);
  }
});

test("header and merkle helpers agree with the vector block", () => {
  assert.equal(a.blockHashFromHeader(EVIDENCE.header_hex), EVIDENCE.block_hash);
  assert.equal(a.merkleRoot(EVIDENCE.txids), EVIDENCE.merkle_root);
  // A single-txid merkle root is the txid itself (Bitcoin's rule).
  assert.equal(a.merkleRoot([EVIDENCE.txids[0]]), EVIDENCE.txids[0]);
});

test("schema: a well-formed anchoring block validates, a bad state does not", () => {
  const good = { ...clone(full), anchoring: clone(CONFIRMED) };
  assert.equal(validate(good), true, JSON.stringify(validate.errors));
  const bad = { ...clone(full), anchoring: { ...clone(CONFIRMED) } };
  bad.anchoring.ots.state = "probably";
  assert.equal(validate(bad), false);
});

test("anchoring does not join the acting layer: re-anchoring needs no reload", () => {
  const before = clone(minimal);
  const after = { ...clone(minimal), anchoring: clone(CONFIRMED) };
  assert.equal(s.actingHash(after), s.actingHash(before));
  assert.notEqual(s.sidHash(after), s.sidHash(before));
});

test("anchored=true is accepted on a confirmed anchor, in a restamped certificate", () => {
  const cert = clone(full);
  cert.anchoring = clone(CONFIRMED);
  const fin = s.finalizeSid(cert);
  const r = s.verifySid(fin);
  assert.equal(r.ok, true, fmt(r.errors));
});

test("anchored=true is refused on a pending anchor", () => {
  const cert = clone(full); // time.anchored = true, ots_status complete
  cert.anchoring = clone(PENDING);
  const r = s.verifySid(s.finalizeSid(cert));
  assert.equal(r.ok, false);
  assert.ok(
    r.errors.some((e: string) => e.includes("anchoring.ots.state = pending must not be published")),
    fmt(r.errors),
  );
});

test("a pending anchor with time left alone is legal (no overclaim, no error)", () => {
  const cert = clone(minimal); // time.anchored = false, no proof
  cert.anchoring = clone(PENDING);
  const r = s.verifySid(s.finalizeSid(cert));
  assert.equal(r.ok, true, fmt(r.errors));
});

test("a tampered anchoring block breaks the certificate hash", () => {
  const cert = clone(full);
  cert.anchoring = clone(CONFIRMED);
  const fin = s.finalizeSid(cert);
  fin.anchoring.ots.block_height = 975401;
  const r = s.verifySid(fin);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e: string) => e.includes("hash does not match")), fmt(r.errors));
});

test("sid_namespace_root mode binds the anchor root to memory.namespace_root", () => {
  const cert = clone(full);
  cert.anchoring = { ...clone(CONFIRMED), mode: "sid_namespace_root" };
  const r = s.verifySid(s.finalizeSid(cert));
  assert.equal(r.ok, false);
  assert.ok(
    r.errors.some((e: string) => e.includes("does not equal memory.namespace_root")),
    fmt(r.errors),
  );

  const bound = clone(full);
  bound.anchoring = {
    ...clone(CONFIRMED),
    mode: "sid_namespace_root",
    anchor_root: full.memory.namespace_root,
    ots: { ...clone(CONFIRMED).ots, merkle_root: full.memory.namespace_root },
  };
  const ok = s.verifySid(s.finalizeSid(bound));
  assert.equal(ok.ok, true, fmt(ok.errors));
});

test("SID.md round trip keeps the anchoring block", () => {
  const cert = clone(full);
  cert.anchoring = clone(CONFIRMED);
  const fin = s.finalizeSid(cert);
  const back = s.parseSidMd(s.emitSidMd(fin));
  assert.deepEqual(back.anchoring, fin.anchoring);
  assert.equal(back.hash, fin.hash);
});

test("a malformed anchoring block is named, not ignored", () => {
  const cert = clone(minimal);
  cert.anchoring = { schema: "something/2", anchor_root: "nope" };
  const r = s.verifySid(s.finalizeSid(cert));
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e: string) => e.includes("anchoring.schema")), fmt(r.errors));
  assert.ok(r.errors.some((e: string) => e.includes("anchoring.anchor_root")), fmt(r.errors));
  assert.ok(r.errors.some((e: string) => e.includes("anchoring.ots is required")), fmt(r.errors));
});
