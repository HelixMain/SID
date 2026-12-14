/**
 * Export/import round trip (master checklist §4).
 *
 * SID.md is the certificate's export format. These tests pin that a round
 * trip keeps the identity hash and the lineage chain, that it is
 * deterministic, and that sections this emitter does not know about are
 * carried verbatim instead of dropped (the reported DEFECT, fixed here).
 */
export {};

const { test } = require("node:test");
const assert = require("node:assert/strict");
const s = require("../sid");

const minimal = require("../../../../conformance/fixtures/minimal-sid.json");
const full = require("../../../../conformance/fixtures/full-sid.json");
const core02 = require("../../../../conformance/fixtures/core-only-0.2.json");
const eco02 = require("../../../../conformance/fixtures/eco-profile-0.2.json");

const clone = (x: any): any => JSON.parse(JSON.stringify(x));
const fmt = (errors: string[]): string => errors.join("; ");

/** A v2 certificate chained to a v1 one, carrying a 0.2 character block. */
function chainedPair() {
  const v1 = clone(core02);
  const v2 = clone(core02);
  v2.version = 2;
  v2.previous_version = 1;
  v2.previous_hash = v1.hash;
  v2.identity = { ...v2.identity, description: "second version" };
  v2.character = {
    ...v2.character,
    renderer_bindings: { flux: "c".repeat(64) },
    reference_sheet_hashes: ["a".repeat(64)],
  };
  return { v1, v2: s.finalizeSid(v2) };
}

test("every fixture survives export -> import as a document", () => {
  for (const cert of [minimal, full, core02, eco02]) {
    const back = s.parseSidMd(s.emitSidMd(cert));
    assert.deepEqual(back, cert, cert.id);
  }
});

test("round trip preserves the identity hash and verifies", () => {
  for (const cert of [minimal, full, core02, eco02]) {
    const back = s.parseSidMd(s.emitSidMd(cert));
    assert.equal(back.hash, cert.hash, cert.id);
    assert.equal(back.acting_hash, cert.acting_hash, cert.id);
    const r = s.verifySid(back);
    assert.equal(r.ok, true, fmt(r.errors));
  }
});

test("round trip preserves the lineage chain (v2 -> v1)", () => {
  const { v1, v2 } = chainedPair();
  const back = s.parseSidMd(s.emitSidMd(v2));
  assert.equal(back.version, 2);
  assert.equal(back.previous_version, 1);
  assert.equal(back.previous_hash, v1.hash);
  assert.equal(back.hash, v2.hash);
  assert.deepEqual(back.character, v2.character);
  const r = s.verifySid(back, v1);
  assert.equal(r.ok, true, fmt(r.errors));
});

test("export is deterministic: two emissions are byte-identical", () => {
  const { v2 } = chainedPair();
  assert.equal(s.emitSidMd(v2), s.emitSidMd(clone(v2)));
});

test("unknown top-level sections are carried, not dropped (DEFECT fix)", () => {
  const { v2 } = chainedPair();
  const withLineage = s.finalizeSid({
    ...v2,
    lineage: { parent_sid: "sid_parent", template_id: "tpl_actor_01" },
    provenance_ext: { notes: ["kept verbatim"] },
  });
  const md = s.emitSidMd(withLineage);
  const back = s.parseSidMd(md);
  assert.deepEqual(back.lineage, withLineage.lineage);
  assert.deepEqual(back.provenance_ext, withLineage.provenance_ext);
  assert.deepEqual(back, withLineage);
  assert.equal(back.hash, withLineage.hash);
  const r = s.verifySid(back);
  assert.equal(r.ok, true, fmt(r.errors));
});

test("imported provenance stays verifiable: a tampered body is caught", () => {
  const { v2 } = chainedPair();
  const md = s.emitSidMd(v2);
  const tampered = md.replace(/"description":"second version"/, '"description":"someone else"');
  assert.notEqual(tampered, md);
  const back = s.parseSidMd(tampered);
  const r = s.verifySid(back);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e: string) => e.includes("hash does not match")), fmt(r.errors));
});
