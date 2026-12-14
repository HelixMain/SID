/**
 * The package root exports the anchoring API (§8.1, §13 packaging residual).
 *
 * A consumer used to need `@sid-protocol/core/dist/anchoring.js`. This test
 * imports the package root the way an npm consumer does, checks the canonical
 * exports are still there, and calls the anchoring verify path end to end with
 * a real vector — so `main`/`exports` cannot regress to deep-import-only
 * without failing here.
 */
export {};

const { test } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");

// The package root: resolves `main`/`exports` from package.json, not a path
// into dist.
const pkg = require(path.resolve(__dirname, "../.."));
const vectors = require("../../../../conformance/anchoring-vectors.json");

test("the package root exports canonicalisation and anchoring together", () => {
  for (const name of [
    "canonicalJson",
    "canonicalHash",
    "validateAnchoring",
    "verifyAnchoring",
    "ANCHOR_SCHEMA",
  ]) {
    assert.equal(typeof pkg[name] !== "undefined", true, `package root is missing ${name}`);
  }
  assert.equal(pkg.ANCHOR_SCHEMA, "minipae_anchor_ref/1");
});

test("canonical.js behaviour is unchanged through the root entry", () => {
  const direct = require("../canonical");
  assert.equal(pkg.canonicalJson({ b: 1, a: 2 }), direct.canonicalJson({ b: 1, a: 2 }));
  assert.equal(pkg.canonicalHash({ b: 1, a: 2 }), direct.canonicalHash({ b: 1, a: 2 }));
});

test("a confirmed anchor verifies through the package root", () => {
  const vector = vectors.vectors.find((v: any) => v.name === "confirmed-accepted");
  const verdict = pkg.verifyAnchoring(vector.anchoring, vector.evidence);
  assert.equal(verdict.ok, true, JSON.stringify(verdict.errors));
  assert.deepEqual(verdict.checks, {
    block_header: true,
    merkle_root: true,
    proof_message: true,
  });
});

test("the root verify path still fails closed without evidence", () => {
  const vector = vectors.vectors.find((v: any) => v.name === "confirmed-accepted");
  const verdict = pkg.verifyAnchoring(vector.anchoring, null);
  assert.equal(verdict.ok, false);
  assert.match(verdict.errors.join(" "), /evidence is required/);
});
