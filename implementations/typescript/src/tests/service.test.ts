/**
 * SID verify + edit as an authenticated API (§4 VERIFY).
 *
 * These tests start the real HTTP service on an ephemeral port and drive it
 * with fetch: authorised calls succeed, unauthorised calls are refused, and
 * an edit produces a chained next version that verifies against its parent.
 */
export {};

const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { createSidService, buildNextVersion, EditRefused } = require("../service");
const s = require("../sid");

const TOKEN = "test-gatekeeper-token-not-a-real-secret";
const minimal = require("../../../../conformance/fixtures/minimal-sid.json");
const core02 = require("../../../../conformance/fixtures/core-only-0.2.json");

const clone = (x: any): any => JSON.parse(JSON.stringify(x));

let server: any;
let base = "";

before(async () => {
  server = createSidService({ token: TOKEN, now: () => new Date("2026-12-14T00:00:00Z") });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  base = `http://127.0.0.1:${address.port}`;
});

after(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

async function call(
  path: string,
  body: any,
  opts: { token?: string | null; actor?: string } = {},
) {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (opts.token !== null) headers.authorization = `Bearer ${opts.token ?? TOKEN}`;
  if (opts.actor) headers["x-sid-actor"] = opts.actor;
  const res = await fetch(`${base}${path}`, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
  return { status: res.status, body: await res.json() };
}

test("health is public liveness only", async () => {
  const res = await fetch(`${base}/health`);
  const body = await res.json();
  assert.equal(res.status, 200);
  assert.equal(body.ok, true);
  assert.ok(Array.isArray(body.routes));
  assert.ok(!("cert" in body));
});

test("authorised verify succeeds with a real certificate", async () => {
  const { status, body } = await call("/sid/verify", { cert: minimal });
  assert.equal(status, 200);
  assert.equal(body.ok, true, JSON.stringify(body.errors));
  assert.deepEqual(body.errors, []);
  assert.equal(body.agent, minimal.id);
});

test("an unauthorised verify is refused with 401", async () => {
  const { status, body } = await call("/sid/verify", { cert: minimal }, { token: null });
  assert.equal(status, 401);
  assert.equal(body.ok, false);
  assert.match(body.error, /unauthorized/);
});

test("a wrong token is refused with 401", async () => {
  const { status } = await call(
    "/sid/verify",
    { cert: minimal },
    { token: "not-a-real-gatekeeper-token" },
  );
  assert.equal(status, 401);
});

test("a tampered certificate verifies to ok:false, not an auth failure", async () => {
  const bad = clone(minimal);
  bad.identity.name = "someone-else";
  const { status, body } = await call("/sid/verify", { cert: bad });
  assert.equal(status, 200);
  assert.equal(body.ok, false);
  assert.ok(body.errors.some((e: string) => e.includes("hash does not match")));
});

test("authorised edit mints a chained next version", async () => {
  const { status, body } = await call(
    "/sid/edit",
    {
      cert: core02,
      changes: { identity: { ...core02.identity, description: "edited via API" } },
      changelog: ["identity description updated"],
    },
    { actor: "sid_gatekeeper" },
  );
  assert.equal(status, 201, JSON.stringify(body));
  assert.equal(body.ok, true);
  assert.equal(body.version, core02.version + 1);
  assert.equal(body.previous_hash, core02.hash);

  const next = body.cert;
  assert.equal(next.previous_version, core02.version);
  assert.equal(next.previous_hash, core02.hash);
  assert.equal(next.identity.description, "edited via API");
  assert.equal(next.updated, "2026-12-14T00:00:00.000Z");
  assert.ok(next.changelog.includes("identity description updated"));

  const check = s.verifySid(next, core02);
  assert.equal(check.ok, true, check.errors.join("; "));
  const again = await call("/sid/verify", { cert: next, previous: core02 });
  assert.equal(again.body.ok, true);
});

test("an unauthorised edit is refused with 401 and mints nothing", async () => {
  const { status, body } = await call(
    "/sid/edit",
    { cert: core02, changes: { identity: { ...core02.identity, name: "hijacked" } } },
    { token: null, actor: "sid_gatekeeper" },
  );
  assert.equal(status, 401);
  assert.equal(body.ok, false);
});

test("an agent cannot edit its own certificate", async () => {
  const { status, body } = await call(
    "/sid/edit",
    { cert: core02, changes: { identity: { ...core02.identity, name: "self" } } },
    { actor: core02.id },
  );
  assert.equal(status, 403);
  assert.match(body.error, /self-edit refused/);
});

test("an edit without an actor is refused", async () => {
  const { status } = await call("/sid/edit", { cert: core02, changes: {} });
  assert.equal(status, 400);
});

test("the service owns version, hashes and identity keys", async () => {
  for (const field of ["version", "previous_hash", "hash", "acting_hash", "id", "format"]) {
    const { status, body } = await call(
      "/sid/edit",
      { cert: core02, changes: { [field]: field === "version" ? 99 : "x" } },
      { actor: "sid_gatekeeper" },
    );
    assert.equal(status, 400, field);
    assert.match(body.error, new RegExp(`${field} is owned`), body.error);
  }
});

test("a certificate that does not verify cannot be edited", async () => {
  const bad = clone(core02);
  bad.identity.name = "tampered";
  const { status, body } = await call(
    "/sid/edit",
    { cert: bad, changes: { identity: { ...bad.identity, name: "fixed" } } },
    { actor: "sid_gatekeeper" },
  );
  assert.equal(status, 400);
  assert.ok(Array.isArray(body.errors) && body.errors.length > 0);
});

test("a broken body is refused, not crashed on", async () => {
  const res = await fetch(`${base}/sid/verify`, {
    method: "POST",
    headers: { authorization: `Bearer ${TOKEN}`, "content-type": "application/json" },
    body: "{not json",
  });
  assert.equal(res.status, 400);
});

test("unknown routes are 404", async () => {
  const res = await fetch(`${base}/sid/mint`, { method: "POST" });
  assert.equal(res.status, 404);
});

test("the service refuses to start without a token", () => {
  assert.throws(() => createSidService({ token: "" }), /gatekeeper token/);
});

test("buildNextVersion is pure and unit-testable without HTTP", () => {
  const { cert, version } = buildNextVersion(
    { cert: minimal, changes: { capabilities: { skills: ["extra"] } } },
    "2026-12-14T00:00:00.000Z",
  );
  assert.equal(version, 2);
  assert.deepEqual(cert.capabilities, { skills: ["extra"] });
  assert.equal(s.verifySid(cert, minimal).ok, true);
  assert.throws(() => buildNextVersion({ cert: minimal, changes: [] as any }, "x"), EditRefused);
});

test("the gatekeeper token never appears in a response", async () => {
  const { body } = await call("/sid/verify", { cert: minimal });
  assert.ok(!JSON.stringify(body).includes(TOKEN));
});
