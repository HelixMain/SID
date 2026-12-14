/**
 * Service auth boundaries (§13): scoped-token rotation and the attack paths
 * that do exist in a single-gatekeeper service.
 *
 * What this service does NOT have is tenancy: one gatekeeper token is the only
 * principal, and `x-sid-actor` is an audit label, not an authenticated tenant.
 * Cross-tenant tests therefore belong to sid-saas (bridge scopes); inventing a
 * tenant model here would be inventing a boundary.
 *
 * Rotation contract under test:
 *   - current token always accepted, receipt header `x-sid-token: current`;
 *   - previous token accepted only inside the declared grace window, receipt
 *     `previous`;
 *   - after the window the previous token is refused with 401 and the receipt
 *     `expired-previous` (revocation without an outage);
 *   - rotation is idempotent (previous === current is a no-op);
 *   - no token value ever appears in a response.
 */
export {};

const { test } = require("node:test");
const assert = require("node:assert/strict");
const { createSidService, classifyToken } = require("../service");

const CURRENT = "current-gatekeeper-token-not-a-real-secret";
const PREVIOUS = "previous-gatekeeper-token-not-a-real-secret";
const T0 = Date.parse("2026-12-14T09:00:00Z");
const minimal = require("../../../../conformance/fixtures/minimal-sid.json");

async function withService(config: any, run: (base: string) => Promise<void>, clockRef: { ms: number }) {
  const server = createSidService({ ...config, now: () => new Date(clockRef.ms) });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    await run(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function call(base: string, path: string, body: any, token?: string | null) {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (token !== null) headers.authorization = `Bearer ${token ?? CURRENT}`;
  const res = await fetch(`${base}${path}`, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
  return { status: res.status, headers: res.headers, text: await res.text() };
}

test("rotation: current and previous are both accepted inside the grace window", async () => {
  const clock = { ms: T0 };
  await withService(
    { token: CURRENT, previousToken: PREVIOUS, rotationGraceSeconds: 60, rotatedAt: T0 },
    async (base) => {
      const now = await call(base, "/sid/verify", { cert: minimal }, CURRENT);
      assert.equal(now.status, 200);
      assert.equal(now.headers.get("x-sid-token"), "current");

      clock.ms = T0 + 59_000;
      const old = await call(base, "/sid/verify", { cert: minimal }, PREVIOUS);
      assert.equal(old.status, 200);
      assert.equal(old.headers.get("x-sid-token"), "previous");
      assert.equal(JSON.parse(old.text).ok, true);
    },
    clock,
  );
});

test("rotation: the previous token is refused after the window, with a receipt and no data", async () => {
  const clock = { ms: T0 };
  await withService(
    { token: CURRENT, previousToken: PREVIOUS, rotationGraceSeconds: 60, rotatedAt: T0 },
    async (base) => {
      clock.ms = T0 + 61_000;
      const res = await call(base, "/sid/verify", { cert: minimal }, PREVIOUS);
      assert.equal(res.status, 401);
      assert.equal(res.headers.get("x-sid-token"), "expired-previous");
      const body = JSON.parse(res.text);
      assert.match(body.error, /rotated out/);
      assert.ok(!("agent" in body) && !("cert" in body) && !("errors" in body));
      assert.ok(!res.text.includes(minimal.id), "no certificate data in a refusal");
      assert.ok(!res.text.includes(PREVIOUS));
    },
    clock,
  );
});

test("rotation: grace 0 revokes the previous token immediately", async () => {
  const clock = { ms: T0 };
  await withService(
    { token: CURRENT, previousToken: PREVIOUS, rotationGraceSeconds: 0, rotatedAt: T0 },
    async (base) => {
      const res = await call(base, "/sid/verify", { cert: minimal }, PREVIOUS);
      assert.equal(res.status, 401);
      assert.equal(res.headers.get("x-sid-token"), "expired-previous");
      const good = await call(base, "/sid/verify", { cert: minimal }, CURRENT);
      assert.equal(good.status, 200);
    },
    clock,
  );
});

test("rotation: a dropped previous token is simply revoked", async () => {
  const clock = { ms: T0 };
  await withService({ token: CURRENT }, async (base) => {
    const res = await call(base, "/sid/verify", { cert: minimal }, PREVIOUS);
    assert.equal(res.status, 401);
    assert.equal(res.headers.get("x-sid-token"), null);
  }, clock);
});

test("rotation is idempotent: previous === current is a no-op, not a second principal", () => {
  const config = { token: CURRENT, previousToken: CURRENT, rotationGraceSeconds: 60, rotatedAt: T0 };
  assert.equal(classifyToken(config, CURRENT, T0), "current");
  assert.equal(classifyToken(config, CURRENT, T0 + 10_000_000), "current");
  assert.equal(classifyToken(config, "something-else", T0), "unknown");
});

test("an expired previous token cannot mint a version either", async () => {
  const clock = { ms: T0 };
  await withService(
    { token: CURRENT, previousToken: PREVIOUS, rotationGraceSeconds: 30, rotatedAt: T0 },
    async (base) => {
      clock.ms = T0 + 31_000;
      const res = await call(
        base,
        "/sid/edit",
        { cert: minimal, changes: { capabilities: { skills: ["x"] } } },
        PREVIOUS,
      );
      assert.equal(res.status, 401);
      const body = JSON.parse(res.text);
      assert.ok(!("cert" in body), "a refused edit mints nothing");
      assert.ok(!("version" in body));
    },
    clock,
  );
});

test("no response ever echoes a token, current or previous", async () => {
  const clock = { ms: T0 };
  await withService(
    { token: CURRENT, previousToken: PREVIOUS, rotationGraceSeconds: 60, rotatedAt: T0 },
    async (base) => {
      const responses = [
        await call(base, "/sid/verify", { cert: minimal }, CURRENT),
        await call(base, "/sid/verify", { cert: minimal }, PREVIOUS),
        await call(base, "/sid/verify", { cert: minimal }, "wrong"),
        await call(base, "/sid/verify", { cert: minimal }, null),
      ];
      for (const r of responses) {
        assert.ok(!r.text.includes(CURRENT), "current token leaked into a response");
        assert.ok(!r.text.includes(PREVIOUS), "previous token leaked into a response");
      }
    },
    clock,
  );
});
