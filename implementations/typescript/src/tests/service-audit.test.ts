/**
 * Audit log of authorisation decisions (§13).
 *
 * The properties under test are the ones that make a log worth having:
 * one entry per decision, allow and refuse both recorded, a monotonic sequence
 * that survives a restart, an owner-only read, fail-closed behaviour when the
 * file cannot be written, and no token/key/body text inside the log.
 */
export {};

const { test } = require("node:test");
/** @type {any} */
let _unused;
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createSidService } = require("../service");
const { AuditLog, AuditWriteFailed } = require("../audit");
const minimal = require("../../../../conformance/fixtures/minimal-sid.json");

const TOKEN = "audit-test-gatekeeper-token-not-a-real-secret";

function tempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "sid-audit-"));
}

async function withService(
  config: any,
  run: (base: string) => Promise<void>,
): Promise<void> {
  const server = createSidService({
    token: TOKEN,
    now: () => new Date("2026-12-14T12:00:00Z"),
    ...config,
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    await run(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

async function post(base: string, route: string, body: any, token?: string | null, headers: any = {}) {
  const h: Record<string, string> = { "content-type": "application/json", ...headers };
  if (token !== null) h.authorization = `Bearer ${token ?? TOKEN}`;
  const res = await fetch(`${base}${route}`, { method: "POST", headers: h, body: JSON.stringify(body) });
  return { status: res.status, body: await res.json() };
}

function readLog(file: string): any[] {
  return fs
    .readFileSync(file, "utf8")
    .split("\n")
    .filter((line: string) => line.trim())
    .map((line: string) => JSON.parse(line));
}

test("an allowed verify leaves exactly one entry, with a named code and no token", async () => {
  const file = path.join(tempDir(), "decisions.jsonl");
  const audit = new AuditLog(file);
  await withService({ audit }, async (base) => {
    const res = await post(base, "/sid/verify", { cert: minimal });
    assert.equal(res.status, 200);
    assert.equal(res.body.ok, true);
  });
  const entries = readLog(file);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].decision, "allow");
  assert.equal(entries[0].code, "verify.completed");
  assert.equal(entries[0].sid, minimal.id);
  assert.equal(entries[0].seq, 1);
  assert.ok(!fs.readFileSync(file, "utf8").includes(TOKEN), "a token reached the log");
});

test("a refused action leaves exactly one entry and no secret text", async () => {
  const file = path.join(tempDir(), "decisions.jsonl");
  const audit = new AuditLog(file);
  await withService({ audit }, async (base) => {
    const res = await post(base, "/sid/verify", { cert: minimal }, "wrong-token-not-a-real-secret");
    assert.equal(res.status, 401);
    assert.equal(res.body.ok, false);
  });
  const entries = readLog(file);
  assert.equal(entries.length, 1, "a refusal is one decision, not a decision plus a refusal");
  assert.equal(entries[0].decision, "refuse");
  assert.equal(entries[0].code, "token.unknown");
  const text = fs.readFileSync(file, "utf8");
  assert.ok(!text.includes("wrong-token"), "the presented token reached the log");
  assert.ok(!text.includes(TOKEN), "the configured token reached the log");
  assert.ok(!text.includes(JSON.stringify(minimal)), "the request body reached the log");
});

test("a self-edit refusal records the actor and the sid it tried to edit", async () => {
  const file = path.join(tempDir(), "decisions.jsonl");
  const audit = new AuditLog(file);
  await withService({ audit }, async (base) => {
    const res = await post(
      base,
      "/sid/edit",
      { cert: minimal, changes: { capabilities: { skills: ["x"] } } },
      TOKEN,
      { "x-sid-actor": minimal.id },
    );
    assert.equal(res.status, 403);
    assert.equal(res.body.ok, false);
  });
  const [entry] = readLog(file);
  assert.equal(entry.decision, "refuse");
  assert.equal(entry.code, "edit.self");
  assert.equal(entry.actor, minimal.id);
  assert.equal(entry.sid, minimal.id);
});

test("sequence numbers are monotonic and continue across a restart", async () => {
  const file = path.join(tempDir(), "decisions.jsonl");
  await withService({ audit: new AuditLog(file) }, async (base) => {
    await post(base, "/sid/verify", { cert: minimal });
    await post(base, "/sid/verify", { cert: minimal }, "wrong-token-not-a-real-secret");
  });
  // New process, same file: the log is appended to, never rewritten.
  await withService({ audit: new AuditLog(file) }, async (base) => {
    await post(base, "/sid/verify", { cert: minimal });
  });
  const entries = readLog(file);
  assert.deepEqual(entries.map((e: any) => e.seq), [1, 2, 3]);
  assert.deepEqual(entries.map((e: any) => e.decision), ["allow", "refuse", "allow"]);
});

test("an unwritable log refuses the action instead of acting unlogged", async () => {
  const audit = new AuditLog(path.join(tempDir(), "missing-dir", "decisions.jsonl"));
  await withService({ audit }, async (base) => {
    const verify = await post(base, "/sid/verify", { cert: minimal });
    assert.equal(verify.status, 503);
    assert.match(verify.body.error, /audit log unavailable/);

    const edit = await post(
      base,
      "/sid/edit",
      { cert: minimal, changes: { capabilities: { skills: ["x"] } } },
      TOKEN,
      { "x-sid-actor": "sid_gatekeeper" },
    );
    assert.equal(edit.status, 503);
    assert.ok(!("cert" in edit.body), "an unlogged edit must not mint a version");
  });
});

test("the audit listing is owner-only and reads the same entries", async () => {
  const file = path.join(tempDir(), "decisions.jsonl");
  const audit = new AuditLog(file);
  await withService({ audit }, async (base) => {
    const anonymous = await fetch(`${base}/sid/audit`);
    assert.equal(anonymous.status, 401);
    const body = await anonymous.json();
    assert.ok(!("entries" in body));

    await post(base, "/sid/verify", { cert: minimal });

    const owner = await fetch(`${base}/sid/audit`, {
      headers: { authorization: `Bearer ${TOKEN}` },
    });
    assert.equal(owner.status, 200);
    const listing = await owner.json();
    // The read is itself a decision, so it is appended after what it returned.
    assert.ok(listing.count >= 1);
    assert.ok(listing.entries.every((e: any) => typeof e.code === "string"));
  });
  const entries = readLog(file);
  assert.equal(entries[entries.length - 1].code, "audit.read");
});

test("the log refuses to carry credential-shaped text even if asked", () => {
  const file = path.join(tempDir(), "decisions.jsonl");
  const audit = new AuditLog(file);
  assert.throws(
    () =>
      audit.append({
        decision: "refuse",
        code: "probe",
        surface: "POST /probe",
        actor: "someone",
        sid: null,
        tenant: null,
        note: "authorization: Bearer abcdef",
      }),
    (error: any) => error instanceof AuditWriteFailed,
  );
  assert.equal(fs.existsSync(file), false, "a refused record writes nothing");
});
