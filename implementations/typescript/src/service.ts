/**
 * service.ts — SID verify + edit over authenticated HTTP (not just library calls).
 *
 * Master checklist §4 VERIFY: "SID editing + identity verification as an
 * authenticated API (not just library calls)".
 *
 * Design, deliberately small:
 *
 * - **Gatekeeper service.** This process plays the gatekeeper: it mints a new
 *   *version* when asked to edit. It never mints a v1 (birth is a separate,
 *   explicitly authorised act) and it never edits in place — growth is a new
 *   version chained by `previous_hash` (spec §6, read rule 4).
 * - **Bearer auth on every data route.** The token comes from the environment
 *   at start-up (`SID_SERVICE_TOKEN`); no token is written to disk, logged, or
 *   echoed in a response. Missing/wrong token → 401.
 * - **No self-edit.** The caller identifies itself with `x-sid-actor`; an actor
 *   equal to the certificate's `id` is refused with 403 (read rule 4: you do
 *   not edit your own certificate).
 * - **Scoped rotation.** `SID_SERVICE_TOKEN` is the live token; an optional
 *   `SID_SERVICE_TOKEN_PREVIOUS` is accepted only inside
 *   `SID_SERVICE_TOKEN_GRACE_SECONDS` after rotation, then refused with an
 *   `x-sid-token: expired-previous` receipt. Successful auth says which token
 *   was used (`x-sid-token: current|previous`). Rotation is idempotent, and no
 *   token value is ever logged or echoed.
 * - **Verify is advisory, auth is not.** A tampered certificate returns
 *   `200 {ok:false, errors:[...]}` because verification is the answer, not an
 *   auth failure. Only auth problems are 401/403.
 * - **Edit verifies before it answers.** A document that fails verification is
 *   400; a new version that fails verification is never emitted (500).
 * - **Every decision is audited.** With `SID_SERVICE_AUDIT_LOG` set, allow and
 *   refuse are each appended once to an append-only JSONL log (sequence,
 *   decision, named code, surface, actor, sid, tenant, note) and are readable
 *   only through the owner-only `GET /sid/audit` route. If the log cannot be
 *   written the action is refused (503): the service never acts unlogged. No
 *   token, key or body text ever reaches the log.
 *
 * Run: `SID_SERVICE_TOKEN=... SID_SERVICE_PORT=8787 node dist/service.js`
 * (binds 127.0.0.1 by default; `SID_SERVICE_HOST` overrides).
 */

import { createServer, IncomingMessage, Server, ServerResponse } from "http";
import { timingSafeEqual, createHash } from "crypto";
import * as sid from "./sid";
import { AuditEntry, AuditLog } from "./audit";

export const SERVICE_VERSION = "sid-verify-edit/1";
export const SERVICE_ROUTES = [
  "GET /health",
  "POST /sid/verify",
  "POST /sid/edit",
  "GET /sid/audit",
] as const;

/** Fields the service owns. A caller may never set them in `changes`. */
export const SERVICE_OWNED_FIELDS = [
  "format",
  "id",
  "version",
  "previous_version",
  "previous_hash",
  "hash",
  "acting_hash",
  "born_at",
] as const;

const MAX_BODY_BYTES = 1024 * 1024;

export interface ServiceConfig {
  /** Gatekeeper bearer token. Required; compare happens in constant time. */
  readonly token: string;
  /**
   * The token being rotated out. Accepted only inside the declared grace
   * window (`rotationGraceSeconds`, default 0 = refused immediately). This is
   * how a token is revoked without an outage: new token in use, old one dies
   * on schedule.
   */
  readonly previousToken?: string;
  /** Bounded overlap in seconds after `rotatedAt`; 0 means no overlap. */
  readonly rotationGraceSeconds?: number;
  /** When the rotation took effect, epoch milliseconds. Defaults to start-up. */
  readonly rotatedAt?: number;
  /** Clock for `updated`, the grace window and the changelog note. */
  readonly now?: () => Date;
  /**
   * Append-only decision log. When absent, no decision is recorded — and the
   * service is honest about that rather than pretending. When present, an
   * unwritable log refuses the action instead of performing it unlogged.
   */
  readonly audit?: AuditLog;
}

export interface EditRequest {
  /** The current certificate being superseded. */
  readonly cert: unknown;
  /** Optional previous version, to check the incoming chain link. */
  readonly previous?: unknown;
  /** Top-level sections to replace on the new version. */
  readonly changes: Record<string, unknown>;
  /** Changelog lines for the new version. */
  readonly changelog?: string[];
}

export class EditRefused extends Error {
  readonly status: number;
  readonly errors: string[];
  constructor(status: number, message: string, errors: string[] = []) {
    super(message);
    this.status = status;
    this.errors = errors;
  }
}

function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/** Constant-time bearer check; never leaks length or content. */
function tokenMatches(expected: string, provided: string | undefined): boolean {
  if (!provided) return false;
  const a = createHash("sha256").update(expected, "utf8").digest();
  const b = createHash("sha256").update(provided, "utf8").digest();
  return timingSafeEqual(a, b);
}

/**
 * Which token the caller presented: `current`, `previous` (still inside the
 * grace window), `expired-previous` (rotation done, overlap over) or `unknown`.
 * Rotation is idempotent: a `previousToken` equal to `token` is ignored.
 */
export function classifyToken(
  config: ServiceConfig,
  provided: string | undefined,
  nowMs: number,
): "current" | "previous" | "expired-previous" | "unknown" {
  if (!provided) return "unknown";
  if (tokenMatches(config.token, provided)) return "current";
  const previous = config.previousToken;
  if (!previous || previous === config.token) return "unknown";
  if (!tokenMatches(previous, provided)) return "unknown";
  return nowMs < rotationDeadline(config) ? "previous" : "expired-previous";
}

/** Epoch ms at which the previous token stops being accepted. */
function rotationDeadline(config: ServiceConfig): number {
  const rotatedAt = config.rotatedAt ?? 0;
  const grace = Math.max(0, config.rotationGraceSeconds ?? 0);
  return rotatedAt + grace * 1000;
}

/**
 * Produce the next version of a certificate. Pure: no clock, no I/O — so the
 * service's edit logic is testable without HTTP.
 */
export function buildNextVersion(
  body: EditRequest,
  stamp: string,
): { cert: any; previousHash: string; version: number } {
  const current = body.cert as any;
  if (!current || typeof current !== "object") {
    throw new EditRefused(400, "cert must be an object");
  }
  if (!body.changes || typeof body.changes !== "object" || Array.isArray(body.changes)) {
    throw new EditRefused(400, "changes must be an object of top-level sections");
  }

  const incoming = sid.verifySid(current, body.previous);
  if (!incoming.ok) {
    throw new EditRefused(
      400,
      "the certificate being edited does not verify",
      incoming.errors,
    );
  }

  for (const field of SERVICE_OWNED_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(body.changes, field)) {
      throw new EditRefused(
        400,
        `${field} is owned by the gatekeeper and cannot be set through changes`,
      );
    }
  }
  if (Object.prototype.hasOwnProperty.call(body.changes, "changelog")) {
    throw new EditRefused(400, "use the changelog field, not changes.changelog");
  }

  const nextVersion = current.version + 1;
  const changelog = [
    ...(Array.isArray(current.changelog) ? current.changelog : []),
    ...(Array.isArray(body.changelog) ? body.changelog : []),
    `v${nextVersion} minted by gatekeeper at ${stamp}`,
  ];

  const draft = {
    ...current,
    ...body.changes,
    version: nextVersion,
    previous_version: current.version,
    previous_hash: current.hash,
    updated: stamp,
    changelog,
  };
  const cert = sid.finalizeSid(draft);

  const check = sid.verifySid(cert, sid.finalizeSid(current));
  if (!check.ok) {
    throw new EditRefused(
      500,
      "refusing to emit a new version that does not verify",
      check.errors,
    );
  }
  return { cert, previousHash: current.hash, version: nextVersion };
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new EditRefused(413, "request body too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", (error) => reject(error));
  });
}

function send(res: ServerResponse, status: number, payload: unknown, headers: Record<string, string> = {}): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
    // No caching of certificates or verification results.
    "cache-control": "no-store",
    ...headers,
  });
  res.end(body);
}

/** Build the request handler; exposed so tests can drive it without a port. */
export function createHandler(config: ServiceConfig) {
  if (!config.token) {
    throw new Error("service requires a gatekeeper token (SID_SERVICE_TOKEN)");
  }
  const now = config.now ?? (() => new Date());
  // A previous token with no declared rotation time started decaying at boot.
  const effective: ServiceConfig = { ...config, rotatedAt: config.rotatedAt ?? now().getTime() };
  const audit = config.audit;

  /** Append one decision. False means the log refused it: do not act. */
  const record = (entry: Omit<AuditEntry, "seq" | "at">): boolean => {
    if (!audit) return true;
    try {
      audit.append(entry);
      return true;
    } catch {
      return false;
    }
  };

  const refuseUnlogged = (res: ServerResponse): void => {
    send(res, 503, {
      ok: false,
      error: "audit log unavailable: the action is refused rather than performed unlogged",
    });
  };

  return async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = (req.url || "/").split("?")[0];
    const surface = `${req.method} ${url}`;
    const actor = typeof req.headers["x-sid-actor"] === "string"
      ? String(req.headers["x-sid-actor"]).trim()
      : "";

    if (req.method === "GET" && url === "/health") {
      // Liveness only: states routes and needs no auth, exposes no data.
      send(res, 200, { ok: true, service: SERVICE_VERSION, routes: SERVICE_ROUTES });
      return;
    }

    const isAuditRead = req.method === "GET" && url === "/sid/audit";
    const known = new Set(["/sid/verify", "/sid/edit"]);
    if (!isAuditRead && (!known.has(url) || req.method !== "POST")) {
      // Unknown routes are 404 before auth: there is nothing to authorise.
      send(res, 404, { ok: false, error: "not found", routes: SERVICE_ROUTES });
      return;
    }

    /** Token gate shared by every authenticated route; null = already answered. */
    const tokenState = ((): "current" | "previous" | null => {
      const auth = req.headers["authorization"];
      const provided = typeof auth === "string" && auth.startsWith("Bearer ")
        ? auth.slice("Bearer ".length).trim()
        : undefined;
      const state = classifyToken(effective, provided, now().getTime());
      if (state === "expired-previous") {
        if (!record({
          decision: "refuse",
          code: "token.expired-previous",
          surface,
          actor: actor || null,
          sid: null,
          tenant: null,
          note: "previous token outside its declared grace window",
        })) {
          refuseUnlogged(res);
          return null;
        }
        // Rotation receipt: names the state, never the token.
        send(
          res,
          401,
          {
            ok: false,
            error:
              "unauthorized: the previous gatekeeper token was rotated out and its grace window ended",
            rotated_at: new Date(effective.rotatedAt as number).toISOString(),
          },
          { "www-authenticate": 'Bearer realm="sid"', "x-sid-token": "expired-previous" },
        );
        return null;
      }
      if (state === "unknown") {
        if (!record({
          decision: "refuse",
          code: "token.unknown",
          surface,
          actor: actor || null,
          sid: null,
          tenant: null,
          note: "no valid gatekeeper bearer token presented",
        })) {
          refuseUnlogged(res);
          return null;
        }
        send(
          res,
          401,
          { ok: false, error: "unauthorized: a gatekeeper bearer token is required" },
          { "www-authenticate": 'Bearer realm="sid"' },
        );
        return null;
      }
      return state;
    })();
    if (!tokenState) return;

    if (isAuditRead) {
      // Owner-only read of the decision log: same gatekeeper token, no writes.
      if (!record({
        decision: "allow",
        code: "audit.read",
        surface,
        actor: actor || null,
        sid: null,
        tenant: null,
      })) {
        refuseUnlogged(res);
        return;
      }
      const entries = audit ? audit.read() : [];
      send(res, 200, { ok: true, count: entries.length, entries }, { "x-sid-token": tokenState });
      return;
    }

    let parsed: any;
    try {
      parsed = JSON.parse(await readBody(req));
    } catch (error) {
      if (error instanceof EditRefused) {
        send(res, error.status, { ok: false, error: error.message });
        return;
      }
      send(res, 400, { ok: false, error: "body must be valid JSON" });
      return;
    }
    if (!parsed || typeof parsed !== "object") {
      send(res, 400, { ok: false, error: "body must be a JSON object" });
      return;
    }

    const certId = parsed.cert && typeof parsed.cert === "object" && typeof parsed.cert.id === "string"
      ? parsed.cert.id
      : null;

    if (url === "/sid/verify") {
      const result = sid.verifySid(parsed.cert, parsed.previous);
      if (!record({
        decision: "allow",
        code: "verify.completed",
        surface,
        actor: actor || null,
        sid: certId,
        tenant: null,
        note: `checks ok: ${result.ok}; token: ${tokenState}`,
      })) {
        refuseUnlogged(res);
        return;
      }
      send(res, 200, {
        ok: result.ok,
        errors: result.errors,
        agent: certId,
        checked_at: now().toISOString(),
      }, { "x-sid-token": tokenState });
      return;
    }

    // POST /sid/edit — gatekeeper mint of the next version.
    if (!actor) {
      if (!record({
        decision: "refuse",
        code: "edit.actor-required",
        surface,
        actor: null,
        sid: certId,
        tenant: null,
        note: "x-sid-actor is required for an edit",
      })) {
        refuseUnlogged(res);
        return;
      }
      send(res, 400, { ok: false, error: "x-sid-actor header is required for an edit" });
      return;
    }
    if (certId && actor === certId) {
      if (!record({
        decision: "refuse",
        code: "edit.self",
        surface,
        actor,
        sid: certId,
        tenant: null,
        note: "an agent does not edit its own certificate",
      })) {
        refuseUnlogged(res);
        return;
      }
      send(res, 403, {
        ok: false,
        error: "self-edit refused: an agent does not edit its own certificate",
      });
      return;
    }

    try {
      const result = buildNextVersion(parsed as EditRequest, now().toISOString());
      if (!record({
        decision: "allow",
        code: "edit.minted",
        surface,
        actor,
        sid: result.cert.id,
        tenant: null,
        note: `version ${result.version} from token ${tokenState}`,
      })) {
        refuseUnlogged(res);
        return;
      }
      send(res, 201, {
        ok: true,
        version: result.version,
        hash: result.cert.hash,
        previous_hash: result.previousHash,
        cert: result.cert,
      }, { "x-sid-token": tokenState });
    } catch (error) {
      if (error instanceof EditRefused) {
        if (!record({
          decision: "refuse",
          code: error.status === 403 ? "edit.forbidden" : "edit.refused",
          surface,
          actor,
          sid: certId,
          tenant: null,
          note: error.message,
        })) {
          refuseUnlogged(res);
          return;
        }
        send(res, error.status, { ok: false, error: error.message, errors: error.errors });
        return;
      }
      send(res, 500, { ok: false, error: "edit failed" });
    }
  };
}

export function createSidService(config: ServiceConfig): Server {
  // Built eagerly so a missing token fails at construction, not at first use.
  const handle = createHandler(config);
  return createServer((req, res) => {
    void handle(req, res).catch(() => {
      if (!res.headersSent) send(res, 500, { ok: false, error: "internal error" });
      else res.end();
    });
  });
}

/** CLI entry: token and port from the environment (names, never values, in code). */
export function main(): number {
  const token = process.env.SID_SERVICE_TOKEN || "";
  const port = Number(process.env.SID_SERVICE_PORT || 8787);
  const host = process.env.SID_SERVICE_HOST || "127.0.0.1";
  if (!token) {
    process.stderr.write(
      "SID_SERVICE_TOKEN is not set; refusing to start an unauthenticated service\n",
    );
    return 2;
  }
  const server = createSidService({
    token,
    previousToken: process.env.SID_SERVICE_TOKEN_PREVIOUS || undefined,
    rotationGraceSeconds: Number(process.env.SID_SERVICE_TOKEN_GRACE_SECONDS || 0),
  });
  server.listen(port, host, () => {
    const previous = process.env.SID_SERVICE_TOKEN_PREVIOUS;
    process.stdout.write(
      `${SERVICE_VERSION} listening on http://${host}:${port} ` +
        `(token fingerprint ${sha256(token).slice(0, 12)}` +
        (previous
          ? `; previous token in grace for ${Number(process.env.SID_SERVICE_TOKEN_GRACE_SECONDS || 0)}s`
          : "") +
        ")\n",
    );
  });
  return 0;
}

if (require.main === module) {
  // Only a failed start-up exits explicitly: process.exit() here would kill
  // the listener before it accepted a single connection.
  const code = main();
  if (code !== 0) process.exit(code);
}
