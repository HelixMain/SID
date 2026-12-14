/**
 * Append-only audit log of authorisation decisions (§13).
 *
 * One line of JSON per decision, never rewritten: `append` opens the file with
 * the append flag and a fresh sequence number, so a restart continues the log
 * instead of truncating it. There is no update and no delete API here.
 *
 * What a record may contain: the decision, the named refusal code, the surface,
 * an actor/sid/tenant label and a short note. What it may never contain: a
 * bearer token, key material or a request body. The type makes the dangerous
 * shape impossible to pass by accident, and the tests assert no secret text.
 *
 * Fail closed is the caller's rule and this module's signal: `append` throws
 * `AuditWriteFailed` and the caller must refuse the action rather than perform
 * it unlogged.
 */
import { appendFileSync, readFileSync } from "node:fs";

export type AuditDecision = "allow" | "refuse";

export interface AuditEntry {
  /** Monotonic within a log file, starting at 1. */
  readonly seq: number;
  /** ISO timestamp from the injected clock. */
  readonly at: string;
  readonly decision: AuditDecision;
  /** Named refusal code, e.g. `token.unknown`, `edit.self`, `consent.refused`. */
  readonly code: string;
  /** `METHOD /path` for HTTP, or a module.operation name for a library. */
  readonly surface: string;
  /** Who asked, if the surface can name one. Never a credential. */
  readonly actor: string | null;
  /** Which certificate was involved, if known at the decision point. */
  readonly sid: string | null;
  /** Tenant/company label; SID has one gatekeeper principal, so usually null. */
  readonly tenant: string | null;
  readonly note?: string;
}

export class AuditWriteFailed extends Error {
  constructor(message = "audit log is not writable; the action is refused") {
    super(message);
    this.name = "AuditWriteFailed";
  }
}

export class AuditLog {
  private seq: number;
  private readonly path: string;
  private readonly now: () => Date;

  constructor(path: string, now: () => Date = () => new Date()) {
    if (!path || typeof path !== "string") {
      throw new AuditWriteFailed("audit log needs a path");
    }
    this.path = path;
    this.now = now;
    this.seq = AuditLog.lastSequence(path);
  }

  /** Highest sequence already on disk (0 when the file does not exist yet). */
  private static lastSequence(path: string): number {
    try {
      const text = readFileSync(path, "utf8");
      let last = 0;
      for (const line of text.split("\n")) {
        if (!line.trim()) continue;
        try {
          const parsed = JSON.parse(line);
          if (typeof parsed.seq === "number" && parsed.seq > last) last = parsed.seq;
        } catch {
          // A torn line is left where it is: append-only means never rewriting.
        }
      }
      return last;
    } catch {
      return 0;
    }
  }

  append(entry: Omit<AuditEntry, "seq" | "at">): AuditEntry {
    const record: AuditEntry = { seq: this.seq + 1, at: this.now().toISOString(), ...entry };
    let line: string;
    try {
      line = JSON.stringify(record) + "\n";
    } catch {
      throw new AuditWriteFailed("audit record is not serialisable; the action is refused");
    }
    // Credential *shapes*, not words: a note may say "a bearer token is
    // required"; what must never be written is a token itself.
    const lowered = line.toLowerCase();
    if (
      lowered.includes("-----begin") ||
      lowered.includes("authorization:") ||
      /bearer\s+[a-z0-9._~+/=-]{8,}/.test(lowered)
    ) {
      throw new AuditWriteFailed(
        "audit record looks like it carries credential text; the action is refused",
      );
    }
    try {
      appendFileSync(this.path, line, { encoding: "utf8", flag: "a", mode: 0o600 });
    } catch {
      throw new AuditWriteFailed();
    }
    this.seq = record.seq;
    return record;
  }

  /** Read the whole log, oldest first. Owner-only: it is a local file. */
  read(): AuditEntry[] {
    try {
      return readFileSync(this.path, "utf8")
        .split("\n")
        .filter((line) => line.trim())
        .map((line) => JSON.parse(line) as AuditEntry);
    } catch {
      return [];
    }
  }
}
