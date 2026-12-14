# SID service — authorisation map (§13)

One row per entry point, with the check it performs and the test that proves it.
Nothing here is aspirational: a route listed without a check is listed under
"Unauthenticated by absence" instead.

| # | Entry point | File:line | Check performed | Test |
|---|---|---|---|---|
| 1 | `GET /health` | `service.ts:236` | none, by design: liveness and the route list, no certificate data | `service.test.ts` "health is public liveness only" |
| 2 | `POST /sid/verify` | `service.ts:112` `classifyToken`, `service.ts:257`, `service.ts:272` | bearer token, constant-time compare; current token, or previous inside the declared grace window; unknown → 401, expired previous → 401 `x-sid-token: expired-previous` | `service-rotation.test.ts` (5 rotation cases) |
| 3 | `POST /sid/edit` | same token gate, plus `service.ts:318` | actor header required (`:314`), self-edit of the certificate's own `id` → 403 | `service.test.ts` "an agent cannot edit its own certificate" |
| 4 | `POST /sid/edit` body | `service.ts:157` | gatekeeper-owned fields (`format`, `id`, `version`, `previous_*`, `hash`, `acting_hash`, `born_at`) refused through `changes` → 400 | `service.test.ts` "the service owns version, hashes and identity keys" |
| 5 | any route | `service.ts:247` | unknown route or non-POST → 404 | `service.test.ts` "unknown routes are 404" |
| 6 | any route | `service.ts:54` | body over 1 MiB → 413; non-JSON → 400 | `service.test.ts` "a broken body is refused, not crashed on" |
| 7 | no side effect | `service.test.ts:122`, `service-rotation.test.ts` | a refused edit returns no certificate and mints no version | "an unauthorised edit is refused with 401 and mints nothing" |
| 8 | `GET /sid/audit` | `service.ts` audit route | gatekeeper token required; owner-only read of the decision log; the read is itself appended as `audit.read` | `service-audit.test.ts` "the audit listing is owner-only..." |
| 9 | every decision | `service.ts` `record()`, `src/audit.ts` | allow and refuse appended once with a named code, actor, sid and tenant; unwritable log → 503, no action | "an unwritable log refuses the action instead of acting unlogged" |
| 10 | token handling | `service.ts:112`, `main()` | no token value in a response or a log; start-up prints a SHA-256 fingerprint only | `service.test.ts` "the gatekeeper token never appears in a response"; `service-rotation.test.ts` "no response ever echoes a token" |

## Unauthenticated by absence (named, not invented)

- **Tenancy.** There is exactly one gatekeeper principal. `x-sid-actor` is an
  audit label, not an authenticated tenant, so "a token for tenant A used on
  tenant B" has no meaning here and no test pretends it does. If per-tenant
  tokens are wanted, that is a Phase 6 decision with a config surface
  (`SID_SERVICE_TENANT_TOKENS`) and does not exist today.
- **No v1 minting route.** Birth is a separate gatekeeper act (§51); there is no
  endpoint to attack because there is no endpoint.
- **No persistent audit log / rate limit.** Refusals are returned, not journaled;
  the service is a single process with no store.
- **No certificate store.** The service is stateless, so there is no "foreign
  record" to leak — verification and minting operate on what the caller sends.
