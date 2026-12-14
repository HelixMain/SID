# SID verify + edit service (`sid-verify-edit/1`)

An authenticated HTTP surface for the two things a caller outside this repo
needs: **verify a certificate** and **mint the next version of one** — without
importing the library, and without a public minting endpoint.

Source: `implementations/typescript/src/service.ts`. Tests:
`src/tests/service.test.ts` (starts the real server on an ephemeral port).

## Start

```sh
cd implementations/typescript
npm run build
SID_SERVICE_TOKEN=<gatekeeper token> SID_SERVICE_PORT=8787 node dist/service.js
```

| Env var | Meaning |
|---|---|
| `SID_SERVICE_TOKEN` | Gatekeeper bearer token. Required: the service refuses to start without it. Names only in code; the value never appears in a response or a log line. |
| `SID_SERVICE_TOKEN_PREVIOUS` | Optional token being rotated out. Accepted only inside the grace window, then refused with `x-sid-token: expired-previous`. |
| `SID_SERVICE_TOKEN_GRACE_SECONDS` | Bounded overlap for the previous token, default `0` (immediate revocation). |
| `SID_SERVICE_AUDIT_LOG` | Optional path for the append-only decision log. Set, every allow and refuse is appended once; unset, nothing is recorded and the service says so in docs/authz.md. An unwritable log makes the service answer 503 instead of acting unlogged. |
| `SID_SERVICE_PORT` | Port, default `8787`. |
| `SID_SERVICE_HOST` | Bind address, default `127.0.0.1` (loopback unless a caller deliberately changes it). |

Start-up prints a token **fingerprint** (first 12 hex of its SHA-256), never the
token itself, and says whether a previous token is in grace (never its value).

## Token rotation

Rotate by starting with the new token in `SID_SERVICE_TOKEN` and the old one in
`SID_SERVICE_TOKEN_PREVIOUS`, with a grace window long enough to restart the
callers. Inside the window the old token still answers (`x-sid-token: previous`);
after it, every call with the old token is refused `401` with
`x-sid-token: expired-previous` and a `rotated_at` receipt. Rotation is
idempotent (a previous token equal to the current one is ignored), never mints a
version for an expired token, and no token value is logged or echoed.

## Routes

| Route | Auth | What it does |
|---|---|---|
| `GET /health` | none | Liveness and the route list. No certificate data. |
| `POST /sid/verify` | bearer | `{cert, previous?}` → `{ok, errors[], agent, checked_at}`. |
| `POST /sid/edit` | bearer + `x-sid-actor` | Mints the **next version** of an existing certificate. |

### Rules the service enforces

- **No v1 minting.** `POST /sid/edit` only supersedes an existing certificate.
  Birth stays a separate, explicitly authorised act (§51).
- **Growth is a new version.** `version + 1`, `previous_version`, `previous_hash`
  = the parent's hash, fresh `hash`/`acting_hash`; the result is verified against
  its parent before it is returned. A new version that fails verification is
  never emitted (500).
- **Gatekeeper-owned fields.** `format`, `id`, `version`, `previous_version`,
  `previous_hash`, `hash`, `acting_hash`, `born_at` cannot be set through
  `changes` (400).
- **No self-edit.** `x-sid-actor` equal to the certificate's `id` is refused
  (403): an agent does not edit its own certificate.
- **Verify is advisory.** A tampered certificate answers `200 {ok:false,
  errors}` — verification is the answer, not an auth failure. Only auth problems
  are 401/403.
- **Bounded input.** Bodies over 1 MiB are refused (413); non-JSON bodies are
  400; unknown routes are 404.

## Evidence run (loopback, ephemeral token)

```
GET /health                    404-free → 200 {"ok":true,"service":"sid-verify-edit/1",...}
POST /sid/verify  (authorized) 200 {"ok":true,"errors":[],"agent":"sid_oracle-8"}
POST /sid/verify  (no header)  401 {"ok":false,"error":"unauthorized: a gatekeeper bearer token is required"}
POST /sid/verify  (wrong tok)  401 same refusal
POST /sid/edit    (authorized) 201 {"ok":true,"version":2,"previous_hash":"…","hash":"…","cert":{…}}
POST /sid/verify  (v2 + parent) 200 {"ok":true,"errors":[]}
POST /sid/edit    (self)       403 {"ok":false,"error":"self-edit refused: …"}
POST /sid/edit    (unauthorized) 401 refusal
POST /sid/edit    (`changes.version`) 400 "version is owned by the gatekeeper …"
```

Re-run:

```sh
export SID_SERVICE_TOKEN="$(python3 -c 'import secrets;print(secrets.token_urlsafe(24))')"
SID_SERVICE_PORT=8787 node dist/service.js &
curl -s localhost:8787/health
curl -s -X POST localhost:8787/sid/verify \
  -H "authorization: Bearer $SID_SERVICE_TOKEN" -H 'content-type: application/json' \
  -d "{\"cert\": $(cat ../../conformance/fixtures/core-only-0.2.json)}"
curl -s -o /dev/null -w '%{http_code}\n' -X POST localhost:8787/sid/verify \
  -H 'content-type: application/json' \
  -d "{\"cert\": $(cat ../../conformance/fixtures/core-only-0.2.json)}"
```

## What this service does not do

No template library, no Phase 6 minting decisions, no per-tier billing, no
character-engine license choices — those stay with the gates they belong to.

## Decision log

With `SID_SERVICE_AUDIT_LOG` set, each authorisation decision is one JSON line:
`seq` (monotonic, continues after a restart), `at`, `decision` (`allow` or
`refuse`), the named `code` (`verify.completed`, `edit.self`, `token.unknown`,
`audit.read`, ...), `surface`, `actor`, `sid`, `tenant` and a short `note`.
Reading is owner-only through `GET /sid/audit` with the same gatekeeper token;
the read is itself recorded. No token, key or request body is ever written, and
a record that looks like credential text is refused rather than stored.
