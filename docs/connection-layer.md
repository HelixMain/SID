# SID connection layer — entry points for OpenBot

OpenBot is the main connection layer for the HelixMain repos. This doc lists
the six SID-family repos, the exact entry points OpenBot calls in each, the
environment variable **names** involved (never values or secrets), and
frontend status. It describes what exists today; it adds no new behaviour.

All repos live under `business/repos/`. Work is local-commit only; Bino syncs
to GitHub (no push from the SID steward).

## The six SID repos

| Repo | Role | Frontend |
|---|---|---|
| `sid` | Sovereign ID standard: schema, spec (0.1/0.2), sign/verify, conformance | none (library + spec) |
| `sid-memory-adapters` | Memory namespaces over Minipae: sealed engrams, Merkle `namespace_root`, sealed locator, anchor export | none (Python library) |
| `sid-render-adapters` | Render-provider adapters over the canonical genome; settled genome-v1 hash contract | none (Python library) |
| `sid-character-engine` | Canonical character genome v1: model, validation, hashes, export/import, avatar presentation surface | none (Python library) |
| `sid-asset-gateway` | Encrypted asset storage: Blossom (distribution) + Walrus (archival) behind one interface with an addressing mapping layer | none (TypeScript library) |
| `sid-saas` | Commercial app slice: template library search/detail/provenance, publishing gate, read-only bridge | **React dashboard-style app** (Vite + React 19, `src/main.tsx`); the only SID repo with a UI |

## Entry points OpenBot calls

### 1. `sid` — identity verification (set `sid_verified` honestly from here)

- `sid_id` format: the certificate `id` verbatim — `^sid_[a-z0-9][a-z0-9-]*$`,
  max 96 chars (`schema/sid.schema.json:25-29`). Identical in 0.1 and 0.2.
- TypeScript: `verifySid(cert, previous?)` → `{ok, errors}`
  (`implementations/typescript/src/sid.ts:85`). Also `finalizeSid`,
  `emitSidMd`/`parseSidMd`, `birthEvent`.
- Python: `verify_sid(cert, previous=None)` → `{"ok": bool, "errors": [...]}`
  (`implementations/python/sid.py:52`).
- Honest `sid_verified=true` requires schema-valid **and** verifier `ok:true`;
  a v>1 certificate additionally needs its `previous` certificate passed for
  the chain-link check. Claiming verified without `sid_id` fails closed
  (consumer-side rule, e.g. OMO `build_session_context`).
- Conformance probe: `conformance/birth-event-check.py` (finds a local Minipae
  checkout via env, see below), `conformance/run_vectors.py`,
  `conformance/run_anchoring_vectors.py`, fixtures in `conformance/fixtures/`.
- Anchor reference (Minipae contract, spec §8.1): `anchoring` block on the
  certificate, checked data-only by `verify_sid`/`verifySid`; the three Bitcoin
  checks run in `verify_anchoring(anchoring, evidence)` /
  `verifyAnchoring(anchoring, evidence)` (`implementations/python/anchoring.py`,
  `implementations/typescript/src/anchoring.ts`). Evidence is
  `{header_hex, txids, proof_message}`; missing evidence is a refusal.
  The npm package root re-exports both modules (`src/index.ts`), so a consumer
  calls `require("@sid-protocol/core").verifyAnchoring(...)`; the `./canonical`
  and `./anchoring` subpaths and `dist/canonical.js` keep working unchanged.
- Suites: TypeScript 75/75, Python vectors 20/20, anchor vectors 8/8.

### 2. `sid-memory-adapters` — memory root + anchor input

- Provider interface `MemoryProvider` (`src/sid_memory_adapters/interface.py`):
  `create_namespace`, `put`, `get`, `put_many` (bulk import,
  validate-before-write), `tombstone`, `memory_root`, `sealed_locator`.
- Implementation: `MinipaeMemoryProvider`
  (`src/sid_memory_adapters/minipae_adapter.py:104`).
- **`anchor_export(ns)`** (same file, line 289) — the cross-side contract
  (Bino option A): returns a **read-only** dict
  `{namespace_root, ns_id, count, entries}` where `entries` maps
  `full_slug -> {"d_tag": ..., "content_hash": ...}`. `namespace_root` is the
  §4.5 Merkle root the SID certificate commits to via
  `memory.namespace_root` (64-hex); `content_hash` is over the sealed stored
  blob exactly as the put path recorded it. No plaintext, no keys. Empty
  namespace: §4.5 empty root, `entries={}`, `count=0`.
- Hard rule: a Minipae calendar proof is **never** copied into a certificate
  `time.ots_proof` / `anchored=true` claim. A confirmed anchor is referenced
  through `anchoring` (minipae_anchor_ref/1, sid spec §8.1); a pending one is
  never published as an anchor. Real OpenTimestamps wire interop stays out of
  scope until the Phase 6 anchor-tool decision.
- Suite: 24/24 (incl. the conformance proof that `anchor_export`'s root
  recomputes entry-for-entry).

### 3. `sid-character-engine` — canonical genome + avatar presentation

- Genome contract (settled v1, shared with render-adapters):
  `manifest_hash` = SHA-256 over canonical JSON (sorted keys, compact,
  `ensure_ascii=False`, UTF-8) **excluding** `manifest_hash` itself;
  `genome_hash` = SHA-256 over the full canonical document including it.
- `export_genome(genome)` → deterministic canonical-JSON string;
  `import_genome(text)` → parsed + hash-verified `CanonicalGenome`
  (`sid_character_engine/genome.py:191,202`). Export/import preserves asset
  references and verifies hashes on import.
- Avatar presentation (presentation only, identity unchanged):
  `avatar_capabilities(genome)` capability flag dict;
  `render_avatar_frame(genome, width, height, pts, renderer=None)` and
  `iter_avatar_frames(...)` yield `AvatarFrame`s; with no bound renderer these
  are clearly-marked deterministic SVG placeholders (`available=False`).
- Video-track source for Agent-Voice: `make_avatar_frame_source(genome)`
  returns an object with
  `next_frame(width, height, pts, fps) -> numpy ndarray (height, width, 3) uint8 RGB`
  (`sid_character_engine/avatar.py:257`; numpy is an optional `[video]` extra,
  core library stays stdlib-only). Consumer registers it via Agent-Voice's
  `register_avatar_source(...)` or its `AGENT_VOICE_AVATAR_SOURCE` env
  (consumer-side name, not read by this repo).
- Suite: 31 OK (5 numpy-dependent tests skip without numpy).

### 4. `sid-render-adapters` — genome → provider translation

- `load_genome(data)` → `CanonicalGenome` with `.genome_hash` /
  `.manifest_hash` properties; `compute_manifest_hash(document)` and
  `canonical_json_bytes(document)` (`sid_render_adapters/genome.py:53,60`) —
  byte-for-byte parity with character-engine is test-proven.
- Contract types: `RenderRequest`, `LoraBinding`, `ModelInput`,
  `RenderAdapter.build_input(genome, request)`
  (`sid_render_adapters/contract.py`); shipped adapter: FLUX
  (`sid_render_adapters/adapters/flux.py`). Contract doc:
  `docs/genome-contract.md`.
- Honest gap (from the tranche-1 plug-and-play audit,
  `sid-character-engine/docs/avatar-dna-audit.md`): FLUX has no
  unsupported-trait reporting yet — traits pass through silently. SID SaaS
  defines canonical avatar DNA and does not itself render; renderers are
  external providers that must report unsupported traits (no silent discard,
  no pixel-identical guarantee). VRM/glTF are export/interchange strings
  only, never the SID definition.
- Suite: 43/43.

### 5. `sid-asset-gateway` — encrypted asset storage interface

- `AssetGateway` (`src/gateway.ts:63`): `store(input)`, `retrieve(ref)`,
  `verify(ref)`, `renew(ref, days)`; errors as `GatewayError`.
- Backends behind `AssetBackend`: `InMemoryBackend`, `BlossomBackend`,
  `WalrusBackend` (`src/backends/`); class→backend routing via
  `routeFor(assetClass)` / `CLASS_ROUTE` (`src/mapping.ts`).
- Manifest helpers: `buildManifestEntry(ref)`, `serializeManifest(entries)`,
  `assertNoSecrets(...)` (manifests must never carry secrets)
  (`src/manifest.ts`); crypto in `src/crypto.ts` (`encrypt`/`decrypt`,
  `sha256Hex`). Package builds no UI and no server: library only.
- Suite: 27/27 + typecheck.

### 6. `sid-saas` — template library dashboard + read-only bridge

- Frontend: React dashboard-style app (`src/main.tsx`, `src/app/`); library
  data via `src/data/config.ts` (fixture mode default, or http mode).
- Bridge (`server/bridge.mjs`, `createBridge()`, GET-only, read-only, every
  request must carry `creator_sid`):
  - `GET /templates?q=&classification=&division=&creator_sid=`
  - `GET /templates/:id?creator_sid=`
  - `GET /templates/:id/provenance?creator_sid=`
  - `GET /templates/:id/publishing-gate?creator_sid=`
  - `GET /divisions?creator_sid=`
- CLI (`server/sid-template-library.mjs`, `npm run library-cli`):
  `search`, `get`, `list-divisions`, `provenance`, `publishing-gate`,
  `validate`, `rebuild-index`; index selectable via `--index` flag or env
  (below). Shipped real seed: `server/seed/real-templates.json` (6 real
  HelixMain templates, sha256 manifest hashes, byte-stable regeneration).
- Suites: vitest 52/52, `tsc --noEmit` clean, `vite build` clean
  (re-confirmed for this doc: tests 52/52, build exit 0).

## Environment variable names (names only — never values)

Read by SID repos:

| Name | Repo(s) | Purpose |
|---|---|---|
| `MINIPAE_PATH` | `sid` (conformance probe) | locate a local Minipae checkout |
| `SID_CLI_BIN` | `sid-saas` bridge | override template-library CLI binary |
| `SID_TEMPLATE_INDEX` | `sid-saas` CLI | path to a template index JSON (real seed) |
| `PORT` | `sid-saas` bridge | bridge listen port (default 8787) |
| `VITE_SID_LIBRARY_MODE` | `sid-saas` frontend | `fixture` or `http` library mode |
| `VITE_SID_LIBRARY_API_BASE` | `sid-saas` frontend | library API base URL in http mode |
| `VITE_SID_CREATOR_SID` | `sid-saas` frontend | `creator_sid` every library request must carry |

Consumer-side (read by Agent-Voice, named here because it points at
sid-character-engine): `AGENT_VOICE_VIDEO`, `AGENT_VOICE_AVATAR_SOURCE`.

No SID repo reads secret values from env at these names; asset-gateway
backends take their configuration as constructor config, not env.

## Blocked on the user — Phase 6 acceptance decisions (unchanged)

Not implemented here; listed exactly as previously reported to Bino:

1. **Minting authorization** — scope/who may mint SID certificates. Unblock:
   user authorizes minting scope. Until then: no minting/publishing of agents.
2. **Creator lineage format** — §25 leaves the lineage format underspecified.
   Unblock: user decides the lineage format.
3. **Tenant migration** — format/behaviour unspecified in §25. Unblock: user
   decides the tenant-migration contract.
4. **Disclosure / C2PA format** — synthetic-content disclosure record format
   undecided. Unblock: user picks the disclosure format (C2PA or other).
5. **Character-engine license** — BuseyCard reconstruction beyond genome-v1
   stays blocked behind this license decision. Unblock: user decides the
   character-engine/reconstruction license. Do not invent licensing or
   geometry spec.

Groundwork already in place does not depend on these decisions: genome
export/import with hash verification (character-engine), the commercial
publishing gate (sid-saas, §25/§47), and the placeholder-honest avatar
surface (character-engine).
