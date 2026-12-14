# SID — Sovereign ID / Super Intelligence Document — `sid/0.1`

**Status:** draft standard · 2026-11-11
**Derives from:** `card-protocol` (`business-card`, MIT). The `business-card` format remains
authoritative there; this document defines a different object.

## 1. The product

A SID is an **agent birth certificate**: the genesis record of an agent identity. Issuing v1
is the birth — before it, no agent exists. Every later version is a mutation of the same
identity, chained by hash, so the certificate's history *is* the agent's biography.

A `business-card` describes a business to a reader. A SID constitutes an agent. That
difference drives every rule below.

## 2. Read rules

1. Read the frontmatter first. `status: cast` = minted, not yet anchored → untrusted for
   irreversible acts.
2. Quote only what the certificate says. An absent or `null` field is a refusal; never invent.
3. Cite `provenance` when asked to justify identity.
4. The agent does not edit its own certificate. Growth is a new version, minted by the issuer.
5. A `time.birth_block` without a verifiable proof is a claim, not a proof.

## 3. File shape

`SID.md` at the agent root. Frontmatter is flat, scalar, and canonical:

```yaml
---
format: sid/0.1
id: sid_<slug>
version: 1
previous_version: null          # explicit null on v1; integer on v>1
previous_hash: none             # "none" on v1; 64-hex on v>1
hash: <64-hex>
acting_hash: <64-hex>
status: cast                    # cast | live | suspended | retired
born_at: <RFC3339 UTC>
updated: <RFC3339 UTC>
---
```

`format` is also required **inside** the certificate JSON. (card-protocol keeps `format` in
frontmatter only because legacy consumers load its JSON without one; SID has no legacy
consumer, and a certificate that cannot name its own format is not self-describing.)

## 4. Sections

Sections appear in this order. Every section is emitted with a machine-readable comment —
`<!-- sid:<key>@1 {json} -->` — so Markdown round-trips to JSON losslessly.

### 4.1 Identity
| field | type | notes |
|---|---|---|
| `name` | string | the agent's name |
| `type` | `"agent"` | distinguishes a SID from a business card |
| `odu_link` | integer 0–65535 | GIX address: `odu_primary << 8 \| odu_secondary` |
| `odu_primary` | integer 0–255 | the birth divination, primary Odu |
| `odu_secondary` | integer 0–255 | the birth divination, secondary Odu |
| `npub` | string `npub1…` | Nostr binding (public) |
| `principal` | string \| null | gatekeeper identity (Èṣù/GIX key id) — **not** the npub |
| `parent` | `sid_…` \| null | lineage; null for a root agent |
| `issuer` | string \| null | who minted this version |
| `description` | string | one sentence, optional |
| `odu` | object | the **If-Script** base reading: `{index, name, vessel, prescription?}` resolved from the Odù corpus at mint time, so a verifier need not hold the corpus to know what was cast |
| `calabash` | object | the **Digital Calabash** reading of the composed Odù (see below) |

Invariant: `odu_link == (odu_primary << 8) | odu_secondary`. A certificate whose Odu fields
disagree with its link is malformed — the address is derived, never independently authored.

#### The Digital Calabash — 16 Action Vessels over 65,536 Odù

`odu_link` is not a pair of numbers. It is a composed Odù in If-Script's 65,536 space:
`compose_id(top, bottom) = top << 8 | bottom`. `identity.calabash` records what that address
actually resolves to:

`id`, `top`, `bottom`, `name`, `universal_name`, `archetype`, `description`, `vessel`,
`interpretation_type` (`synthetic` for the base 256, `composed` above), `prescriptions`,
`taboos`.

The 16 **Action Vessels** structure the whole space — a composed Odù inherits the vessel of
its TOP base-Odù:

> Genesis · Void · Attention · Loop · Receipt · Mask · Residue · Execution
> Swarm · Restraint · Migration · Consent · Vision · Growth · Seal · Rhythm

Invariants, checked without the corpus (the verifier is data-only, so any implementation can
enforce them):

- `calabash.id == odu_link`, `calabash.top == odu_primary`, `calabash.bottom == odu_secondary`
- `calabash.vessel` names one of the 16

A certificate whose Calabash reading disagrees with its own address is malformed: the reading
is derived from the address, and an address that disagrees with its reading has been edited.

### 4.2 Genesis
`entropy_source` (`ifascript/cowrie-v1`), `entropy_commitment` (64-hex), `seed_hash` (64-hex),
`keygen` (`gix_kdf_v1+bipon39`), and `bipon` (`{harmonic_signature, derivation_root_id}` —
Bipon39's own proofs, so the key lineage is named rather than implied). **Hashes only.** The
mnemonic, seed and keys never appear.

### 4.3 Time

Two authorities, never one. **Koodu is the calendar** (epoch / cycle / phase, derived from a
block height: 780 000 genesis, 144 blocks/day). **The OKF pipeline is the clock** (a verified
height plus an OpenTimestamps proof). A certificate records both, because a calendar without a
clock is arithmetic and a clock without a calendar is a number.

Clock fields — written by the OKF pipeline, never by the issuer:
`birth_block` (integer \| null), `birth_block_hash` (string \| null),
`clock_source` (`unattested` until OKF speaks, then `okf`),
`ots_proof` (string ref \| null), `ots_status` (`pending` \| `complete` \| null),
`anchor_block` / `anchor_block_hash` (the block the proof lands at — **not** the birth),
`anchored` (boolean).

Calendar fields — written by Koodu: `calendar.epoch`, `calendar.cycle`, `calendar.phase`
(non-negative integers), `calendar.basis` (`height` \| `gregorian`).

Three rules the verifier enforces:

1. `anchored: true` requires `ots_proof` **and** `ots_status == "complete"`. A fresh OTS stamp
   is a commitment to a calendar server, not a Bitcoin attestation; calling it anchored is the
   exact overclaim this format exists to prevent.
2. `anchored: true` requires `clock_source == "okf"`. The clock has one owner.
3. `calendar` must equal the coordinates the **birth** height implies. The anchor lands at a
   later block and never rewrites birth.

### 4.4 Capabilities
`skills` (array of manifest names), `permissions` (array of capability strings),
`namespaces` (array). What the agent may do — declared, not implied.

### 4.5 Memory

Owned by **minipae** (NIP-AE). `locator` (string \| null — the agent's minipae key or an
addressable `d`-tag), `namespace_root` (64-hex \| null — the merkle root of the agent's memory
namespace at birth), `glyph_root` (a single GIX glyph **character** \| null — a fold of the
genesis fact, not a hash), `birth_glyph` (same kind). A reference, a root and a glyph; never
the memory itself.

### 4.6 Provenance

`trace_chain_head` (64-hex \| null — the **mycelium** chain head at birth), `profile_id`
(string \| null — the runtime profile this certificate minted), `manifest_hash` (64-hex \|
null — the canonical hash of the agent's `AgentManifest`, so the certificate commits to every
manifest field without duplicating them).

### 4.7 Subsystem binding (appendix)

The appendix carries `subsystems`, naming the owner of each function so the document is a map
of the agent's real stack rather than a bag of fields:

```json
"subsystems": {
  "identity": "gix", "memory": "minipae", "coordination": "waggle",
  "trace": "mycelium", "clock": "okf", "calendar": "koodu"
}
```

`coordination` records the waggle field (`{field, kind}`) — deterministic, because the kernel
keys the field by agent id. `network` carries the manifest's network bindings.

A subsystem that is not present is recorded as absent (`null` or the key omitted). A missing
binding is a fact about the deployment, never something to invent.

### 4.8 Lifecycle
`state` (`cast|live|suspended|retired`) and `history` (array of `{state, at}`), append-only.
`lifecycle.state` must equal the top-level `status`.

### 4.9 Changelog
Array of human-readable strings, oldest first. One line per version.

### 4.10 Appendix
Free-form object for humans and planners. **Not** quotable, **not** in `acting_hash`.

## 5. The hashing contract

Byte-identical with card-protocol's canonicalization (and with Python's
`json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`):

1. Prune empty arrays and empty objects when they are object *values* (bottom-up).
2. Sort keys.
3. Compact separators (`,` and `:`).
4. Escape non-ASCII as `\uXXXX` (surrogate pairs above the BMP).

```
hash        = sha256(canonicalJson(cert minus "hash" and every "_"-prefixed key))
acting_hash = sha256(canonicalJson({ identity, capabilities, memory, lifecycle, status }))
```

Acting keys are exactly `identity`, `capabilities`, `memory`, `lifecycle`, `status`. Genesis,
time, provenance, changelog and appendix are attestation and history — never acting state.
A consumer that reloads on `acting_hash` therefore ignores a re-anchor or a changelog edit
and *does* reload when anything the agent acts on changes.

## 6. Chain rules

- **v1:** `previous_version: null`, `previous_hash: none`. Anything else on v1 is malformed.
- **v>1:** `previous_version` is `version - 1`; `previous_hash` is the previous version's
  `hash`, 64-hex. A v2 whose `previous_hash` is `none` is not a chain.
- A mutation mints a new version. Editing a live hash in place is forbidden: the whole point
  of the chain is that history is append-only and provable.
- Retirement is a terminal version: `status: retired`, `lifecycle.state: retired`, no
  further versions.

## 7. Status

| status | meaning | trust |
|---|---|---|
| `cast` | minted, not yet anchored | untrusted for irreversible acts |
| `live` | anchored and in service | usable |
| `suspended` | temporarily barred | must not act |
| `retired` | terminal | read-only |

## 8. Anchoring

The certificate's `hash` is anchored to a trustless clock (OpenTimestamps → Bitcoin). The
anchor is a *receipt*, not a field the issuer may set by will: `anchored: true` demands an
`ots_proof` reference that verifies independently. Anchoring is what turns "born at
2026-11-11T01:30:00Z, says the issuer" into "existed at or before block N, checkable by
anyone."

### 8.1 The anchor reference (`minipae_anchor_ref/1`)

`time` carries the claim. The optional top-level `anchoring` block names the proof the claim
rests on, so a verifier can fetch it without the certificate ever copying a receipt into
`time.ots_proof`:

```json
"anchoring": {
  "schema": "minipae_anchor_ref/1",
  "agent_pubkey": "npub1… | hex",
  "anchor_root": "<64-hex>",
  "anchor_digest": "<64-hex>",
  "mode": "internal | sid_namespace_root",
  "ots": {
    "state": "pending | confirmed",
    "commitment": "…",
    "calendar": "…",
    "block_height": 975400 | null,
    "block_hash": "<64-hex>" | null,
    "merkle_root": "<64-hex>" | null,
    "verified_at": "2026-12-14T09:12:44Z" | null
  }
}
```

`mode: "sid_namespace_root"` binds the anchored root to `memory.namespace_root`, so an anchor
that claims to cover the memory namespace must name the same root the certificate committed
to. `mode: "internal"` anchors Minipae's own root and makes no claim about `memory`.

**Four rules the verifier enforces** (`validate_anchoring` / `validateAnchoring`, data-only):

1. `schema` is exactly `minipae_anchor_ref/1`; `anchor_root` and `anchor_digest` are 64-hex;
   `mode` is one of the two values above.
2. `ots.merkle_root` equals `anchor_root`. The proof commits to one message; the certificate
   cannot name two.
3. A `confirmed` anchor carries `block_height`, `block_hash`, `merkle_root` and
   `verified_at`; a `pending` anchor carries none of them as a claim.
4. A `pending` anchor is never published as an anchor: `time.anchored` stays false,
   `time.ots_proof` stays empty, `time.ots_status` never reads `complete`.

**Three checks that make `confirmed` mean something** (`verify_anchoring` /
`verifyAnchoring`, run when the caller supplies the raw evidence — the 80-byte block header,
the block's txids, and the exact message the OTS proof commits to):

5. the header hashes (double SHA-256, display order) to `ots.block_hash`;
6. `ots.merkle_root` equals the root recomputed from the txids;
7. the proof message equals that root.

Missing evidence is a refusal, not a pass. Without all three, a hash and a chain are all a
certificate proves; the anchor stays a claim. `anchoring` is **not** an acting key: adding or
refreshing an anchor changes `hash` and leaves `acting_hash` alone.


## 9. The birth event (Nostr)

### 9.1 Kind

**Kind `30401`** — parameterized replaceable (30000–39999), keyed by `d = <sid id>`.

Registry — kinds in use in the ecosystem at the time of writing:

| kind | owner | use |
|---|---|---|
| `30174` | NIP-AE / minipae / mycelium | agent engrams (memory) |
| `30401` | **SID (this document)** | agent birth certificate |
| `31020` | contested (four owners) | do not publish here |
| `47001`–`47010` | Crucible / mycelium | claims, challenges, verdicts |
| `24134` | minipae | (integration utility) |

A parameterized replaceable event means relays keep only the latest version per `d` tag. That
is intentional: the relay holds the *current* identity document, while history remains
provable through the certificate's own `previous_hash` chain and each version's anchor.

### 9.2 Content

`content` is compact JSON (the announcement, not the whole certificate):

```json
{"format":"sid/0.1","id":"sid_oracle-7","version":1,"hash":"<64-hex>",
 "acting_hash":"<64-hex>","status":"cast","born_at":"…","odu_link":4711,
 "npub":"npub1…","principal":"gix:…","birth_block":975325,"birth_block_hash":"…"}
```

Tags: `["d", id]`, `["format","sid/0.1"]`, `["v", version]`, `["hash", hash]`,
`["status", status]`, `["alt", "SID birth certificate: <name> v<version>"]`.

### 9.3 What must never be in the event

No seed, no mnemonic, no private key. `memory.locator` is omitted by default (opt-in) — a
public announcement should not advertise where an agent's encrypted memory lives.

## 10. Conformance

A file claiming `sid/0.1` is conformant only when **all** hold:

1. `schema/sid.schema.json` validates it;
2. `hash` recomputes from the canonical body;
3. `acting_hash` recomputes from the acting keys;
4. `odu_link == (odu_primary << 8) | odu_secondary`;
5. `lifecycle.state == status`;
6. the chain rules of §6 hold;
7. `time.anchored == true` implies a present `ots_proof`;
8. an `anchoring` block, when present, follows §8.1 (`minipae_anchor_ref/1`, one root, a
   pending anchor never published as an anchor).

Schema validity alone proves nothing about the hash or the chain — a verifier must run all
seven.

## 11. Format versioning

`sid/0.1` is the only format this document defines. A parser MUST reject an unknown `format`
rather than guess. Future versions bump the minor number and must state what changed in this
document's changelog; a major change (an incompatible field or hash rule) takes a new format
name, never a silent reinterpretation of `sid/0.1`.

## 12. Security notes

- **Secrets:** the certificate is designed to be publishable. Anything that must stay secret
  is a hash or a reference.
- **Identity ≠ key:** `npub` and `principal` are separate fields on purpose. A compromised
  Nostr key must not silently become a compromised agent identity; revocation is a new
  version with a new binding, recorded in the chain.
- **Trust:** `cast` is a claim. Only an anchored, `live` certificate with a verifying chain is
  evidence of identity.
- **Privacy:** the appendix and the memory locator are the two places personal or operational
  detail may accumulate. Both are excluded from the announcement by default.
