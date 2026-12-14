# Conformance — `sid/0.1` and `sid/0.2`

A certificate is conformant when **all** of these hold. Schema validity alone proves
nothing about the hash or the chain.

| # | Check | Enforced by |
|---|---|---|
| 1 | `schema/sid.schema.json` validates | Ajv2020 (`npm test`) |
| 2 | `hash` recomputes from the canonical body | `verifySid()` / `verify_sid()` |
| 3 | `acting_hash` recomputes from the acting keys | `verifySid()` / `verify_sid()` |
| 4 | `identity.odu_link == (odu_primary << 8) \| odu_secondary` | both |
| 5 | `identity.calabash` agrees with the Odu fields, `vessel` non-empty | both |
| 6 | `previous_version`/`previous_hash` follow §6 chain rules | both, and `verifySid(cert, previous)` for the link |
| 7 | `lifecycle.state == status` | both |
| 8 | `time.anchored` requires `ots_proof` **and** `ots_status: "complete"` **and** `clock_source: "okf"` | both |
| 9 | `time.calendar.{epoch,cycle,phase}` are non-negative integers | both |
| 10 | no `seed`/`mnemonic`/`private_key`/`nsec`/`secret` in `genesis` or `identity` | both |
| 11 | `character.genome_version` positive integer; `genome_hash` 64-hex | both |
| 12 | every character hash field / renderer binding / reference sheet hash is 64-hex | both |
| 13 | each binding reference has non-empty `kind` and 64-hex `hash`; no secrets at any depth in `character`/`bindings` | both |
| 14 | `profiles` known and versioned; profile-specific fields need their declared profile; core-only passes | both |
| 15 | `anchoring` (when present): `minipae_anchor_ref/1` schema, `ots.merkle_root == anchor_root`, `sid_namespace_root` mode matches `memory.namespace_root`, a `pending` anchor is never published as an anchor | both |
| 16 | the three Bitcoin checks (header → block hash, merkle root from txids, proof message = root) on supplied evidence | `verify_anchoring()` / `verifyAnchoring()` |
| 17 | TypeScript and Python give the same verdict for every vector | both |

Every rule is **data-only** — no Odù corpus, no network, no clock — so any
implementation can enforce all of them against a certificate it received from
someone else.

`sid/0.1` documents are checked by rules 1–10 only; the 0.2 sections are absent.

## Verification parity — `conformance/vectors.json`

One vector file, two implementations, one expected verdict each. The TypeScript
suite runs it (`npm test`); the Python runner is:

```sh
python3 conformance/run_vectors.py
```

Both must produce the same `ok` and the same error for every vector. A
disagreement means one implementation is wrong, which is exactly what a
standard is supposed to make impossible to miss.

Vectors cover: valid minimal/full, a tampered acting field, a bad `odu_link`, a
Calabash reading that contradicts its address, an anchored certificate on a
pending proof, one with the wrong clock, a correctly anchored one, a v1 carrying
a chain, a secret in `genesis`, a non-integer calendar coordinate, a zero
version, a core-only 0.2 certificate, a declared-eco 0.2 certificate, an
undeclared profile field, a tampered character genome, and four `anchoring`
cases (confirmed accepted, a pending anchor published as anchored, a
`merkle_root` that disagrees with `anchor_root`, a namespace-root mismatch).

## Anchor reference vectors — `conformance/anchoring-vectors.json`

The `anchoring` block is the one place SID re-checks a Bitcoin claim instead of
only formatting one. Its vectors pin the three checks against a synthetic block
(a fixed 80-byte header and three txids; only the hashing rules are under test):

```sh
python3 conformance/run_anchoring_vectors.py          # Python
cd implementations/typescript && npm test             # same file, verifyAnchoring
```

Both must agree on `ok`, on the error text and on each of the three checks
(`block_header`, `merkle_root`, `proof_message`). Regenerate the material with
`python3 conformance/gen_anchoring_vectors.py` only when the vector set changes;
the hashes are always computed, never typed. Confirmed passes; missing evidence,
a pending anchor, a tampered header, a tampered merkle root and a tampered proof
message all refuse.


## Schema nullability

A field that is legitimately absent must be nullable in the schema. `time.birth_block`
is `null` on a Gregorian-fallback birth, and `identity.npub`/`principal` are null
for an unbound agent — a schema that demands an integer there rejects a real
certificate while the verifier accepts it. Both must agree, or the standard is
wrong in a way that only shows up on live data.

## Fixtures

- `fixtures/minimal-sid.json` — v0.1, v1, unanchored (`status: cast`), minimum required fields.
- `fixtures/full-sid.json` — v0.1, v1, anchored (`status: live`), every section populated.
- `fixtures/core-only-0.2.json` — v0.2, no profile, with character and bindings.
- `fixtures/eco-profile-0.2.json` — v0.2, declared `eco` profile with an `eco` field.

Fixtures are authored as **bodies** (no hashes) and stamped by the implementation:

```sh
cd implementations/typescript && npm install && npm run fixtures
```

A handwritten hash in a fixture is a landmine — it will look conformant while proving nothing.

## Cross-language rule

The hash must be byte-identical between implementations:

```sh
python3 - <<'PY'
import json, sys; sys.path.insert(0, "implementations/python")
import canonical
for n in ("minimal-sid", "full-sid", "core-only-0.2", "eco-profile-0.2"):
    c = json.load(open(f"conformance/fixtures/{n}.json"))
    assert canonical.canonical_hash(c) == c["hash"], n
    assert canonical.acting_hash(c) == c["acting_hash"], n
print("python == typescript")
PY
```

All four fixtures currently agree byte-for-byte. If a change to either canonicalizer breaks that,
the change is wrong — not the fixture.

## Birth event

`conformance/birth-event-check.py` proves the kind-30401 announcement is cryptographically
valid: it takes the event the TypeScript emitter produces, computes the NIP-01 id
(`sha256` of the compact `[0, pubkey, created_at, kind, tags, content]` serialization), signs
it with BIP-340, and verifies the signature with the ecosystem's pure-Python implementation
(`minipae`). It uses a throwaway key derived from a fixed string — a **test vector**, never a
real agent key — and publishes nothing.

```sh
node -e "process.stdout.write(JSON.stringify(require('./implementations/typescript/dist/sid.js').birthEvent(require('./conformance/fixtures/full-sid.json'))))" > /tmp/ev.json
python3 conformance/birth-event-check.py /tmp/ev.json
```

## What is deliberately not covered

- **Signature authority.** SID does not sign certificates. The gatekeeper (Èṣù / GIX, Rust)
  does. A certificate's authenticity is its anchor + its chain, not a signature this spec
  invents.
- **Anchor verification.** `time.ots_proof` names a proof; fetching and validating it is the
  anchor tool's job (OpenTimestamps → Bitcoin). SID carries the reference
  (`anchoring`, §8.1) and re-runs the three checks on evidence the caller supplies, but it
  never goes to the network itself and never mints a proof.
- **Relay behaviour.** That kind 30401 replaces per `d` tag is NIP-01 semantics, not
  something a fixture can prove offline.
