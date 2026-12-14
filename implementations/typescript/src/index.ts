/**
 * Package entry: the SID core plus its anchoring API.
 *
 * `canonical.js` stays the canonicalisation/hash module it always was; this
 * entry re-exports it and adds `minipae_anchor_ref/1` (§8.1), so an npm consumer
 * can call `validateAnchoring` / `verifyAnchoring` from the package root
 * instead of reaching into `dist/anchoring.js`.
 *
 * No behaviour is redefined here: every export is a re-export, and the
 * subpath exports (`./canonical`, `./anchoring`) keep direct imports working.
 */
export * from "./canonical";
export * from "./anchoring";
