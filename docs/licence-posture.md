# Licence posture (2026-12-14, Bino decision)

Licences do not block SID core development, tests, or the
commercial-candidate build; distribution paperwork is Bino's to file.

This repo has no model/provider route to decide: it is the certificate
schema, signing/verification and lifecycle core (stdlib/Python + TS,
no third-party runtime deps). Minting stays gatekeeper-only; runtime
grants, where a consumer needs them, are short-lived, scoped and
revocable references issued by the consumer — never keys in a SID
certificate. No NC/GPL/InsightFace-contaminated tool is used here.
