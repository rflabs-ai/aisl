# Brief: post-quantum cryptography news, 2026-12-01 to 2026-12-06

## Question

1. What actually happened around the 2026-12-01 NSA advisory (PP-26-4956) and OpenAI's "Daybreak" launch? Is Daybreak a real product, a research initiative, a marketing campaign, or something else?
2. Is the Ed25519 concern a real cryptographic risk, vendor marketing, paid fear-mongering, or a mix? Which parts are proven facts, vendor claims, media framing, and unverifiable allegations?
3. Given the evidence, what, if anything, must change in aiSL 0.3.0 (tag v0.3.0, commit b5d91da) before npm publish, and what should be documented honestly?

## Decision

Publish aiSL 0.3.0 only after documentation and distribution fixes. Do not change the ML-DSA-87 posture: it is the CNSA 2.0 approved signature parameter set and the highest NIST ML-DSA parameter set, and the theoretical December 2026 lattice result does not change its practical status. The release must not imply that Ed25519 is post-quantum, that the Ed25519 + ML-DSA-87 hybrid is CNSA 2.0 compliant, or that a signed build manifest is consumer-verifiable while the verification key is not distributed.

## What counts as an answer

- A claim is `proven` only with a quoted span from a source opened in this run.
- Government guidance, a standard, a vendor statement, a media report, and an unverified allegation are separate classes. They are not averaged.
- "No public Ed25519 break" needs the index searched, the query, and the date. The searches are recorded in `SOURCES.md` and `CLAIMS.md`.
- A conspiracy or paid-placement claim needs a quoted source. Without one it is `unresolved`, and the note names what evidence would settle it.
- The aiSL judgment is made against the external sources first, then against the repo's own claims. The repo is not evidence for its own security.

## Scope and deadline

- Research date: 2026-12-06. Sources are limited to material available on that date.
- Read-only on the repo: no code, ticket, release, notes-vault, or other project changes. The only writes are the four files in this folder.
- The aiSL release audit is limited to ADR-046, ADR-047, SECURITY_CLAIMS Claims 8, 19, 21 and 39, `src/signature-suite.ts`, `src/anchors.ts`, `src/merkle.ts`, `DEPLOYMENT.md`, `CHANGELOG.md`, `README.md`, `package.json`, and `docs/RELEASE.md`, plus the local gate and package commands.

## Local constraints

- aiSL 0.3.0 is tagged v0.3.0 at commit b5d91da; `package.json` is 0.3.0; npm `latest` is still 0.2.0.
- The suite is Ed25519 + ML-DSA-87 for bundles, checkpoints, build manifests, update descriptors, rollback grants and incident bundles. Per-event signatures stay Ed25519. v3 checkpoints add RFC 6962 inclusion proofs.
- The verifier floor is `AISL_REQUIRED_SIGNATURES` (default `ml-dsa-87`), independent of the artifact suite.
- Both key pairs are one signing host and one key directory. This is one trust domain, not two.
- The release gate is `npm run typecheck && npm test`; the publish hook adds `npm run build`.
