# Ticket 25: signature suite chain for the v2 evidence envelope

Status: implemented 2026-12-03 in 0.2.0 (ADR-046).
Area: cryptography / evidence plane
Depends on: ticket 24 (ML-DSA-87 key plumbing)
Source: `notes-vault/research/ed25519-nsa-advisory/FINDINGS.md`.

## Why

Ticket 24 moves new anchors to ML-DSA-87 but leaves the format single-algorithm.
The operator wants to chain algorithms so a forger must break both. For
signatures that means an ordered suite and verify-all, not a choice between
Ed25519 and ML-DSA.

## Scope

1. v2 envelope for the checkpoint, build manifest, update descriptor, and the
   portable bundle:
   - `signatureSuite: ["ed25519", "ml-dsa-87"]`
   - `signatures: { "ed25519": "...", "ml-dsa-87": "..." }`
   - Canonical suite order: sorted by algorithm id, so the same artifact has one
     encoding.
2. Verification:
   - Verify every signature in the suite; reject unknown, duplicate, missing, or
     extra algorithms.
   - A v1 artifact (single Ed25519) verifies only with `allowLegacy: true` and an Ed25519 key; the default refuses it.
   - New artifacts default to both; a config can set `["ml-dsa-87"]` once the
     operator is ready to drop Ed25519.
3. Per-event signatures stay Ed25519 in this ticket. The per-event chain is the
   phase 2 decision in ticket 24, because a 64-byte Ed25519 signature becomes
   4,627 bytes with ML-DSA-87.
4. Tests:
   - both signatures verify;
   - remove either signature fails;
   - corrupt either signature fails;
   - swap a signature between artifacts fails;
   - an unknown suite entry fails;
   - a v1 bundle still verifies.
5. Docs: ADR, Claims 8, 19, 32, 34, 39, and TM-004.

## Acceptance

- [x] A checkpoint signed by both verifies only when both verify.
- [x] Dropping either signature fails with a named reason.
- [x] A new artifact cannot be written with an Ed25519-only suite unless the
      legacy flag is explicit.
- [x] A v1 bundle verifies with the explicit legacy opt-in; the default refuses it.
- [x] `npm run typecheck && npm test` green.
- [x] Claims and TM-004 state "forge both" and the residual: a break of both
      algorithms, or compromise of both keys, defeats the chain.

## Notes

- The chain is only as strong as the weaker key custody. Two keys in one process
  are not two trust domains.
- Do not chain per event until the size decision in ticket 24 is made.
- The same suite shape applies to key establishment when a project has one: a
  list of KEMs, combine every shared secret, and fail if any entry is missing.
