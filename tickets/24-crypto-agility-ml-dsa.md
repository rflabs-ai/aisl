# Ticket 24: Ed25519 is no longer a long-term anchor; move new evidence anchors to ML-DSA

Status: open
Area: cryptography / evidence plane
Source: NSA CSA PP-26-4956 (2026-12-01), research note `notes-vault/research/ed25519-nsa-advisory/FINDINGS.md`.

## Evidence

- The NSA advisory lists EdDSA among algorithms not approved in CNSA 2.0 or 1.0, and names ML-DSA-87 as the signature algorithm for CNSA 2.0. It does not say Ed25519 is broken.
- No public Ed25519 break exists as of 2026-12-03. This is a migration ticket, not an incident.
- aisl uses Ed25519 as the only authenticity anchor on four surfaces: `src/events.ts:377` (per-event), `src/anchors.ts:582` (checkpoint), `src/supply-chain.ts:326` (build manifest), `src/updates.ts:165` (update descriptor). The bundle tag is `sha256-chain-ed25519-v1` (`src/events.ts:236`).
- Node 24.18.0 with OpenSSL 3.5.7 supports ML-DSA-65 and ML-DSA-87 sign and verify, PEM round-trip, and cross-algorithm verification returns `false`. Bun 1.4.2 supports ML-DSA-65. The current `engines` floor is `>=22.18`.

## Action

1. Write an ADR: Ed25519 is 128-bit classical and no longer a long-term anchor. New anchors use ML-DSA-87. Historical v1 bundles keep verifying.
2. Add ML-DSA-87 to the low-volume anchors first: checkpoint, build manifest, update descriptor. Add a `signatureAlgorithm` field and a v2 tag. Verify v1 (Ed25519) and v2 (ML-DSA), and refuse a signature from the wrong algorithm.
3. Raise `engines.node` to `>=24`, because native ML-DSA needs OpenSSL 3.5. The alternative is `@noble/post-quantum`, which keeps Node 22 but adds a runtime dependency and needs its own ADR. Prefer the engine bump; 0.1.2 is private.
4. Add tests: v1 bundle still verifies; v2 bundle verifies; an Ed25519 signature against an ML-DSA key returns false; a tampered v2 bundle fails; checkpoint, manifest, and descriptor v2 each round-trip; new manifests refuse v1 by policy.
5. Update Claims 8, 19, 32, 34, and 39, plus TM-004, with the new residual: historical v1 bundles are Ed25519-only and are not retroactively protected.
6. Do not add ML-DSA per event yet. Measure event volume first. A 64-byte Ed25519 signature becomes 3,309 bytes with ML-DSA-65 or 4,627 bytes with ML-DSA-87, about 50x to 70x the log size. Phase 2 decides between per-event ML-DSA and a Merkle batch root.

## Done when

- [ ] ADR landed and linked from `DECISIONS.md`.
- [ ] v1 verification unchanged, proven by the existing M3, H10, H11, and H12 suites.
- [ ] v2 checkpoint, manifest, and descriptor verify with ML-DSA-87.
- [ ] A cross-algorithm signature is refused with a clean failure, not accepted and not thrown as a crash.
- [ ] `npm run typecheck && npm test` green.
- [ ] `SECURITY_CLAIMS.md` and `THREAT_MODEL.md` state the new assumption and residual.
- [ ] Event volume measured and recorded for the phase 2 decision.

## Notes

- The advisory does not say Ed25519 is broken. Do not write that in public copy.
- P-384 is an NSA-listed interim stopgap, not the target.
- The opencode fork has the same Ed25519 question on its machine identity and link. It is tracked in the research note, not this ticket.
- The signature chain that verifies Ed25519 and ML-DSA together is ticket 25. Land it with or after this ticket.
