# Ticket 33: incident bundle v2 carries the Ed25519 + ML-DSA-87 suite

Status: done 2026-12-06 on `feat/0.3.0-ticket-28-incident`; gate green; pending merge.
Area: evidence / incident
Source: 2026-12-06. Follow-up to ADR-047; target release 0.3.0.

## Why

The incident bundle (`asl-incident-bundle`) is the artifact an operator
archives during an incident. It is still v1: a sha256 digest plus per-event
Ed25519 signatures, with no bundle-level signature and no post-quantum anchor.
The portable bundle and v3 checkpoint have the hybrid suite; the incident
bundle must not be the weak link.

## Design

1. `asl-incident-bundle` v2 adds `signatureSuite` (default
   `['ed25519','ml-dsa-87']`) and `signatures`, one base64 entry per suite
   algorithm. The signed bytes are `canonicalJson(body)` where the body is the
   bundle without `signatures` and includes the existing `digest`.
2. `digest` stays sha256 over the canonical content, everything except
   `digest` and `signatures`. Verification recomputes it before the suite.
3. Per-event signatures stay Ed25519. The bundle suite is the post-quantum
   anchor for the bundle as a whole; do not add ML-DSA per event.
4. `verifyIncidentBundle` dispatches on version. v2 verifies the content
   digest, the suite (every entry required), then the per-event signatures.
   v1 stays legacy behind `allowLegacy`.
5. `incident preserve` writes v2 by default, signs with the event key set, and
   refuses when a suite private key is missing. `--allow-legacy` reads v1 only.
6. A v2 reader refuses a v1 bundle without the opt-in; a 0.2.0 reader refuses
   v2. Verifiers upgrade before a signer writes v2.

## Acceptance

- [x] v2 verifies with both public keys; dropping either fails with the named algorithm.
- [x] A tampered body, digest, or per-event signature fails.
- [x] `incident preserve` writes v2 and refuses without both private keys.
- [x] v1 verifies only with `allowLegacy: true`; an Ed25519-only reader refuses
      v2 with `missing-public-key: ml-dsa-87`, and an unknown version is refused.
- [x] Claims 21 and 39, TM-004, DEPLOYMENT, and the incident runbook name v2.
- [x] No new runtime dependency; no key material in the artifact or errors.

## Notes

The suite and key set are the event key set, no new authority. A full
ML-DSA-only incident bundle waits for a key rotation; the suite makes that a
config change later.
