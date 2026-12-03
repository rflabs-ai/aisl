# Ticket 27: per-event inclusion proofs via a Merkle batch root

Status: open
Area: evidence / cryptography
Source: 0.2.0 release, 2026-12-03. Per-event signatures remain Ed25519.

## Why

The v2 bundle and checkpoint sign the event set with Ed25519 + ML-DSA-87, but
per-event authorship remains Ed25519. Signing every event with ML-DSA-87 costs
4,627 bytes instead of 64, about 72x, plus an ML-DSA operation on every append.
A Merkle batch root gives per-event inclusion proofs at one ML-DSA signature
per batch.

## Design

1. At checkpoint time, build a Merkle tree over the batch's event hashes, or
   over every event since the previous checkpoint. Store `merkleRoot`,
   `batchFromSeq`, `batchToSeq`, and `leafCount` in a v3 checkpoint body.
2. Sign the checkpoint body with the same suite, one ML-DSA-87 signature per
   batch. Keep v2 checkpoints readable; v3 is additive.
3. A bundle carries the Merkle root and one inclusion proof per event. A proof
   is the sibling hash at each level, about 32 bytes per level.
4. Domain-separate the tree: leaf hash `sha256(0x00 || eventHash)`, internal
   node `sha256(0x01 || left || right)`. Use the standard RFC 6962 shape.
5. Verify: recompute the leaf from the event, walk the proof to the root, then
   verify the checkpoint suite. A tampered event, a proof from another batch,
   or a wrong root fails.
6. Cap the batch at the checkpoint interval, 1,000 events or 24 hours. A
   1,000-event proof is about 10 hashes, roughly 320 bytes.
7. `AuditExport` stays Ed25519-only. The Merkle proof makes an exported set
   verifiable against a signed root; it does not make the export a v2 bundle.

## Acceptance

- [ ] A v3 checkpoint with a Merkle root verifies with Ed25519 + ML-DSA-87.
- [ ] Every event in the batch has an inclusion proof that verifies.
- [ ] A tampered event, a wrong root, and a proof from another batch all fail.
- [ ] v2 checkpoints still verify; v1 remains legacy behind `allowLegacy`.
- [ ] A 1,000-event batch records proof size, sign time, and verify time.
- [ ] Claims 19 and 39 and TM-004 say per-event inclusion is Merkle-bound, not
      per-event ML-DSA.
- [ ] No new runtime dependency; `node:crypto` SHA-256 only.

## Notes

Do not sign every event with ML-DSA. The 72x cost is the reason this ticket
exists. The phase-2 trigger in ADR-046 is 10,000 events/day or the first
deployment that needs per-event provenance; this ticket is that work.
