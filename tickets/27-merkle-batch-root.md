# Ticket 27: per-event inclusion proofs via a Merkle batch root

Status: done 2026-12-03 (ADR-047).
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
3. The `asl-evidence-inclusion` artifact carries the signed v3 checkpoint
   (which contains the Merkle root) plus one inclusion proof per batch event.
   The v2 bundle format is unchanged. A proof is the sibling hash at each
   level, about 32 bytes per level (raw; hex in the JSON artifact).
4. Domain-separate the tree: leaf hash `sha256(0x00 || eventHash)`, internal
   node `sha256(0x01 || left || right)`. Use the standard RFC 6962 shape.
5. Verify: recompute the leaf from the event, walk the proof to the root, then
   verify the checkpoint suite. A tampered event, a proof from another batch,
   or a wrong root fails.
6. Cap the batch at 1,000 leaves, keeping the most recent events when the
   interval is longer. A 1,000-event proof is about 10 hashes, roughly 320 raw
   sibling bytes. The 24-hour cadence is an operator interval, not a creation
   refusal: a long gap must not withhold the anchor.
7. `AuditExport` stays Ed25519-only. The Merkle proof makes an exported set
   verifiable against a signed root; it does not make the export a v2 bundle.

## AuditExport decision (2026-12-03)

`AuditExport` is a **query response shape, not an evidence artifact**. It is
not extended with the v2 bundle, a Merkle root, or inclusion proofs.

- The evidence artifact is the v2 portable bundle (`EventLog.bundle()` /
  `bundleFromEvents`), optionally accompanied by an `asl-evidence-inclusion`
  artifact (the signed v3 checkpoint plus one proof per batch event).
- `AuditExport` remains Ed25519-only, keeps its result-bound fields, and
  requires `allowLegacy: true` plus an Ed25519 key to verify. That is a
  deliberate deprecation as evidence, not an upgrade path.
- An operator who needs court/incident-grade export takes the v2 bundle, not
  the audit-query result. The CLI and docs name the bundle as the artifact.
- Reason: an export is a filtered, paginated view. Giving it a root would
  either sign a moving window or require a second signing key on the query
  path, and it would still need the full v2 suite to be worth anything. The
  bundle already is the full-suite artifact; the export keeps its one job
  (authorized, tenant-scoped reading).

Claim 21 states the deprecation; the `AuditExport` JSDoc points at the bundle.

## Acceptance

- [x] A v3 checkpoint with a Merkle root verifies with Ed25519 + ML-DSA-87.
- [x] Every event in the batch has an inclusion proof that verifies.
- [x] A tampered event, a wrong root, and a proof from another batch all fail.
- [x] v2 checkpoints still verify; v1 remains legacy behind `allowLegacy`.
- [x] A 1,000-event batch records proof size, sign time, and verify time.
- [x] Claims 19 and 39 and TM-004 say per-event inclusion is Merkle-bound, not
      per-event ML-DSA.
- [x] No new runtime dependency; `node:crypto` SHA-256 only.

## Implementation (2026-12-03)

- `src/merkle.ts`: RFC 6962 leaf/node hashing, a memoized tree per batch, and
  `verifyMerkleInclusion`. `MAX_MERKLE_BATCH = 1,000`; empty batch root is
  `SHA-256("")`.
- `src/anchors.ts`: `EvidenceCheckpointV3` (`merkleRoot`, `batchFromSeq`,
  `batchToSeq`, `leafCount`), `createCheckpoint` default v3,
  `verifyCheckpoint` recomputes the root, `verifyCheckpointBare`,
  `EvidenceInclusion`, `createInclusionEvidence`, `verifyInclusionEvidence`,
  and `verifyAnchoredEvidence({ inclusion })`.
- `src/cli.ts`: `evidence checkpoint` prints the batch, `evidence prove` writes
  `asl-evidence-inclusion`, `evidence verify` auto-detects the artifact, and
  the benchmark records `evidence.merkleAnchor`.
- Tests: `tests/m19-merkle-inclusion.test.ts` (33 cases); h11's v2-specific
  cases pin `version: 2` explicitly.
- Measured at 1,000 events (2026-12-03, Node 24.18.0): 1,000 proofs, max path
  10 siblings, 319,488 raw sibling bytes (about 320 per proof), 780,709 bytes
  of proof JSON, 787,461-byte artifact; inclusion build 12.295 ms, verify
  28.111 ms; v3 checkpoint sign 5.775 ms, verify 4.713 ms.

## AuditExport resolution

Deprecated as an evidence artifact; see the decision section above. No code
was added to `AuditExport`; the JSDoc, Claim 21, and DEPLOYMENT.md name the v2
bundle (plus the inclusion artifact) as the evidence export.

## Notes

Do not sign every event with ML-DSA. The 72x cost is the reason this ticket
exists. The phase-2 trigger in ADR-046 is 10,000 events/day or the first
deployment that needs per-event provenance; this ticket is that work.
