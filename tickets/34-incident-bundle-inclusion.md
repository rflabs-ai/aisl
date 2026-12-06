# Ticket 34: incident bundle carries v3 checkpoint inclusion proofs

Status: done 2026-12-06 on `feat/0.3.0-ticket-28-incident`; gate green; pending merge.
Depends on: ticket 33
Area: evidence / incident
Source: 2026-12-06. Follow-up to ADR-047; target release 0.3.0.

## Why

The incident bundle preserves a tenant/window slice. v2 gives the bundle a
hybrid signature, but each event is still proven only by its Ed25519 per-event
signature. A v3 checkpoint's Merkle root can bind every event in the batch to
the post-quantum suite at one signature per batch. The incident bundle should
carry that inclusion evidence, so an archived incident is not the one artifact
without per-event post-quantum binding.

## Design

1. `IncidentBundle` v2 adds `inclusion: readonly IncidentInclusion[]`, where
   each entry is `{ checkpoint: EvidenceCheckpointV3, proofs: InclusionProof[] }`.
   A bundle may span several checkpoint batches; carry one entry per supplied
   checkpoint.
2. `incident preserve` gains `--checkpoint <path>`, repeatable. For each
   checkpoint, include proofs for the bundle events whose seq is inside
   `[batchFromSeq, batchToSeq]`. Events outside every supplied batch are
   chain-bound to the head; the bundle records `inclusion: 'full' | 'partial'`
   and the uncovered seq ranges.
3. Verification verifies the checkpoint suite (bare or full chain when
   available), each proof against the signed root and the event hash, and the
   head binding. A tampered event, a foreign proof, a wrong root, or a missing
   proof for an in-batch event fails. `verifyIncidentBundle` runs inclusion
   after the bundle suite and per-event signatures.
4. The incident bundle remains a filtered view. Do not build a Merkle root over
   a tenant-filtered set; use the full-chain checkpoint batch and prove the
   selected events against it.
5. CLI writes v2 by default; v1 reads with `--allow-legacy`. The incident
   preserve self-check covers the suite and inclusion.

## Acceptance

- [x] A preserved incident bundle with a v3 checkpoint verifies with both keys and every in-window proof.
- [x] A tampered event, a proof from another batch, a wrong root, and a missing proof fail.
- [x] An incident window outside the checkpoint batch is `partial` and names the uncovered ranges.
- [x] v1 bundles still verify only with `allowLegacy`.
- [x] Claims 21 and 39, TM-004, and DEPLOYMENT name the inclusion evidence and the partial-window ceiling.
- [x] No new runtime dependency; the benchmark records bundle size and verify time at 1,000 events
      (`evidence.v2Anchor.incidentBundleBytes` / `incidentVerifyMs`).

## Notes

Per-event signatures stay Ed25519. Inclusion is Merkle-bound, one ML-DSA-87
signature per checkpoint batch. This is the incident-bundle follow-up named in
ADR-047.
