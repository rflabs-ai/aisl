# Changelog

All notable changes to `@kcpatt27/aisl`. Dates are release dates. The release
state of record is `notes-vault/RELEASES.md`; this file summarizes the change
set for each version.

## 0.3.0 - 2026-12-06

Breaking evidence-format release. Verifiers must be upgraded before a signer
writes v3 checkpoints or incident bundle v2.

### Breaking

- **v3 checkpoints are the default.** `createCheckpoint` now writes `version: 3`
  with the RFC 6962 Merkle root and batch window. A 0.2.0 verifier refuses v3;
  v2 checkpoints still verify, and v1 stays behind `allowLegacy`.
- **Incident preserve writes `asl-incident-bundle` v2 by default.** v2 carries
  the Ed25519 + ML-DSA-87 suite and optional checkpoint inclusion; a 0.2.0
  reader refuses v2. v1 remains readable only with `allowLegacy: true`.

### Added

- **v3 evidence checkpoints bind an RFC 6962 Merkle batch root.**
  `createCheckpoint` now defaults to v3: the signed body adds `merkleRoot`,
  `batchFromSeq`, `batchToSeq`, and `leafCount` over at most the most recent
  1,000 events since the previous checkpoint. The Ed25519 + ML-DSA-87 suite is
  unchanged. v2 checkpoints stay readable; v1 stays legacy behind
  `allowLegacy`. `src/merkle.ts` uses `node:crypto` SHA-256 only.
- **`asl-evidence-inclusion` gives every batch event an inclusion proof.**
  `createInclusionEvidence` emits the signed checkpoint plus one
  `{ seq, eventHash, index, path }` proof per batch event at about 320 raw
  sibling bytes per proof; `verifyInclusionEvidence` recomputes each leaf,
  walks the proof to the signed root, and refuses a tampered event, a foreign
  proof, a wrong root, or a missing/duplicate/mis-indexed proof.
  `verifyAnchoredEvidence` carries the verdict into the anchored result, and
  the CLI adds `evidence prove` and accepts the artifact in `evidence verify`.
- **`verifyCheckpoint` recomputes the v3 root** from the batch events, so a
  host attacker who holds the signing keys and re-signs a wrong root still
  fails.
- **`asl-incident-bundle` v2 carries the Ed25519 + ML-DSA-87 suite.** The
  bundle signs `canonicalJson(body)` where the body excludes `signatures` and
  includes `digest` and `signatureSuite`; `digest` stays sha256 over content
  without `digest`/`signatures`, and per-event signatures stay Ed25519.
  `verifyIncidentBundle` dispatches on version: v2 verifies digest, suite
  (every entry required), then per-event signatures; v1 stays legacy behind
  `allowLegacy`. `incident preserve` writes v2 by default and refuses without
  both private keys.
- **`incident preserve` can embed v3 checkpoint inclusion proofs.** Repeatable
  `--checkpoint <path>` adds one `inclusion` entry per checkpoint with proofs
  for the bundle events inside its batch, built from the full-chain batch.
  The bundle records `inclusionStatus: full | partial` and the uncovered seq
  ranges. Verification checks the checkpoint suite, every proof against the
  signed root and event hash, and the head binding; a foreign proof, wrong
  root, or missing in-batch proof fails. The benchmark records bundle size and
  verify time at 1,000 events.
- **The authorize response carries a stable `decisionId` (ticket 28).** Allow
  returns `{decision, reason, capabilityId, decisionId}`; deny returns
  `{denyReason, reason, decisionId}` and never a capability id. `decisionId`
  is the appended decision event's hash (seq fallback), so a gate adapter can
  join its transcript to the evidence record.

### Changed

- **`AuditExport` is deprecated as an evidence artifact** (ticket 27). It
  stays an authorized, tenant-scoped query response, Ed25519-only, and
  `allowLegacy: true` is required to verify it. The evidence artifact is the
  v2 portable bundle, optionally with the inclusion artifact.
- **The benchmark records the v3 Merkle batch cost** at 1,000 events
  (`evidence.merkleAnchor`): proof count, path length, raw and JSON proof
  bytes, build and verify latency.

## 0.2.0 - 2026-12-03

Breaking change, public package. See ADR-046 and
`docs/plans/2026-12-03-ml-dsa-evidence-chain.md`.

### Changed

- **Runtime floor is Node >= 24.18.0** (native ML-DSA-87 requires OpenSSL 3.5).
  `engines`, `.nvmrc`, the CI matrix, and `assertCryptoRuntime` agree; the CLI
  and server refuse an older runtime with a clear message.
- **New evidence anchors carry one Ed25519 + ML-DSA-87 signature suite.** v2
  portable bundles, checkpoints, build manifests, update descriptors, and
  rollback grants sign `canonicalJson(body)` with every algorithm in
  `body.signatureSuite` and require every entry to verify. The verifier floor
  is `AISL_REQUIRED_SIGNATURES` (default `ml-dsa-87`), independent of the
  artifact. A required suite absent from the write suite refuses at startup.
- **v1 artifacts are legacy.** `allowLegacy` defaults false. A v1 bundle,
  checkpoint, manifest, descriptor, or grant verifies only with
  `allowLegacy: true` (CLI: `--allow-legacy`) plus an Ed25519 key. A missing key
  is `missing-public-key`, never "valid, unchecked".
- **Sidecars carry only signatures.** v2 build manifests use
  `artifacts/build-manifest.sig.json`; update descriptors use `update.sig.json`;
  grants use `rollback-grant.sig.json`. The suite lives in the signed body. A
  malformed `.sig.json` refuses and never falls back to `.sig`.
- **Checkpoint chaining binds the full artifact.** A v2 checkpoint digest covers
  the checkpoint including its signature map, so stripping a signature from the
  previous checkpoint breaks the chain digest.
- **Key policy is suite-aware.** `server` and `persistent` modes require the
  ML-DSA event pair when the write suite includes ML-DSA.
- **Keygen writes four files per key set** to `.build-keys/` and
  `.event-keys/`, with temp-then-rename, a preflight refusal, `--algorithm` for
  a single pair, and `--force` to rotate. Key material is never printed.
- **No ephemeral ML-DSA for production writes.** A missing post-quantum private
  key throws before signing. Ed25519 keeps its historical ephemeral fallback for
  demos and tests.

### Added

- `src/signature-suite.ts` and `src/signing-keys.ts`.
- `tests/m18-signature-suite.test.ts` (19 cases) and
  `tests/signing-keys.test.ts` (6 cases).
- `npm run keygen:event`.
- Benchmark `evidence.v2Anchor`: v2 bundle size and sign/verify latency at
  1,000 events, plus checkpoint sign/verify latency.

### Unchanged

- Per-event signatures remain Ed25519. Per-event ML-DSA is deferred to the
  phase-2 decision (above 10,000 events/day or before the first deployment that
  needs per-event provenance).
- No new runtime dependency. `node:crypto` only.
- The capability HMAC key, evidence sealing key, and tenant isolation are
  unchanged.

### Known limitations

- No key IDs. Rotation is a flag day: re-sign or re-export artifacts under the
  new key set.
- The release manifest artifacts are not re-signed by the implementation
  session; the release ceremony signs a v2 manifest on the final tree.
- `AuditExport` remains Ed25519-only and is not the v2 bundle.

## 0.1.2 - 2026-11-07

Patch release. No API change.

### Fixed

- The offline evidence verifier rejected a valid bundle when an event carried a
  redacted `value: undefined` metadata field. The exporter now builds every
  event from the same normalized body used for hashing and signing.
