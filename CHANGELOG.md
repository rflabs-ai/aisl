# Changelog

All notable changes to `@kcpatt27/aisl`. Dates are release dates. The release
state of record is `notes-vault/RELEASES.md`; this file summarizes the change
set for each version.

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
