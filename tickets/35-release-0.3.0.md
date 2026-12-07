# Ticket 35: release 0.3.0

Status: done 2026-12-07.
Area: release
Source: 2026-12-06. Includes tickets 27, 28, 33, and 34.

## Scope

0.3.0 is the breaking evidence-format release:

- v3 checkpoint default and `asl-evidence-inclusion` (ticket 27, already on main).
- Incident bundle v2 suite and inclusion proofs (tickets 33/34).
- Authorize response contract: `capabilityId` on allow and a stable
  `decisionId` (ticket 28), if the gate workstream lands it before the tag.
- `AuditExport` deprecated as evidence (ADR-047).

## Checklist

- [x] Merge the ticket 28 and incident bundle work; full gate green.
- [x] Bump `package.json` to 0.3.0; CHANGELOG 0.3.0 (the notes-vault RELEASES
      row is operator-owned).
- [x] Update CURRENT_STATE, ROADMAP, README, DEPLOYMENT for the incident bundle.
- [x] Run `npm run typecheck && npm test`, demo, benchmark, pack-release.
- [x] Commit the tree. Sign the manifest on the clean index (ticket 26 guard is
      still open; the release was signed on a manually verified clean index).
- [x] Commit `artifacts/build-manifest.json` + `.sig.json`; tag `v0.3.0`.
- [x] Push the release commit and tag together; do not move `v0.2.0`.
- [x] npm publish `@kcpatt27/aisl@0.3.0` (2026-12-07; integrity
      `sha512-iF6LIjIj13c0gJlbxE/Nr+pqPGvvghKSQZsYfAadRbBa6V4UULF2e8YpTN9cteLQIJxUr9iwtvltqXl/MtgECQ==`)
      and GitHub release (2026-12-06; public keys, manifest, and sidecar
      attached).

## Notes

Do not call this 0.2.1: v3 is a breaking format for 0.2.0 readers. 0.3.0 opens
the 0.3.x patch lane. Verifiers upgrade before signers write v3 or incident
bundle v2.

Published: source tag `v0.3.0` at `b5d91da` (2026-12-06), GitHub release
2026-12-06, npm 2026-12-07. The notes-vault `RELEASES.md` row is operator-owned
and still says 0.2.0; update it when convenient.
