# Ticket 35: release 0.3.0

Status: open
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
- [ ] Commit the tree. Sign the manifest on the clean index (ticket 26).
- [ ] Commit `artifacts/build-manifest.json` + `.sig.json`; tag `v0.3.0`.
- [ ] Push the release commit and tag together; do not move `v0.2.0`.
- [ ] npm publish and GitHub release are operator-owned; record them in RELEASES.

## Notes

Do not call this 0.2.1: v3 is a breaking format for 0.2.0 readers. 0.3.0 opens
the 0.3.x patch lane. Verifiers upgrade before signers write v3 or incident
bundle v2.
