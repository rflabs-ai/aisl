# Ticket 26: refuse to sign a manifest from a dirty index

Status: open
Area: release / supply chain
Source: 0.2.0 release, 2026-12-03.

## Evidence

- `computeTreeDigest` hashes `git ls-files -s`, the index, not the working tree
  (`src/supply-chain.ts`).
- The first 0.2.0 signing ran with `DEPLOYMENT.md` modified but uncommitted. The
  manifest bound the old blob and `build verify` refused `stale-source` after
  the commit.
- Re-signing on the clean commit `c7f8b4f` produced a matching digest; commit
  `da4fead` is the signed manifest that verifies. The tag `v0.2.0` points to
  `da4fead`.

## Action

1. Before the release gate in `build sign`, refuse when any tracked file
   outside `artifacts/` and `benchmarks/results.json` is modified or staged.
   `git status --porcelain` is enough, or `git diff --quiet` plus
   `git diff --cached --quiet`.
2. Error text: "commit the tree before signing: the manifest binds the index,
   not the working tree."
3. Add a test with a temp git repo: a dirty tracked file throws; a clean tree
   passes; an untracked file does not block.
4. Document the order in `DEPLOYMENT.md`: commit source and docs, sign, then
   commit the manifest and sidecar (both excluded from the tree digest).

## Acceptance

- [ ] `build sign` refuses a dirty tracked tree before running the gate.
- [ ] A clean tree signs and verifies after the manifest commit.
- [ ] The test covers dirty, clean, and untracked-only cases.
- [ ] `DEPLOYMENT.md` states the commit-sign-commit order.

## Notes

The first signed commit `c7f8b4f` remains in history with the stale manifest.
Do not tag it. The release tag is `v0.2.0` on `da4fead`.
