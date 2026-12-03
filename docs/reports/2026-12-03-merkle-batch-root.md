# Session report: ticket 27, v3 Merkle batch root and per-event inclusion

Date: 2026-12-03
Repo: `C:\Users\kcpat\projects\ai-security-layer`
Base: `main` at `a561619`; tag `v0.2.0` at `da4fead`
Commits: `830fac4` (implementation), `d71704a` (merge), `c385768` (review
hardening), `c66e626` (merge)
State: `main`, 4 commits ahead of `github/main`, not pushed, no release cut.

## Goal

Implement ticket 27: a v3 checkpoint with a Merkle root over event hashes and
per-event inclusion proofs, signed by the existing Ed25519 + ML-DSA-87 suite.
Resolve `AuditExport` in the same session.

## Shipped

### v3 checkpoint and Merkle tree

- `src/merkle.ts` (new): RFC 6962 leaf `SHA-256(0x00 || eventHash)`, internal
  node `SHA-256(0x01 || left || right)`, split at the largest power of two
  strictly below the range, memoized tree per batch, audit paths. `node:crypto`
  SHA-256 only; no runtime dependency.
- `src/anchors.ts`: `EvidenceCheckpointV3` adds `merkleRoot`, `batchFromSeq`,
  `batchToSeq`, `leafCount`. `createCheckpoint` defaults to v3. The batch is
  every event since the previous checkpoint, capped at the most recent 1,000
  leaves. A same-head re-checkpoint has an empty batch and the RFC 6962
  empty-tree root.
- `verifyCheckpoint` recomputes the root from the chain, derives the expected
  batch start from the previous checkpoint (or from 0 when the artifact claims
  no predecessor), and refuses a re-signed short window.
- `verifyCheckpointBare` verifies shape and suite without the chain. It is
  used by the inclusion artifact and does not pretend to bind the root.

### Inclusion artifact

- `asl-evidence-inclusion` carries the full signed v3 checkpoint plus one
  `{ seq, eventHash, index, path }` proof per batch event.
- `createInclusionEvidence` requires every batch event and refuses events that
  do not reproduce the signed root.
- `verifyInclusionEvidence` verifies the checkpoint suite, requires one proof
  per signed leaf, verifies every supplied in-batch event hash, checks the
  head binding when the head is supplied, and refuses missing, duplicate,
  mis-indexed, or foreign proofs.
- `verifyAnchoredEvidence({ inclusion })` carries the verdict into the anchored
  result.

### CLI and measurement

- `evidence checkpoint` prints the Merkle batch and root.
- `evidence prove <bundle> <checkpoint> [out]` writes the inclusion artifact.
- `evidence verify` auto-detects an inclusion artifact by `type`.
- Demo section 24 verifies inclusion and catches a rewritten event.
- Benchmark records `evidence.merkleAnchor`:
  - 1,000 leaves, 1,000 proofs, max path 10
  - 319,488 raw sibling bytes, 780,709 proof JSON bytes
  - 787,461-byte artifact
  - inclusion build 12.295 ms, verify 28.111 ms
  - v3 checkpoint sign 5.775 ms, verify 4.713 ms
- `evidence.v2Anchor` keeps its historical key; `checkpointVersion: 3` says
  which format the checkpoint timings cover.

### AuditExport decision

- `AuditExport` is explicitly deprecated as an evidence artifact (ADR-047,
  Claim 21, JSDoc, DEPLOYMENT).
- It stays a tenant-scoped query response, Ed25519-only, `allowLegacy: true`
  required.
- The evidence artifact is the v2 portable bundle, optionally with the
  inclusion artifact.
- The `asl-incident-bundle` is a separate artifact with its own type, version,
  and digest. It remains Ed25519-only; extending it is follow-up work.

### Docs and claims

- ADR-047 in `DECISIONS.md`, including the verifier-first upgrade rule.
- Claims 8, 19, 21, 39; THREAT_MODEL evidence row; TM-004.
- DEPLOYMENT, CURRENT_STATE, ROADMAP, CHANGELOG (Unreleased), README.
- Ticket 24 phase-2 resolution; ticket 27 acceptance and implementation notes.
- `docs/plans/2026-12-03-ml-dsa-evidence-chain.md` notes the post-release
  resolution.
- `.gitignore` covers `artifacts/evidence-checkpoint.json` and
  `artifacts/evidence-inclusion.json`.

## Independent review

Both review agents ran after the agent-launch issue was resolved.

### Standards

Found and fixed:

- One-implementation `MerkleTree` interface removed; one exported class.
- Inclusion-artifact double cast replaced with `isV3Checkpoint`.
- `evidence prove/verify` refused null or malformed JSON instead of throwing a
  TypeError.
- `previous.seq` validated; unreachable clamp removed.
- Trailing newline restored in `src/anchors.ts`.
- Ticket 27 design item 3 aligned with ADR-047 (separate artifact, not a
  bundle change).

Not changed, with reasons:

- Version branching across checkpoint functions: a v4 refactor is not
  speculative work for now.
- The three window calculations have different inputs (creation, chain
  verification, inclusion).
- The test `resign` helper restates signed fields deliberately, so a new field
  fails loudly.

### Spec

Found and fixed:

- Zero or partial proof sets verified. Verification now requires one proof per
  signed leaf.
- A re-signed short batch window verified. Verification now derives the
  expected `batchFromSeq`.
- The wrong-root test actually failed on the stale signature. It now re-signs
  the wrong root and proves the inclusion proofs fail on the root.

Residual: a checkpoint that claims a predecessor but is verified without it
cannot have its window start falsified. This is documented in ADR-047.

## Agent launch incident

The first two `code-review` subagents were rejected by the session-scope guard,
which reported the repo path as "another project". The prompt contained an
absolute Windows path with a trailing period; the guard captured the period as
part of the path. Retrying with relative paths worked. Three agents ran:
`explore` (test), Standards, and Spec.

The test agent also manually reviewed `tickets/28-gate-placement-contract.md`.
It found that the ticket's `POST /v1/authorize` contract assumes `capabilityId`
and `decisionId` fields the handler does not return, and that it calls H8 open
when ADR-030 closed it. Both were verified in code. That ticket belongs to
another workstream and was not modified.

## EGM

Deterministic reviews, all clean:

- `tickets/27-merkle-batch-root.md` (twice, including after the review fixes)
- `tickets/24-crypto-agility-ml-dsa.md`
- `docs/plans/2026-12-03-ml-dsa-evidence-chain.md` (no findings file)
- `tickets/28-gate-placement-contract.md`

## Verification

| Check | Result |
|---|---|
| `npm run typecheck` | clean |
| `npm test` (no Postgres) | 966 tests, 944 pass, 0 fail, 22 skips |
| Full Postgres 16, serial | 980 tests, 979 pass, 0 fail, 1 environment skip |
| `npm run demo` | exit 0; inclusion verified, rewrite detected |
| `npm run benchmark` | SLO pass; merkleAnchor recorded |
| `node scripts/pack-release.mjs` | pass |
| EGM det | clean |
| Working tree | clean except pre-existing untracked files |

The one Postgres skip is the pg_dump rehearsal, which needs
`RESTORE_DATABASE_URL`. The disposable container was removed after the run.

## Left and residual

- Per-event ML-DSA signatures remain open. Inclusion is Merkle-bound; bare
  events and `AuditExport` are Ed25519-only.
- Events older than the batch window are chain-bound to the signed head, not
  directly root-bound.
- Window-start verification needs the predecessor artifact.
- No release is cut. A release needs a version bump, a clean-tree sign, and
  the ticket 26 order.
- `tickets/28-*` through `32-*`, `HANDOFF.md`, and `egm.json` were not touched.

## Appendix: longer receipts

The six-field receipt works because it forces triage. A longer version should
add grouping, not length. Proposed extension for multi-workstream sessions:

- Keep the six-field spine: `DONE`, `WWW`, `NEEDS`, `KNOW`, `NEXT`, `REPORT`.
- `DONE` becomes one line per work item, capped at five items.
- `KNOW` becomes a heading per work item with one to three bullets each. The
  bullets carry evidence, not narrative.
- `WWW` stays global: what broke, what was fixed, what needs the operator.
- One `NEXT` field: a comma list of three to five actions across all items.
- Anything that does not fit one screen goes in the report. The receipt is an
  index; the report is the substance.

For research or general summaries, replace `KNOW` with `FINDINGS`, one heading
per question, one to three sourced bullets each. Keep `WWW` for unverified or
contradictory claims. The failure mode to avoid is turning the receipt into the
report; the triage discipline is the feature.
