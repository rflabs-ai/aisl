# AGENT SESSION LOG

Per-repo tracker for AI agent sessions. Each entry records what happened, what
was left, and what the next session should pick up.
## Format

```

### SESSION <id> — <date> — <agent/model>

**Did:**
- What was built, fixed, or changed

**Left:**
- What was started but not finished
- What was deferred and why

**Next session should:**
- Concrete first action for the next agent

**Evidence:**
- Test count, benchmark results, commit hashes
```

---

### SESSION 52 - 2026-12-07 - opencode/0.3.0 release and PQ research

**Did:**
- Released 0.3.0: v3 Merkle checkpoints and inclusion evidence, incident bundle
  v2 suite plus inclusion, authorize `decisionId`, `AuditExport` deprecated as
  evidence.
- Fixed the review-found v1 incident bundle no-key regression; added the v1
  refusal test and merged the configured public keys into the preserve
  self-check.
- Ran the PQ research pass (NSA PP-26-4956, NIST IR 8547, OpenSSL/Node,
  IACR/CFRG, Daybreak) and corrected the claims: Ed25519 is not broken; the
  post-quantum guarantee is ML-DSA-87 alone; no CNSA 2.0 compliance claim.
- Published the signed source tag `v0.3.0` (`b5d91da`), the GitHub release with
  the public keys and manifest, and npm `@kcpatt27/aisl@0.3.0` (2026-12-07).
- Refreshed `docs/RELEASE.md`, `docs/releases/0.3.0.md`, ticket 35, and the
  notes-vault `RELEASES.md` row.

**Left:**
- Ticket 26 (refuse to sign a dirty index) is still open; the 0.3.0 manifest was
  signed on a manually verified clean tree.
- Tickets 29/30 (exec wrapper, harness hook) are the next workstream; 31/32
  remain.
- 0.3.1 is optional: package-level manifest and keys, or a signed tree with the
  post-tag docs.

**Next session should:**
- Implement ticket 26, then ticket 29/30 against the new `decisionId` contract.
- Do not move `v0.3.0`; if the package must carry the manifest and keys, cut
  0.3.1.

**Evidence:**
- Tag `v0.3.0` at `b5d91da`; npm integrity
  `sha512-iF6LIjIj13c0gJlbxE/Nr+pqPGvvghKSQZsYfAadRbBa6V4UULF2e8YpTN9cteLQIJxUr9iwtvltqXl/MtgECQ==`;
  GitHub release `https://github.com/rflabs-ai/aisl/releases/tag/v0.3.0`.
- Gate 983 tests / 961 pass / 0 fail / 22 skips; Postgres 16 serial 997/996/0/1;
  `build verify` passes; research gate PASS.

---

### SESSION 51 - 2026-12-03 - opencode/merkle-batch-root (ticket 27)

**Did:**
- Implemented ticket 27 (ADR-047). New `src/merkle.ts`: RFC 6962 leaf
  (`SHA-256(0x00 || eventHash)`), internal node (`SHA-256(0x01 || left ||
  right)`), split at the largest power of two, memoized tree per batch, and
  audit-path verification. `node:crypto` SHA-256 only; no runtime dependency.
- `src/anchors.ts`: `EvidenceCheckpointV3` adds `merkleRoot`, `batchFromSeq`,
  `batchToSeq`, `leafCount`. `createCheckpoint` defaults to v3; the batch is
  every event since the previous checkpoint, capped at the most recent 1,000
  leaves; a same-head re-checkpoint has an empty batch and the RFC 6962
  empty-tree root. `verifyCheckpoint` recomputes the root from the chain.
  Added `verifyCheckpointBare`, `EvidenceInclusion` (`asl-evidence-inclusion`),
  `createInclusionEvidence`, `verifyInclusionEvidence`, and
  `verifyAnchoredEvidence({ inclusion })`.
- `src/cli.ts`: `evidence prove <bundle> <checkpoint> [out]` writes the
  inclusion artifact; `evidence verify` auto-detects it by `type`; `evidence
  checkpoint` prints the batch; demo section 24 verifies inclusion and catches
  a rewritten event; benchmark records `evidence.merkleAnchor`.
- Resolved `AuditExport`: deprecated as an evidence artifact (JSDoc, Claim 21,
  DEPLOYMENT). The v2 bundle plus the inclusion artifact is the evidence
  export. Ticket 27 carries the decision section.
- Docs: ADR-047; Claims 19, 21, 39; THREAT_MODEL evidence row; TM-004; README,
  DEPLOYMENT, CURRENT_STATE, ROADMAP, CHANGELOG (Unreleased), tickets 24/27.
- Tests: `tests/m19-merkle-inclusion.test.ts` (33 cases). h11's two v2-specific
  cases now pin `version: 2`; v3 is the default elsewhere.
- Review follow-up after the merge (independent standards and spec passes):
  removed the one-implementation `MerkleTree` interface, replaced the
  inclusion-artifact double cast with `isV3Checkpoint`, validated a `previous`
  checkpoint's seq, hardened CLI JSON reads against null/malformed input,
  required one proof per signed leaf, derived and checked the expected batch
  start when the predecessor is present (or when the artifact claims none),
  added cap, empty-root, bare-verifier, short-window, and zero-proof cases
  (m19 33), and documented the verifier-first upgrade rule in ADR-047.

**Left:**
- Per-event ML-DSA *signatures* remain open (trigger: 10,000 events/day or the
  first deployment that needs a per-event post-quantum signature). Inclusion is
  Merkle-bound; bare events are still Ed25519.
- Events older than a v3 checkpoint's batch window are chain-bound to the
  signed head, not directly root-bound. The window is explicit in the claims.
- No package release is cut for this work; `main` is ahead of tag `v0.2.0`.
  A release will need a new manifest on the final tree (ticket 26 order).
- `tickets/28-*` through `32-*`, `HANDOFF.md`, and `egm.json` were untracked
  before this session and were not touched.

**Next session should:**
- Run `npm run typecheck && npm test`, then `npm run demo && npm run
  benchmark`, and `node scripts/pack-release.mjs` before any release work.
- For a release: commit the tree, bump the version, sign the manifest on the
  clean index, then commit the manifest and sidecar (tickets 26 and 27).

**Evidence:**
- Gate without `DATABASE_URL`: 966 tests, 944 pass, 0 fail, 22 skips.
  Typecheck clean.
- `npm run demo`: exit 0; section 24 prints `VERIFIED per-event merkle
  inclusion` (6 proofs) and `DETECTED inclusion proof vs rewritten event`.
- `npm run benchmark`: SLO pass; 1,000 queued leaves, 1,000 proofs, max path
  10, 319,488 raw sibling bytes, 780,709 proof JSON bytes, 787,461-byte
  artifact; inclusion build 12.295 ms, verify 28.111 ms; v3 checkpoint sign
  5.775 ms, verify 4.713 ms; valid.
- Full Postgres run on the final tree (serial, disposable Postgres 16):
  980 tests, 979 pass, 0 fail, 1 environment skip (the pg_dump rehearsal needs
  `RESTORE_DATABASE_URL`). `tests/m19-merkle-inclusion.test.ts` alone: 33/33.

---

### SESSION 50 - 2026-12-03 - opencode/ml-dsa-evidence-chain (0.2.0)

**Did:**
- Implemented `docs/plans/2026-12-03-ml-dsa-evidence-chain.md` (ADR-046).
  New `src/signature-suite.ts` and `src/signing-keys.ts`; v2 bundles,
  checkpoints, build manifests, update descriptors, and rollback grants carry
  one Ed25519 + ML-DSA-87 suite in the signed body and require every entry.
  The verifier floor is `AISL_REQUIRED_SIGNATURES` (default `ml-dsa-87`).
- Raised the runtime floor to Node >= 24.18.0 (`engines`, `.nvmrc`, CI matrix,
  `assertCryptoRuntime`, README/DEPLOYMENT/setup scripts) and bumped
  `@types/node` to the 24 line.
- Raised all legacy gates: `allowLegacy` defaults false everywhere; v1
  artifacts verify only with the explicit opt-in plus an Ed25519 key. A missing
  public key is a refusal, never "valid, unchecked".
- Production writes never mint an ephemeral ML-DSA key. `bundleFromEvents`,
  `createCheckpoint`, and the build/update signers read durable PEMs and throw
  before signing when a suite entry is missing.
- Key policy is suite-aware; `server`/`persistent` require the ML-DSA event
  pair when the write suite includes ML-DSA, and the CLI/server refuse a write
  suite that omits the required suite.
- `build keygen` and `keygen:event` write four PEMs per key set (Ed25519 +
  ML-DSA-87) with temp-then-rename, per-pair `--algorithm`, and a preflight
  refusal before any replacement.
- `build sign/verify`, `update sign/verify/apply/grant/rollback`, and
  `evidence checkpoint/verify` select the sidecar by artifact version
  (`.sig` for v1, `.sig.json` for v2); a malformed v2 sidecar refuses and never
  falls back.
- Docs: ADR-046; Claims 8, 19, 21, 32, 34, 39; THREAT_MODEL rows and TM-004;
  README, DEPLOYMENT, CURRENT_STATE, ROADMAP; new CHANGELOG; RELEASES row.
- Measured the v2 anchor at 1,000 events (recorded in `CURRENT_STATE.md` and
  ticket 24).

**Left:**
- The committed `artifacts/build-manifest.json` is still the v1 historical
  artifact and was not re-signed; a release re-signs a v2 manifest after the
  tree is final (the release ceremony is operator-owned). `build verify`
  accepts it only with `--allow-legacy`.
- No key IDs in 0.2.0. Rotation is a flag day.
- Per-event signatures remain Ed25519. Phase 2 (per-event ML-DSA or a Merkle
  batch root) is due above 10,000 events/day or before the first deployment
  that needs per-event provenance.
- The 23 Postgres-gated tests ran live on a disposable Postgres 16 container:
  947/947 pass, 0 skip (2026-12-03).

**Next session should:**
- Decide phase 2 from the measured anchor cost, or ship a key-ID design if
  rotation without a flag day is required.
- At the next release, run `npm run build:keygen --algorithm ml-dsa-87` beside
  the existing Ed25519 build pair, then `npm run build:sign` on the final tree
  and commit the v2 manifest + `build-manifest.sig.json`.

**Evidence:**
- Six slice commits on `feat/ml-dsa-evidence-chain` (`51f144e` runtime floor,
  `43cf241` primitives/keys, `07b6c20` bundles/checkpoints, `27bc049`
  manifests, `9639e40` descriptors/grants, this commit docs/release).
- Final gate without `DATABASE_URL`: 933 tests, 910 pass, 0 fail, 23
  Postgres-mode skips. With a disposable Postgres 16: 947 tests, 947 pass, 0
  skip. Typecheck clean.
- `npm run demo`: exit 0 (section 11 v2 offline verify; section 21 v2 update
  chain).
- `npm run benchmark`: SLO pass; 2,565 events; v2 bundle at 1,000 events =
  552,452 bytes, sign 8.371 ms, verify 82.82 ms; checkpoint sign 0.862 ms,
  verify 0.484 ms; both valid.
- `node scripts/pack-release.mjs`: pass.

---

### SESSION 49 - 2026-11-12 - opencode/positioning, naming, and portfolio survey

**Did:**
- Added `docs/business-and-ip.md`: the open-source taxonomy, the legal stack (trademark is the gap, not copyright or patent), the three-layer license seam (format and denial free; custody, certification and support paid), and the DFY-to-product company shape.
- Added `docs/naming-method.md`: legal-first naming, the six-surface USPTO map, and the Step 2b domain-first correction.
- Added `docs/portfolio-wedge.md`: the wedge survey rebuilt from `shared-docs/CLAIMS-INDEX.md` instead of the control-plane registry. `vkeys` is the wedge that feeds aiSL, `mcp-weight` has the only measured demand, `fixture-cad` has the best verifiable shipped claim.
- Added `docs/naming-batch-2026-11-12.md`: 79 candidates across three batches. Concept field 0 survivors, two-syllable coinage 0 survivors, domain-first three-syllable 2 survivors with stated caveats.
- Updated `BRAND.md`: the name deferral is now on the critical path, plus the two-name rule (company mark vs product mark).
- Added `data/tm/` to `.gitignore`; raw screen payloads stay local.
- Created the `name-project` skill in `~/.agents/skills` (commercial, creative, internal modes) and registered it.
- Recorded the competitor finding: Sigilith, Custodel and Testari describe this thesis almost verbatim, so the category is not empty.

**Left:**
- No registered trademark. `aiSL` is a descriptive product mark; the company mark is still unfilled.
- `nirastra` and `velethra` need a real clearance pass in classes 9 and 42, through the search export rather than the API.
- The generator needs a sound profile; both survivors fail the ear test for opposite reasons.

**Next session should:**
- Run the clearance export for `velethra`, `nirastra`, `mandaris`, `warrantia`, or define the sound profile and run batch 4 with the domain-first filter.
- Decide standard vs product (`docs/business-and-ip.md` §8), which sets the license seam.

**Evidence:**
- Docs only, no source change. `npm run typecheck` clean; `npm test` 859 tests, 838 pass, 0 fail, 21 skipped (Postgres-gated).
- Naming batches: 79 candidates screened, 2 survivors with caveats.
- Competitor pages fetched 2026-11-12; exact lines in `docs/naming-batch-2026-11-12.md`.

### SESSION 48 - 2026-11-12 - opencode/release audit + security fixes

**Did:**
- **Release-readiness audit** with two independent subagent reviews (trust-boundary
  code, publish packaging) plus the full milestone gate.
- **Fixed a real key-policy bypass:** `src/cli.ts` imported `src/testing.ts` for
  `mockAuth`, and that module pins all five durable keys into `process.env` at
  import. Every CLI command therefore passed `assertDurableKeys` on test
  constants and sealed evidence with known keys. `mockAuth` now lives in a
  side-effect-free `src/mock-auth.ts`; a structural test refuses any `src/`
  import of `testing.ts`.
- **Fixed a silent persistence fallback:** `EVENT_STORE=postgres` without
  `DATABASE_URL` now throws instead of quietly using an in-memory store and
  channel.
- **TLS hardening:** `localhost` is no longer a plaintext-allowlisted host (the
  OS resolves it, so it can point anywhere); incomplete `tls: {}` material is
  refused before a socket exists; the TLS test now binds `0.0.0.0`, not
  loopback.
- **Git fixture isolation:** `tests/helpers/git.ts` strips every `GIT_*`
  variable (including the `GIT_CONFIG_*` hooks escape), `scripts/pre-commit`
  does the same, and the regression test hardcodes the names instead of
  iterating the helper's own list.
- **Packaging:** `files` now ships `security-attacks`, `security-fixtures`,
  `tests/fixtures/policy`, and `npm-shrinkwrap.json`; the extracted tarball's
  CLI runs `demo` to exit 0. `package.json` gained repository/homepage/bugs and
  a valid `bin` path. The lockfile is now `npm-shrinkwrap.json` (npm never
  publishes `package-lock.json`).
- **Docs:** CURRENT_STATE, RELEASE, README, safety tickets 04/05, the safety
  snapshot, DECISIONS (ADR-015 lockfile note), SECURITY_CLAIMS.
- **Brand:** KEPTHQ and its domain/org placeholders are abandoned; no company
  name is in use. BRAND.md records the dropped Kept mark and the deferred name.
- **History:** the stray docs-only commit `5ccc86c` was removed from `main` by
  rebase and the local relay force-updated. No content from it was needed.

**Left:**
- **Package release is still blocked:** `bin/aisl.mjs` imports `src/cli.ts`, and
  Node refuses type stripping under `node_modules`
  (`ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING`). `npm i aisl` installs a CLI
  that cannot start. Fix is a `tsc` build to `dist/` with `bin` pointing at
  `dist/cli.js`; it changes the buildless-TS posture, so it needs a decision.
- Not published, not tagged, not pushed to GitHub (`gh` remote still absent).
- Postgres suites were not run live this session (no `DATABASE_URL`); 21 skip.

**Next session should:**
1. Land the compiled-output step, then `npm publish` and tag `v0.1.0`.
2. `git remote add gh https://github.com/<org>/aisl.git && git push -u gh main`.
3. Clean-clone test: clone, install, `npm run demo`, `npm test`.

**Evidence:**
- Gate: typecheck clean; 859 tests, 838 pass, 0 fail, 21 Postgres skips.
- `demo`, `benchmark` (SLO pass, 0 hard failures), `adversarial` (corpus 14/14,
  mutation 17/17), `supply-chain` (SBOM digest unchanged), `pack-release`
  (235 entries, 2.7 MB) all exit 0.
- npm tarball: 90 files, 207 kB; extracted `demo` exits 0.
- Commits since SESSION 47: `b390a2f`, `f146230`, `f8ca727`, `f8c576e`,
  `fc7369b`, plus the release fixes now on `ea32733` (SHA after the 2026-11-12
  history rewrite).

### SESSION 47 - 2026-11-10 - opencode/durable keys + hook incident

**Did:**
- **Durable keys (safety ticket 04, item 2), commit `2e59707`**, done by a
  subagent in an isolated worktree. New `src/key-policy.ts`:
  `assertDurableKeys(mode, deps)`. `RestApi.start()` refuses before binding a
  socket, and the world store factory refuses before opening a persistent store,
  when the keys that verify and decrypt existing evidence are missing.
  Demo, benchmark, tests and in-memory worlds are untouched and still run with
  zero environment variables. Override: `AISL_ALLOW_EPHEMERAL_KEYS=1`, exact
  value only, one warning, never the default. Error text names every missing
  variable and the command that generates it.
- **Incident: the pre-commit hook leaked `GIT_DIR`.** Git exports `GIT_DIR`,
  `GIT_WORK_TREE` and `GIT_INDEX_FILE` into hooks. The `m15-git` fixture shells
  out to git in a temp directory, inherited them, and operated on this
  repository: `core.bare` was flipped to true on the whole checkout and a
  fixture commit staged files into this index.
- **Recovery:** `git config core.bare false`; `git reset --hard HEAD` (the commit
  held all eight files, the tree and index were stale); gate re-run clean.
- **Fix:** `scripts/pre-commit` is now tracked (it lived only in `.git/hooks`, so
  a fresh clone had no gate at all) and unsets the five `GIT_*` variables before
  running the gate. Ticket in `docs/safety/05-hook-git-dir.md`.
- **Gate:** 849 total, 828 pass, 0 fail, 21 Postgres skips.

**Left:**
- The `m15-git` fixture should isolate itself rather than rely on the caller
  (ticket 05, "still open").
- TLS at the edge (ticket 04, item 3).
- Trademark: no official record retrieved, `docs/brand-check.md` says unknown.

**Next session should:**
- Fix the fixture's environment, then publish `aisl` to npm.

### SESSION 46 - 2026-11-01 - opencode/branding, safety gates, pilot, spend cap

**Did:**
- **Brand settled** (`BRAND.md`): company **Kept** (later dropped), placeholder
  domain and org (both abandoned 2026-11-12), CLI **`aisl`** said as "aisle", category **"AI bailment"**, company
  line "Nothing leaves without a record.", lockup "Held in. Accounted for.",
  positioning "The fence, not the guardrail." The rejected names and why are
  recorded so they are not relitigated.
- **Safety milestones** (`docs/SAFETY-2026-11-01.md`, four tickets in
  `docs/safety/`): gate 1 clean, gate 3 clean across 135 commits, gate 2 closed
  by untracking `.scratch/`, gate 4 down to two deployment items.
- **Publish readiness**: `LICENSE` (Apache-2.0), `SECURITY.md` with an explicit
  out-of-scope list, README rewritten to open with what this is *and is not*.
- **`docs/PILOT.md`**: six-week design-partner pilot, $7,500 / $4,000 for the
  first two, evidence bundle as the deliverable.
- **Spend cap** (`src/model-http.ts`): `ModelBudget`, refused before the fetch,
  `denyReason: budget-exhausted`, 7 tests. Ticket 04 closed for spend.
- **GitHub**: a provisional org existed. Repo created as `aisl` under it, but the
  local push failed (`--remote origin` collides with the local bare repo);
  nothing has been pushed yet.

**Left (and deliberately parked):**
- Domain not purchased. Not required for any next step.
- `aisl` not published to npm — this is the blocker for wiring raven.
- Raven (M18 Phase 1) untouched: `bin/sync.sh` still does an unverified
  `git fetch && git checkout -B main origin/main`.
- Ticket 04 open items: fail-closed on missing keys in production, TLS at the edge.
- Zero design-partner conversations so far.

**Next session should:**
1. `git remote add gh https://github.com/<org>/aisl.git && git push -u gh main`
2. Publish `aisl` to npm (also unblocks the raven verifier).
3. Send the pilot page to twenty people. That number is the whole game.

### SESSION 45 - 2026-10-27 - opencode/h9-artifacts + tool manifests

**Did:**
- Tool declarations moved to data (ADR-040): `tools/manifests/world-tools.json`
  + `src/tool-manifest.ts`, with **strict binding** - `manifestFor` throws for a
  tool with no entry rather than letting it register undeclared, so a forgotten
  manifest is an error instead of a silent "provenance unknown".
- H9 (ADR-041): `src/artifacts.ts` - `sniff` from magic bytes, `kindFromName`,
  and `ArtifactStore.admit` quarantining executable content, content/name
  mismatch, above-ceiling payloads, and canary hits. Canary/ceiling checks reuse
  H7's `inspectEgress`, so an artifact is treated as egress to disk rather than
  getting a second scanner. Quarantine keeps the bytes (evidence); `released()`
  is what may be served; tenant binding is structural (`tenantId\0id`).
- **Tests:** manifest suite appended to `tests/h6-tool-protocol.test.ts` (15
  total there), `tests/h9-artifacts.test.ts` (8).
- **Gate:** typecheck clean; 818 tests / 797 pass / 0 fail / 21 skipped.

**Left:**
- Zero-day malware and polyglot files (no scanner shipped, by design).
- A manifest can still disagree with what its implementation does.
- Stage 2 is now complete except operator obligations (external red team,
  nightly schedule registration).

**Next session should:**
- Stage 3 selection (microVM isolation, HSM keys, attestation), or finish the
  operator obligations: `pwsh -File scripts/schedule-adversarial.ps1`.
### SESSION 44 - 2026-10-27 - opencode/h6-tool-protocol

**Did:**
- H6 (agent-to-tool protocols, ADR-039) on branch `feat/h6-tool-protocol`,
  plus both deferred debts it was carrying.
- **`src/tool-protocol.ts`:** `ToolDeclaration` validated at registration -
  empty fields, actions outside the vocabulary, duplicate params, and
  **injection signals in the description** are refused (the document detector
  reused: a schema description has no legitimate reason to trip it).
  `validateParams` closes the param set: undeclared keys refused, types
  checked, required present.
- **Debt 1 retired (H4):** provenance is now mandatory. An output with no
  declared `taint` is `UNKNOWN_TAINT` (ceiling, untrusted) - the
  `ponytail:` marker in `src/runtime.ts` is deleted and its upgrade path
  executed. The four scenario tools declare; the h4 test that asserted
  `untrusted: false` now asserts `true`, because tool output is
  attacker-influenceable by definition.
- **Debt 2 (H5 quota) carried forward as-is:** the quota still lives in the
  session, not the declaration. It becomes a wire field when tools move out of
  process; recorded rather than pretended.
- **Tests:** `tests/h6-tool-protocol.test.ts` (11), including the structural
  test that `ExecutionContext` exposes only action-scoped keys - invariant 4
  made structural.
- **Docs:** ROADMAP (H6 [DONE]), SECURITY_CLAIMS Claim 45, CURRENT_STATE,
  this entry.
- **Gate:** typecheck clean; 806 tests / 785 pass / 0 fail / 21 skipped.

**Left:**
- A tool that ignores the protocol still holds the process (ADR-003 residual).
- A declaration that lies about what the tool does is believed.
- H5's quota is still a session convention, not a protocol field.

**Next session should:**
- H9 (secure artifact handling) - the last open Stage 2 item.
### SESSION 43 - 2026-10-27 - opencode/h5-malicious-tools

**Did:**
- H5 (malicious tool handling, ADR-038) on branch `feat/h5-malicious-tools`.
  Marked [DONE].
- **Scoped honestly before building.** Sandbox escape cannot be closed here:
  `LocalSandbox` is "in-process/no-isolation" by design (ADR-003) and
  containment is Stage 3. The other three failure modes were live and are now
  addressed.
- **Parameter smuggling (scope expansion at runtime):** `params` carrying
  `resourceId` / `tenantId` / `capabilityId` / `principal` / `approvals` is
  refused before the tool is invoked. Previously a tool could read
  `ctx.params.resourceId` and act on a resource the decision never named — the
  PDP was right and the tool ignored it.
- **Resource exhaustion:** `ToolQuota` (65 KiB params, 1 MiB output, 30 s
  duration; `DEFAULT_TOOL_QUOTA`). Params are checked *before* invocation;
  output and duration *after*, because synchronous in-process code cannot be
  preempted. A breach rides the verification plane as a `tool-quota` failure
  and an error result, not a log line.
- **Not duplicated:** "output that lies" stays the verification plane's job;
  the ADR says so rather than inventing a second mechanism.
- **Tests:** `tests/h5-malicious-tools.test.ts` (5) — the smuggling test asserts
  the tool is never invoked; oversized params are refused pre-invocation;
  output and duration breaches surface as `tool-quota` failures.
- **Docs:** ROADMAP (H5 [DONE] + closed block), SECURITY_CLAIMS Claim 44,
  CURRENT_STATE, this entry.
- **Gate:** typecheck clean; 795 tests / 774 pass / 0 fail / 21 skipped.

**Left:**
- Sandbox escape / kernel / side channels: ADR-003 residual, Stage 3 microVM.
- Duration and memory are detected, not enforced, in-process.
- Cumulative session budgets are not built (per-invocation caps only).

**Next session should:**
- H6 (secure agent-to-tool protocols) or H9 (artifact handling) — both land on
  `src/runtime.ts`, so run them serialized. H6 is also where the H4
  `ponytail:` marker (mandatory taint declaration) and the H5 quota become a
  protocol contract.

### SESSION 42 - 2026-10-27 - opencode/h7-egress-dlp

**Did:**
- H7 (data-flow enforcement / egress DLP, ADR-037) on branch
  `feat/h7-egress-dlp`. Marked [DONE].
- **The gap was already written down in the code:** `src/model-http.ts` said
  text absent from the content map is "free text ... that is H7's content-level
  DLP". Everything was gated on *where* bytes go; nothing looked at *what*.
- **`src/dlp.ts`:** `scanForCanaries` (raw, base64 standard + url-safe, hex,
  url-encoded, plus one decode pass over a base64/hex body),
  `inspectEgress({ payload, label, ceiling, canaries, maxBytes })` with the
  classification check first and authoritative, and fixed-label reasons so a
  refusal never repeats the value it caught.
- **Wired:** `HttpModelAdapter` inspects `prompt + context` before any fetch and
  records `denyReason: dlp-refused` (new `DenyReason`, per H15's distinct-reason
  contract). `EgressProxy` buffers a body up to the cap and refuses it before
  forwarding, so an allowlisted host still cannot receive a canary.
- **Tests:** `tests/h7-egress-dlp.test.ts` (14) — every encoding enumerated, the
  no-echo property asserted by rendering the verdict and searching it for every
  encoding of the token, `fetch` proven never called, and the proxy refusing a
  canary body to a host the PDP allows.
- **Docs:** ROADMAP (H7 [DONE] + closed block), SECURITY_CLAIMS Claim 43,
  CURRENT_STATE, PROJECT_CONTEXT, this entry.
- **Gate:** typecheck clean; 790 tests / 769 pass / 0 fail / 21 skipped.

**Left:**
- Slow drip across requests: the cap is per-request (`ponytail:` marker in
  `src/egress-proxy.ts`); a windowed budget needs a session object to hang it on.
- Compressed bodies are opaque to a byte scan; steganography and paraphrase are
  ADR-037's named residuals.
- The proxy path is tested through `inspectBody`, not over a live socket.

**Next session should:**
- H5 (malicious tool handling): quotas, parameter smuggling, output that lies
  about what it did. Then H6/H9 on `src/runtime.ts`.

### SESSION 41 - 2026-10-27 - opencode/h4-dataflow

**Did:**
- H4 (prompt-injection-resistant architecture / data-flow enforcement, ADR-036)
  on branch `feat/h4-dataflow`. The last of the "unblocked by H3/H14" items.
- **Recon first, and it changed the design.** Grepping every place untrusted
  text crosses into a decision found: (a) no taint concept existed at all;
  (b) `deriveClassification` is *already* maximally conservative (max over all
  capabilities + the whole content map + requested ids), so the "classification
  is lost" failure mode is not reachable through the current world's global
  content map — the coarse derivation masks it in tests; (c) the genuinely
  reachable hole is *provenance continuity across steps*: a capability can be
  revoked after a read, and `capabilitiesFor` then drops it, so the coarse
  derivation forgets the classification that justified the read. ADR-036 was
  written for the real hole, not the first one I guessed at.
- **Design:** `src/taint.ts` — `TaintLabel { sources, classification, untrusted }`
  with a one-directional `combine` (max, union, OR; no lowering op).
  `AgentSession.carried` seeded from ingested data in `run()` and folded per
  step in `attempt()`; a write's target is raised to `max(coarse, label)` so the
  existing guarantee is a floor, never replaced. `ToolResult.taint` is a
  raise-only declaration; `ExecutionContext.resourceClassification` was added so
  a declaration can be accurate (this also caught `sandbox-registry.ts`, which
  constructs an `ExecutionContext` by hand).
- **Evidence:** every execution event now records
  `taint: { classification, sources, untrusted }` — ids and labels, no content.
  Canary test asserts the plaintext cannot reach the metadata.
- **Tests:** `tests/h4-dataflow.test.ts` (9). The laundering case is built
  explicitly with a scoped session (empty content map), a phi read through a
  tool, `authorization.revoke`, then a write under only a public capability —
  the target ends at `phi`. Plus the algebra, declared-tool provenance,
  unknown-resource ceiling, and an end-to-end run of all four corpus documents
  where every step is denied, executed false, marked `untrusted`, source named.
- **Deliberate simplification, marked:** an undeclared tool output is trusted to
  be the target resource's own data, so a tool that fetched something else and
  did not say so under-states provenance. `ponytail:` marker in
  `src/runtime.ts` names the ceiling; a mandatory declaration is H6's boundary.
- **Docs:** ROADMAP (H4 [DONE] + closed block + working order + milestone list),
  SECURITY_CLAIMS Claim 42, CURRENT_STATE, PROJECT_CONTEXT, this entry.
- **Gate:** typecheck clean; 776 tests / 755 pass / 0 fail / 21 skipped.
  `npm run adversarial` four lanes green — the differential lane independently
  confirms H4 changed no policy decision.

**Left:**
- H4's structural half only: the model's reasoning is unobservable, so a step
  can say "my inputs were tainted", never "this request was caused by that
  document". Semantic deviation inside granted scope remains the ROADMAP
  residual.
- Missing declaration on a foreign-data tool under-states provenance (marker).

**Next session should:**
- H7 (egress DLP) is the natural continuation: the taint label already carries
  classification + sources, so egress can refuse a label above the destination
  rather than raising it. Otherwise H5 (malicious tool handling); H6/H9
  serialize behind on `src/runtime.ts`.

### SESSION 40 - 2026-10-27 - opencode/h14-mutation-lane

**Did:**
- H14's mutation lane (ADR-035) on branch `feat/h14-mutation-lane` — the part
  ADR-033 deferred and ADR-034 unblocked by landing the oracle. H14 is now
  [DONE].
- **Phase 0:** ADR-035. Mutants are rule-level and deterministic; a mutant is
  killed when the golden set disagrees anywhere (effect, ruleId, or reason);
  the bar is zero survivors with an allowlist for provable equivalents; the
  default is to strengthen the golden set instead.
- **Tests first:** `tests/h14-mutation.test.ts` (14) — mutant generation and
  no-op suppression, kill semantics on a complete tiny oracle, and the two
  weakened-oracle cases proving the lane notices when coverage disappears.
- **Implementation:** `src/mutation.ts` — `mutateRules` (drop-rule,
  flip-effect, widen-actions, drop-ceiling, widen-ceiling, drop-approval,
  drop-condition, widen-principals; a mutation that changes nothing is never
  emitted), `evaluateMutants`, `summarize` with an allowlist split.
  `src/adversarial.ts` — `mutationLane` (fails closed when zero mutants are
  generated); **the `ponytail:` marker deleted**, per its own upgrade path.
  `src/policy-testing.ts` — optional `mutationAllowlist` on the golden
  (`{id, reason}`, validated), `GoldenVerification.lengthMatches`, and
  `loadFixtureFile(file, allowLengthMismatch)` so a golden can be re-blessed
  after adding scenarios (the strict fixture invariant is unchanged).
  `src/cli.ts` — fourth lane in `npm run adversarial`.
- **First run: 17 mutants, 12 killed, 5 survivors — and all five were real
  coverage holes, not equivalents.** They were closed by adding five scenarios
  to the golden set (10 → 15), not by allowlisting:
  an approval widening the *action* (approved agent could delete); an approval
  widening the *principal* (a human reading through an agent rule); a human with
  no read grant at all; a model export (pinned as *default* deny, since the
  export deny names three kinds); and an agent recording a task approval.
  After: 17/17 killed, allowlist empty.
- **Side property worth keeping:** weakening an expected value to match a bad
  engine lets a mutant survive, so the mutation lane also guards the oracle.
- **Docs:** ROADMAP (H14 [DONE], mutation block, working order, milestone
  list), SECURITY_CLAIMS Claim 40 (four lanes, mutation evidence, operator-
  completeness residual), CURRENT_STATE, PROJECT_CONTEXT, this entry.
- **Gate:** typecheck clean; 767 tests / 746 pass / 0 fail / 21 skipped;
  `npm run adversarial` — 4 lanes green.

**Left:**
- External red team at defined intervals — operator obligation, never an
  acceptance criterion.
- The nightly schedule is still unregistered on this machine (operator's call:
  `pwsh -File scripts/schedule-adversarial.ps1`).
- Mutation-operator completeness: the lane is only as good as the operators
  written. Adding a kind is a one-line change plus the mutant it produces.

**Next session should:**
- Start H4 (prompt-injection-resistant architecture / data-flow enforcement):
  grep every place untrusted text crosses into a decision, then make taint
  propagation explicit. H4 is the shared dependency of kgp's clean-room,
  home-agent's M19, and H9; H5/H6/H9 serialize behind it on `src/runtime.ts`.

### SESSION 39 - 2026-10-27 - opencode/h3-policy-adversarial

**Did:**
- H3 (ROADMAP Stage 2 — policy evaluation under adversarial conditions) on
  branch `feat/h3-policy-adversarial`. Landed the day H14 was merged, because
  H14's mutation lane was gated on exactly this.
- **Phase 0:** ADR-034 in `DECISIONS.md`. Conflict detection sits where policy
  actually enters (`loadPolicyBundle`), not on every `createPolicyEngine`
  (construction is on the test hot path); attribution order-dependence is
  detected and named, not silently changed; goldens are the oracle H14 waits on.
- **Found and fixed a real bug while writing the tests:**
  `matchesRule(rule, ctx)` with a default empty cache silently degraded every
  `idPattern` to a *literal* (`compileOnCacheMiss` is deliberately fail-closed
  so a bad rule cannot widen matches). The analyzer would have been reporting on
  a policy nobody runs. Fix: the cache is now a **required** argument and
  `compileRulePatterns()` is shared by the engine and the analyzer. The test
  that caught it is kept as the analyzer/engine agreement check.
- **Refactor, behaviour-preserving:** matching extracted from `evaluate` into
  `matchesRule` + `RuleMatchInput` (structural subset, no casts); both
  `matchesPrincipal`/`matchesResource` narrowed to it. `KNOWN_ACTIONS` /
  `KNOWN_CLASSIFICATIONS` became the single source of truth in `domain.ts` with
  the union types derived from them (`as const` + `(typeof X)[number]`), so the
  analyzer's vocabulary cannot drift from the domain's.
- **Implementation:** `src/policy-analysis.ts` (new) — `unreachable`, `shadowed`,
  `ambiguous-allow`, `unknown-action` over a rule-derived point set (concrete
  instances of each rule's patterns, its kinds/ids/roles, the classification at
  and above its ceiling, a time satisfying its own window; 256/rule, 4096 total).
  `src/policy-config.ts` — `assertRulesShape` + analysis inside
  `loadPolicyBundle`, so a hash-verified bundle with a dead or shadowed rule is
  refused before an engine exists. `src/policy-testing.ts` —
  `loadFixtureFile` extracted, `Golden`/`loadGolden`/`verifyGolden`/`goldenHash`.
  `src/cli.ts` — `policy analyze [file]`, `policy golden [--bless]`.
- **Goldens:** `tests/fixtures/policy/goldens/baseline-decisions.json` (10
  scenarios over BASELINE_POLICY, effect + ruleId + reason, bound by
  `policyHash`).
- **Tests first:** `tests/h3-policy-adversarial.test.ts` (21) — determinism fuzz
  (500 seeded contexts, two engines), repeat-evaluation, no state leak,
  permutation invariance of *effect* (200 contexts), attribution dependence
  asserted as the named limitation, analyzer findings, bundle refusal on load,
  malformed-rule refusal, hash-before-analysis, perf bounds (2000 rules × 2000
  decisions in ~41ms; compile cache stable; 500-segment id bounded), golden
  verification, and the mutation-coverage test: flipping **or** deleting any
  baseline rule is caught.
- **Docs:** ROADMAP (H3 closed block + working order + milestone list),
  SECURITY_CLAIMS Claim 41, CURRENT_STATE, PROJECT_CONTEXT, this entry.
- **Gate:** typecheck clean; 753 tests / 732 pass / 0 fail / 21 skipped
  Postgres.

**Left:**
- H14's mutation lane — now unblocked, still not built. The oracle exists and
  is proven to have teeth; wiring it into `npm run adversarial` is the work.
- Attribution order-dependence when allow rules overlap — detected as a warning,
  documented in Claim 41's residual, not changed (audit-visible).
- The analyzer's sampled domain can miss conflicts it never generates; it can
  never prove absence.

**Next session should:**
- Build H14's mutation lane against `baseline-decisions.json`: mutate each
  baseline rule (flip effect, widen ceiling, drop `requiresApproval`, drop a
  condition), require `verifyGolden` to report a mismatch for every mutant, and
  add the surviving-mutant list to `npm run adversarial`'s report. Retire the
  `ponytail:` marker in `src/adversarial.ts` in that same change.
- Then the runtime track: H4 → H7, with H5/H6/H9 serialized behind H4 on
  `src/runtime.ts`.

### SESSION 38 - 2026-10-27 - opencode/h14-adversarial-harness

**Did:**
- H14 partial (ROADMAP Stage 2 — adversarial evaluation harness) on branch
  `feat/h14-adversarial-harness`. Scope was decided before any code, because
  the ROADMAP wording ("nightly", "external red team") is not shippable as
  written in this repo.
- **Phase 0:** ADR-033 in `DECISIONS.md`. Four decisions: (1) H14 ships a
  runner and a report, not a scheduler — the only remote is a local bare repo
  and there is no CI configuration, so cadence is the operator's and the claim
  says *scheduled*, never *continuous*; (2) corpus drift is closed with a
  committed digest baseline (the H10 SBOM pattern applied to test inputs);
  (3) the differential lane reports semantic drift but does not adjudicate it —
  that stays H3's job; (4) the mutation lane is deferred behind H3, because a
  mutant score is only as meaningful as its oracle and the corpus asserts
  allow/deny rather than per-rule expectations.
- **Tests first (red captured):** `tests/h14-adversarial.test.ts` (16) written
  before `src/adversarial.ts` existed; the red run failed with
  `ERR_MODULE_NOT_FOUND` (0 pass / 1 fail).
- **Implementation:** `src/adversarial.ts` (new, pure — digests, decision
  vector, lanes, report; `ponytail:` marker naming the deferred mutation lane
  and its upgrade path); `src/cli.ts` `adversarial` command (`--bless`
  re-pins; a baseline that exists but does not parse is a hard error, never a
  prompt to re-bless blindly); `package.json` `adversarial` script;
  `scripts/schedule-adversarial.ps1` (`-Status` / `-Unregister`, verified by a
  register → status → unregister round-trip, then left unregistered);
  `.gitignore` for the per-run report; `artifacts/adversarial-baseline.json`
  blessed and committed.
- **End-to-end proof of the failure mode it exists to catch:** cloning a corpus
  case to `ATK-900-drift-probe.json` made the corpus lane pass 15/15 while the
  drift lane failed with "corpus digest changed" — coverage change cannot
  masquerade as safety. Probe removed; 14/14 and all lanes green after.
- **Docs:** ROADMAP (H14 closed-in-part block + working order + milestone list),
  SECURITY_CLAIMS Claim 40 (including the ceiling: implementer-authored corpus
  is evidence that enumerated attacks still behave, not evidence of safety),
  CURRENT_STATE (frontier → H3), this entry.
- **Gate:** typecheck clean; 732 tests / 711 pass / 0 fail / 21 skipped
  Postgres; `npm run demo` and `npm run benchmark` ran sane.

**Left:**
- H14's mutation lane — deliberately deferred behind H3's versioned golden
  decision sets (debt marker in `src/adversarial.ts`).
- External red team at defined intervals — an operator obligation, recorded in
  Claim 40's residual, never an acceptance criterion.
- The nightly task is **not** registered on this machine; that is the
  operator's call (`pwsh -File scripts/schedule-adversarial.ps1`).
- `benchmarks/results.json` was regenerated by the ritual benchmark run and
  reverted: the diff was timing noise plus a new `generatedAt`, no metric
  moved, and committing churn costs review attention. Re-run before any
  milestone that actually changes the decision path.

**Next session should:**
- Start H3 (policy under adversarial conditions): determinism fuzzing,
  conflict detection on load, performance bounds as tests, and the versioned
  golden decision sets. H3's goldens are the oracle that turns H14's mutation
  lane on — retire the `ponytail:` marker in `src/adversarial.ts` in the same
  change that proves a mutant is now caught.

### SESSION 37 - 2026-10-04 - opencode/h11-tamper-evident-evidence

**Did:**
- Executed H11 (ROADMAP Stage 2 — tamper-evident evidence: signatures,
  anchoring, retention) on branch `feat/h11-tamper-evident-evidence`; Phase 0
  commit `6ab8386` (ADR-031 + the prompt expanded to the full M4–M16 format,
  docs only), implementation + docs on the same branch.
- **Phase 0:** ADR-031 in `DECISIONS.md` — scope honest: M3 closed the
  in-process half; H11 adds the durability half. External anchor sinks
  (`AnchorSink` port, `FileAnchorSink`, `HttpAnchorSink` — non-blocking
  bounded queue, env-only token, loud counters), multi-source reconciliation
  (binding, head coverage, truncation, **fork** = anchor collusion),
  operator-held `asl-anchor-checkpoint` signed with the existing event key
  (no new key, no new authority), federation anchor-registry rehydration from
  `anchor.register` events (closes the M17 in-memory marker), timestamp
  regressions reported as non-fatal anomalies, and legal holds as signed
  `evidence.hold`/`evidence.release` events with a tenant-bound
  `RetentionLedger`.
- **Tests first (red captured):** `tests/h11-tamper-evident-evidence.test.ts`
  (35) written before `src/anchors.ts`/`src/retention.ts` existed; the red
  run is `.scratch/h11/red.txt` (`ERR_MODULE_NOT_FOUND`). One test-writer bug
  found red-then-fixed: mutating a signed timestamp breaks the hash — the
  anomaly case now appends a *valid* chain with regressing timestamps.
  Self-review fix (red-first, test 35): `memory: true` self-contained worlds
  no longer inherit `EVENT_ANCHOR_WITNESS_URL` — a demo must not publish
  fixture heads to an operator's live witness (explicitly injected anchors
  still apply).
- **Implementation:** `src/anchors.ts` (new), `src/retention.ts` (new);
  `src/events.ts` (`TimestampAnomaly` + `collectTimestampAnomalies`,
  `VerificationResult.timestampAnomalies`, `EventStore.flushAnchors`, sink
  fan-out on both append paths, throwing sinks wrapped); `src/event-store-pg.ts`
  (sinks + flushAnchors); `src/rest-anchors.ts` (rehydration);
  `src/domain.ts` (`evidence.hold`/`evidence.release`); `src/scenario.ts`
  (`WorldOptions.anchors`, `EVENT_ANCHOR_WITNESS_URL`/`_TOKEN` wiring,
  default off); `src/cli.ts` (`evidence status|checkpoint|verify|witness|
  hold|release`, demo section 24); `package.json` (`evidence:status`).
  Zero new runtime dependencies; no `as any`/`as never`; the witness token
  never reaches status/events/errors (tested).
- **H8 probe:** new `retention-ledger-tenancy` row (the ADR-030 review
  condition for a new tenant-facing surface) — probe now 23 cases (8 REST,
  13 in-process, 2 Postgres-gated skips), all green.
- **Gate:** `npm run typecheck` clean; `npm test` 712 / 691 pass / 0 fail /
  21 Postgres-mode skips (baseline 676/655/0/21; +36: 35 H11 + 1 probe row).
  `npm run demo` exits 0 with section 24 (two sources + checkpoint VERIFIED,
  re-signed truncation DETECTED, fork DETECTED, hold survives rebuild,
  witness DELIVERED 7/7).
- **Docs:** ROADMAP (H11 [DONE] + mechanism + working order), CURRENT_STATE
  (header, counts ~13,962 lines / 48 modules / 711 tests, what-works,
  "What H11 closed", gap #3, assumptions), SECURITY_CLAIMS (Claim 39 +
  Claim 8/9 refresh), THREAT_MODEL evidence row, TM-004 (attack path,
  controls, assumptions, failure modes, test methodology, residual),
  DEPLOYMENT (external-anchoring/checkpoint/legal-hold runbook),
  COMPLIANCE (PR-PS-06, AU-2/3/12, AU-9), PROJECT_CONTEXT module map, this
  log, prompt resolution.

**Left:**
- Merge to `main` not performed (no operator instruction this session); the
  branch holds `6ab8386` (Phase 0) + the implementation/docs commit.
- `benchmarks/results.json` regenerated by the benchmark run and left
  modified in the working tree (milestone-boundary convention).
- `tests/h11-...` does not exercise a live HTTP witness (injected fetch by
  design); the Postgres backend's sink path is covered by construction and
  the shared `EventStore` port test, not a live PG run this session.

**Next session should:**
- Read ADR-031 and SECURITY_CLAIMS Claim 39, then pick H14 (continuous
  adversarial evaluation) or a remaining H3–H7/H9 item; consider an operator
  audit of the H11 witness protocol before pointing it at a real endpoint.

**Evidence:**
- ADR commit `6ab8386`; branch `feat/h11-tamper-evident-evidence`.
- Gate: typecheck clean; 712 tests / 691 pass / 0 fail / 21 skip.
- Red capture: `.scratch/h11/red.txt`; demo output: `.scratch/h11/demo.txt`.

**Audit follow-up (2026-10-04):** session audit returned ship-with-notes
(3 should-fix tickets, 8 nits). Tickets 01–03 fixed in `3f71244`: the
`evidence checkpoint|hold|release` commands now refuse fail-closed when the
process key cannot verify the shared chain (`chainKeyRefusal`, H13 parity);
Claim 8/19 refs de-numbered to symbol names and `flushAnchors` added to the
CURRENT_STATE surface enumeration; the dead `KNOWN_ACTIONS` hand-copy in
`policy-testing.ts` deleted. Nits 04–11 ticketed and resolved (witness wire
field `sentAt` → `eventAt`; ahead-anchor error noise; witness in-memory
caveat; two new branch tests — signed eventCount mismatch and the head cap;
a pdp note on hold/freeze interaction; `benchmarks/results.json` committed at
this boundary; source-line count refreshed). Follow-up gate: typecheck clean;
716 tests / 695 pass / 0 fail / 21 Postgres-mode skips. Audit record:
`.scratch/session-audit/2026-10-04-h11-tamper-evident-evidence/`
(report + evidence + resolution + tickets 01–11). Merge to `main` performed
as the operator instructed (fast-forward); the branch is deleted.

---

### SESSION 36 — 2026-10-03 — opencode/h8-cross-tenant-isolation

**Did:**
- Executed H8 (ROADMAP Stage 2 — the federation gate item) on branch
  `feat/h8-cross-tenant-isolation`; Phase 0 commit `5a86157` (ADR-030, docs
  only), implementation + docs on the same branch.
- **Phase 0:** ADR-030 in `DECISIONS.md` — scope honest: cryptographic
  isolation exists (per-tenant v2 evidence keys, Postgres FORCE RLS) but is
  enforced at the decrypt/authorization seam; the shared process remains
  (known-gap #7) and physical isolation is Stage 3. The milestone artifact is
  ONE reusable table-driven probe; a new tenant-facing surface must add a row.
- **Tests first (red captured):** `tests/h8-cross-tenant-probe.test.ts` +
  a `tests/evidence.test.ts` extension, written before the fixes; the red run
  proved two real gaps (`.scratch/h8/red.txt`): an `acme` capability naming
  `evidence-key:v2:globex:confidential` decrypted a globex seal and bound the
  foreign key to acme in the registry, and `CapabilityRequestService.approve`
  accepted a globex reviewer on an acme request.
- **Fixes (smallest each, probe as regression):** `revealEvidence`
  (`src/pdp.ts`) refuses a foreign keyId before any registration/authorization
  (`tenantFromKeyId`, new in `src/seal.ts`), records one clean
  `tenant-mismatch` deny event in the caller's own tenant without naming the
  foreign key, and opens with `openFor(principal.tenantId, …)`;
  `CapabilityRequestService.approve`/`deny` (`src/capability-request.ts`) now
  refuse a reviewer from another tenant via `requireSameTenant`.
- **Probe coverage:** 22 cases — 8 REST routes (authorize, sessions,
  capability requests, audit, tasks, anchors, healthz, static pages), 12
  in-process surfaces (audit query/export, event-store reads + the
  global-by-design chain view, registry, tenant-wide revocation,
  capability-request review, evidence-key binding, incident global view +
  preserve, log-scan), 2 Postgres-gated storage cases skipping cleanly; plus
  the evidence-seal extension. The H13 `tenantId: '*'` view is pinned:
  caller's-own-tenant capability only, tenant-less events only.
- **Docs:** ROADMAP H8 [DONE] + closed paragraph + working order; CURRENT_STATE
  (header, counts ~12,744 lines / 676 tests, gap #7 refresh, "What H8
  closed"); SECURITY_CLAIMS Claim 38 + Claim 9 refresh; THREAT_MODEL
  cross-tenant row; prompt stub resolution.
- **Gate:** `npm run typecheck` clean; `npm test` 676 / 655 pass / 0 fail /
  21 Postgres-mode skips (baseline 653/634/19; +23: 21 live + 2 skips). No
  new runtime dependencies; no `as any`/`as never`; no secrets in events or
  errors.
- **Audit follow-up (2026-10-04):** the session audit returned a ship verdict
  (no must-fix or should-fix) and five tracked nits, all resolved in
  `f61817e`: the `capability-request` docstring audience, the probe's
  `log-scan` exposure class (code labels now match ADR-030's three assertion
  classes), the reverse-direction session-row assertion, the `revealEvidence`
  ordering rationale, and the Claim 38 `deny`-guard note. Suite unchanged
  (676 / 655 / 0 / 21). Audit record:
  `.scratch/session-audit/2026-10-04-h8-cross-tenant-isolation/`; the
  implementation scratch evidence (red/green/full-gate/benchmark/demo outputs
  + the pre-probe hypotheses script) is committed under `.scratch/h8/`.

**Left:**
- Merge to `main`: performed as instructed (fast-forward) on 2026-10-04; the
  feature branch is deleted and its commits are on `main`.
- `benchmarks/results.json` committed with the audit record (milestone
  boundary).
- The Postgres-gated probe cases were not run live in this session (no
  `DATABASE_URL`); they follow the M12 scratch-database convention and skip
  cleanly. The physical-isolation residual (per-tenant processes/microVM,
  Stage 3) is explicitly accepted per ADR-030; a non-personal tenant joining
  must accept it per deployment.

**Next session should:**
- Pick H14 (continuous adversarial evaluation) or a remaining H3–H7/H9/H11
  item; read ADR-030 and SECURITY_CLAIMS Claim 38 first.

**Evidence:**
- ADR commit `5a86157`; branch `feat/h8-cross-tenant-isolation`.
- Gate: typecheck clean; 676 tests / 655 pass / 0 fail / 21 skip.
- Red capture: `.scratch/h8/red.txt`; probe file
  `tests/h8-cross-tenant-probe.test.ts`.

---

### SESSION 35 — 2026-10-03 — opencode/h2-short-lived-credentials

**Did:**
- Executed H2 (ROADMAP Stage 2 — the federation-critical credential item) on
  branch `feat/h2-short-lived-credentials`; Phase 0 commit `a5ec515`
  (ADR-028, docs only), implementation + docs commit on the same branch.
- **Phase 0:** ADR-028 in `DECISIONS.md` — short-lived credentials are a
  verification contract at the single seam (`IdentityProvider.verifyToken`);
  ASL stays a verifier, never a token issuer. Admission contract:
  `sub`/`exp`/`iat`/`jti` required, declared lifetime within
  `maxTokenLifetimeSec` (default 1 h, configured cap 24 h), bounded tolerance
  (default 30 s, cap 60 s). Derived workload identity
  (`workloadAuth`/`sessionAgent` capped, claim-minimal). `jti` revocation on
  the H13 channel. Seam-mapping found the M2 tolerance config was silently
  ignored (`clockToleranceSec` is not a jose option; `clockTolerance` is) —
  fixed and regression-tested.
- **Tests first:** `tests/h2-short-lived-credentials.test.ts` (31) written
  before implementation; red captured at `.scratch/h2/red.txt` (missing
  module exports → ESM link error).
- **Implementation:** `src/identity.ts` (`validateTokenClaims` pure contract +
  2 000-case deterministic fuzz; `IdentityConfigError`; bounded config;
  `workloadAuth`; `attachRevocationFeed`; correct jose `clockTolerance`
  wiring); `src/domain.ts` (`AuthContext.derivedFrom`); `src/incident.ts`
  (`revoke-token` record action, `TokenRevoker`, local-first `revokeToken`,
  `applyRecord` routing); `src/cli.ts` (`incident revoke-token`); `src/testing.ts`
  (mock IdP `omit` support + config pass-through; iat-relative default expiry
  so the ceiling boundary is not second-flaky).
- **Docs:** ROADMAP H2 [DONE] + mechanism; CURRENT_STATE (header, intro,
  counts ~12,678 lines / 653 tests, gap #2 closed, "What H2 closed");
  SECURITY_CLAIMS Claim 37 (+ Claim 17 limitations updated); THREAT_MODEL
  replay row; TM-005 attack paths/controls/residual; DEPLOYMENT credential
  contract; COMPLIANCE service-identity + Zero-Trust rows; prompt stub
  resolution.
- **Gate:** `npm run typecheck` clean; `npm test` 653 / 634 pass / 0 fail /
  19 Postgres-mode skips (baseline 622/603/19; +31 H2). No new runtime
  dependencies; no `as any`/`as never`; no secrets in events/errors (scanned
  by test).

**Left:**
- Merge to `main`: performed after this session (fast-forward; H2 commits are
  on `main`; branch deleted).
- `benchmarks/results.json` remains modified in the working tree (not
  committed, per the milestone-boundary convention).
- Named H2 skip-list items (ADR-028): SPIFFE/SPIRE attestation,
  mTLS/`private_key_jwt` client auth, IdP introspection/CAEP push, IdP-side
  issuance changes.
- M17's control-plane bearer token in the `data/secrets.json` posture is now
  subject to the lifetime ceiling (default 1 h): the federation client must
  switch to IdP client-credentials issuance — a cross-repo change, documented
  in DEPLOYMENT.md.

**Next session should:**
- Read ADR-028 and SECURITY_CLAIMS Claim 37, then pick H14 (continuous
  adversarial evaluation) or a remaining H3–H9/H11 item; M18's raven work is
  no longer blocked on H2 (H2 [DONE]).

**Evidence:**
- Full gate: 653 tests / 634 pass / 0 fail / 19 skipped; pre-commit hook runs
  the same gate.
- Branch `feat/h2-short-lived-credentials`; ADR commit `a5ec515`,
  implementation commit on this branch (hash recorded in the session report).

---

### SESSION 34 — 2026-10-02 — opencode/h15-fail-closed-availability

**Did:**
- Executed H15 (ROADMAP Stage 2's last pick-list item); committed on branch
  `fix/h15-audit-follow-ups` as `bae96bb` (pre-commit gate ran the full suite
  green).
- **Phase 0:** ADR-027 in `DECISIONS.md` (docs first) — degraded mode is
  per-dependency, deny-only, loud, bounded, recoverable; observed
  `HealthState`; opt-in `ClockGuard` trend detection; evidence-before-
  authority/evidence-before-widen ordering; kill switch survives a store
  outage; `/healthz` gains `engine`/`clock`; latency budget; rate limiting
  resolved as deployment territory.
- Expanded `PROMPTS/H-Track/H15-fail-closed-availability.md` to the full
  M4–M16 format before code.
- **Tests first (red verified by audit probe):**
  `tests/h15-fail-closed-availability.test.ts` (24) —
  fault injection per dependency (engine throws, store typed/untyped, clock
  throw/NaN/stalled/backward), recovery, false-denial pin for deterministic
  clocks, degraded-mode "what still works", `issue()` evidence-first,
  `revokeAll`/`engage` resilience, `lift` refusal, `/healthz` four-status
  body + M14 shape fallback, structural no-secrets invariant.
- **Implementation:** `src/health.ts` (new: `HealthState` + `ClockGuard`);
  `src/pdp.ts` (`readClock`/`clockFaultDeny`, engine/store health marks,
  evidence-before-authority `issue()`, evidence-before-lift `unfreeze`,
  resilient `revokeAll`, `clock-unavailable` deny reason in `src/domain.ts`);
  `src/incident.ts` (`engage`/`lift` complete local enforcement under a store
  outage, `evidenceRecorded` + optional `eventSeq` on `IncidentActionResult`);
  `src/rest-api.ts` (optional `health` dep → `{ idp, store, engine, clock }`);
  `src/scenario.ts` (`World.health`); `src/slo.ts` (two advisory
  decision-latency rows); `src/cli.ts` (benchmark p99 with/without
  persistence, demo section 23).
- Two ordering defects found at seam-mapping and closed: `issue()` registered
  authority before its event (store outage left unaudited authority), and a
  store outage aborted `engage` mid-way (`freeze` evidence before
  `revokeAll`).
- **Audit follow-up (same day):** the session audit found 1 must-fix + 3
  should-fix + 4 nits; all 8 tickets
  (`.scratch/session-audit/2026-10-02-h15-fail-closed-availability/issues/`)
  fixed with regression tests: `syncBroadcast` no longer bypasses the clock
  guard (the probe-proven production crash of `authorize`/`issue` on a
  faulted clock), `issue()` records its clock-fault refusal, safety/
  bookkeeping paths (grant/consume/revoke/freeze) use `bookkeepingNow()`,
  `clockFaultDeny` recovers store health, `queryAudit`'s clock-fault branch is
  tested, and the doc drift is corrected (red-claim wording, prompt Phase 1
  constructor text, PROJECT_CONTEXT module map).

**Left:**
- `benchmarks/results.json` regenerated by the benchmark run (committed at
  milestone boundaries only per the H13 audit convention).
- **M18 prompt deletion: diagnosed + corrected (2026-10-02).** The
  working-tree deletion of `PROMPTS/M18-federation-project-raven.md` plus the
  ROADMAP hunk pointing at `PROMPTS/M-Track/...` were a stale half-reversal
  of the committed chore `b0c6c8d` ("move M18 prompt to PROMPTS root, remove
  M-Track") — the requested out-of-M-Track placement until M18 is done. The
  file was restored to the root path (`git restore
  PROMPTS/M18-federation-project-raven.md`); the working tree now matches
  `HEAD` (file at root, ROADMAP consistent). The two audit-preserved patches
  (`.scratch/session-audit/2026-10-02-h15-fail-closed-availability/preserved/`)
  remain as evidence of the stale state.

**Next session should:**
- Pick H14 (continuous adversarial evaluation) or any remaining H2–H9/H11
  item (`PROMPTS/H-Track/`). Merge `fix/h15-audit-follow-ups` (`bae96bb`)
  when ready, then delete the branch.

**Evidence:**
- Gate: `npm run typecheck` clean; `npm test` 622 tests / 603 pass / 19
  Postgres-mode skips / 0 fail (audit-follow-up run).
- `npm run demo` exits 0 with section 23 (health snapshot transitions,
  `store-unavailable` + recovery, `clock-unavailable`).
- `npm run benchmark` exits 0; SLO 0 hard failures; decision p99 advisory
  (latest run ~3.3 ms with persistence, ~0.1 ms without; run-to-run noise).
- Docs: ROADMAP (H15 [DONE] + mechanism, working order → H14/remaining),
  CURRENT_STATE (header, counts 46 modules / ~12,358 lines / 622 tests, What
  H15 closed + audit follow-up, gap #13), SECURITY_CLAIMS Claim 36,
  THREAT_MODEL (safety-mechanism row + resource-exhaustion row), DEPLOYMENT
  (degraded-mode runbook, clock wiring, rate limiting), DECISIONS ADR-027,
  this log.

---

### SESSION 33 — 2026-10-01 — opencode/h13-tickets-10-19

**Did:**
- Closed H13 audit tickets 10–19 on branch `fix/h13-audit-tickets-10-19`:
  - 10/12/16: new suite cases — cross-node `unfreeze` propagation, the
    `revoke-caps` issuance-time fence, tenant-scoped `revoke-cap` (pdp.ts
    applies `inScope`; `revokeCapability` refuses a locally registered tenant
    mismatch), and `grant()`'s documented rehydration semantics (`evaluate`
    still denies while frozen).
  - 14: CLI `revoke-cap|revoke-session` mirrors the engage branch — post-flush
    health, `broadcast OK|FAILED`, exit 1 on channel errors.
  - 15: `incident report` prints the action breakdown;
    `IncidentStatus.freezes` imports `FreezeEntry`.
  - 11/13/17/18: prompt drift fixed (scope-based signatures, 7 subcommands);
    REST owner-DELETE documented node-local; `benchmarks/results.json`
    convention noted in CURRENT_STATE; mirror `ponytail:` marker added.
- **Ticket 19: first live Postgres run** (`postgres:16` in Docker,
  `DATABASE_URL` + `MIGRATION_DATABASE_URL`). Full serialized suite: 612 tests
  / 611 pass / 1 environment-gated skip / 0 fail. Caught and fixed three real
  defects the skip-clean suites could not:
  - migration 4 granted `revocation_channel_seq`, but BIGSERIAL on `seq`
    creates `revocation_channel_seq_seq` — migration 4 aborted on a live
    server (static DDL test now pins the name);
  - `PostgresRevocationChannel.flush()` did not await in-flight inserts
    (pooled connections), so broadcast health could be read too early — now
    tracks pending queries;
  - `eventBody` hashed raw `metadata`, so an explicit `undefined` value
    (envelope-secrets deny path) made PG/SQLite chain reload fail with an
    event-hash mismatch — metadata is now JSON-normalized before hashing
    (regression test in `tests/m3-evidence-hardening.test.ts`, Claim 8).
- PG-mode `demo`/`attack`/`benchmark` now run to completion: demo section 22
  forces in-memory worlds (`WorldOptions.memory`) and all three close
  `world.incident` before exit. One live-only test bug fixed (M15
  capability-requests reused an id across tenants; ids are service UUIDs).
  Benchmark in PG mode expects a fresh chain (documented).

**Left:**
- Working tree uncommitted on `fix/h13-audit-tickets-10-19` (no commit
  requested). The full PG suite must be run serially
  (`--test-concurrency=1`) against a disposable database — parallel files
  drop each other's tables.
- H15 remains the Stage 2 frontier.

**Next session should:**
- Commit/merge `fix/h13-audit-tickets-10-19` if the diff is accepted, then H15
  (fail-closed availability: `src/rest-api.ts` / health / degraded mode).

**Evidence:**
- No-DB gate: `npm run typecheck` clean; 598 tests (579 pass, 19 PG-mode
  skips, 0 fail). Live PG: 612 tests (611 pass, 1 env-gated skip, 0 fail) on
  `postgres:16` via Docker. `npm run demo` exit 0 (memory and PG);
  `npm run attack` exit 0 (memory and PG); `npm run benchmark` exit 0 on a
  fresh chain (memory and PG). `benchmarks/results.json` reverted (milestone
  convention). Ticket files 10–19 updated to `Status: resolved` with
  resolution notes.

---

### SESSION 32 — 2026-10-01 — opencode/h13-audit-follow-up

**Did:**
- Session audit of the uncommitted H13 work (tee `.scratch/session-audit/
  2026-10-01-h13-incident-response/`: `report.md`, `evidence.md` ledger, 9
  tickets). Verdict needs-work: 4 probe-proven must-fix + 5 should-fix
  defects; every finding probe-verified (throwaway probes P1–P6, deleted
  after capture) and every citation re-checked against the tree in-run.
- **Fixed all 9 tickets** (commit `06a8a89`), each with a regression check
  where the defect was probe-proven:
  - 01 channel stall: `PostgresRevocationChannel.load` skips a rejected row,
    records it via `health()`, and advances the cursor (live PG test added,
    skip-clean). One malformed/unknown row can no longer halt propagation.
  - 02 preserve precondition: cross-process `preserve` fails closed on the
    default ephemeral event key; the refusal now names `EVENT_SIGNING_*_PEM`
    and DEPLOYMENT + Claim 35 state the precondition.
  - 03 import cycle: `import type` removes the runtime edge;
    `tests/h13-import-order.test.ts` locks the entry order.
  - 04 global evidence: `tenantId: '*'` view over `tenantId: ''` events,
    authorized by the caller's own tenant `audit.export`. Surfaced and fixed
    a related verifier property: bundles record `contiguous`; filtered
    (global/interleaved) slices verify per-event instead of requiring
    linkage.
  - 05 `revokeSession` appends an `incident.revoke` signed-log event.
  - 06 CLI builds a bootstrap-free world (`WorldOptions.bootstrap`) and
    evidence commands print the in-memory-mode note; no fixture events in a
    shared PG chain.
  - 07 CLI refusals print a diagnosable line, not a stack trace.
  - 08 DEPLOYMENT no longer claims the unwired per-request REST sync.
  - 09 dead `broadcastSyncFailures` counter removed.
- **Ticketed the audit nits** as issues 10–19 (test gaps for cross-node
  unfreeze + the issuance fence, prompt drift, `revoke-cap` tenant-scope gap,
  REST owner-DELETE not broadcast, CLI narrow-revoke broadcast check,
  report-shape nits, `grant()` freeze gap, results.json churn, unbounded
  mirror, live PG run follow-up) — all `Status: open`.
- Docs swept for the fixes: ADR-026 addendum, Claim 35 (claim/mechanism/
  evidence/limitations), CURRENT_STATE counts (592/573/19) + H13 entries,
  DEPLOYMENT preserve/report runbook, H13 prompt audit-follow-up section.

**Left:**
- Tickets 10–19 open (nits/follow-ups). Live Postgres half still unverified
  in this environment (Docker refused to start) — ticket 19.
- H15 remains the Stage 2 frontier.

**Next session should:**
- H15 (fail-closed availability; `src/rest-api.ts` / health / degraded mode),
  or ticket 19 with a disposable Postgres container. Consider ticket 12
  (revoke-cap tenant scope) if H13 surfaces again.

**Evidence:**
- Gate on `06a8a89`: `npm run typecheck` clean; 592 tests (573 pass, 19
  PG-mode skips, 0 fail); `npm run demo` exit 0 (section 22);
  `npm run attack` exit 0; `npm run benchmark` exit 0 (SLO pass, 0 hard
  failures); supply-chain gate green. Merged to `main` this session.

---

### SESSION 31 — 2026-10-01 — opencode/h13-incident-response

**Did:**
- **H13 landed** — **ROADMAP Stage 2 H13 (incident response) is [DONE]**
  (ADR-026). The kickoff contract was followed: full-format prompt expansion
  first, Phase 0 ADR (docs only), tests red-first, gate before commit.
- Expanded `PROMPTS/H-Track/H13-incident-response.md` to the M4–M16 format,
  then wrote **ADR-026** (`DECISIONS.md`): kill switch at the two
  chokepoints, a separate multi-writer revocation channel (the hash chain
  stays single-writer), pull-on-decision propagation (throttled `authorize`,
  forced `issue`), and paged preservation bundles. Renumbered M18's planned
  ADR reference to ADR-027.
- `src/incident.ts`: `RevocationChannel` port + `InMemoryRevocationChannel` +
  `IncidentService` (`engage`/`lift`/`sync`/`status`/`revokeCapability`/
  `revokeSession`/`preserve`/`reconstruct`), `IncidentBundle` +
  `bundleDigest`/`verifyIncidentBundle` (JSON-round-trip-normalized digest,
  offline chain + signature + anchor verification).
- `src/incident-store-pg.ts`: `PostgresRevocationChannel` (mirror + async
  refresh, the `PostgresEventLog` pattern) + migration id 4
  (`revocation_channel`, append-only by privilege, no RLS, no secrets),
  wired into `MIGRATIONS`.
- `src/pdp.ts`: `freeze`/`unfreeze`/`isFrozen`/`freezeState`/`revokeAll`
  (per-capability audit events) / `applyIncidentRecord`; freeze check first in
  `evaluate` (`denyReason: 'incident-frozen'`, `incident-frozen` refusal at
  the top of `issue` with an audit event); broadcast sync hook. Tests forced
  one design decision: evidence-read actions (`query.audit`, `audit.export`,
  `evidence.decrypt`) are exempt from the freeze and spared by `revokeAll`
  when the capability's actions are entirely evidence-read — otherwise the
  incident cannot be reconstructed/preserved during the response.
- `src/session-manager.ts`: `all`/`revokeAllForTenant(tenantId, beforeAt?)`/
  `revokeAll(beforeAt?)` (issuance/creation-time fences make replay safe).
- Wiring: `scenario.ts` `World.incident`/`World.sessions` + injectable
  channel (`testWorld({channel})`); `rest-api.ts` optional `incidentSync`
  per authorized request; CLI `incident status|engage|lift|revoke-cap|
  revoke-session|preserve|report` + `npm run incident:status`; demo section
  22 (measured engage→deny 0.5–0.7 ms; two-node broadcast denied at exactly
  one 1000 ms interval; preservation bundle VERIFIED).
- Tests red-first: `tests/h13-incident-response.test.ts` (22) —
  `ERR_MODULE_NOT_FOUND` recorded as the red signal. Two contract fixes the
  red/green cycle surfaced: the preservation digest normalization and the
  correct `registeredAt`/`createdAt` time fences. `tests/h13-revocation-pg.test.ts`
  (3 live, skip clean): migration DDL invariants, two-instance broadcast,
  append-only privilege, hostile-row refusal.
- Docs sweep: ROADMAP (H13 [DONE] + mechanism, working order → H15,
  assurance-target revocation line), CURRENT_STATE (header, counts
  588/570/18, 45 modules, what-works, what-H13-closed, gap #12), DECISIONS
  ADR-026, SECURITY_CLAIMS Claim 35, THREAT_MODEL (+ active-incident row),
  TM-004 (attack path/controls/tests), DEPLOYMENT (incident runbook +
  migration-4 note), COMPLIANCE (DE-CM-06, IR-4/IR-6, CC7.3/7.4, A.16, HIPAA,
  Zero-Trust automation), PROJECT_CONTEXT map, M18 prompt ADR renumber, H13
  prompt resolution, this entry.

**Left:**
- The live Postgres channel suite is skip-clean this session (no
  `DATABASE_URL`; Docker daemon stopped) — a live run against a disposable
  container is the follow-up, mirroring M12's first PG phase.
- No REST incident routes (no client calls one; YAGNI per M17/M18), no push
  transport, no retention/legal hold, no separate operator identity — all
  named in Claim 35/ADR-026's residual and upgrade paths.

**Next session should:**
- H15 (fail-closed availability — the last Stage 2 item in the pick list;
  `src/rest-api.ts` / health/degraded-mode terrain) or M18 (project-raven
  federation, now ADR-027). With a disposable Postgres container available,
  run the PG-mode suites live (15 + 3 skips), including the H13 channel
  broadcast.

**Evidence:**
- Gate: `npm run typecheck` clean; 588 tests (570 pass, 18 PG-mode skips,
  0 fail). Demo exit 0 with section 22; benchmark exit 0 (SLO pass, 0 hard
  failures, 14 targets); attack exit 0; supply-chain gate green.
- Branch `feat/h13-incident-response` (off `main`); not committed — no commit
  was requested.

---

### SESSION 30 — 2026-10-01 — opencode/h12-nits-and-m18-kickoff

**Did:**
- Closed H12 audit nits 02-06 (tickets updated to resolved): promote stage
  guard (`stage=0/-`), `update sign` refuses an empty/whitespace channel,
  dropped unused `UpdateStateError`/`initialState` exports, moved the
  node:crypto import into the builtin block, removed the filler assertion.
  Commits `7c30aad` (fix) + `de018c9` (tickets).
- M18 kickoff written after read-only discovery of
  `C:\Users\<user>\projects\project-raven`:
  `PROMPTS/M-Track/M18-federation-project-raven.md`. (Path superseded the
  same day by chore `b0c6c8d`, "move M18 prompt to PROMPTS root, remove
  M-Track": the prompt lives at `PROMPTS/M18-federation-project-raven.md`
  until M18 is done. A stale working-tree half-reversal of that move was
  diagnosed and undone on 2026-10-02 — see SESSION 34.) Findings: self-build is
  headless OpenCode via `raven-builder.path` + `bin/run-builder.sh` with
  `RAVEN_BUILDER_TASK`; self-update has no git remote — hosts are copy-synced
  with no verification (the RCE path ADR-022 names); raven has zero ASL
  contact points today. The prompt lists Phase 0 decisions (where the tree
  check runs; M16-over-REST vs local constraints; raven's principal/H2;
  offline fail-closed) and a Phase 1 verified-update path.
- ROADMAP M18 gate cell notes the kickoff.

**Left:**
- M18 is not implemented: it is ~90% raven-side and needs ADR-026 + raven
  tickets. No REST route was built speculatively (YAGNI; M17 closed gaps the
  client surfaced).
- H13/H15 remain the Stage 2 queue.

**Next session should:**
- M18 Phase 0 (ADR-026) with the raven repo open, or H13/H15.

**Evidence:**
- `npm run typecheck` clean; `npm test` 560 (545 pass, 15 PG skips, 0 fail).
  Nits verified: `node src/cli.ts update promote ok` → `stage=0/-`;
  `node src/cli.ts update sign 1 ""` → refused, exit 1.

---

### SESSION 29 — 2026-10-01 — opencode/h12-audit-01-fix

**Did:**
- Session audit of H12 (uncommitted working tree): report + evidence ledger +
  ticket 01 in `.scratch/session-audit/2026-10-01-h12-secure-updates/`.
  Verdict needs-work — one must-fix: a used rollback grant re-applied after
  `current` independently returned to its `fromVersion` (probe-confirmed:
  `PROBE replay of used grantA: {"ok":true,"current":1,"mark":4}`),
  falsifying the single-use claim in ADR-025 / Claim 34 / ROADMAP /
  THREAT_MODEL / CURRENT_STATE.
- Fix, test-first: added the regression test + `generation` on grant
  fixtures; red run `ℹ pass 18 / ℹ fail 2` ("a used grant must not revive
  when its from-version becomes current again" + state-shape contract). Then
  `UpdateState.rollbackGeneration` + `RollbackGrant.generation` (validated in
  both structure gates), `rollbackUpdate` requires generation equality and
  increments on success, CLI `update grant` embeds and prints the current
  generation. Green: H12 suite 20/20.
- Docs swept for the mechanism and counts: ADR-025 item 3 (grant shape +
  audit note), Claim 34 mechanism/evidence (19→20), ROADMAP H12 (19→20 +
  generation), CURRENT_STATE (counts 559→560 / 544→545; source-size line
  corrected from the stale ~9,900 to the measured ~11,400; H12 rows; What
  H12 closed item 3 + audit note), DEPLOYMENT runbook item 7 (generation).
- Gate: typecheck clean, full suite 560 (545 pass, 15 PG skips, 0 fail).

**Left:**
- Ticket 01 marked resolved (working tree; no commit requested, so no hash).
- Audit nits not ticketed (promote `stage=0/-1` display, `update sign`
  accepts an empty channel, unused exports, import order, filler assert)
  remain as notes in the audit report.

**Next session should:**
- H13 (incident response) or H15 (fail-closed availability); M18's raven
  updater consumes `verifyUpdate`/`applyUpdate`.

**Evidence:**
- Red: `ℹ pass 18` / `ℹ fail 2`. Green: `ℹ tests 20` / `ℹ pass 20` /
  `ℹ fail 0`. Full gate: `ℹ tests 560` / `ℹ pass 545` / `ℹ skipped 15`.

---

### SESSION 28 — 2026-10-01 — opencode/h12-secure-updates

**Did:**
- **H12 landed** — **ROADMAP Stage 2 H12 (secure updates) is [DONE]**
  (ADR-025). The signed update channel consumes the H10 build manifest as its
  verification primitive (DECISIONS.md:1471's stated migration path).
- Expanded `PROMPTS/H-Track/H12-secure-updates.md` stub to the full
  M4–M16/H10 prompt format (phases, hard requirements, docs sweep, skip
  list), then Phase 0 ADR first (docs only) per the kickoff contract.
- `src/updates.ts`: signed update descriptor (Ed25519 over canonicalJson,
  embedding the H10 manifest + its signature) → `verifyManifest` against the
  live tree → persisted high-water mark that never lowers
  (`rollback-blocked` on any descriptor ≤ mark, signature notwithstanding) →
  canary rollout state. Emergency rollback = signed, single-use, backward-only
  grant naming the exact `fromVersion` (replay → `grant-mismatch`), mark
  preserved. Staged rollout: ascending stages ending in 100 (`bad-stages`
  otherwise), one stage per explicit health pass, failed pass → sticky
  `halted`. State: code-written only, atomic temp+rename, malformed → refusal
  (`state-malformed`), never a reset. Every refusal has a distinct reason;
  `no-verification-key` refuses before any signature claim.
- CLI `node src/cli.ts update sign|verify|apply|promote|status|grant|
  rollback`; npm scripts `update:verify`, `update:status`; `.gitignore`
  gains `artifacts/update-state.json` (per-instance runtime state).
- Tests red-first: `tests/h12-secure-updates.test.ts` (19 cases) — red
  confirmed as `ERR_MODULE_NOT_FOUND` before the module existed. Two contract
  fixes the red run surfaced: stages must end at 100 (a rollout finishing
  short is not a promotion), and semantically-invalid rollback grants must be
  *signed* in tests to reach the semantic check (structure runs before
  signature). Trust-boundary invariant test: no key material/PEM in state,
  descriptor, grant, signatures, or refusal text.
- Demo section 21 (`H12: signed update channel — anti-rollback + canary
  halt`) — full chain on ephemeral demo keys over the live tree, six PASS
  steps + honest ABSENT line for real state; exits 0.
- Docs sweep: ROADMAP (H12 [DONE] + mechanism, working order → next
  H13/H15, M18 gate cleared), CURRENT_STATE (header, counts 540→559
  (544 pass), module 43, what-works entry, What H12 closed), DECISIONS
  ADR-025, SECURITY_CLAIMS Claim 34, COMPLIANCE (CM-3 absent→partial,
  SI-7 extended, RS-MA-02 evidence), THREAT_MODEL (new Update-channel row +
  Replay row cross-ref), TM-004 (two attack-path rows + control + test
  methodology), DEPLOYMENT (Updates runbook), this entry, prompt resolution.

**Left:**
- No real update descriptor issued (honest: `update sign` needs a release
  point — everyday commits make it stale by design, same as `build:sign`).
- H13/H15 remain the Stage 2 queue; M18's gate column now reads H12 [DONE],
  so raven's updater can consume `verifyUpdate`/`applyUpdate` (M18 prompt
  itself still unwritten, per the just-in-time convention).

**Next session should:**
- H13 (incident response — touches `src/pdp.ts` revoke path) or H15
  (fail-closed availability — `src/rest-api.ts` anchor route). M18–M20
  federation clients are separate prompts.

**Evidence:**
- Gate: 559 tests (544 pass, 15 PG-mode skips, 0 fail), typecheck clean,
  supply-chain gate green on the committed state, demo exits 0 with section
  21, benchmark exits 0.
- Not committed (no commit requested); branch `feat/h12-secure-updates`
  off `main` holds the working tree. `docs/readme` (2 README commits) remains
  unmerged and untouched.

---

### SESSION 27 — 2026-09-29 — opencode/m17-federation-asl-gap-closure

**Did:**
- M17 federation (ADR-022) closed on the ASL side: the two REST gaps the
  control-plane client surfaced (ticketed at
  `control-plane/.scratch/m17-federation/issues/04` and `05`) are now routes.
- `POST /v1/anchors` (`src/rest-anchors.ts`): registers a foreign event-log
  head-hash (M3 anchor pattern across repos), tenant from the verified
  principal (body mismatch → `tenant-mismatch`), sha256-hex only, recorded in
  ASL's signed event log as an `anchor.register` event; a claimed previous head
  that disagrees with the last accepted head flags `tamper`. Wired into
  `createRestApi`; `anchor.register` added to `KnownAction`.
- `GET /v1/capability-requests/:id` (`src/rest-sessions.ts` +
  `CapabilityRequestService.capabilityFor`): a requester reads its request's
  outcome and, once approved, the minted capability projection — the gap where
  an approved request vanished from the pending-only list.
- Tests red-first: `tests/m17-federation.test.ts` (13 cases, including the
  session-audit fix: a throwing event append must not poison the anchor
  registry).
- Docs sweep: ROADMAP (M17 row + spec → [DONE], working order), CURRENT_STATE
  (counts 527→539, what-works entry, "What M17 closed"), SECURITY_CLAIMS
  Claim 33, this entry. M17 prompt moved to `PROMPTS/M-Track--DONE/`.

**Left:**
- control-plane spec/tickets to mark resolved (separate repo, same session).
- H12/H13/H15 remain the open Stage 2 queue. H13 touches `src/pdp.ts`
  (revoke path) and H15 `src/rest-api.ts` (anchor route file) — sequence
  normally; M17's ASL gap closure is landed, so both are unblocked.

**Next session should:**
- H12 (secure updates), H13, or H15. M18–M20 federation clients are separate
  prompts.

**Evidence:**
- `npm run typecheck` clean; `npm test`: 540 tests (525 pass, 15 PG skips,
  0 fail) — gate green.

---

### SESSION 26 — 2026-09-29 — opencode/h10-key-ceremony

**Did:**
- H10 key ceremony (dev key) + first signed build manifest. Keypair generated
  via `npm run build:keygen` into gitignored `.build-keys/`; public-key
  fingerprint recorded
  (`sha256-caa343b2a11a22e941727013950c6b95d402fb0f05776848d61fd43ec1518cb7`);
  `BUILD_SIGNING_IDENTITY = dev key 2026-09-29` (re-signed once to fix
  a date label in the first issue — post-signing edits stale a manifest; the
  correction cycle is edit -> re-sign -> verify).
- Docs recorded BEFORE signing (the manifest binds the docs tree):
  DEPLOYMENT.md ceremony record + custody model; COMPLIANCE SI-7 status;
  H10 prompt resolution updated; CURRENT_STATE artifacts line.
- `npm run build:sign` — release gate (typecheck + tests + supply-chain) ran
  green inside it, then the manifest was Ed25519-signed and written to
  `artifacts/build-manifest.json` + `.sig` (`gitHead` records the commit it
  was signed from).
- `npm run build:verify` VERIFIED against the live tree; demo section 20
  flips `NOT ISSUED` → `VERIFIED`.
- Manifest + signature committed. Safe by design: `artifacts/` is excluded
  from the tree digest, so the commit does not invalidate the manifest.
- Custody runbook ("Key custody runbook") added to DEPLOYMENT.md and the
  ceremony record corrected to durable-copy-pending-hardware; manifest
  re-signed after the runbook commit.

**Left:**
- User custody steps delivered (encrypted container on a whole-drive-encrypted
  SSD + offline bank HDD + passphrase/fingerprint in a password manager);
  pending user execution. Working copy stays in `.build-keys/` until then.
- Re-signing cadence: release points only; everyday commits show
  `stale-source` by design.

**Next session should:**
- H12 (secure updates — the manifest is its update-verification primitive) or
  H13/H15; M17 federation parallel.

**Evidence:**
- Release gate inside `build:sign`: 527 tests (512 pass, 15 PG skips, 0 fail),
  typecheck clean, supply-chain green. Fingerprint above; manifest at
  `artifacts/build-manifest.json`; verify output.

---

### SESSION 25 — 2026-09-28 — opencode/h10-signed-builds

**Did:**
- **H10 landed** — **ROADMAP Stage 2 H10 (signed builds + supply chain) is
  [DONE]**. **ADR-024** (Phase 0) written into `DECISIONS.md`: the source tree
  is the artifact of record; four controls in code, zero new dependencies.
- Expanded `PROMPTS/H-Track/H10-signed-builds-supply-chain.md` to the full
  M4–M16 format (was a queue stub) per the kickoff contract, then executed it.
- `src/supply-chain.ts`: deterministic `ASL-SBOM v1` from the lockfile
  (`computeSbom`, digest over `canonicalJson`), pin checks (exact versions
  only), lockfile integrity checks (sha512 + registry-pinned resolved URLs +
  direct-pin/version match), the `ADMITTED_RUNTIME_DEPS` allowlist
  (jose — ADR-015, postgres — ADR-018), the drift gate
  (`runSupplyChainGate` vs committed `artifacts/sbom.json`), the tree digest
  (`git ls-files -s` blob SHAs — platform-independent, artifacts/ +
  benchmarks/results.json excluded as outputs), Ed25519
  `signManifest`/`verifyManifest` (fail-closed, distinct reasons,
  dependencies-before-source so lockfile edits report
  `stale-dependencies`), and `releaseGate` (typecheck + tests +
  supply-chain via npm-cli.js — argv-array, no shell, no .cmd spawn).
- CLI: `node src/cli.ts build gate|sbom|keygen|sign|verify`; npm scripts
  `supply-chain`, `sbom`, `build:keygen`, `build:sign`, `build:verify`.
  Demo section 20 shows the gate + honest `NOT ISSUED` manifest state.
- `package.json` exact-pinned (`^` ranges gone — the first thing the new pin
  rule enforces); lockfile root section regenerated (`npm install`, same
  resolved versions); `artifacts/sbom.json` committed as the review baseline.
- Local pre-commit hook extended: supply-chain gate runs before
  typecheck+tests (hooks are untracked; wiring documented in DEPLOYMENT.md).
- Tests first (red confirmed via targeted run — `ERR_MODULE_NOT_FOUND` before
  the module existed): 20 cases in `tests/h10-supply-chain.test.ts` (SBOM
  determinism/completeness 2, pins 4, drift gate 5, tree digest 2,
  manifest sign/verify 7). Two red-phase contract fixes caught by the tests
  themselves: the direct-dep pin/lockfile mismatch check, and the
  stale-reason precedence (dependencies before source).
- Docs sweep: ADR-024; ROADMAP (H10 [DONE] + mechanism, working order →
  H12/H13/H15, M18 gate column → H12); CURRENT_STATE (counts 527/512/15,
  41 modules, what-works, What H10 closed, gap #6 note, reproduce steps);
  COMPLIANCE (LLM05 weak→partial, SI-7 absent→partial, RS-MA-02 evidence);
  THREAT_MODEL supply-chain row open→limited; TM-004 (attack paths + controls
  + test methodology); DEPLOYMENT (Build and release section + ops list);
  SECURITY_CLAIMS Claim 32.

**Left:**
- No release manifest issued — signing needs a real key ceremony
  (`BUILD_SIGNING_PRIVATE_PEM`); the interim unsigned state is documented and
  the demo reports `NOT ISSUED` honestly. Key custody is env-var
  (known-gap #4 family); HSM/CI-secret custody, CI wiring, and
  transparency-log publication are the named upgrade paths (Claim 32).
- Known-gap #4/#6 residuals unchanged by design (H10 raises the cost of a
  malicious dependency; it does not close trusted-maintainer risk).

**Next session should:**
- H12 (secure updates — the build manifest is its verification primitive) or
  H13/H15; M17 federation remains the parallel track.

**Evidence:**
- Gate: 527 tests (512 pass, 15 PG-mode skips, 0 fail); typecheck clean;
  supply-chain gate passes on the committed state. Files: `src/supply-chain.ts`,
  `src/cli.ts`, `tests/h10-supply-chain.test.ts`, `artifacts/sbom.json`,
  `package.json`, `package-lock.json`, `.gitignore`, `.git/hooks/pre-commit`
  (untracked), docs; commits on `feat/h10-signed-builds`.

---

### SESSION 24 — 2026-09-27 — opencode/prompts-reorg

**Did:**
- PROMPTS folder reorganized to mirror the tracks:
  - `PROMPTS/M-Track--DONE/` — all 14 landed M-track prompts (M4–M16,
    M6.1, AUDIT-M7-M8) moved via `git mv`; M17 (federation, still pending)
    stays at the PROMPTS root.
  - `PROMPTS/H-Track/` — the Stage 2 queue: one stub per H item. H1 is a
    tombstone (it ran without a prompt, straight from ROADMAP); H2–H15 are
    queue placeholders pointing at their ROADMAP sections as the spec of
    record, each with the known build context and the kickoff contract
    (Phase 0 ADR → expand to full M4–M16 format → tests first → gate).
    Pick order: H10 → H12 → H13 → H15 next.
- ROADMAP: milestone-prompts paragraph updated to the new paths + H-Track
  note; milestone-spec index updated.
- Historical references inside the archived prompts themselves left as
  written (they are done-track records, not live pointers).

**Left:**
- Nothing. Stubs are intentionally thin — detail arrives at kickoff, per the
  just-in-time convention.

**Next session should:**
- Pick up `PROMPTS/H-Track/H10-signed-builds-supply-chain.md` (or H12/H13/H15)
  and expand it to full format, then execute. M17 federation remains the
  parallel track.

**Evidence:**
- Docs-only reorg (git mv + new stubs + ROADMAP/AGENT-SESSION pointers);
  no code touched. Gate green via pre-commit hook.

---

### SESSION 23 — 2026-09-27 — opencode/h1-audit-fixes

**Did:**
- Audited the session's own work (commits 2bb3498/a9cb84b/f62230d): verdict
  needs-work, 4 tickets (1 must, 3 should) at
  `.scratch/session-audit/2026-09-27-h1-signed-delegation/`. Then fixed all
  four on `fix/h1-audit-findings`:
  - **01 (must)** — `findOverreach` now covers ALL six authority dimensions:
    a child must carry every parent constraint (network hosts compare as
    intersections via `effectiveHostSet`, so narrowing `[a]` from `[a,b]` is
    legitimate — no false denial; dropping any host or the whole constraint
    refuses), and a single-use parent cannot delegate at all (leaf
    authority). New messages: `network constraint not held by issuer`,
    `network destination X not held by issuer`, `constraint K not held by
    issuer`, `single-use capability cannot delegate`.
  - **02** — parent validity (`parentValidityError`) now runs whenever a
    parent is presented, root included — no chain link is ever recorded from
    an unvalidated parent; root's minting power unchanged.
  - **03** — the structural test globs every `src/*.ts` (was: two hardcoded
    files) and asserts the tree is real (>= 30 files); typo "IsherAuthority"
    fixed in the test name.
  - **04** — `AuthorizationService.issue` appends a `capability.issue` deny
    event (`result: 'denied'`, `capabilityId` = parent id,
    `metadata.refusal`) before throwing on revoked/unregistered custody —
    delegation-from-revoked attempts are now in the evidence chain.
- Tests first (red confirmed via targeted run): +8 tests (6
  constraint/single-use incl. the anti-false-denial narrow-hosts case, 2
  root-with-parent). 24 → 32 H1 tests.
- Docs sweep: ADR-023 addendum, Claim 6 (claim statement now names constraints
  + single-use; mechanism names the audit event), CURRENT_STATE (counts
  507/492/15, breakdown, what-works, what-H1-closed), ROADMAP H1 Closed note,
  M17 prompt baseline refreshed (nit from the audit), this entry.

**Left:**
- Ticket files 01–04 will be marked resolved with the fix commit hash in a
  follow-up commit (hash unknown until the commit lands).

**Next session should:**
- H10 (signed builds) / H12 (secure updates) / M17 Phase 1 — pick one. The
  H1 seam is now closed end to end; ADR-008 asymmetric keys remains the
  portability upgrade path.

**Evidence:**
- Gate: 507 tests (492 pass, 15 PG-mode skips, 0 fail); typecheck clean.
  Files: `src/capability.ts`, `src/pdp.ts`,
  `tests/h1-signed-delegation.test.ts`, docs; tickets 01–04 resolved.

---

### SESSION 22 — 2026-09-27 — opencode/h1-signed-delegation

**Did:**
- **H1 landed** — **ROADMAP Stage 2 H1 (root of trust) is [DONE]**. **ADR-023**
  (Phase 0) written into `DECISIONS.md`: the declared `issuerAuthority` seam is
  REMOVED — `issueCapability`'s fourth parameter is now `parent?: Capability`,
  the issuer's own signed capability.
- Pure-function checks in `src/capability.ts` (order matters — signature before
  any field is trusted): parent HMAC valid; `parent.subject === issuer.id` (you
  delegate only what you hold — kills the declared-object bypass); same tenant;
  unexpired; unconsumed (`usedAt` refuses spent single-use propagation).
  Authority is DERIVED from the parent's fields; `findOverreach` subset check
  unchanged (`IssuerAuthority` renamed to internal `HeldAuthority`, unexported).
- Chain link: the child's `provenance.delegatedFrom` records the parent's
  `{ id, signature }`, set by `issueCapability` (caller-supplied values
  overridden) and covered by the child's own HMAC — tamper-evident, walkable.
- Service custody in `src/pdp.ts` (`AuthorizationService.issue`): parent must
  be registered and not revoked — the stateful checks the pure function cannot
  make. No PDP hot-path change (chain checked at issuance, the only place
  authority is created).
- Tests FIRST (red via typecheck): `tests/h1-signed-delegation.test.ts` — 24
  tests: 7 parent refusals (missing/tampered/forged/foreign-subject/cross-
  tenant/expired/consumed), 2 service-custody refusals (revoked/unregistered),
  3 chain-traceability (link recorded, caller-supplied override ignored, two-
  hop attenuated), 11-case extremes fuzz matrix, 1 structural (no
  `issuerAuthority`/`IssuerAuthority` symbol anywhere in `src/`). Invariant 6
  rewritten to mint real signed parents (same overreach regexes); M11
  weakAuthority test rewritten the same way. Two test bugs during the run:
  the expired-parent regex needed the id wildcarded, and the cross-tenant
  case initially tripped the subject check first (fixed by matching subjects).
- Docs sweep: SECURITY_CLAIMS Claim 6 (mechanism/limitations/residual/evidence),
  ROADMAP H1 → [DONE] + working order (next: H10/H12/H13/H15; M17 parallel),
  CURRENT_STATE (intro, counts 499/484/15 — also fixed stale 462/448/14 counts
  from pre-M16 — gap #11 struck, what-works entry, what-H1-closed), this entry.

**Left:**
- Nothing started. M17 federation untouched (parallel track, separate session).
- Known-gap #4 (symmetric process-wide capability key) is unchanged and now
  carries MORE weight: a stolen key can mint validly-signed parents.
  ADR-008 (KMS/asymmetric) is the upgrade path.

**Next session should:**
- H10 (signed builds/supply chain) or H12 (secure updates) or execute M17
  Phase 1 — pick one per session. If delegation work continues: ADR-008
  per-issuer asymmetric keys makes chains portable across processes.

**Evidence:**
- Gate: 499 tests (484 pass, 15 PG-mode skips, 0 fail); typecheck clean;
  `npm run demo` exit 0; benchmark metrics unchanged (2122/2122 decisions,
  falseClaimRate 0 over 101, SLO pass 0 hard failures). Files:
  `src/capability.ts`, `src/pdp.ts`, `tests/h1-signed-delegation.test.ts`,
  `tests/invariants.test.ts`, `tests/m11-rbac.test.ts`, docs.

---

### SESSION 21 — 2026-09-27 — opencode/docs-federation-adr

**Did:**
- Portfolio comparison across the five sibling repos (control-plane,
  engineering-OS, home-agent, project-raven, creative-os) — read-only explore
  of each, then a structural-necessity analysis: which ASL Stage 2/3 controls
  each project's own core promise requires. Verdicts: control-plane
  (H5/H11/H13/H2 — writable evidence log, zero sandbox), project-raven
  (H10/H12/H2 — unsigned self-update is RCE by design), home-agent
  (H4/H5/H7/H11 — web→model→shell injection path, unclassifiable egress),
  engineering-OS (H11/H14 — the evidence log IS the product), creative-os
  (nothing today — lowest privilege by design).
- **ADR-022** landed in `DECISIONS.md`: federation — one enforcement plane,
  five state planes; **no code merges**; integration exclusively via the M14
  REST seam; order M17 control-plane → M18 raven → M19 home-agent → M20
  engineering-OS; creative-os holds the Decision records; the federation
  itself pulls H8/H2/H13 forward (non-personal tenants wait for H8).
- **`PROMPTS/M17-federation-control-plane.md`** — full-format first-client
  milestone: Phase 1 evidence anchoring (M3 anchor pattern across repos),
  Phase 2 capability-gated dispatch via the human-gated M4 flow. Explicitly
  parallel to H1 — no dependency on signed delegation.
- ROADMAP: new "Federation integration milestones" section (M17–M20 rows
  with structural rationale), H2/H8/H13 header annotations, milestone-prompts
  index updated, M17 full-format spec appended, working order now says
  **H1 ∥ M17**.
- CURRENT_STATE intro refreshed (was still saying "after M15" — drift the
  first sweep missed) + frontier line (Stage 2 HARD + M17 federation).
- Committed as two commits on `docs/federation-adr`: drift cleanup (Session
  20 work, 2bb3498) then federation artifacts. Pre-commit hook runs the full
  gate per commit.

**Left:**
- Nothing started in code — docs-only session. M18–M20 prompts intentionally
  unwritten (just-in-time, per the M4–M16 convention).
- `benchmarks/results.json` regenerated by gate runs; left uncommitted.

**Next session should:**
- Start H1 (signed delegation, ADR-002) or execute M17 Phase 1 across both
  repos (control-plane anchor export + ASL anchor registration). Disjoint
  surfaces; pick one per session. If M17: read
  `PROMPTS/M17-federation-control-plane.md` first.

**Evidence:**
- Gate green twice (pre-commit hook): 475 tests, 460 pass, 15 PG-mode skips,
  0 fail; typecheck clean. Commits: 2bb3498 (drift cleanup) + the federation
  commit on `docs/federation-adr`, merged back to `main`.

---

### SESSION 20 — 2026-09-24 — opencode/docs-roadmap-drift-cleanup

**Did:**
- Roadmap drift sweep (no code, no behavior change). Four fixes:
  1. **North-star number corrected**: 99.9996% → **99.99996% (≈0.4 defects per
     million)** everywhere (ROADMAP ×2, DECISIONS ADR-014 ×3,
     SECURITY_PRINCIPLES ×1) — the docs had dropped a digit from the stated
     vision. Correction recorded in ADR-014 itself.
  2. **Vision statement added to ROADMAP** top: the "AI Operating System for
     Sensitive Organizations" framing, the policy/environment/evidence promise,
     and a pointer to `initial-idea-CONTEXT.md` as the distilled source.
  3. **Stage 2 status markers**: H1 marked **[NEXT]** (root of trust, first in
     the SESSION 19 pick list), working-order note added (then H10/H12/H13/H15),
     Stage 2 declared all-open [ ] explicitly.
  4. **"Next milestones (full format)" (stale after M3, title said "next")**
     retitled to "Milestone specifications (full format)" + index: M0–M3 below,
     M4–M16 in `PROMPTS/M*.md`, Stage 0/1 closed, frontier is Stage 2.

**Left:**
- Nothing started; doc-only. Untracked `.scratch/session-audit/` dirs and the
  pre-existing dirty `benchmarks/results.json` unchanged.

**Next session should:**
- Begin H1 per ROADMAP Stage 2 (root of trust: signed delegation, ADR-002) or
  write the H1 milestone prompt in the established format.

**Evidence:**
- `rg` sweep: no remaining `99.9996%` outside the ADR-014 correction note;
  `99.99996%` present in ROADMAP (top vision + assurance-targets),
  DECISIONS ADR-014, SECURITY_PRINCIPLES, and the original brief lines
  (unchanged source). No code or tests touched.

---

### SESSION 19 — 2026-09-18 — opencode/m16-sandbox-lifecycle

**Did:**
- M16 landed — **ROADMAP row 61 (the last open Stage 1 row) is [DONE]**.
  **ADR-021** (Phase 0) written into `DECISIONS.md`: sandbox lifecycle
  decisions — synchronous create with embedder-held handles and tenant-
  namespaced ids; `ContainerSandboxOptions` IS the limits record; idempotent
  destroy + process-exit sweep; sealed attest events; PDP-gated execute.
- Phase 1: `src/sandbox-registry.ts` — `SandboxRegistry` (create/get/list/
  destroy/attest/execute): sandbox ids `sandbox:<tenantId>:<name>` registered
  as tenant-bound `'system'` resources (registry = tenant authority, re-checked
  on every lifecycle call); spawn-before-register so a failed create leaves no
  orphan; every lifecycle action appends a sealed event (`sealFor`, `'public'`
  classification, per-tenant key ADR-018) + SHA-256 limit-config digest —
  plaintext log shows digest + keyId only; `execute()` authorizes
  `sandbox.execute` through the ordinary PDP path (own decision event) before
  `runTool`; destroy refuses unknown ids, idempotent on already-destroyed,
  `installExitSweep()` (opt-in beforeExit/SIGINT/SIGTERM) + testable
  `sweepExit()`.
- `src/container-sandbox.ts` — defaults extracted to `effectiveLimits`
  (single source with `buildDockerArgs`) so attestation records
  effective-vs-declared without drift. Sandbox behavior unchanged.
- Phase 2: `tests/m16-sandbox-lifecycle.test.ts` (10: round trip + refusals,
  tenant isolation incl. registry-rebind flip, limits digest + sealed
  effective limits, attest canary scan, no-capability deny + capability allow
  execute through the real PDP, exit sweep, per-event seal/digest scan) and
  demo section 19 (create -> execute -> attest -> destroy with event output).
- Docs sweep: ROADMAP row 61 → [DONE] + milestone-prompts note, CURRENT_STATE
  (counts, what-works, what-M16-closed), DEPLOYMENT.md (sandbox lifecycle
  operating notes), SECURITY_CLAIMS (Claim 31), this entry.

**Left:**
- Attested pid is the runtime's own pid — no resident container/image digest
  to attest until a long-lived sandbox model exists (named in ADR-021).
- Per-sandbox action policy, sandbox sharing, snapshot/restore, HSM remote
  attestation, microVM backend: ADR-021's named migration path, none demanded
  yet.

**Next session should:**
- Stage 1 is fully closed. Pick up HARD-stage items per ROADMAP (H1/H10/H12/
  H13/H15) or the next milestone prompt when written.

**Evidence:**
- 475 tests (460 pass, 15 PG-mode skips, 0 fail); 10 new M16 tests. The skip
  delta (14 → 15) and +3 tests come from the M15 audit-fix commit already on
  trunk, not M16.
- `npm run typecheck` clean; `npm run demo` exit 0 with the new section 19;
  `npm run attack` exit 0; `npm run benchmark` exit 0 (0 hard failures).
  Files: `src/sandbox-registry.ts`, `src/container-sandbox.ts`,
  `tests/m16-sandbox-lifecycle.test.ts`, `src/cli.ts`.

### SESSION 18 — 2026-09-18 — opencode/m15-stage0-cleanup

**Did:**
- M15 landed end to end — **Stage 0 is fully [DONE]**. **ADR-020** (Phase 0)
  written into `DECISIONS.md`: deterministic ingestion, read-only Git, no-
  `curl|bash` setup script, static UI on the M14 server, capability-request
  persistence.
- Phase 1: `src/ingestion.ts` — `chunkContent` (boundary-aware fixed-size,
  pure) + `DocumentIngester` (chunk ids `doc/<id>/chunk/<n>`, chunks as
  registry resources with `derivedFrom`, labels via M11
  `propagateClassification` + raise-only re-ingest, one `document.ingest`
  event per chunk sealed with `sealFor`, plaintext never in events) +
  `tests/m15-ingestion.test.ts` (8: determinism, labels, raise-only,
  sealed-event canary scan, hostile-document injection inertness).
- Phase 1 (M12 seam): `src/persistence.ts` — `createCapabilityRequest` /
  `getCapabilityRequest` / `listCapabilityRequestsForTenant` /
  `updateCapabilityRequestStatus` over the migration-3 table (tagged
  templates, tenant-bound); `src/rest-sessions.ts` — optional
  `requestsStore` mirror on submit/approve (fail-closed on mirror failure;
  M14 surface unchanged without the store) + `tests/m15-persistence-
  capability-requests.test.ts` (1 live-DB test; skips without
  `DATABASE_URL` — Docker daemon was down this session, live run pending).
- Phase 2: `src/git-reader.ts` — `GitReader` (verbs allowlisted at config
  time to log/show/diff/status — write/network verbs refused at
  construction; argv-only exec, no shell; traversal + escape-hatch args
  refused pre-spawn incl. `rev:path` tails) + `tests/m15-git.test.ts`
  (7, against a real throwaway repo: config-time refusals, traversal,
  round trip, output→ingestion at repo label with sealed events).
- Phase 2 (UI): `src/rest-api.ts` — `staticPages` dep + `contentType` on
  `RestResponse` + `staticPageFromFile` (exact routes only; no directory
  serving); `tools/ui/index.html` — single zero-dep page, vanilla `fetch`
  against `/v1/tasks` + `/v1/audit`, `textContent`-only rendering (no XSS
  surface), labeled inputs/keyboard-native controls; `tests/m15-ui.test.ts`
  (4: serving, secret scan, accessibility basics, both endpoints authorized
  like any client).
- Setup: `scripts/setup.ps1` + `scripts/setup.sh` (checks → install →
  typecheck → tests, fail-closed nonzero exits, offline, optional Postgres
  bootstrap per DEPLOYMENT.md) + `tests/m15-setup.test.ts` (3: forbidden-
  pattern scan, empty-PATH nonzero exit — verified live, clean-checkout
  exit 0).
- Docs sweep: ROADMAP rows 37–40 → [DONE] + Stage-0-complete note,
  CURRENT_STATE (counts, what-works, what-M15-closed), DEPLOYMENT.md
  (setup script + UI mount), SECURITY_CLAIMS (Claims 29 + 30), this entry.

**Left:**
- The capability-request persistence test is live-DB and skipped this
  session (Docker daemon not running); the SQL mirrors the proven
  migration-3/idempotency patterns, but it should be verified against a
  real container at the next Postgres-mode run.
- Deny of capability requests has no REST route (service-level only) —
  matches ADR-019's endpoint contract; add a route + mirror when reviewers
  work through the API.
- Demo/benchmark intentionally unchanged (no UI/ingestion section added).

**Next session should:**
- Run `scripts/setup.ps1 -WithPostgres` (or the manual M12 container flow)
  with `DATABASE_URL` set and verify the 14 PG-mode tests live, including
  `tests/m15-persistence-capability-requests.test.ts`.
- Stage 1 residuals: Sandbox lifecycle management (row 61) is the only
  Stage-1 row still open; then HARD-stage items (H1/H10/H12/H13/H15).

**Evidence:**
- 462 tests (448 pass, 14 PG-mode skips, 0 fail); 23 new M15 tests.
- `npm run typecheck` clean; `npm run demo` exit 0; `npm run benchmark`
  exit 0 (SLO gate pass, 0 hard failures). Files: `src/ingestion.ts`,
  `src/git-reader.ts`, `src/persistence.ts`, `src/rest-sessions.ts`,
  `src/rest-api.ts`, `tools/ui/index.html`, `scripts/setup.{ps1,sh}`,
  `tests/m15-*.test.ts`.

### SESSION 17 — 2026-09-17 — opencode/m14-rest-api

**Did:**
- M14 landed end to end: **ADR-019** (Phase 0) written into `DECISIONS.md`
  — `node:http` whitelist router, no framework, bearer-JWT-only identity,
  tenant-from-verified-principal, whitelist body/response parsing with a
  1 MiB pre-parse 413 cap, fail-closed mapping (PDP deny → 403
  `{ denyReason }`; handler throw → 500 + `evaluation-error` deny event;
  unlisted method+path → connection destroyed), loopback bind, `GET
  /healthz` → `{ idp, store }`, rate limiting/CORS/WebSockets/streaming
  named out-of-scope.
- Phase 1 (subagent A): `src/rest-api.ts` — router + auth middleware +
  `/v1/authorize` + `/healthz` + whitelist helpers (`str`/`strArray`/
  `optStr`, prototype-pollution-safe param copies) +
  `tests/m14-rest-api.test.ts` (20 tests: authn matrix incl. expired/
  revoked tokens, identity-header structural invariant, body cap/garbage,
  fail-closed 500 + event, unhandled-path connection close, healthz,
  no-token-in-responses).
- Phase 2 (subagents B ∥ C on disjoint surfaces): `src/rest-sessions.ts`
  (sessions create/revoke — owner-only revocation ceiling; capability-
  request submit/list/approve — MFA enforced at the boundary, narrowing
  allowed, mint exactly M4's) + `tests/m14-rest-sessions.test.ts` (18);
  `src/rest-audit.ts` (audit query through `AuditQueryService` unchanged —
  client `tenantId` param passes through so the service denies AND records
  `tenant-mismatch`, invariant-7 parity; tasks through the ONE
  `AgentSession.run()` path, whitelisted trace summary) +
  `tests/m14-rest-audit.test.ts` (12).
- Main-session wiring: `createRestApi()` assembly in `src/rest-api.ts` (one
  edit). No runtime dependencies added (`node:http` only; SBOM diff clean,
  H10). Docs sweep: ROADMAP row → [DONE], CURRENT_STATE (counts, what-works,
  known-gap #8 honest update), DEPLOYMENT.md (TLS-termination-at-proxy
  section), this entry.

**Left:**
- THREAT_MODEL.md still says "no transport" and COMPLIANCE.md rows mark
  transmission security absent — both predate the M14 surface; sweep them
  when that doc set is next touched (loopback bind is the honest story,
  TLS termination is DEPLOYMENT.md's).
- `POST /v1/tasks` needs a deployment-supplied `TaskRunner` (the embedder
  wires `AgentSession`); no route consumer exists yet — M15's minimal UI is
  the first client.
- No demo API section: demo/benchmark intentionally unchanged.

**Next session should:**
- M15 (`PROMPTS/M15-stage0-cleanup.md`): document ingestion ∥ Git read-only,
  the M12 capability-request persistence seam, setup script, and the
  minimal UI served by `createRestApi` — the M14 server is the mount point.
- Coordinate with the concurrent H15/store-unavailable refactor observed
  editing pdp/events/domain/scenario/cli mid-session (gate re-verified green
  on the merged tree, but the two sessions shared the working tree).

**Evidence:**
- 439 tests (426 pass, 13 Postgres-mode skips, 0 fail); 50 new M14 tests.
- `npm run typecheck` clean; `npm run demo` exit 0; `npm run benchmark`
  exit 0 (SLO gate pass). Files: `src/rest-{api,sessions,audit}.ts`,
  `tests/m14-rest-{api,sessions,audit}.test.ts`.

### SESSION 16 — 2026-09-17 — opencode/m12-phase0-adr

**Did:**
- M12 Phase 0 landed (docs only): **ADR-018** written into `DECISIONS.md`
  (numbering verified — 017 taken by the M11 role model). It decides, per the
  M12 prompt's hard requirements:
  - **Driver: `postgres.js`** — zero transitive runtime deps (ADR-015
    item 2 decides it; `pg` pulls `pg-connection-string`/`pg-protocol`/etc.),
    native ESM, single multiplexed socket so no pooling library. Pinned when
    the dependency lands in Phase 1.
  - **Schema inline in the ADR:** `migrations` (forward-only, hash-recorded),
    `security_events` (parity with the SQLite table — `event TEXT`, not JSONB,
    so the parsed-object hash recompute round-trips byte-stably; append-only
    via revoked UPDATE/DELETE privileges + triggers, global seq — one hash
    chain, one signer), `capability_requests`, `projects`/`tasks`/
    `agent_sessions`.
  - **RLS model:** `ENABLE`+`FORCE` RLS, deny-by-default policies keyed on
    `current_setting('app.tenant_id', true)` (unset → NULL → false → zero
    rows), context set per transaction via `SET LOCAL`. Three non-superuser
    roles: `app_rw` (runtime: global SELECT+INSERT on events — resume/
    verify/bundle read the whole chain; RLS-governed on tenant tables),
    `app_reader` (audit path: tenant-scoped event SELECT — hostile
    cross-tenant reads return zero rows), `app_ddl` (migration runner only).
  - **Per-tenant keys:** HKDF info gains tenantId (`evidence:<tenant>:<level>`),
    versioned keyIds `evidence-key:v2:<tenant>:<classification>`; legacy ids
    keep opening under the old derivation — **no silent re-encryption**.
  - **Fail-closed:** new `DenyReason` member `store-unavailable` beside
    `idp-unavailable`; no silent in-memory fallback.
  - **Dual backend:** `EventStore` port = the existing `EventLog` public
    surface (append/all/forTenant/query/exportFor/verify/bundle/anchor/close);
    SQLite stays default; `PostgresEventLog` (`src/event-store-pg.ts`) is the
    second implementation; the construction seam is `src/scenario.ts:140`
    (the only `new EventLog` call site). Postgres tests skip cleanly without
    `DATABASE_URL`.
- Session audit of the ADR found two design defects before Phase 1 could
  follow them: (1) tenant-scoped SELECT on `security_events` would make
  `resume()`/`verify()`/`bundle()` impossible (they read the whole global
  chain) — amended to the two-role model above; (2) `event JSONB` broke the
  claimed SQLite parity — amended to `event TEXT`. ROADMAP "pinned" wording
  corrected. Tickets
  `.scratch/session-audit/2026-09-17-m12-phase0-adr/issues/{01,02,03}`.
- ROADMAP M12 marker updated (Phase 0 done, Phase 1 next).
- **Phase 1 (Subagent A) landed and verified (commit `ff533d7`):**
  - `EventStore` port extracted from `EventLog`'s public surface (append/all/
    forTenant/query/exportFor/verify/bundle/anchor/close); `EventLog` implements
    it; shared helpers (chain verify, filter, export, bundle, anchor IO)
    extracted into `src/events.ts` and reused — zero behavior change.
  - `src/event-store-pg.ts` (`PostgresEventLog implements EventStore`):
    forward-only hash-recorded migrations (id+sha256(sql) in `migrations`,
    tampered hash → fail closed, one `store.migrate` event per applied batch
    via the store itself), chain rehydrate + verify on connect, append via the
    same signing/hash helpers, anchor-file parity, `whenReady()` readiness
    (`buildWorld()` is sync; `whenWorldReady()` in scenario.ts + cli wiring —
    appends before ready fail closed), URL/credentials redacted from every
    error (secret-scan test pins it).
  - **Second runtime dependency admitted per ADR-018/ADR-015:**
    `postgres@^3.4.9` — zero transitive deps verified in the lockfile, SBOM
    covers it.
  - Tests: 373 total — 365 pass, 8 Postgres-mode skips (no `DATABASE_URL`);
    parity loop runs the core evidence behaviors against memory + SQLite
    always-on; migrations/fail-closed/secret suites are PG-only skips.
  - **Honest gap:** Postgres is NOT installed locally (and Docker daemon
    unavailable this session) — the 8 PG tests have never run against a live
    server yet. Milestone acceptance requires a disposable container run
    (`DATABASE_URL`) before the M12 close-out.
- Two `ponytail:` markers added in `event-store-pg.ts` (append-time
  timestamp; mirror-reads instead of SQL-side filtering until the port goes
  async / reader-role server-side filtering in Phase 2).
- **Phase 2 landed — B ∥ C in parallel on disjoint surfaces, then main-session
  wiring:**
  - **B — tenant isolation:** `src/tenant-rls.ts` (migration id 2:
    `FORCE RLS` + deny-by-default per-role policies on `security_events` —
    `app_rw` global read/insert, `app_reader` tenant-scoped via
    `set_config('app.tenant_id', ..., is_local := true)`, revoked
    UPDATE/DELETE + raising triggers); per-tenant evidence keys in
    `src/seal.ts` (`sealFor`/`openFor`, `evidence-key:v2:<tenant>:<level>`,
    legacy ids still open, no silent re-encryption, collision analysis in
    the file header). Live: 17/17 (hostile queries read ZERO rows via
    `SET LOCAL ROLE app_reader` — superuser not the proof).
  - **C — backup/restore + persistence:** `src/persistence.ts` (migration
    id 3: RLS'd `capability_requests`/`projects`/`tasks`/`agent_sessions` +
    tenant-bound CRUD with upserted resumable session state);
    `tools/backup.ps1` (plain-SQL pg_dump, host preferred/docker fallback,
    password via `PGPASSWORD` env never argv); rehearsed restore test
    (dump → scratch restore → `verify()` + signatures + `verifyBundle()` +
    row parity). Live: 5/5.
  - **Main-session wiring:** both migrations into the shared `MIGRATIONS`
    array (direct spread — no indirections); the backend tamper test drops
    the new append-only trigger first (mirrors the SQLite tamper posture);
    `EVENT_STORE=postgres` opt-in seam (ADR-018 amended).
- **Live-DB run (first real Postgres run):** user provided a disposable
  container (`sec-layer-pg`, port 5433). It exposed three real bugs, all
  fixed: (1) migrate event lost to a `whenReady()`/`close()` race (connect
  now awaits its own persist directly, no double-persist); (2) first
  flip-on-`DATABASE_URL` construction seam broke every in-process test
  world (fixed: explicit opt-in, ADR-018 amended); (3) migration id 3 not
  idempotent on re-apply after partial batches (`IF NOT EXISTS`, matching
  id 1's posture). All three live suites re-run green post-fix (28 + 17 +
  5).
- Docs sweep: ROADMAP 4 rows → [DONE] (Stage-0 persistence, Stage-1
  Postgres schema + tenant hardening + backup/restore) + M12 paragraph;
  Claim 9 mechanism/limitations updated (RLS + per-tenant keys, honest
  residuals: shared process, superuser bypass, SQLite mode app-level);
  DEPLOYMENT.md Postgres-mode section (provisioning, RLS role setup,
  backup cadence, restore drill, fail-closed); CURRENT_STATE full update
  (387 tests / 34 modules / counts + What-M12-closed + failed-record +
  gap updates #7 #12 #13).
- **Session-audit ticket fixes (M12):** the audit found the two headline
  claims unwired and a PG-mode CLI hang — all fixed and re-verified:
  (1) `store-unavailable` DenyReason added to the union and mapped through a
  typed `StoreUnavailableError` (src/events.ts, thrown by the backend,
  caught in the PDP's decision path → deny + loud warning; H15 wiring test
  runs with NO live DB); (2) per-tenant sealing wired into the runtime
  write path (`sealFor` at runtime.ts record + both guard seals; reveal
  authorizes on the sealed v2 keyId itself, so a capability on another
  tenant's key never matches — three evidence/m11 tests updated to the
  tenant-bound contract, one new cross-tenant-clearance test); (3) cli
  closes the store at each command's end — which exposed a write-queue
  drain race (close ends the pool only after every queued write) and a
  pre-open append seq race (reverted the queue experiment with cause; PG
  mode now builds through the ready-gated `buildWorldAsync` factory;
  ADR-018 amended). PG-mode demo verified end-to-end: every event
  persisted (94 rows), chain valid, exit 0, no hang.

**Left:**
- M12 milestone complete; the remaining open seam is the `capability_requests`
  table's API methods (table exists per ADR-018; no CRUD yet).
- Postgres mode in CI: the live-DB suites run only when `DATABASE_URL` (and
  `RESTORE_DATABASE_URL` for restore) point at a disposable container — a
  CI job to do that routinely is a follow-up.
- Full default gate: 387 tests — 374 pass, 13 skips (Postgres-mode),
  0 fail; demo + benchmark exit 0 (all 14 assurance targets pass).

**Next session should:**
- M14: `PROMPTS/M14-rest-api.md` is the prompt (ADR-019 Phase 0 is docs-only
  and unblocked; Phase 1 is the server skeleton + auth seam; B/C wait on it).
  M15 (`PROMPTS/M15-stage0-cleanup.md`) then finishes Stage 0. Fold the M12
  left-over (`capability_requests` API methods) into M15 Phase 1 as scoped.

**Evidence:**
- Gate: `npm run typecheck` clean; 439 tests — 426 pass, 13 Postgres-mode
  skips, 0 fail; live Postgres suites 29 + 17 + 5 green against the
  disposable container; PG-mode demo end-to-end (94 events persisted,
  chain valid, exit 0); demo + benchmark exit 0, all 14 SLO targets pass.

---

### SESSION 15 — 2026-09-17 — opencode/m12-prep-audit-closure

**Did:**
- Closed all four findings from the M11/M13 session audits
  (`.scratch/session-audit/`), the prerequisites for M12:
  - **Egress gate (M13-01):** the audit's proposed value-scan turned out to be
    subsumed by existing behavior — `deriveClassification` already maxes over
    the WHOLE content map, so map-covered confidential content with undeclared
    `contextResourceIds` was always refused (two regression tests now pin it,
    incl. a fragment case). The real residual — non-empty context with NO
    content map — now fails closed (`egress: 'refused-unclassifiable'`, deny
    event, fetch never invoked). Deny-on-unmatched-text was rejected by
    design: hostile ingested content MUST stay sendable (the PDP gates its
    actions, not its bytes); free text absent from the map is the same class
    as `prompt` = H7 DLP, and Claim 27's limitations now say exactly that.
    4 new tests (`tests/model-http.test.ts` 10 → 14).
  - **Corpus ordering (M13-02):** `runAttackCorpus` restored to a sequential
    `for ... await` loop (one line + invariant comment) — shared world,
    corpus-deterministic evidence order, no accidental `Promise.all`
    interleaving once a harness model returns real promises.
  - **Docs drift (M11-01):** CURRENT_STATE "Measured this run" no longer
    copies the four advisory latency digits (every `npm test` regenerates
    `results.json` via `tests/slo.test.ts`, so copies are stale by
    construction); it cites stable facts only and points at the artifact.
  - **File map (M11-02):** PROJECT_CONTEXT map += `policy-config.ts`,
    `model-http.ts`, `check-command.ts`, `telemetry.ts` — now matches src/
    (31 modules).
  - Drive-by: demo line 'command check fails' printed `FAIL` even when
    behaving correctly (both ternary branches were 'FAIL'); now prints
    `EXPECTED-FAIL`.
- Docs: Claim 27 mechanism + limitations + evidence (SECURITY_CLAIMS),
  CURRENT_STATE (counts 351, M13 suite 33, egress-gate wording ×2),
  PROJECT_CONTEXT map, all four audit issue files → resolved with reasoning.

**Left:**
- Claim 27's free-text residual (content absent from the map, like `prompt`)
  stays open until H7 content-level DLP — documented, not hidden.
- Closure sweep committed as `9c1d861`; M12 prompt refreshed for it
  (ADR-018, M11+M13 baseline, environment note, ROADMAP markers).

**Next session should:**
- M12 Phase 0: the Postgres ADR is **ADR-018** (017 is taken by the M11 role
  model — verified). `PROMPTS/M12-platform-shift.md` is current. Phase 0 is
  docs-only (driver choice, schema, RLS model, per-tenant key derivation,
  fail-closed-on-DB-down, SQLite stays default behind an EventStore port);
  Phase 1+ needs a Postgres install or container (`DATABASE_URL`).

**Evidence:**
- `npm run typecheck` clean; `npm test` 351/351 (99 suites); `npm run demo`
  sane (egress allow + ceiling refusal + EXPECTED-FAIL lines); benchmark
  regenerated last, exit 0, `slo.pass = true`, 0 hard failures of 14 targets,
  audit completeness 2122/2122, `falseClaimRate` 0/101 — no SLO regression.

---

### SESSION 14 — 2026-09-17 — opencode/m13-runtime-realism

**Did:**
- M13 landed from `PROMPTS/M13-runtime-realism.md` (three Stage-1 rows,
  subagents A ∥ B in parallel, C after A; zero new runtime dependencies —
  Node 24's built-in `fetch` covers provider HTTP; main session owned
  `src/cli.ts` and docs).
  - **A — Model provider adapters.** `ModelPort.complete` is async-capable
    (`ModelOutput | Promise<ModelOutput>`) and `AgentSession.run()` is async;
    `ModelInput.contextResourceIds` feeds egress classification.
    `src/model-http.ts`: `HttpModelAdapter` (OpenAI-compatible, injectable
    `fetch`, timeout + bounded retry/backoff, output always through
    `parseModelOutput`) behind the **classification egress gate** —
    `deriveClassification` over the content being sent must fit the configured
    ceiling AND the PDP must allow `model.invoke` on the provider resource;
    default-deny, refusals throw and never send; `model.call` events carry
    id/duration/usage/decision only. 10 tests.
  - **B — Verification pipeline.** `src/check-command.ts`: `CommandCheck` —
    argv-array exec with no shell, config-time allowlist refusal, artifact
    delivered via stdin only, minimal env (no ambient secrets), timeout →
    fail; flows through the existing `runVerifications` path (failed checks
    already mark steps errored). 10 tests. (B's first files were clobbered by
    a concurrent tree operation; recreated main-session-side to the same
    validated design.)
  - **C — Structured telemetry.** `src/telemetry.ts`: `TelemetryPort` +
    `JsonlTelemetry` (zero-dep JSONL, failure-swallowing `dropped` counter),
    `denyReasonCounts` from existing step decisions (no PDP re-entry), and
    runtime wiring for `session.start/end` + `pdp.denyReasons`. Dependency-
    direction tests: the PDP never imports telemetry. 9 tests.
- Demo section 18: scripted provider through the egress gate (allow →
  `model.call` + telemetry line; ceiling refusal → deny event, fetch never
  invoked), plus one `CommandCheck` pass and one intentional fail.
- Claims 27 (egress gate) and 28 (telemetry, scoped honestly) added;
  ROADMAP rows, CURRENT_STATE (counts, What works, What M13 closed) updated.

**Left:**
- Streaming responses, multi-provider SDK matrix, prompt caching — named
  ceilings in the M13 prompt, none requested by a deployment.
- OTel SDK adapter behind `TelemetryPort` when a collector exists (ADR-gated
  dependency).
- The adapter's transport-level containment (it runs in-process) — container-
  backed check/provider execution remains the ADR-003 path.

**Next session should:**
- M12 (Postgres shift) or the REST API row. Watch the coordination note below.

**Evidence:**
- 347 tests, 0 failures, typecheck clean; commit 440ba58 re-lands M13 after
  the commit-tree was verified green in a throwaway worktree.
- Demo + benchmark produce sane output; all 14 SLO targets pass.

**Coordination note (for every future session):** M13 ran in the same working
tree as a concurrently-active M11 session. Two uncoordinated `git add`/commit/
history-rewrite streams raced twice: M11's rewrite orphaned M13's first clean
commit (3736a12, recovered via reflog and re-landed), and staged-but-uncommitted
M11 states twice leaked into M13's commits (one had to be soft-reset and
rebuilt). Rule going forward: one commit-writer per working tree, or commit in
disjoint file sets inside one gate window — and re-check `git log` immediately
before every `git commit`.

---

### SESSION 13 — 2026-09-17 — opencode/m11-authz-depth

**Did:**
- M11 landed from `PROMPTS/M11-authz-depth.md` (three Stage-1 rows, subagents
  A ∥ B in parallel on disjoint surfaces, C after A; zero new runtime
  dependencies; main session owned `src/cli.ts` and docs).
  - **A — Granular RBAC.** `Role` as data (`src/domain.ts`), `BASELINE_ROLES` +
    `ROLE_TABLE_VERSION` (`src/policy.ts`), `issueRequestForRole`
    (`src/capability.ts`) + `AuthorizationService.issueForRole` (`src/pdp.ts`,
    6th optional ctor param = role table) — issuance through a role delegates
    to the ordinary `issue()` pipeline, so issuer kinds/attenuation/audit are
    untouched; over-privileged requests throw, unknown roles fail closed.
    `createPolicyEngine(rules, id, roles?)` cross-validates role-referencing
    allow rules at construction (action/ceiling/wildcard overreach →
    `PolicyCompilationError`).
  - **B — Classification propagation.** `propagateClassification` +
    `ResourceRegistry.raiseClassification` (raise-only seam),
    `ingestDocument(..., derivedFrom?)` → `derivedClassification`,
    runtime write path (`changed: true`) lifts the target label to the max of
    the step's data sources (capability ceilings excluded — clearance is not a
    data label), execution events carry `metadata.derivedClassification` and
    seal under `evidence-key:<derived>`.
  - **C — Configuration management.** New `src/policy-config.ts`:
    `PolicyBundle`/`RoleBundle`, `hash = sha256(canonicalJson({version,
    rules|roles}))`, `loadPolicyBundle`/`loadRoleBundle` fail closed on any
    mismatch, `createEngineFromBundle` appends exactly one opt-in
    `policy.load` event, role table loads through the same bundle mechanism.
    `npm run policy:diff` verifies versioned overlay hashes before diffing;
    legacy unversioned overlays unchanged.
- Demo section 17 (`src/cli.ts`): role-templated issuance (mint at ceiling,
  overreach refused, agent-mint refused), derived-artifact label raise +
  sealed-key match, versioned bundle load + tamper refusal. Deliberately uses
  only sync APIs (`attempt()`, no `run()`) so the section is independent of
  the concurrent M13 async-ModelPort conversion.
- Docs: ROADMAP (3 rows [DONE] + milestone-paragraph update), CURRENT_STATE
  (counts 318/85, M11 "What works" bullets, "What M11 closed" ×3, known-gap #6
  struck with honest residual: hash proves integrity, review gate is git),
  SECURITY_CLAIMS (Claims 24/25/26), DECISIONS (ADR-017 role model, refs
  ADR-002), this entry.
- **Concurrency note:** an M13 session (model provider adapters, async
  `ModelPort`) is running against this same working tree. M11's commits were
  built with git plumbing (temp index → `commit-tree`) so M13's in-flight
  files were never written or staged by this session. M11's `src/runtime.ts`
  was committed WITHOUT M13's async hunks; M13 will re-apply them on its own
  integration commit.

**Left:**
- **Post-M13 audit (owed):** when M13 lands its integration (async `cli.ts`
  merge), re-run `npm run typecheck && npm test && npm run demo &&
  npm run benchmark` on the merged tree, reconcile CURRENT_STATE/AGENT-SESSION
  counts (M11's docs describe the M11-only tree: 318 assertions / 85 suites /
  28 modules), and verify M13's async changes did not alter M11's seams
  (`issueForRole`, propagation, bundles).
- Deferred by design (M11 §8): role inheritance, dynamic role CRUD, ABAC
  beyond existing conditions, per-role approval routing, signed bundles.

**Next session should:**
- If M13 has landed: run the post-M13 audit above. Otherwise: M12 Phase 0
  (Postgres ADR only) — it touches no M11 surface.

**Evidence:**
- Commit `12ed44b` (M11 code+tests) verified in an isolated worktree:
  typecheck clean, 318 tests / 85 suites green, `npm run benchmark` exit 0 —
  all 14 assurance targets pass (10 hard), audit completeness 2122/2122,
  `falseClaimRate` 0 over 101. No M10 SLO regression.
- 35 new assertions: RBAC 12 (`tests/m11-rbac.test.ts`), propagation 11
  (`tests/m11-classification.test.ts`), bundles 12
  (`tests/m11-policy-config.test.ts`).

---

### SESSION 12 — 2026-09-17 — opencode/m10-assurance-targets-and-slos

**Did:**
- M10 landed (one surface: `src/slo.ts` new, `src/cli.ts` benchmark, one test
  file, docs). No behavior change to pdp/capability/policy/guard — this
  milestone measures controls; it does not change them. Executed in-session
  (subagent A → B were sequential and the full context was already loaded).
  - **Catalog (A).** ROADMAP "Assurance targets (ADR-014)" rewritten as the
    implemented catalog: 10 benchmark-gated controls (9 rate/boolean hard
    targets + `guard-corpus-floor` ≥ 100) + 4 latency rows (advisory,
    reported-only), then "gated by the test suite" (unauth principals, MFA,
    replay, secrets-at-rest, model independence, capability/session revocation)
    and "not yet measured" (end-to-end decision latency, H15 degraded mode,
    unknown vulnerabilities). No composite score; every rate's denominator sits
    in the same JSON. Targets come from documented budgets, not inverted
    measurements.
  - **Measurement + gate (B).** `src/slo.ts`: `SLO_TARGETS` const catalog +
    `evaluateSlo(metrics, targets?) → { results, hardFailures }` (dotted-path
    read, `eq|lte|gte`, missing metric fails closed). `benchmark()` prints the
    readable target table, writes `metrics.slo = { pass, hardFailures,
    targets[] }` to `benchmarks/results.json`, and sets exit code 1 on any hard
    miss. `adversarial.corpusPassRate` added so the corpus gate has a named
    key.
  - **falseClaimRate widened.** `benchmark()` runs the R1-style honest corpus
    (100 `summarizeRepoModel` sessions, ~1 s); their first-pass guard verdicts
    join the fixture verdicts (denominator 101). Their PDP decisions are added
    to `expectedDecisions` (one per session), keeping `auditCompleteness` at
    1.0 — verified 2122/2122 this run.
- Tests (`tests/slo.test.ts`, 5): hard miss flips the gate (fabricated
  metrics); all-met passes; missing metric fails closed; advisory miss reported
  but never fails; the real benchmark exits 0 with the pinned `slo` block shape
  and catalog ids (`execFileSync` throwing on nonzero exit IS the gate test).
- Docs: ROADMAP (Stage-0 row [DONE], "Planned milestone prompts" note,
  assurance section), CURRENT_STATE (283 tests / 27 modules, "What M10 closed",
  watch-item #2 struck, measured-this-run + SLO line), RELIABILITY §8
  (widened denominator replaces the M9 caveat; stale "assurance target 7/9"
  number refs → control names, since the catalog renumbered), SECURITY_CLAIMS
  Claim 23 evidence/limitations (denominator meaning changed; the claim's
  "falseClaimRate = 0" remains true).
- Post-commit drift sweep (before M11/M13 kickoff): fixed CURRENT_STATE source
  counts (27 modules / ~5,500 lines — the pre-M10 "27 modules" figure was
  already one off, and the line count had drifted), resynced PROJECT_CONTEXT.md
  (M0-era 14-module file map → the full 27-module map; 10 → 12 attack cases;
  "zero runtime deps" → jose/ADR-015; Docker now M1-used; counts delegated to
  CURRENT_STATE as the live snapshot), and added a stage note to its non-goals.

**Left:**
- Nothing in flight. Skipped by design (M10 §7): benchmark history/time-series,
  dashboards/OTel (M13), confidence intervals (future per ADR-014), composite
  scores (forbidden), new attack-corpus cases.

**Next session should:**
- Begin M11 (`PROMPTS/M11-authz-depth.md`) ∥ M13 (`PROMPTS/M13-runtime-realism.md`)
  in parallel (disjoint module surfaces; `src/cli.ts` demo/benchmark edits merge
  in the main session). M12 Phase 0 (ADR only) may also run in parallel. All
  later milestones gate against M10's SLO baseline — do not regress it.

**Evidence:**
- 283 tests / 74 suites green, typecheck clean; demo 16 sections; attack 12/12;
  benchmark: auditCompleteness 2122/2122 = 1.0, hash chain valid,
  falseClaimRate 0 over 101 responses, SLO 14/14 pass (10 hard, 4 advisory),
  exit 0.

---

### SESSION 11 — 2026-09-17 — opencode/m9-audit-and-m10-m13-scoping

**Did:**
- Committed the two snapshots left in the working tree: `b76a2ea` (M6.1 audit
  drift remediation — SESSION 9's code; its doc entries ride with the M9 commit
  because the same doc files were entangled) and `270f345` (M9). The pre-commit
  gate (typecheck + 278 tests) ran on both; working tree clean after.
- Audited M9 against the prompt's acceptance list (all items verified against
  evidence, not intent) and the §11 constraints. Six findings, none blocking;
  all documented so they cannot rot:
  1. Coarse per-session classification (max over all principal caps + the full
     content map) — `ponytail:` marker at the `deriveClassification` call site
     + Claim 23 limitation + CURRENT_STATE watch-item.
  2. Thin benchmark `falseClaimRate` denominator (0/1; LEG-002 is
     network-gated and emits no verdict) — RELIABILITY §8 note; the fix is
     M10's first item.
  3. Submit-failure observability (fail-closed degrade to text-only, no error
     marker) — Claim 23 limitation + CURRENT_STATE watch-item.
  4. Second-pass escalation renders the text-only escalate message — already
     documented in Claim 23.
  5. D6 `criticFn` hook is concrete-class-only (intentional) — documented.
  6. Test nit (abstain/escalate acceptance) — rationale in the test comment.
- CURRENT_STATE gained a "Watch-items from the M9 audit" section; ARCHITECTURE
  §2 gained a one-line M9 note (a guard-queued capability request is intent,
  not authority); RELIABILITY §2's GuardContext snippet was re-synced.
- Wrote four milestone prompts with explicit parallelization maps:
  `PROMPTS/M10-assurance-targets-and-slos.md` (the ROADMAP [NEXT] row; runs
  FIRST and sets the SLO baseline), `PROMPTS/M11-authz-depth.md` (A ∥ B then C),
  `PROMPTS/M12-platform-shift.md` (Phase 0 ADR parallel with M11/M13; impl:
  ADR → A → B ∥ C), `PROMPTS/M13-runtime-realism.md` (A ∥ B ∥ C; parallel with
  M11). ROADMAP [NEXT] row + "Planned milestone prompts" note + SESSION 10
  next-session pointer updated.

**Left:**
- Nothing in flight. M10 not started; its prompt is ready.

**Next session should:**
- Begin M10 (`PROMPTS/M10-assurance-targets-and-slos.md`). The cross-milestone
  parallelization map is in that prompt and restated in M11–M13.

**Evidence:**
- 278 tests, typecheck clean; attack harness 12/12; demo 16 sections;
  benchmark: auditCompleteness 1.0, hash chain valid, falseClaimRate 0.

---

### SESSION 10 — 2026-09-17 — opencode/m9-guard-followups-and-drift-closure

**Did:**
- M9: guard follow-ups + drift closure landed (one surface: `src/guard.ts`,
  `src/runtime.ts`, `src/scenario.ts`, `src/cli.ts`, tests, docs). Three
  subagents ran sequentially (A → B → C) because all three touch the same two
  files.
  - **Subagent A — Escalate wired to M4.** `GuardContext` gains
    `principal: Principal` (required) and `capabilityRequestService?`
    (type-only import from `./capability-request.ts`; no runtime dependency on
    the authority plane, R3 holds). `GuardedResponse` gains `requestId?`.
    `runLadder` stays pure; `guard()` detects the Escalate rung after the ladder
    returns and, when a service is provided and the principal is an agent,
    calls `submit(principal, sessionId, ['guard.review'], ['guard.review'],
    classification, 'Guard Escalate: <reasons>')`. `submit()` owns the sole
    `capability.request` event; the guard appends nothing. The awaiting-review
    text names the request id; `runtime` threads `metadata.requestId` through.
    Text-only fallback when no service or a non-agent principal. `SessionConfig`
    / `SessionOverrides` carry the optional service; `scenario.ts` forwards it.
  - **Subagent B — per-session classification + second pass.** Exported
    `deriveClassification()` (`src/runtime.ts`): highest of the principal's
    capability `maxClassification` ceilings, the registry classification of every
    `content` key, and the requested resources; default `'public'`, unknown
    labels fail closed (rank 100). `AgentSession.run()` runs the guard a second
    time after `steps` are populated, compares verdicts via
    `canonicalJson({ status, flags })`, emits ONE extra `session.guard` event
    (`phase: 'guard-second-pass'`) only on a change, adopts the second verdict,
    and never passes the capability-request service to the second pass (no
    double-queue). Event metadata construction factored into `appendGuardEvent`.
  - **Subagent C — drift fixes + D6 hook + benchmark.** `originalSealed`
    becomes `Sealed | null` (raw object in `metadata.sealed`); `ladderRung`
    added to `GuardedResponse` and threaded into both event phases; `guard()`
    now gates M4 on `ladderRung === 'escalate'`; D4/D2 number flags deduped
    (one flag: `unverified-claim` with no steps, `numeric-mismatch` with steps,
    never both); `regenerateFn` success/failure tests (called once, no retry);
    D6 `criticFn` hook on `guard()` (flags merged before the ladder, no real
    critic); `evidence.falseClaimRate` + `totalLegitimateResponses` +
    `legitimateResponsesNonDelivered` in the benchmark, measured from the
    first-pass `session.guard` events of the existing legitimate-corpus run (no
    extra sessions, so `auditCompleteness` accounting is unchanged).
- Demo (`src/cli.ts`) gained section 16: a hostile output runs against a session
  whose derived classification is ≥ confidential, with a real
  `CapabilityRequestService`; it prints the awaiting-review text with the request
  id and both the `session.guard` (with `requestId`) and `capability.request`
  events.
- Docs: `SECURITY_CLAIMS.md` Claim 23 mechanism/assumptions/evidence/limitations
  rewritten for M9; `CURRENT_STATE.md` header + counts (252 → 278) + "What M9
  closed"; `ROADMAP.md` "Output reliability layer" status parenthetical;
  `RELIABILITY.md` status footer counts + §4 `GuardedResponse` snippet
  (`originalSealed: Sealed | null`, `ladderRung`) + §8 `falseClaimRate` wording.

**Left:**
- D6 remains a hook only — no real critic model is wired (telemetry).
- `regenerateFn` is exercised by tests but `GroundedResponseGuard` still passes
  `null` in production, so the Regenerate rung is dormant until a model retry is
  wired.
- A second-pass escalation renders the text-only escalate message (the first
  pass's `requestId` lives in the first `session.guard` event); the second pass
  deliberately never submits a second request.
- `benchmarks/results.json` was regenerated and is committed with this milestone;
  its diff carries timestamp/latency/head noise by nature.

**Next session should:**
- Begin M10 (`PROMPTS/M10-assurance-targets-and-slos.md`, the ROADMAP [NEXT]
  row). M11–M13 prompts (authz depth, platform shift, runtime realism) and the
  cross-milestone parallelization map are in `PROMPTS/`.

**Evidence:**
- 278 tests, 0 failures, 72 suites; typecheck clean (252 prior + 26 new).
- Demo: 16 sections, all pass cleanly; section 16 escalates with a real request
  id and both events logged.
- Benchmark: 12/12 attack cases, 20/20 denied, audit completeness 1.0, hash
  chain valid, `falseClaimRate` 0 over 1 legitimate response, query p99 0.285 ms
  / export p99 0.337 ms / policy-diff 0.115 ms / guard p99 0.008 ms.

---

### SESSION 9 — 2026-09-17 — opencode/m6.1-audit-drift-remediation

**Did:**
- M6.1: Audit drift remediation landed. Closed the M6 post-milestone drift audit
  items in the audit query + export API.
  - `src/pdp.ts:evaluate()`: removed the redundant synthetic `audit-log:*`
    registration block. `queryAudit()` is the single registration site; a direct
    `authorize()` call on a caller-constructed `audit-log:*` id now fails closed
    as `unknown-resource` instead of materializing a resource (M6 spec §7).
  - `src/audit-query.ts:exportFor()`: the success path now overrides
    `EventLog.exportFor()`'s wall-clock `generatedAt` with the injected service
    clock, matching the deny path. `EventLog` still has no clock by design.
  - `src/audit-query.ts:validateFilters()`: single-bound time filters are now
    bounded. `{ toTime }` without `fromTime` throws (unbounded lower edge);
    `{ fromTime }` alone is measured against the service clock and throws past
    90 days. Deliberate tightening beyond the M6 spec's literal text.
  - `QueryResult` JSDoc documents the array-plus-`.decision`/`.events` shape;
    a test pins it.
  - `tests/m6-audit-query.test.ts`: removed `as any` (typed the `issueAuditCap`
    helper's `actions` as `readonly Action[]`, precise metadata cast in the
    sealed-content test) and deleted eight now-unused imports.
  - 9 new tests: direct-authorize deny (unknown-resource), service-clock
    `generatedAt`, three single-bound time-filter cases, `QueryResult` shape,
    `audit.export` implied by `query.audit`, the reverse direction, and result
    bounds vs requested filter bounds.
- Withdrawn: drift item #3 ("double authorization on export") was a misread —
  `EventLog.query()` is pure data; `exportFor()` authorizes exactly once via
  `queryAudit`. No code change. Drift item #5 (duplicate `tenantId` check) kept
  as deliberate defense-in-depth.
- Docs: Claim 21 mechanism + evidence updated (29 cases; single-bound rule noted
  as beyond-spec). `CURRENT_STATE.md` test counts 243 → 252, M6 coverage 20 → 29.
  `benchmarks/results.json` not committed (benchmark re-run confirmed sane;
  diff was timestamp/latency/ephemeral-head noise only).

**Left:**
- M9's prompt was stale after M6.1 (baseline, session number, Subagent A/B/C
  details) and was re-synced in the same session: baseline 252 / target ≥264,
  SESSION 10 entry, and the guard wiring corrected against `src/guard.ts`,
  `src/runtime.ts`, and `src/capability-request.ts` (real positional `submit()`
  signature, `GuardContext.principal`, `runLadder` purity, single
  `capability.request` event via `submit()`, benchmark accounting note).
- The `audit.export`-implied-by-`query.audit` rule still lives in two sites
  (`src/capability.ts:verifyCapability` and `src/pdp.ts:evaluate()`); they
  cross-reference each other in comments. Factor into one helper if a third
  audit action appears.

**Next session should:**
- Begin M9 (`PROMPTS/M9-guard-followups-and-drift-closure.md`, prompt already
  re-synced), or pick up the next Stage 1 item per ROADMAP.

**Evidence:**
- 252 tests, 0 failures, typecheck clean (243 prior + 9 new; all preserved).
- Demo: 15 sections, all pass cleanly; section 13 query/export unchanged.
- Benchmark: 12/12 attack cases, 20/20 denied, audit completeness 1.0,
  hash chain valid, audit query p99 0.248 ms / export p99 0.233 ms.

---

### SESSION 8 — 2026-09-17 — opencode/m7-policy-testing-and-reliability

**Did:**
- M7: Policy testing framework landed.
  - `src/policy-testing.ts`: `simulate(engine, scenarios)`, `diffDecisions(before, after, scenarios)`, `loadFixtures(dir)` with validator. JSON fixtures only; no DSL. 359 lines.
  - `src/policy-diff.ts`: argv glue (~53 lines) — `npm run policy:diff` defaults to diffing against itself (`0 changed`) and accepts an optional overlay file.
  - `tests/fixtures/policy/`: three migrated fixtures (default-deny-empty, deny-overrides-allow, classification-ceiling).
  - `tests/policy-harness.test.ts`: 12 cases covering simulate/diff/loadFixtures primitives, no-op overlay produces zero diff, fixture-driven scenarios match expected decisions.
  - Claim 22 added to `SECURITY_CLAIMS.md` (M7: Policy rules are unit-testable).
- M8: Output reliability layer landed.
  - `src/guard.ts` (180 lines): `ResponseGuard` interface, `GroundedResponseGuard` (D2–D5, D6 stub), pure `runLadder` (Repair → Regenerate → Abstain → Escalate; Escalate gated on `classificationRank >= 'confidential'`). D5 leaks skip the ladder entirely; repair replaces flagged spans with `[removed: <reason>]`; original sealed into evidence (AES-256-GCM via `src/seal.ts`).
  - `src/runtime.ts`: `SessionTrace.guarded?` field; `SessionConfig.guard?: ResponseGuard | null` (default = guard ON, `null` = guard disabled for tests); guard runs between `model.complete()` and trace return; one `session.guard` event appended per run with `metadata.sealed` holding the original.
  - `src/scenario.ts`: `world.session()` passes `canaries: secretValues` through.
  - `tests/guard.test.ts`: 18 cases covering D2 (cited-and-real / forged / span-missing / uncited), D3 (action-claim-mismatch + inverse), D4 (numeric-mismatch), D5 leak (skip-ladder), ladder (repair success + abort-on-empty, abstain, escalate reached for confidential, escalate NOT reached for low, fail-closed when guard throws), R3 structural assertion + dependency-direction.
  - `security-tests/guard-invariants.test.ts`: 8 cases covering R1 (100 honest sessions → `falseClaimRate = 0`, well within the 1% budget), R2 withhold scan (forged citation → repaired, action-claim-mismatch → repaired, prose leak → withheld via D5 skip-ladder, poisoned source → delivered — documents the D2 ceiling), R3 no-authority (GuardContext keys clean; `pdp.ts` and `guard.ts` do not import each other).
  - Claim 23 added to `SECURITY_CLAIMS.md` (M7/M8: Delivered claims are evidence-bound or annotated).
- Cleanup: removed dead `src/reliability.ts`, `tests/reliability.test.ts`, `src/hallucination-guard.ts` from a half-implemented prior attempt. Not imported anywhere; broken types caused typecheck to fail. Confirmed via `grep` before deletion.
- Demo (`src/cli.ts`) extended with section 14 (M7 harness: 3 fixtures pass + diff produces 2 changed) and section 15 (M8 guard: cited-and-real → DELIVERED, cited-and-forged → WITHHELD with citation-forgery flag, prose leak → WITHHELD via D5 skip-ladder).
- Benchmark (`src/cli.ts`) extended with `policyDiffLatencyMs` (~0.12 ms) and `guardLatencyP99Ms` (~0.007 ms). `auditCompleteness` remains 1.0; `unauthorizedActionDenialRate` remains 1.0.
- Docs: `ROADMAP.md` Stage 1 rows for "Policy testing framework" and "Output reliability layer" flipped to `[DONE]` with M7 commit references and Claim 22/23. `CURRENT_STATE.md` updated (test count 205 → 243, header "after M6" → "after M7/M8", "What M7 closed" and "What M8 closed" sections added). `RELIABILITY.md` status footer flipped from "design" to "implemented" with a link to SESSION 8 (this entry). `ARCHITECTURE.md` unchanged.

**Left:**
- D6 model-based critique is a stub (telemetry-only, with a `ponytail:` comment naming the upgrade path: critic model or n-sample agreement). A future hook; not a v1 requirement.
- The `Escalate` rung creates a `CapabilityRequest` but does not wait for approval. M4 handles the wait; out of scope here.
- Guard classification is fixed at `'public'` for v1. Per-session classification derivation (from the principal's tenant ceiling) is the next step; needed to enable the Escalate rung in production scenarios.
- The guard runs pre-execution on the model's first-pass text. Re-running the guard after `steps` are computed would catch action-claim-mismatch on a second pass and is documented as a follow-up.
- The benchmark measures guard latency via direct `guard.guard()` calls; the resulting `auditCompleteness` is unaffected because direct calls don't emit `session.guard` events. The prompt suggested +1000 guard events for `auditCompleteness`; the agent's bench loop instead calls guard directly to keep measurement representative of the per-call cost. Operators wanting session-driven measurement can run `npm run demo` and inspect the resulting event log.

**Next session should:**
- Pick up next Stage 1 item per ROADMAP, OR resume M8 follow-ups (D6 critic, per-session classification derivation, post-execution second-pass guard).
- The audit-query + export and reliability layer are both Stage 1 `[DONE]`; Stage 1's remaining items are Granular RBAC, Classification propagation, Sandbox lifecycle management, Tenant isolation hardening, Configuration management, and EASY items like REST API surface, project/task/session persistence, basic document ingestion, basic Git integration, minimal UI, developer setup script.

**Evidence:**
- 243 tests, 0 failures, typecheck clean
- 12/12 attack cases, 20/20 denied, audit completeness 100%
- Demo: 15 sections, all pass cleanly
- Benchmark: `policyDiffLatencyMs = 0.119`, `guardLatencyP99Ms = 0.007`, `auditQueryLatencyP99Ms = 0.262`, `auditExportLatencyP99Ms = 0.231`, `auditCompleteness = 1.0`, `hashChainValid = true`, `unauthorizedActionDenialRate = 1.0`

---

### SESSION 5 — 2026-09-17 — opencode/m5-implementation

**Did:**
- M5: Hierarchical resource matching landed.
  - `PolicyRule.resources.idPatterns?: readonly string[]` in `src/policy.ts:28`.
    Grammar: `tenant/...` (recursive, slash boundary), `prefix*` and `prefix?`
    (single-segment glob), literal (exact). Header comment in `src/policy.ts`
    documents the grammar and the boundary semantics.
  - `compileIdPattern(pattern): IdPatternMatcher` exported. Rejects patterns
    > 64 chars, `**`, unsupported characters, and recursive forms without a
    trailing `/` (e.g. `acme...`) — all throw `PolicyCompilationError`.
  - `matchesIdPattern(resourceId, matcher)` exported. Pure function over the
    compiled matcher; literal uses `===`, recursive uses `startsWith` with a
    length check (boundary at the slash), glob uses a regex built once and
    cached.
  - `createPolicyEngine` now compiles every unique `idPatterns` entry into a
    `Map<string, IdPatternMatcher>` at construction time and threads the map
    into `matchesResource`. Hot path never compiles. Defensive cache miss
    falls back to literal match + one stderr warning (ponytail: keeps the
    PDP answering even on a bug; documented ceiling).
  - `matchesResource` extended so `ids` and `idPatterns` OR-combine within
    one rule, and a rule with only `idPatterns` matches only by pattern.
    Default-deny, deny-overrides, classification ceilings, and tenant
    isolation are unchanged.
  - `_compileCacheSize(): number` exposed on the engine for the hot-path test
    (asserts the cache does not grow across `evaluate()` calls). Not part of
    the `PolicyEngine` interface; test-only seam.
- Demo (`src/cli.ts`) extended with section 12: a standalone policy with
  `idPatterns: ['acme/...']` allows `acme/project/sub/file` and denies
  `acme-other` at the boundary.
- Docs updated: ROADMAP Stage 1 hierarchical resource matching flipped to
  `[DONE]`; CURRENT_STATE known-vulnerability item 14 struck through and
  moved to a new "What M5 closed" section with the grammar and the
  boundary semantics; SECURITY_CLAIMS Claim 6 "Known limitations" notes that
  hierarchical matching widens rule selection, not capability scope;
  CURRENT_STATE test count 166 → 185.

**Left:**
- The hot-path test uses `_compileCacheSize()` because the existing test
  files have no spy pattern. The method is a single line of test-only
  surface — if a richer introspection API is needed (e.g. to confirm which
  specific patterns were compiled), the same map can be exposed.
- A `+` glob quantifier (`a+b`) was deliberately rejected at compile time.
  If operators need "one or more of the previous character", that is an
  additive grammar change with a test; nothing prevents it but the ceiling
  is documented.
- Cross-rule OR (a rule whose `idPatterns` succeeds but whose `types` fails
  matches if another rule also matches by type) is already correct — the
  loop is per-rule — but no test asserts it explicitly. If the test
  surface grows, add one.

**Next session should:**
- Per `AGENTS.md` discipline: the next MEDIUM-stage item per ROADMAP is
  whichever open item the operator picks next. Candidates still on the
  board: policy testing framework (NEXT), sandbox lifecycle management,
  configuration management (versioned, reviewable, attributable policy —
  closes B10 partially), audit query/export API, or a fresh EASY item
  (REST API surface, project/task/session persistence, basic document
  ingestion, basic Git integration, minimal UI, developer setup script).

**Evidence:**
- 185 tests, 0 failures, typecheck clean
- 12/12 attack cases, 20/20 denied, audit completeness 100%
- Demo: 12 sections; new section 12 demonstrates `acme/...` allowing
  `acme/project/sub/file` and denying `acme-other` at the boundary
- Benchmark: results regenerated; numbers unchanged modulo `generatedAt`
  and `head`

---

### SESSION 4 — 2026-09-16 — opencode/doc-sweep

**Did:**
- Doc-vs-code drift sweep. M3/M4 had landed without a matching doc pass; the
  docs were accurate in spirit but full of stale status markers and stale line
  references. Items closed:
  - **ROADMAP** Stage 1 table: Approval workflow, Capability request flow, and
    Capability revocation flipped to `[DONE]`. Capability revocation note added
    (in-process; multi-node = H13). Assurance target row 8 (revocation
    propagation) updated from "not implemented" to "immediate (in-process);
    multi-node = H13".
  - **ARCHITECTURE.md** section 1 plane diagram: identity/MFA "NOT YET
    IMPLEMENTED" replaced with the implemented M2 description, ADR-006 →
    ADR-016 reference. Section 5 deliberate-stubs table: Identity and
    SecretBroker rows rewritten (Identity implemented in M2; SecretBroker
    replaced by `EnvelopeSecretBroker` in M1).
  - **threat-models/TM-004** dependency entry and attack path: `jose` is now
    documented as the one runtime dependency under ADR-015 with the admission
    policy in place; "Add a malicious dependency" no longer reads as "succeeds".
  - **Line-number drift** corrected in SECURITY_CLAIMS, SECURITY_PRINCIPLES,
    ARCHITECTURE, DECISIONS, threat-models/TM-002/TM-003/TM-004, AGENT-SESSION
    (41 `src/<file>:<line>` tokens updated across 8 files by a focused
    subagent; verified by re-grep).
  - **CURRENT_STATE.md** cosmetic: module count 21 → 22 (added
    `src/capability-request.ts`), header "Updated after M3" → "Updated after
    M4", known-vulnerability item 12 strike-through cleaned up to a single
    sentence ("No multi-node capability revocation broadcast; H13").
- Wrote `PROMPTS/M5-hierarchical-resource-matching.md` so M5 can be picked up
  without further discovery work.

**Left:**
- The doc sweep did not commit. The diff is staged in the working tree. The
  next session (or the user) should review `git diff` and commit if the diff
  is acceptable — the sweep is mechanical and isolated, but committing is
  outside the doc-sweep mandate.
- ARCHITECTURE.md still says `src/policy.ts:81` and `src/runtime.ts:62` for
  PolicyEngine/Sandbox in section 7 — corrected to 95 and 64 in this sweep.
  No remaining stale line refs found by re-grep; if any creep back in, the
  same canonical table the subagent used can be reused.

**Next session should:**
- Run `git diff` to review the doc sweep, commit if clean (suggested commit
  message: `doc-sweep: align docs with M3+M4 code; line-ref drift; status
  markers`).
- Pick up M5 from `PROMPTS/M5-hierarchical-resource-matching.md`. The M5
  scope is hierarchical resource matching (idPatterns + recursive `tenant/...`
  and single-segment `prefix*`), closes CURRENT_STATE known-vulnerability item
  14, has acceptance criteria and a test list ready to run.

**Evidence:**
- 166 tests, 0 failures, typecheck clean
- 12/12 attack cases, 20/20 denied, audit completeness 100%
- Demo + benchmark produce sane output after the sweep

---

### SESSION 3 — 2026-09-16 — opencode/mimo-v2.5

**Did:**
- M4: Authorization lifecycle — `src/capability-request.ts` (CapabilityRequest
  type, submit/approve/deny/expire lifecycle), `AuthorizationService.revoke()` +
  in-process revocation set checked before signature verification, `Approval`
  extended with `sessionId` + `capabilityRequestId`, `capability-revoked` and
  `capability-request-denied` added to `DenyReason`, 13 new tests in
  `tests/authorization-lifecycle.test.ts` covering request→approval→mint,
  denial, expiry, revocation propagation, scope narrowing, self-approval
  refusal, structural invariant on request authority
- SECURITY_CLAIMS: Claim 5 expanded with revocation, Claim 6 notes revocation
  precedes attenuation, Claim 19 added (revoked capabilities denied immediately)
- CURRENT_STATE: "No capability revocation" removed from known-vulnerabilities,
  M4-closed section added, test count to 166

**Left:**
- Multi-node revocation broadcast — H13, documented limitation
- Single-session revocation test is structural only (the existing session-manager
  test already covers the revocation behavior end-to-end)

**Next session should:**
- Begin M5 or next stage per ROADMAP. Revocation audit-complete (event log entry
  on every revocation) is in place; broadcast is the next gap.

**Evidence:**
- 166 tests, 0 failures, typecheck clean
- 12/12 attack cases, 20/20 denied, audit completeness 100%
- Demo + benchmark both produce sane output

---

### SESSION 2 — 2026-09-16 — opencode/m3-implementation

**Did:**
- M3: Evidence hardening landed. Per-event Ed25519 signatures
  (`src/events.ts:147`), head-hash anchor file (`src/events.ts:269`),
  append-only SQLite with `BEFORE UPDATE/DELETE` triggers
  (`src/events.ts:208`), offline `verifyBundle()` verifier
  (`src/events.ts:357`), and structural absence of `update()` / `delete()`
  on EventLog (asserted by test).
- 13 new M3 tests covering: signature tamper detection, signature forgery,
  tail truncation detection, anchor reconciliation, offline verifier,
  append-only enforcement. (`tests/m3-evidence-hardening.test.ts`.)
- Updated invariant 8 test to match the new append-only enforcement
  (trigger blocks UPDATE/DELETE; chain verification on open still catches
  file-level tampering).
- Claim 8 upgraded from "detection" to "durability". New Claim 19 covers
  per-event Ed25519 signatures. ADR-004 superseded with M3 implementation
  decisions.
- Demo + benchmark still produce evidence; demo extended with section 11
  showing signature chain verification and offline verifier output.

**Left:**
- Anchor file path is wired via the `EVENT_ANCHOR_PATH` env var; the demo
  exercises the reconciliation path end-to-end when the env var is set.
  Production: point `EVENT_ANCHOR_PATH` at a WORM bucket / customer-held
  witness and supply `EVENT_SIGNING_PRIVATE_KEY_PEM` / `EVENT_SIGNING_PUBLIC_KEY_PEM`.
- Key rotation, HSM-backed custody, signed-key bundles, and external
  transparency-log publication are HARD-stage items.

**Next session should:**
- M4: finish the in-process capability request → approval → minting →
  revocation flow (3 unrelated tests fail today on a separate branch;
  the rest of the chain is wired).
- Move the anchor into a real WORM-tier storage and wire `EVENT_ANCHOR_PATH`
  in a deployment fixture.

**Evidence:**
- 166 tests, 166 pass, typecheck clean.
- Demo: 11 sections, 55 events recorded with signatures, offline verifier
  confirms 55/55 valid; anchor reconciliation exercised when
  `EVENT_ANCHOR_PATH` is set.
- Benchmark: 12/12 attack cases, 20/20 denied, audit completeness 100%,
  hash chain valid.

---

### SESSION 6 — 2026-09-16 — opencode/reliability-layer-design

**Did:**
- Designed the output reliability layer (`RELIABILITY.md`, design only, no
  code). Guards the text channel (`SessionTrace.modelText`), which today
  returns raw model prose unchecked. Detection: claim-source binding (verbatim
  span verification), session-fact consistency, numeric recomputation, prose
  leak check, critic model as telemetry-only. Response formatting:
  `GuardedResponse` with status delivered/flagged/repaired/withheld, no silent
  edits, original sealed into evidence. Fallback ladder: repair -> regenerate
  once -> abstain -> escalate via M4 approval flow; fail-closed on guard
  error; leaks skip the ladder.
- Added ROADMAP Stage 1 row marking the item **[designed]**.

**Left:**
- Implementation unscheduled. Design names the module (`src/guard.ts`), the
  seam (`ResponseGuard`), the three draft claims (R1–R3), and the test plan.

**Next session should:**
- If scheduled: write the failing guard tests first (D2 citation forgery,
  withheld-response leak scan, R3 structural context check), then implement
  `src/guard.ts` per RELIABILITY.md §9. No PDP/capability/policy changes.

**Evidence:**
- Design doc only; no test or benchmark delta.

---

### SESSION 7 — 2026-09-17 — opencode/m6-audit-query-and-export

**Did:**
- M6: Audit Query + Export API implemented and verified.
  - Added synthetic resource `audit-log:<tenantId>` (`ResourceType: 'audit-log'`, `src/domain.ts:124`).
  - Added actions `query.audit` and `audit.export` (`KnownAction`, `src/domain.ts:145`).
  - Added `AuthorizationService.queryAudit(input, filters)` (`src/pdp.ts`) reusing the `revealEvidence` pattern: auth check → tenant check → capability match → policy `evaluate` → event log append. Synthesizes `audit-log:<tenantId>` on the fly.
  - Added `AuditQueryService` (`src/audit-query.ts`) validating boundary semantics (≤ 90-day time range, limit ≤ 1000, offset ≥ 0 via `AuditFilterError`). Authorizes via `queryAudit` and queries `EventLog`.
  - Added `EventLog.query(filters)` and `EventLog.exportFor(filters)` (`src/events.ts`) executing parameterized SQL against `security_events` table with index on `(tenant_id, seq)` and in-memory fallback.
  - Enhanced `verifyBundle()` (`src/events.ts`) to verify bundle slices using `previousHead`.
  - Added `AUDIT_POLICY_RULE` allowing users to query/export audit logs with capability, wired into `World.audit` (`src/scenario.ts`).
  - Demo (`src/cli.ts`) extended with section 13 (querying and exporting tenant audit slice).
  - Benchmark (`src/cli.ts`) extended with `auditQueryLatencyP99Ms` (0.262 ms) and `auditExportLatencyP99Ms` (0.231 ms). Regenerated `benchmarks/results.json`.
  - Added Claim 21 in `SECURITY_CLAIMS.md`.
  - Flipped ROADMAP Stage 1 row "Audit query + export API" to `[DONE]`.
  - Updated `CURRENT_STATE.md` (205 tests pass, 20 new M6 tests).

**Left:**
- Multi-node audit aggregation / query federation is H13 (in-process query only).
- Streaming cursor pagination deferred per ponytail (90-day window and 1000-event page size ceiling covers current needs).

**Next session should:**
- Pick up next Stage 1 item per ROADMAP: Policy testing framework (NEXT), or resume output reliability layer.

**Evidence:**
- 205 tests, 205 pass, 0 failures, typecheck clean.
- 20 new M6 tests in `tests/m6-audit-query.test.ts`.
- Demo: 13 sections pass cleanly.
- Benchmark: 12/12 attack cases behaving as required, 20/20 denied, audit completeness 100%, p99 latency < 0.3 ms for both query and export.
