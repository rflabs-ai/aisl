# TM-004 — Supply chain, operators, and evidence integrity

## Scope

Everything that can change what the system *is*: dependencies, the policy set,
the event signing key set, the event store, and the people who administer them.

## Adversary

A compromised dependency, a malicious or coerced operator, or an attacker who
has already gained write access to infrastructure.

## Entry points

1. `npm install` — dependencies (`typescript`, `@types/node` dev-only; one runtime
   dep `jose` admitted under ADR-015 with pinning, lockfile, SBOM policy, and a
   maintainer review gate).
2. The policy set, which is TypeScript compiled into the process.
3. `CAPABILITY_SIGNING_KEY` and its storage.
4. The SQLite event store.
5. Direct code change.

## Attack paths

| Path | Expected outcome today |
| --- | --- |
| Edit a policy rule to allow anything | **succeeds** — no signature, no attestation |
| Steal the signing key | forge capabilities; detection depends on audit review |
| Rewrite the event log in place | **detected** by chain + signature verification; SQLite UPDATE/DELETE refused by append-only triggers |
| Delete the event log entirely | **detected** when the bundle is reconciled against the head-hash anchor file (and the anchor is on a different trust domain); still **succeeds** as a destruction if both store and anchor are on attacker-controlled storage |
| Rewrite the event log AND its local anchor consistently (the attacker holds both event private keys) | **detected since H11 (ADR-031)** when at least one anchor sink or the operator-held checkpoint is off-host: multi-source reconciliation reports binding mismatches, an anchor source ahead of the bundle (`truncation`), and cross-source disagreement (`fork`); a v2 `asl-anchor-checkpoint` (Ed25519 + ML-DSA-87, suite in the signed body) refuses a truncated or rewritten chain even when the rewrite is fully re-signed (probe-proven), and its digest binds the previous checkpoint's full signature set. A v3 checkpoint (ADR-047) additionally signs an RFC 6962 Merkle root over at most 1,000 event hashes and carries one inclusion proof per batch event in `asl-evidence-inclusion`, so per-event inclusion is Merkle-bound under one post-quantum signature per batch, not per-event ML-DSA; a re-signed wrong root, a tampered event, or a proof from another batch refuses. The incident bundle (`incident preserve`) is v2 by default with the same suite over its digest-covered body and optional v3 checkpoint inclusion proofs, so the archived incident artifact is not the Ed25519-only weak link; a window outside the supplied batches is recorded `partial` with the uncovered ranges. v1 checkpoints and bundles are legacy and refused without `allowLegacy`, so a downgrade is not a silent path. Still **succeeds** when the attacker controls the store, every witness/checkpoint, AND both keys (or breaks both algorithms). |
| Add a malicious dependency | **detected/limited** by the supply-chain gate (H10/ADR-024): exact pins, sha512 integrity + registry-pinned resolved URLs verified per lockfile entry, deterministic SBOM diffed against the committed `artifacts/sbom.json` baseline, and the `ADMITTED_RUNTIME_DEPS` allowlist — a new runtime dep fails the gate until an admission ADR lands in the same reviewed PR. A malicious update to an already-trusted dep is the residual (a version bump is a visible diff; content compromise inside a trusted version is outside this control). |
| Direct code change | **detected/limited** since H10 (ADR-024): the v2 signed build manifest binds `treeDigest` (git blob SHAs over all tracked files, outputs excluded), `sbomDigest`, and the gate result under an Ed25519 + ML-DSA-87 suite; `build verify` recomputes and refuses stale-source/stale-dependencies/bad-signature/gate-not-passed/missing-signature at deploy, and a v1 manifest requires `allowLegacy`. Before a manifest exists, or with both signing keys compromised, this path **succeeds**; that is the residual. |
| Replay an old signed update (roll back to a vulnerable version) | **detected/limited** since H12 (ADR-025): the v2 signed update descriptor (Ed25519 + ML-DSA-87) must chain to the v2 build manifest against the live tree AND beat the persisted high-water mark; a perfectly signed, stale descriptor is refused (`rollback-blocked`) and the mark never lowers, including under emergency rollback (the signed, single-use v2 grant cannot re-open a burned version). A v1 descriptor or grant requires `allowLegacy`. Residual: an attacker who can delete the per-instance state file resets the mark; protect it like the manifest. |
| Serve an unsigned update | **detected** since H12 (ADR-025): `update verify`/`update apply` refuse missing descriptor, missing signature, missing key env, and bad signature with distinct reasons — no path prints applied without the full chain. |
| Contain a live incident (revoke a capability/session, freeze issuance, preserve evidence) | **mitigated/limited** since H13 (ADR-026): one `incident engage` freezes issuance + authorization (`incident-frozen`), revokes every registered capability + session in scope, and broadcasts through the multi-writer revocation channel (pull ≤ 1 s default, forced on issuance); `preserve` pages past the M6 cap into an offline-verifiable `asl-incident-bundle` v2 (hybrid suite plus optional v3 checkpoint inclusion, `full`/`partial` window recorded). Residual: poll-based propagation, a channel writer can freeze (DoS is the H15 accepted trade), in-memory freeze state lost on restart without the Postgres channel, inclusion only for supplied batches, and the ROADMAP residual that the response can be slower than the attack. |
| Administrator mints a broad capability | succeeds and is logged |

## Controls

- Hash-chained events detect *modification*; Ed25519 per-event signatures
  detect *forgery without the signing key*; v2 bundles and v2/v3 checkpoints
  add an ML-DSA-87 signature over the same canonical body, so a v2/v3 artifact
  is forged only by breaking both algorithms or holding both private keys; a
  v3 checkpoint's Merkle root (ADR-047, `src/merkle.ts`) gives every batch
  event an RFC 6962 inclusion proof under that one per-batch signature, so
  per-event inclusion does not need per-event ML-DSA. The head-hash
  anchor file plus
  append-only SQLite triggers raise the bar from "edit one row" to "edit
  one row and one file in lock-step".
- External anchoring (`src/anchors.ts`, H11/ADR-031): every head is published
  to operator-configured sinks (HTTP witness or a second file path) without
  blocking an append; `verifyAnchoredEvidence` reconciles any number of
  sources (binding, head coverage, truncation, fork) and reports a
  no-source bundle as `unanchored`; `createCheckpoint`/`verifyCheckpoint`
  produce an operator-held, signed anchor that catches a fully re-signed
  rewrite; timestamp regressions are reported as anomalies; legal holds are
  signed `evidence.hold`/`evidence.release` events with a tenant-bound ledger
  and no delete path at any layer. Residual: an attacker who controls the
  store and every witness/checkpoint, and witness-operator collusion.
- Capability signatures detect *forgery without the key* (`src/capability.ts:110`).
- Every issuance is logged with provenance (`src/pdp.ts:85`).
- Runtime dependency count is two (`jose`, `postgres`), exact-pinned, each
  admitted by an ADR (ADR-015, ADR-018) and enforced by the supply-chain gate
  (`src/supply-chain.ts`, H10): SBOM diff vs the committed baseline, sha512
  integrity, registry-pinned resolved URLs, and the code-enforced
  `ADMITTED_RUNTIME_DEPS` allowlist.
- The v2 signed build manifest (`artifacts/build-manifest.json` +
  `build-manifest.sig.json`) binds
  source, dependencies, and gate result under an Ed25519 + ML-DSA-87 suite; deploy
  verifies every entry before start (DEPLOYMENT.md). v1 metadata (`.sig`) is
  legacy behind `allowLegacy`. Residual: key custody is an env var until
  ADR-008's KMS path; no transparency log (H11/Stage-3).
- The v2 signed update channel (`src/updates.ts`, H12/ADR-025) consumes that
  manifest: descriptor suite → embedded manifest suite verified against the live
  tree →
  the persisted high-water mark, which never lowers. Rollback exists only as
  a signed, single-use, backward-only grant; promotion through canary stages
  needs an explicit health pass and a failed pass halts stickily. Residual: a
  signed-but-malicious release, a caller-supplied health signal, and state
  file custody (code-written, atomic, gitignored per instance).
- The incident-response plane (`src/incident.ts` + migration 4, H13/ADR-026):
  freeze + bulk revoke at the two chokepoints, a multi-writer append-only
  revocation channel beside the single-writer event chain, and paged
  preservation bundles that verify offline (v2 digest + hybrid suite +
  per-event Ed25519 + checkpoint inclusion, or v1 under `allowLegacy`). The
  channel carries control-plane records only — no secrets, no
  claim content; each node's signed event log remains the evidence of record.
- The third-party attack surface in production is small but not nil; the
  residual is what `jose` and `postgres` themselves do.

## Assumptions

- Operators are honest but fallible. **This is known to be insufficient** for
  high-assurance deployments.
- The filesystem and database are not adversarially mutable at rest *unless*
  the anchor file is on a different trust domain; since H11 at least one
  anchor sink or the operator-held checkpoint lives outside the runtime's
  trust domain.

## Failure modes

- Chain + signature verification proves internal consistency with cryptographic
  attribution. An attacker with host access can still rewrite both the
  SQLite store and the anchor file *consistently* if they hold both event
  private keys. H11 (ADR-031) makes that detectable with an off-host sink or
  checkpoint (the re-signed rewrite fails the checkpoint; two sources
  disagreeing is a fork), but an attacker who controls every witness and
  checkpoint leaves nothing to disagree with. v2 anchors require both
  signatures; v1 artifacts are refused by default, so stripping the ML-DSA
  half is a downgrade attempt, not a valid artifact.
- No transparency-log publication yet (HARD stage); witness-operator
  collusion / split-view is not detectable by reconciliation alone.
- No separation between "can deploy" and "can read data".

## Test methodology

Invariant 8 (tamper detection); `tests/m3-evidence-hardening.test.ts`
(v2 suite verification, signature tamper, tail truncation, v1 legacy opt-in,
anchor reconciliation, offline verifier,
structural API check); `tests/m18-signature-suite.test.ts` (suite primitives)
and `tests/signing-keys.test.ts` (key resolution and no-ephemeral rule);
`tests/policy.test.ts` deterministic evaluation;
benchmark reports `hashChainValid` and `auditCompleteness` on every run;
`tests/h10-supply-chain.test.ts` (SBOM determinism + drift gate, pin/integrity
refusals, tree-digest staleness, manifest sign/verify fail-closed);
`tests/h12-secure-updates.test.ts` (descriptor signature fail-closed, chain
vs live tree, anti-rollback mark holds under replay, signed single-use
rollback, sticky canary halt, no key material in state/refusals);
`tests/h13-incident-response.test.ts` (kill switch immediate + audited,
tenant/global scope, lift does not restore revoked authority, two-node
interval-bounded propagation, forced issuance sync, cursor-0 replay,
single-target records, channel-outage `broadcastOk=false`, REST sync hook,
paged preservation past 1000 events, tampered-bundle refusal, no secrets on
incident surfaces) and `tests/h13-incident-bundle-v2.test.ts` (v2 suite,
dropped signature, re-signed tampered event, Ed25519-only reader, preserve
refusal without both keys, v1 legacy, full/partial inclusion, foreign proof,
wrong root, missing proof, head binding) and
`tests/h13-revocation-pg.test.ts` (migration DDL
invariants + live two-instance broadcast, append-only privilege, hostile-row
refusal; skip-clean without `DATABASE_URL`); `tests/h11-tamper-evident-evidence.test.ts`
(external sink fan-out + failure isolation + token redaction, witness
protocol shape validation, anchor binding/truncation/gap/fork/unanchored-tail,
timestamp anomaly reporting, checkpoint refusal of truncation and full
re-signed rewrites, checkpoint chaining/fork, federation head rehydration,
legal holds with cross-tenant refusal and structural no-delete checks).

## Residual risk

MEDIUM when the anchor file and store share the runtime's trust domain and no
checkpoint is taken; LOW when an H11 witness or operator-held checkpoint is
off-host and honest: a re-signed rewrite fails the checkpoint and a witness
ahead of the bundle exposes truncation. An attacker who controls the store
AND every witness and checkpoint leaves nothing to reconcile against;
witness-operator collusion / split-view requires multi-party public
transparency logs (HARD stage). A v2 anchor also requires both event private
keys or a break of both algorithms. Closing the remaining gap requires
hardware-backed keys, signed-key bundles, periodic transparency-log
publication, and dual control for policy changes, none of which is a
software feature alone.
