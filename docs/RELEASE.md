# Release readiness

Three different releases. They have different bars, and conflating them is how
projects ship something they cannot support.

| Release | Meaning | Status |
| --- | --- | --- |
| **Source** | someone can clone, read, build and run it | **released 0.3.0** (2026-12-06), tag `v0.3.0` at `b5d91da` |
| **Package** | `npm i @kcpatt27/aisl` works | **released 0.3.0** on npm (2026-12-07) |
| **Service** | someone else runs it exposed to a network | **conditionally ready**: an embedder must wire `RestApi`; no `serve` command, no CLI host, and in-process TLS is absent |

---

## Source release - released 0.3.0

- [x] `npm run typecheck && npm test`: 983 tests, 961 pass, 0 fail, 22
      Postgres/Docker-mode skips (2026-12-06)
- [x] Full Postgres 16 serial (`--test-concurrency=1`): 997 tests, 996 pass,
      0 fail, 1 environment skip (restore rehearsal needs `RESTORE_DATABASE_URL`)
- [x] `npm run demo` and `npm run benchmark` run clean; the SLO block passes;
      the benchmark records the v3 Merkle and incident bundle v2 costs
- [x] `node scripts/pack-release.mjs`: 298 entries, 5.2 MB source archive,
      forbidden: none
- [x] Signed build manifest: `artifacts/build-manifest.json` +
      `build-manifest.sig.json`, Ed25519 + ML-DSA-87, `build verify` passes
- [x] Tag `v0.3.0` at `b5d91da`; `main` and the tag are pushed to `github`
- [x] GitHub release: https://github.com/rflabs-ai/aisl/releases/tag/v0.3.0
      (2026-12-06; public keys, manifest, and sidecar attached)
- [x] Tags: `v0.1.0`, `v0.1.1`, `v0.1.2`, `v0.2.0`, `v0.3.0`

0.3.0 is the breaking evidence-format release: v3 checkpoints are the default,
the incident bundle is v2 (hybrid suite plus optional checkpoint inclusion), and
`AuditExport` is deprecated as evidence. A 0.2.0 reader refuses v3 and incident
bundle v2; upgrade verifiers before signers write them.

## Package release - 0.3.0 published

The 0.3.0 tarball is published and the installed CLI passes the packaging
test.

- [x] `files` allowlist: 161 files, 1.66 MB unpacked, 427 kB packed. Ships
      `dist`, `src`, `bin`, `tools/manifests`, `security-attacks`,
      `security-fixtures`, `tests/fixtures/policy`, `artifacts/sbom.json`, and
      `npm-shrinkwrap.json`. Ships `LICENSE`, `NOTICE`, `README.md`,
      `SECURITY.md`. No `docs/`, `PROMPTS/`, `security-tests/`, `.build-keys/`,
      or `.scratch/`.
- [x] Extracted tarball runs: `node node_modules/aisl/bin/aisl.mjs demo` exits
      0 from the installed layout (asserted in
      `tests/packaging-installed-cli.test.ts`).
- [x] `npm publish` as `@kcpatt27/aisl@0.2.0` (2026-12-03) and 0.3.0
      (2026-12-07; integrity
      `sha512-iF6LIjIj13c0gJlbxE/Nr+pqPGvvghKSQZsYfAadRbBa6V4UULF2e8YpTN9cteLQIJxUr9iwtvltqXl/MtgECQ==`,
      shasum `17cf3a3072158681f02fc2686a37b6d14e77e234`).

**Manifest limit:** the signed build manifest covers the tracked source tree,
not the npm tarball. The tarball ships only `artifacts/sbom.json`; it does not
ship `build-manifest.json`, its sidecar, or the public keys. Publish the public
keys and fingerprints with the GitHub release, verify the tarball with the
registry integrity, and use npm provenance if the publisher supports it. Do not
claim the build manifest verifies the npm tarball.

**Post-tag docs:** the crypto-posture and release-readiness corrections in this
file landed after `v0.3.0` was tagged. The signed source release is the tag; the
corrections are on `main`. A 0.3.1 can carry the package-level manifest and keys
or a signed tree that includes the corrections; do not move `v0.3.0`.

## Crypto posture (2026-12-06)

- **Ed25519 is not known broken classically.** NSA PP-26-4956 excludes EdDSA
  from CNSA 2.0; NIST IR 8547 deprecates the EdDSA family after 2030 and
  disallows it after 2035. The migration is a compliance and deprecation
  response, not a break response.
- **Do not claim CNSA 2.0 compliance.** EdDSA is not approved in CNSA 2.0.
  ML-DSA-87 is the approved signature algorithm, and it is what carries the
  post-quantum guarantee. Against a quantum adversary Ed25519 falls to Shor's
  algorithm, so the hybrid suite is not a two-algorithm post-quantum guarantee.
- **Per-event signatures are Ed25519 and not post-quantum.** The PQ binding is
  the bundle, checkpoint, incident bundle, manifest, descriptor, grant, and the
  v3 inclusion proofs.
- **One key directory is one trust domain.** The release manifest uses the
  dev-key tier documented in `DEPLOYMENT.md`: working copy in `.build-keys/`,
  encrypted backup on `F:`; a production key ceremony (HSM/KMS, dual control)
  remains a HARD-stage item.
- **Lattice research is monitored, not a release blocker.** The December 2026
  papers target ML-DSA; no break was found, and the CIRG assessment puts the
  attack cost out of reach. Keep ML-DSA-87.
- **Daybreak is not a post-quantum product.** OpenAI's Daybreak is a
  cybersecurity product line. The "paid to fear monger" allegation is
  unresolved: lobbying is reported, but no funding or paid placement was
  verified.

## Service release - conditionally ready

From safety ticket 04. Both items are closed in code:

- [x] **Fail closed on missing keys in production.** `src/key-policy.ts` refuses
      to start the REST server or open a persistent event store without the
      durable keys the evidence plane needs, and names each missing variable
      plus how to produce it. `AISL_ALLOW_EPHEMERAL_KEYS=1` is the explicit,
      warned override for a throwaway instance. The demo still runs with zero
      environment variables.
- [x] **TLS at the edge.** `RestApi` terminates TLS when given `tls: { key, cert }`, and refuses a non-loopback bind without it, before a socket exists. `localhost` is not treated as loopback: the OS resolves it, so it can point anywhere.

The honest sentence is: *safe to run locally; exposing it needs TLS material and
a reverse proxy that owns rate limits.*

---

## When you flip it

The source and package releases are published. The notes-vault row and the
announcement remain.

1. [x] `npm publish` from tag `v0.3.0` (2026-12-07; manual build with
   `--ignore-scripts`; the tree had already passed the full gate).
2. [x] Create the GitHub release with the public keys/fingerprints and the
   manifest (2026-12-06; tarball/manifest limit stated).
3. [ ] Update the notes-vault `RELEASES.md` row (operator-owned).
4. [ ] Clean-clone test in a temp directory: clone, install, `npm run demo`,
   `npm test`. This is the closest thing to a stranger who will not read the
   docs.
5. [ ] Announce, then send five pilot messages the same day.

If the week gets tight, the order of importance is: publish the tarball, write
the release notes with the honest residuals, then announce.

## What "done" means here

A release is not done when the code works. It is done when a stranger can tell
what it does, what it does not do, how to report a problem, and why they should
not trust it more than the evidence supports. Most of the work above is that
last part, and it is the part that gets skipped.
