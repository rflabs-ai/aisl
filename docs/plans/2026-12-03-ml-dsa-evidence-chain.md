# Plan: chain Ed25519 and ML-DSA-87 in the aisl evidence plane

Revision 2, 2026-12-03. Supersedes revision 1 after EGM review.
Tickets: `tickets/24-crypto-agility-ml-dsa.md`, `tickets/25-signature-suite-chain.md`.
Target: Node >= 24.18.0. Native ML-DSA-87 requires OpenSSL 3.5.
Status: shipped in 0.2.0. The phase-2 per-event gap was resolved after the
release: a v3 checkpoint signs an RFC 6962 Merkle batch root and
`asl-evidence-inclusion` carries one proof per event (ticket 27, ADR-047).
This plan remains the v2 implementation of record.

## 0. Review disposition

This revision resolves the three EGM reviews. The mapping is at the end of the
document (section 12). The binding decisions are:

1. Legacy verification is opt-in, never the default.
2. One authoritative suite per artifact, inside the signed body.
3. The verifier has its own minimum suite, independent of the artifact.
4. No ephemeral ML-DSA key for a production write.
5. The key policy is suite-aware.
6. The v2 checkpoint digest binds the previous checkpoint's full signature set.
7. A v2 descriptor embeds a v2 manifest; no cross-version.
8. The Node floor is `>=24.18.0`, and the package is public, so this is 0.2.0.

## 1. Goal

Every new aisl authenticity anchor carries one signed suite, defaulting to
Ed25519 + ML-DSA-87. Both signatures must verify. A forger must break both
algorithms or hold the signing host (both private keys). v1 artifacts remain
readable only with an explicit legacy opt-in.

Scope:

- evidence bundles: `bundleFromEvents`, `verifyBundle`
- evidence checkpoints: `createCheckpoint`, `verifyCheckpoint`
- build manifests: `signManifestV2`, `verifyManifest`
- update descriptors: `signUpdateV2`, `verifyDescriptor`, `verifyUpdate`, `applyUpdate`
- rollback grants: `signRollbackGrantV2`, `rollbackUpdate`

Non-goals:

- No per-event ML-DSA in this milestone. Per-event stays Ed25519. A 64-byte
  signature becomes 4,627 bytes, so the per-event decision waits for the
  measurement in section 8.
- No new runtime dependency. Use `node:crypto`.
- No change to the HMAC capability key, evidence sealing key, or tenant
  isolation.
- No key IDs. Rotation is a flag day; see section 7.7.
- No hybrid key exchange. aisl has no key-establishment surface.

## 2. Terms

| term | meaning |
|---|---|
| write suite | `AISL_SIGNATURE_SUITE`, default `['ed25519','ml-dsa-87']` |
| required suite | `AISL_REQUIRED_SIGNATURES`, default `['ml-dsa-87']`; the verifier floor |
| startup invariant | every required algorithm must be in the write suite |
| legacy | a v1 artifact, Ed25519 only |
| postQuantum | the artifact suite includes `ml-dsa-87` |
| hybrid | the artifact suite includes both `ed25519` and `ml-dsa-87` |

The write suite and the required suite are separate on purpose. A deployment
that writes Ed25519-only must also lower the verifier floor explicitly. The
server refuses to start when the write suite does not satisfy the required
suite.

## 3. Current code map

| surface | code | format today |
|---|---|---|
| per-event signature | `src/events.ts:374` `signEventBody`, `:381` `verifyEventSignature` | Ed25519, `signature` field |
| bundle | `src/events.ts:234` `bundleFromEvents`, `:629` `verifyBundle` | `algorithm: 'sha256-chain-ed25519-v1'`, per-event signatures only |
| checkpoint | `src/anchors.ts:564` `createCheckpoint`, `:598` `verifyCheckpoint` | `version: 1`, one `signature` |
| build manifest | `src/supply-chain.ts:324` `signManifest`, `:340` `verifyManifest`, `:426` `generateSigningKeyPair` | `version: 1`, sidecar string |
| update descriptor | `src/updates.ts:163` `signUpdate`, `:168` `verifyDescriptor`, `:191` `verifyUpdate` | `version: 1`, `manifestSignature` plus sidecar |
| rollback grant | `src/updates.ts:348` `signRollbackGrant`, `:373` `rollbackUpdate` | `version: 1`, sidecar |
| key policy | `src/key-policy.ts:28`, `:51`, `:84` | Ed25519 event keys only |
| checkpoint key guard | `src/anchors.ts:511` `chainKeyRefusal` | Ed25519 public key only |

Hard version gates that must branch on 1 and 2:

- `src/anchors.ts:608` (`checkpoint.version !== 1`)
- `src/supply-chain.ts:358` (`manifest.version !== 1`)
- `src/updates.ts:144` (`d.version !== 1`)
- `src/updates.ts:356` (`g.version !== 1`)

## 4. Design

### 4.1 One suite, one signature map

New module `src/signature-suite.ts`.

```ts
export const SIGNATURE_ALGORITHMS = ['ed25519', 'ml-dsa-87'] as const;
export type SignatureAlgorithm = (typeof SIGNATURE_ALGORITHMS)[number];
export const DEFAULT_SIGNATURE_SUITE: readonly SignatureAlgorithm[] = ['ed25519', 'ml-dsa-87'];
export const DEFAULT_REQUIRED_SIGNATURES: readonly SignatureAlgorithm[] = ['ml-dsa-87'];

export type SignatureMap = Readonly<Partial<Record<SignatureAlgorithm, string>>>;
export type SignaturePrivateKeys = Partial<Record<SignatureAlgorithm, KeyObject>>;
export type SignaturePublicKeys = Partial<Record<SignatureAlgorithm, KeyObject>>;

export function canonicalSuite(raw: unknown): readonly SignatureAlgorithm[];
export function signatureSuiteFromEnv(env?: NodeJS.ProcessEnv): readonly SignatureAlgorithm[];
export function requiredSignaturesFromEnv(env?: NodeJS.ProcessEnv): readonly SignatureAlgorithm[];
export function assertSuitePolicy(write: readonly SignatureAlgorithm[], required: readonly SignatureAlgorithm[]): void;
export function assertCryptoRuntime(): void;

export function signSignatureMap(
  body: Record<string, unknown> & { signatureSuite: readonly SignatureAlgorithm[] },
  keys: SignaturePrivateKeys,
): SignatureMap;

export function verifySignatureMap(
  body: Record<string, unknown> & { signatureSuite: readonly SignatureAlgorithm[] },
  signatures: unknown,
  keys: SignaturePublicKeys,
  required: readonly SignatureAlgorithm[],
): { valid: boolean; errors: readonly string[]; postQuantum: boolean };
```

Binding rule:

- The signed bytes are `canonicalJson(body)`, where `body` is the artifact with
  `signatures` removed. `body` always includes `signatureSuite`.
- There is no separate suite argument on the signer. The suite is read from
  `body.signatureSuite`. This removes the double-suite override.
- `canonicalSuite` rejects an empty array, duplicates, unknown values, and
  non-strings. It returns a lexicographically sorted copy.
- `signSignatureMap` requires a private key for every suite entry. It throws
  `missing private key for <algorithm>` or `private key for <algorithm> is the
  wrong type`. It returns base64 strings.
- `verifySignatureMap` requires the stored suite to be canonical. It requires
  the signatures object keys to equal the suite exactly. It requires the
  required suite to be a subset of the artifact suite; otherwise it returns
  `signature-suite-mismatch`. It requires a public key per suite entry;
  otherwise `missing-public-key`. It verifies every entry. Cross-algorithm
  verification returns `false`, never a throw.
- `assertSuitePolicy` throws when a required algorithm is absent from the write
  suite. Called by the CLI and server startup.
- `assertCryptoRuntime` checks `process.versions.node >= 24.18.0` and performs
  one ML-DSA-87 keygen/sign/verify. It throws a clear refusal otherwise.

`AISL_SIGNATURE_SUITE` and `AISL_REQUIRED_SIGNATURES` are comma-separated.
Allowed values are `ed25519`, `ml-dsa-87`, or both. Anything else throws.
`AISL_REQUIRED_SIGNATURES=ed25519` is the only way to accept an Ed25519-only v2
artifact.

### 4.2 Keys

New module `src/signing-keys.ts`.

```ts
export interface SigningKeyMaterial {
  readonly private: SignaturePrivateKeys;
  readonly public: SignaturePublicKeys;
}

export function eventSigningKeys(options?: { allowEphemeral?: boolean }): SigningKeyMaterial;
export function eventPublicKeys(env?: NodeJS.ProcessEnv): SignaturePublicKeys;
export function buildSigningKeys(env?: NodeJS.ProcessEnv): SigningKeyMaterial;
export function resetSigningKeysForTest(): void;
```

Env vars:

| algorithm | private | public |
|---|---|---|
| Ed25519 event | `EVENT_SIGNING_PRIVATE_KEY_PEM` | `EVENT_SIGNING_PUBLIC_KEY_PEM` |
| ML-DSA-87 event | `EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM` | `EVENT_SIGNING_MLDSA_PUBLIC_KEY_PEM` |
| Ed25519 build | `BUILD_SIGNING_PRIVATE_PEM` | `BUILD_SIGNING_PUBLIC_PEM` |
| ML-DSA-87 build | `BUILD_SIGNING_MLDSA_PRIVATE_PEM` | `BUILD_SIGNING_MLDSA_PUBLIC_PEM` |

Behavior:

- `eventSigningKeys` owns the only key cache. Delete the `cachedSigning` and
  `cachedPublicKey` block at `src/events.ts:346-372`; keep
  `eventSigningKeyPair` and `eventPublicKey` as wrappers that delegate to this
  module for the Ed25519 entry. `signing-keys.ts` imports nothing from
  `events.ts`, so there is no cycle.
- For each algorithm in the write suite: use the private PEM if set; derive the
  public key from the private key when the public PEM is absent.
- Ed25519 may generate an ephemeral pair with a warning, preserving today's
  demo behavior. ML-DSA-87 must not generate a key unless
  `allowEphemeral: true`. The default is false.
- `eventPublicKeys` never generates. It returns configured or derived public
  keys only.
- `buildSigningKeys` never generates. It returns partial material.
- `resetSigningKeysForTest` clears the cache.

Production write rule: `EventLog.bundle()`, `bundleFromEvents`, and
`createCheckpoint` call `eventSigningKeys({ allowEphemeral: false })` by
default. A missing ML-DSA private key throws before signing. The demo passes
explicit keypairs. The CLI passes `allowEphemeral` only when
`AISL_ALLOW_EPHEMERAL_KEYS=1` and warns.

`chainKeyRefusal` (`src/anchors.ts:511`) is extended to require the private and
public keys for every algorithm in the write suite. Its hint names all four env
vars. `evidence checkpoint` calls it before creating.

### 4.3 Formats

All v2 artifacts sign `canonicalJson(body)` where `body` includes
`signatureSuite` and excludes `signatures`. The stored artifact is
`{ ...body, signatures }`.

**Bundle v2**

```json
{
  "algorithm": "sha256-chain-v2",
  "genesis": "0000...",
  "events": [{ "...": "eventBody plus eventHash and Ed25519 signature" }],
  "head": "sha256...",
  "signatureSuite": ["ed25519", "ml-dsa-87"],
  "signatures": { "ed25519": "base64", "ml-dsa-87": "base64" }
}
```

`bundleFromEvents(events, options?)`:

- `options: { version?: 1 | 2; suite?: readonly SignatureAlgorithm[]; privateKeys?: SignaturePrivateKeys; allowEphemeral?: boolean }`.
- Default version 2. Default suite `signatureSuiteFromEnv()`. Default private
  keys `eventSigningKeys({ allowEphemeral: options.allowEphemeral ?? false }).private`.
- `genesis` is `events[0]?.previousEventHash ?? GENESIS_HASH`. This fixes slice
  exports that start above seq 0; a v1 bundle keeps the current `GENESIS_HASH`
  value.
- v1 is test-only. Production callers never set `version: 1`.

`verifyBundle(bundle, options)`:

- `options: { anchorContent?: string; publicKey?: KeyObject; publicKeys?: SignaturePublicKeys; allowLegacy?: boolean; required?: readonly SignatureAlgorithm[] }`.
- `allowLegacy` defaults to false. `required` defaults to
  `requiredSignaturesFromEnv()`.
- Merge `options.publicKey` into `publicKeys.ed25519`.
- String JSON: parse `algorithm`. `sha256-chain-v2` goes to the v2 path.
  `sha256-chain-ed25519-v1` requires `allowLegacy: true`. Missing or unknown
  `algorithm` is refused with `unknown-bundle-algorithm`.
- `AuditExport` and `SecurityEvent[]`: legacy inputs. They require
  `allowLegacy: true` and an Ed25519 public key. They return
  `legacy: true`, `postQuantum: false`, `signatureAlgorithms: ['ed25519']`.
  Otherwise they are refused with `legacy-refused`.
- v1: require an Ed25519 key; verify every per-event signature. No key is a
  refusal, not "valid, unchecked".
- v2: verify the bundle suite and every per-event signature. The per-event key
  is `publicKeys.ed25519` (or `options.publicKey`). No per-event key is a
  refusal. `signatureValid` is true only when the bundle suite and all per-event
  signatures verify.
- `VerificationResult` adds `legacy: boolean`, `postQuantum: boolean`,
  `signatureAlgorithms: readonly SignatureAlgorithm[]`. `signatureValid` means
  both bundle and per-event signatures for v2, and per-event signatures for v1.

**Checkpoint v2**

```json
{
  "type": "asl-anchor-checkpoint",
  "version": 2,
  "seq": 42,
  "headHash": "sha256...",
  "eventCount": 43,
  "createdAt": 1234,
  "previousCheckpointDigest": null,
  "signatureSuite": ["ed25519", "ml-dsa-87"],
  "signatures": { "ed25519": "base64", "ml-dsa-87": "base64" }
}
```

- v1 digest: body only, as today.
- v2 digest: SHA-256 over the full canonical checkpoint including `signatures`.
  This binds the previous signature set. `previousCheckpointDigest` points to
  the full v2 digest.
- `createCheckpoint(events, options?)` defaults to v2. Options add `version`,
  `suite`, `privateKeys`, `allowEphemeral`.
- `verifyCheckpoint(checkpoint, events, options)` dispatches on `version`.
  Options add `publicKeys`, `allowLegacy`, `required`. `publicKey` remains as an
  Ed25519 convenience and merges into `publicKeys.ed25519`.
- When `previous` is supplied, v2 verification also verifies the previous
  checkpoint's signature map and full digest. One step only; no recursion.
- v2 with no `publicKeys` defaults to `eventPublicKeys()` and fails closed with
  `missing-public-key` if a required key is absent. It never generates a key.
- `CheckpointVerification` adds `legacy`, `postQuantum`,
  `signatureAlgorithms`.

**Build manifest v2**

Manifest body:

```json
{
  "type": "asl-build-manifest",
  "version": 2,
  "gitHead": "...",
  "source": { "treeDigest": "..." },
  "dependencies": { "sbomDigest": "...", "runtimeDeps": ["..."] },
  "gate": { "typecheck": true, "tests": true, "supplyChain": true },
  "issuedAt": "...",
  "issuedBy": "...",
  "signatureSuite": ["ed25519", "ml-dsa-87"]
}
```

Sidecar `artifacts/build-manifest.sig.json`:

```json
{ "signatures": { "ed25519": "base64", "ml-dsa-87": "base64" } }
```

The manifest body's suite is authoritative. The sidecar has no suite field.
`signManifestV2(manifest, keys)` reads `manifest.signatureSuite`, validates it,
and returns the signature map. `signManifest` stays the v1 signer and is typed
`BuildManifestV1`.

**Update descriptor v2**

```json
{
  "type": "asl-update",
  "version": 2,
  "releaseVersion": 1,
  "channel": "stable",
  "stages": [1, 100],
  "manifest": { "...v2 build manifest..." },
  "manifestSignatures": { "ed25519": "base64", "ml-dsa-87": "base64" },
  "issuedAt": "...",
  "issuedBy": "...",
  "signatureSuite": ["ed25519", "ml-dsa-87"]
}
```

- The embedded manifest carries its own `signatureSuite`. There is no
  `manifestSignatureSuite` duplicate.
- Sidecar `artifacts/update.sig.json` is `{ "signatures": { ... } }` for the
  descriptor body.
- `signUpdateV2(descriptor, keys)` reads `descriptor.signatureSuite`.
- `verifyDescriptor` verifies only the descriptor body. It does not verify the
  embedded manifest.
- `verifyUpdate` verifies the descriptor body, then the embedded manifest body
  with `manifestSignatures` and `manifest.signatureSuite`, then the live tree
  and SBOM.
- Version invariant: a v2 descriptor must embed a v2 manifest and
  `manifestSignatures`; a v1 descriptor must embed a v1 manifest and
  `manifestSignature`. A mix is refused with `signature-suite-mismatch`.
- `update sign` verifies the build manifest with both public keys before
  embedding it.

**Rollback grant v2**

```json
{
  "type": "asl-rollback-grant",
  "version": 2,
  "targetVersion": 1,
  "fromVersion": 2,
  "generation": 0,
  "reason": "...",
  "issuedAt": "...",
  "issuedBy": "...",
  "signatureSuite": ["ed25519", "ml-dsa-87"]
}
```

Sidecar `rollback-grant.sig.json` is `{ "signatures": { ... } }`.
`signRollbackGrantV2(grant, keys)` reads `grant.signatureSuite`.
`signRollbackGrant` stays the v1 signer, typed `RollbackGrantV1`.

### 4.4 Result types and refusal reasons

`ManifestVerifyResult` and `UpdateVerifyResult` add:

```ts
legacy: boolean;
postQuantum: boolean;
signatureAlgorithms: readonly SignatureAlgorithm[];
```

Add these reason members:

- `signature-suite-mismatch`: sidecar/body suite disagreement, required suite
  missing, or a cross-version descriptor.
- `missing-public-key`: a required key is absent.
- `legacy-refused`: a v1 artifact without `allowLegacy`.
- `missing-signature`: an expected algorithm has no signature.

`ManifestVerifyResult.reason` currently has five values; add the four above.
`UpdateRefusal` currently has thirteen; add the four above.

### 4.5 API changes and call sites

`verifyManifest(raw, signature: SignatureMap | string, opts)` where
`opts: { repoRoot: string; publicKeyPem?: string; publicKeys?: SignaturePublicKeys; allowLegacy?: boolean; required?: readonly SignatureAlgorithm[] }`.
`verifyDescriptor(raw, signature: SignatureMap | string, opts)` where
`opts: { publicKeyPem?: string; publicKeys?: SignaturePublicKeys; allowLegacy?: boolean; required?: readonly SignatureAlgorithm[] }`.
`verifyUpdate`, `applyUpdate`, and `rollbackUpdate` take the same options plus
`repoRoot` or `statePath`.

Every existing call site moves in the same slice as the signature change. The
full list is in section 5.3.

`verifyAnchoredEvidence` (`src/anchors.ts:397-400`) gains `publicKeys`,
`allowLegacy`, and `required`, and passes them to both the `verifyBundle` call
at `:401` and the `verifyCheckpoint` call at `:478-482`.

`verifyIncidentBundle` (`src/incident.ts:309-326`) accepts `publicKeys` and
`allowLegacy` and passes them to `verifyBundle`.

### 4.6 Key policy

`src/key-policy.ts`:

- Add both ML-DSA event vars to `DURABLE_KEY_VARS`.
- Add them to `SERVER_REQUIREMENTS` and `PERSISTENT_REQUIREMENTS` only when the
  write suite includes `ml-dsa-87`.
- `assertDurableKeys` reads `signatureSuiteFromEnv()` and filters the
  requirements. It also calls `assertSuitePolicy(write, required)`.
- The `how` text points to `npm run keygen:event` and says "an ML-DSA-87 PKCS8
  PEM produced by that command." Do not claim a seed-only format.
- `AISL_ALLOW_EPHEMERAL_KEYS=1` still bypasses with one warning naming the
  missing algorithms.

`tests/key-policy.test.ts:26` must add both ML-DSA vars to `EVIDENCE_KEYS` in
the same order as `DURABLE_KEY_VARS`; `:95` then matches. Add cases:
- Ed25519-only suite plus Ed25519 keys starts without ML-DSA vars.
- Default suite without ML-DSA vars throws `MissingDurableKeysError`.
- Write suite Ed25519 plus required ML-DSA throws `assertSuitePolicy`.

### 4.7 CLI and keygen

Command shape, one contract:

- `npm run keygen:event` runs `node src/cli.ts keygen event`.
- `node src/cli.ts keygen event` writes four files to `.event-keys/`:
  `event-ed25519-private.pem`, `event-ed25519-public.pem`,
  `event-mldsa-private.pem`, `event-mldsa-public.pem`.
- `node src/cli.ts keygen build` and `npm run build:keygen` write four files to
  `.build-keys/`.
- No `--algorithm` on the default command. `--algorithm ed25519|ml-dsa-87`
  rotates only that pair. `--force` is required to overwrite; `--all --force`
  rotates all four.
- Refuse if any target file exists and the matching `--force` is absent. This
  lets an operator add an ML-DSA pair beside an existing Ed25519 pair.
- Retain the git-tracked directory refusal from `src/cli.ts:1328-1334` for both
  `.build-keys/` and `.event-keys/`.
- Write each file to `<name>.tmp`, then rename. Preflight all targets before
  writing. If a rename fails, report the files already replaced; do not delete
  the old files.
- Print paths and env var names, never key material.

CLI commands:

- `build sign`: require both build private keys; build a v2 manifest; write
  `artifacts/build-manifest.json` and `artifacts/build-manifest.sig.json`.
- `build verify`: select the sidecar by artifact version. v2 requires
  `.sig.json`; v1 requires `.sig`. A present-but-malformed `.sig.json` refuses;
  it never falls back to `.sig`.
- `update sign`: read the v2 manifest and `.sig.json`; verify the manifest with
  both public keys; build a v2 descriptor; sign; write `update.json` and
  `update.sig.json`.
- `update verify`, `apply`, `rollback`: select by version; pass both public keys
  and `allowLegacy` from `--allow-legacy`.
- `update grant`: signing only. It reads both private keys and writes
  `rollback-grant.sig.json`. It does not read public keys.
- `evidence checkpoint`: build a v2 checkpoint; call the extended
  `chainKeyRefusal`; self-verify with `eventPublicKeys()`.
- `evidence verify`: add `--allow-legacy`, default off. Print
  `LEGACY Ed25519-only` for a v1 artifact; exit 0 only when the opt-in is
  explicit. Print `post-quantum: yes|no` from the result.
- `evidence witness` (`src/cli.ts:1963`) and all `verifyAnchoredEvidence`
  callers pass the merged key set.
- The demo block (`src/cli.ts:660-730`, `:941-972`) generates an Ed25519 pair
  and an ML-DSA-87 pair with `generateSigningKeyPair(algorithm)`, passes both
  private keys to the v2 signers, and both public keys to the verifiers. It
  does not depend on env keys.

## 5. Implementation slices

Each slice is one branch, one commit, green on its own.

### 5.1 Slice 0: runtime floor

- `package.json`: `"engines": { "node": ">=24.18.0" }`; bump
  `@types/node` to the 24 line; add `"keygen:event": "node src/cli.ts keygen event"`.
- Add `.nvmrc` with `24.18.0`.
- `.github/workflows/verify.yml`: matrix `node: [24.18.0]`.
- `src/cli.ts` calls `assertCryptoRuntime()` before any command.
- `README.md:97` and `DEPLOYMENT.md:22` state Node >= 24.18.0.
- No artifact behavior change.

### 5.2 Slice 1: primitives, keys, policy

- Create `src/signature-suite.ts`, `src/signing-keys.ts`.
- Delete the Ed25519 key cache at `src/events.ts:346-372`; delegate
  `eventSigningKeyPair`/`eventPublicKey` to `signing-keys.ts`.
- Update `src/testing.ts:20-24` to set both event keypairs, deriving the public
  half when only a private half is set. Add a `resetSigningKeysForTest` call.
- Update `src/key-policy.ts` per 4.6.
- Update `tests/key-policy.test.ts:26` and `:95`.
- Add `tests/m18-signature-suite.test.ts` and `tests/signing-keys.test.ts`.
- Green.

### 5.3 Slice 2: bundles and checkpoints

This slice changes defaults, so it must migrate every caller in the same commit.

Production call sites:

- `src/events.ts:607` (`EventLog.bundle`)
- `src/event-store-pg.ts:397`
- `src/audit-query.ts` (the single bundle call)
- `src/incident.ts:309-326` (`verifyIncidentBundle`)
- `src/cli.ts:224` (demo `verifyBundle` with one key)
- `src/cli.ts:806` (incident bundle with one key)
- `src/cli.ts:941` (demo checkpoint create)
- `src/cli.ts:944` (demo `verifyAnchoredEvidence` with one key)
- `src/cli.ts:960` (demo bundle self-check)
- `src/cli.ts:961` (demo checkpoint verify)
- `src/cli.ts:972` (demo `verifyAnchoredEvidence` with one key)
- `src/cli.ts:1896-1897` (`evidence checkpoint`)
- `src/cli.ts:1921` (`evidence verify`)
- `src/cli.ts:1963` (`evidence witness`)
- `src/anchors.ts:401` and `:478-482` (`verifyAnchoredEvidence` pass-through)

Tests:

- `tests/m3-evidence-hardening.test.ts:148,151,166,184,206,235,255`
- `tests/h11-tamper-evident-evidence.test.ts:375,389,400,412,426,440,455,477,501,515,533,543,546,567,577,589`
- `tests/h13-incident-response.test.ts:569,660,665` (snapshot; confirm in the live tree)
- `tests/m6-audit-query.test.ts` (4 calls)
- `tests/persistence-restore.test.ts` (2 calls)
- `tests/event-store-pg.test.ts` (2 calls)

Behavior changes:

- `bundleFromEvents` and `createCheckpoint` default to v2.
- `verifyBundle` and `verifyCheckpoint` default to strict; v1 requires
  `allowLegacy: true`.
- `m3` tail-truncation test at `tests/m3-evidence-hardening.test.ts:157-169`
  changes to: v2 refuses a rewritten `head`; a v1 fixture with
  `allowLegacy: true` still accepts the truncated prefix. Do not keep the old
  "truncated bundle must still verify" assertion for v2.
- `verifyBundle` treats `AuditExport` and arrays as legacy-only, per 4.3.
- `chainKeyRefusal` requires both event keypairs.

Green.

### 5.4 Slice 3: build manifests

- `src/supply-chain.ts`: manifest union, `signManifestV2`, `verifyManifest`
  signature change, version gates at `:358`, `generateSigningKeyPair(algorithm)`.
- `src/cli.ts`: `build keygen`, `build sign`, `build verify`, demo build block
  (`:667`, `:707`, `:1400`, `:1493`).
- `src/updates.ts:201`: one-line adaptation to the new `verifyManifest` opts;
  the v2 descriptor path lands in Slice 4.
- `tests/h10-supply-chain.test.ts:309,317-319,327,330,340,348,354`.
- Add h10 cases for v2, dropped ML-DSA, sidecar/body mismatch, v1 legacy,
  `generateSigningKeyPair('ml-dsa-87')`.
- Green.

### 5.5 Slice 4: descriptors and grants

- `src/updates.ts`: descriptor/grant unions, `signUpdateV2`,
  `signRollbackGrantV2`, `verifyDescriptor` signature change, `verifyUpdate`,
  `applyUpdate`, `rollbackUpdate`, version gates at `:144` and `:356`, version
  invariant from 4.3.
- `src/cli.ts`: `update sign`, `verify`, `apply`, `grant`, `rollback`, demo
  update block (`:711`, `:719`, `:722`, `:725`, `:728`, `:1537`, `:1546`,
  `:1665`).
- `tests/h12-secure-updates.test.ts:120,133-135,146-154,166-167,182,195,211,225,376-377,401,427,441,455,473-476,481,487,513`.
- Add h12 cases for v2 descriptor, dropped descriptor signature, dropped nested
  manifest signature, v1 descriptor/grant legacy, v2 grant, cross-version
  descriptor refused.
- Green.

### 5.6 Slice 5: docs, claims, measurement, release

- `DECISIONS.md`: ADR-046.
- `SECURITY_CLAIMS.md`: the exact lines in 6.1.
- `THREAT_MODEL.md`: the rows in 6.2.
- `README.md:77,97,114-118`.
- `DEPLOYMENT.md:22,135,159-164,339-348,430,466-468,512-516`.
- `CURRENT_STATE.md`, `ROADMAP.md`, `CHANGELOG.md`, `AGENT-SESSION.md`.
- `RELEASES.md` only at the release commit: aisl 0.2.0, public, Node >=24.18.
- Measure and record:
  - `npm run benchmark` event count;
  - v2 bundle size and sign/verify latency at 1,000 events;
  - v2 checkpoint sign/verify latency;
  - write the numbers to `CURRENT_STATE.md` and ticket 24.
- Set the phase-2 trigger in the ADR: per-event ML-DSA or a Merkle batch root
  signed per checkpoint, decision by 2027-01-15 or when event volume exceeds
  10,000 events/day, whichever comes first.
- Add the checkpoint interval to `DEPLOYMENT.md`: at most 1,000 events or 24
  hours between checkpoints.
- Run `npm run demo && npm run benchmark` and `node scripts/pack-release.mjs`.
- Green.

## 6. Docs edit contract

### 6.1 SECURITY_CLAIMS.md

- Claim 8, lines 248, 263-271, 280, 288-299: add the v2 bundle/checkpoint suite;
  state that v1 is legacy and refused without `allowLegacy`; do not change the
  detection mechanism. Claim 8 owns the checkpoint mechanism sentence.
- Claim 19, lines 709-719, 728-743: retitle to "Per-event Ed25519 plus an
  Ed25519+ML-DSA-87 bundle and checkpoint chain." State that per-event
  signatures remain Ed25519, the bundle/checkpoint suite is both, and the
  residual is "both algorithms broken or both private keys held."
- Claim 21: state that `AuditExport` is Ed25519-only and is not the v2 bundle.
- Claim 32, lines 1501, 1514, 1520, 1546: the manifest carries the suite; both
  must verify; v1 manifest is legacy. Remove "Ed25519-signed" as the only
  descriptor.
- Claim 34, lines 1633, 1652, 1657, 1690: descriptor and grant carry the suite;
  both must verify; v1 is legacy.
- Claim 39, lines 2091, 2111, 2131-2147: checkpoint carries the suite; it
  references Claim 8 rather than restating the mechanism; v1 legacy and both-key
  residual.
- Every claim with a test count updates the count in the same edit.

### 6.2 THREAT_MODEL.md

There is no `TM-004` row in this file. Use the existing rows:

- `Evidence tampering` (line 50): control adds the v2 bundle/checkpoint suite;
  residual adds "v1 downgrade refused by default; both keys or both algorithms
  compromised."
- `Supply chain` (line 52): manifest suite; residual same.
- `Update channel` (line 53): descriptor/grant suite; residual same.

The detailed residual stays in `threat-models/TM-004-supply-chain-and-operations.md`;
add the bundle/checkpoint suite and the v1 downgrade note there.

### 6.3 README.md and DEPLOYMENT.md

- README line 77: "Ed25519-signed" becomes the v2 suite description.
- README line 97: Node >= 24.18.0.
- README lines 114-118: all four event keys.
- DEPLOYMENT line 22: Node >= 24.18.0.
- DEPLOYMENT line 135: checkpoint signed with the v2 event suite.
- DEPLOYMENT lines 159-164: shared-chain precondition lists all four event
  keys.
- DEPLOYMENT lines 339-348: build manifest v2 and `.sig.json`.
- DEPLOYMENT line 430: sidecar path.
- DEPLOYMENT lines 466-468: release key set, not one key.
- DEPLOYMENT lines 512-516: incident preserve key precondition, all four keys.
- Add the migration: existing Ed25519-only deployments mint ML-DSA keys before
  starting a server; `AISL_SIGNATURE_SUITE=ed25519` also requires
  `AISL_REQUIRED_SIGNATURES=ed25519`, and it is a documented downgrade.
- Add the checkpoint interval (1,000 events or 24 hours).
- Add the rotation limitation: no key IDs in 0.2.0; rotation is a flag day.

## 7. Test matrix

`tests/m18-signature-suite.test.ts`:

1. both algorithms sign and verify the same body;
2. missing ML-DSA signature refused;
3. missing Ed25519 signature refused;
4. extra signature key refused;
5. unknown algorithm refused;
6. duplicate algorithm refused;
7. non-canonical suite order refused;
8. corrupt Ed25519 signature refused;
9. corrupt ML-DSA signature refused;
10. signature from another body refused;
11. required suite not a subset refused (`signature-suite-mismatch`);
12. missing public key refused (`missing-public-key`);
13. signing with a missing private key throws;
14. signing with a wrong-type key throws;
15. `AISL_SIGNATURE_SUITE=ed25519` produces one signature;
16. `AISL_SIGNATURE_SUITE=ml-dsa-87` produces one signature;
17. unknown suite value throws;
18. `assertSuitePolicy` refuses a write suite that omits a required algorithm;
19. `assertCryptoRuntime` passes on this host.

`tests/signing-keys.test.ts`:

1. derive public from private when the public PEM is absent;
2. partial `buildSigningKeys` returns only what is set;
3. `eventSigningKeys({ allowEphemeral: false })` with only Ed25519 env throws
   naming `EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM`;
4. `eventPublicKeys()` never generates;
5. cache reset makes an ephemeral-key test deterministic;
6. no PEM or private key fragment appears in a v2 artifact or a thrown error.

`tests/m3-evidence-hardening.test.ts` additions:

- v2 bundle verifies with both keys.
- Tampering an event breaks the v2 bundle signature.
- Dropping the ML-DSA entry fails.
- v1 bundle verifies only with `allowLegacy: true`.
- Raw array and `AuditExport` require `allowLegacy: true` and a key.
- Per-event signatures remain Ed25519.
- The tail-truncation case at 157-169 is split into v2-refuses and v1-legacy.

`tests/h11-tamper-evident-evidence.test.ts` additions:

- v2 checkpoint self-verifies with both keys.
- Dropping either checkpoint signature fails.
- v1 checkpoint verifies only with `allowLegacy: true`.
- `verifyAnchoredEvidence` passes both keys to bundle and checkpoint.
- Stripping the ML-DSA signature from the previous checkpoint breaks the chain
  digest.

`tests/h10-supply-chain.test.ts` additions:

- v2 manifest + `.sig.json` verifies with both keys.
- Dropping the ML-DSA sidecar signature fails.
- Sidecar/body suite mismatch fails with `signature-suite-mismatch`.
- v1 manifest + `.sig` verifies only with `allowLegacy: true`.
- `generateSigningKeyPair('ml-dsa-87')` produces usable PEMs.
- A v2 manifest cannot be passed to `signManifest` (type check).

`tests/h12-secure-updates.test.ts` additions:

- v2 descriptor verifies only when descriptor and manifest suites both verify.
- Dropping either descriptor signature fails.
- Dropping either nested manifest signature fails.
- v1 descriptor/grant verifies only with `allowLegacy: true`.
- v2 grant verifies with both keys and is single-use.
- v2 descriptor embedding a v1 manifest is refused.
- v1 descriptor embedding a v2 manifest is refused.

`tests/key-policy.test.ts` additions:

- Ed25519-only write suite plus Ed25519 keys starts without ML-DSA vars.
- Default suite without ML-DSA vars throws with both new names.
- Write suite Ed25519 plus required ML-DSA throws `assertSuitePolicy`.

## 8. Release and measurement

- This is a breaking floor change for a public package. The release is 0.2.0.
  The implementation does not publish. The release commit bumps `version`,
  updates `CHANGELOG.md` and `RELEASES.md`, and records the Node floor.
- Alternative rejected: `@noble/post-quantum` to keep Node 22. It adds a
  runtime dependency and a second crypto implementation; native OpenSSL is
  already present and is the smaller surface.
- Measurement: run `npm run benchmark`; record event count, v2 bundle size,
  bundle sign/verify latency, and checkpoint sign/verify latency in
  `CURRENT_STATE.md` and ticket 24. The phase-2 trigger is 2027-01-15 or 10,000
  events/day, whichever comes first. Phase 2 chooses per-event ML-DSA or a
  Merkle batch root signed per checkpoint.
- Checkpoint interval: at most 1,000 events or 24 hours, recorded in
  `DEPLOYMENT.md`.

## 9. Rollout and rollback

- Verifiers must be upgraded before a signer writes v2. A v2 artifact is not
  readable by the old binary. If a mixed fleet is unavoidable, add
  `AISL_WRITE_FORMAT=v1` for one release, documented as a downgrade, and remove
  it in 0.3.0.
- No data migration: events are unchanged. Only bundles, checkpoints,
  manifests, descriptors, and grants change.
- v1 read path stays behind `allowLegacy`. It is never the default.
- No key IDs in 0.2.0. Rotation is a flag day: re-sign or re-export artifacts
  under the new key set. A key-ID design is a separate ticket if rotation
  without a flag day is required.

## 10. Acceptance

- [ ] `npm run typecheck && npm test` green on Node 24.18+.
- [ ] `tests/m18-signature-suite.test.ts` covers all 19 cases.
- [ ] `tests/signing-keys.test.ts` covers all 6 cases.
- [ ] v2 bundle, checkpoint, manifest, descriptor, and grant verify only when
      every suite entry verifies.
- [ ] Dropping or corrupting either signature fails with a named algorithm.
- [ ] v1 artifacts are refused by default and verify only with
      `allowLegacy: true` plus an Ed25519 key.
- [ ] A v2 artifact whose suite omits `AISL_REQUIRED_SIGNATURES` is refused.
- [ ] A v2 artifact relabeled v1 and stripped of its suite is refused.
- [ ] A v2 artifact with no public key is refused, not "valid, unchecked".
- [ ] `AISL_SIGNATURE_SUITE=ed25519` requires
      `AISL_REQUIRED_SIGNATURES=ed25519`; the server refuses otherwise.
- [ ] `server` and `persistent` modes require ML-DSA event keys when the write
      suite includes ML-DSA.
- [ ] `evidence checkpoint` refuses when either event keypair is missing.
- [ ] `npm run demo` and `npm run benchmark` are sane.
- [ ] `node scripts/pack-release.mjs` passes.
- [ ] Claims 8, 19, 21, 32, 34, 39 and the three THREAT_MODEL rows are updated.
- [ ] README and DEPLOYMENT name every key, the sidecar, Node >= 24.18, the
      checkpoint interval, and the rotation limitation.
- [ ] No new runtime dependency.
- [ ] Event volume and v2 anchor cost are recorded.

## 11. Risks and residuals

- **Node 24.18 floor.** Public package, breaking change, 0.2.0. `engines` is
  advisory; `assertCryptoRuntime` is the real gate.
- **Signature size.** ML-DSA-87 is 4,627 bytes per signature and 2,614 bytes
  per public key. Acceptable for low-volume anchors; per-event deferred.
- **Key custody.** Two algorithms, but one signing host and one key directory.
  A forger must break both algorithms or hold both private keys. They are not
  two trust domains.
- **Legacy path.** v1 is accepted only when the caller explicitly opts in and
  supplies an Ed25519 key. The default refuses.
- **Rotation.** No key IDs in 0.2.0. Rotation invalidates prior artifacts.
- **Per-event gap.** Per-event signatures remain Ed25519. The v2 bundle or
  checkpoint is the only artifact with the both-algorithm guarantee. Bare
  events and `AuditExport` are Ed25519-only.
- **Checkpoint cost.** `bundle()` and checkpoint creation perform an ML-DSA
  signature. `bundle()` is an export operation, not a per-request path; the
  benchmark records the cost.

## 12. Review disposition

| review | finding | resolution |
|---|---|---|
| readiness B1 | signed bytes defined twice | 4.1, one rule: body includes suite, excludes signatures |
| readiness B2 | one-algorithm suite impossible | 4.1, `SignatureMap` partial plus runtime exact set |
| readiness B3 | two Ed25519 key caches | 4.2, events.ts cache deleted, signing-keys owns it |
| readiness B4 | Slice 3 red on updates/cli callers | 5.4 includes `updates.ts:201` and `cli.ts:1493` |
| design B1 | v1 downgrade is default | 4.3 and 4.5, `allowLegacy` false by default |
| design B2 | sidecar suite unsigned, artifact picks strength | 4.1 and 4.3, suite in signed body; required floor |
| design B3 | ephemeral ML-DSA writes unverifiable artifacts | 4.2, ML-DSA ephemeral only with explicit allow; checkpoint guard |
| design B4 | ed25519 suite cannot start server | 4.6, suite-aware key policy; both vars explicit |
| design F5 | AuditExport and per-event gap | 4.3 and 6.1, Claim 21; measurement in 8 |
| design F6 | Node 24 preflight and types | 5.1, `@types/node` 24, `.nvmrc`, `assertCryptoRuntime` |
| design F7 | previous checkpoint signatures not bound | 4.3, v2 digest over full artifact; previous verified |
| design F8 | keygen overwrite and rotation | 4.7, per-file refusal, `--algorithm`, flag-day residual |
| design F9 | legacy false does not mean post-quantum | 4.4, `legacy` and `postQuantum` separate |
| design F10 | SignatureSet cast | 4.1, partial map |
| design F11 | sidecar fallback and array inputs | 4.7 by version; 4.3 legacy-only arrays |
| design F12 | v2 descriptor embeds v1 manifest | 4.3 version invariant |
| design N13 | anchor cost unmeasured | 5.6 and 8 benchmark |
| design N14 | custody qualifier | 6.1 and 11, both keys or both algorithms |
| design N15 | standalone signer, v1 write path | 4.1 one signer; v1 write test-only |
| codebase B1 | v1 default downgrade | 4.3 |
| codebase B2 | partial signature type | 4.1 |
| codebase B3 | Node floor too low | 5.1, `>=24.18.0` |
| codebase B4 | public package premise | 8, 0.2.0 |
| codebase B5 | existing Ed25519-only callers | 5.3 call-site table |
| codebase B6 | array/AuditExport inputs | 4.3 |
| codebase B7 | chainKeyRefusal | 4.2 |
| codebase F1 | verifyManifest/Descriptor signatures | 4.5 and 5.4/5.5 |
| codebase F2 | version gates | 3, named lines; 4.3 |
| codebase F3 | v1 signer types | 4.3, `BuildManifestV1` etc. |
| codebase F4 | result reasons | 4.4 |
| codebase F5 | descriptor nested shape | 4.3, `manifestSignatures` map, no duplicate suite |
| codebase F6 | update grant is signing | 4.7 |
| codebase F7 | keygen shape | 4.7, one contract |
| codebase F8 | `.sig` paths | 4.7 and 5.4/5.5 |
| codebase F9 | malformed `.sig.json` | 4.7, refuse, no fallback |
| codebase F10 | demo keys | 4.7 |
| codebase F11 | key-policy test list | 4.6 |
| codebase F12 | claim edits | 6.1 |
| codebase F13 | THREAT_MODEL rows | 6.2 |
| codebase F14 | DEPLOYMENT lines | 6.3 |
| codebase F15 | README lines | 6.3 |
| codebase F16 | structural test | 7, `signing-keys.test.ts` |
| codebase F17 | Slice 2 red | 5.3 call-site table |
| codebase F18 | anchors line refs | 4.5, 397 and 478 |
| codebase F19 | checkpoint key default | 4.3, `eventPublicKeys`, fail closed |
| codebase F20 | @types/node | 5.1 |
| codebase N1 | file-action table | section 13 |
| codebase N2 | no standalone signer | 4.1 |
| codebase N3 | descriptor suite triple | 4.3, one body suite plus manifest map |
| codebase N4 | bundle default wording | 4.3 |
| codebase N5 | grant exact format | 4.3 |
| codebase N6 | testing.ts partial guard | 5.2 |
| codebase N7 | signatureValid meaning | 4.3 |
| codebase N8 | bundle genesis slice | 4.3, first event previous hash |
| codebase N9 | Claim 8/39 overlap | 6.1 |
| codebase N10 | keygen atomicity | 4.7, temp then rename |

## 13. File actions

Create:

- `src/signature-suite.ts`
- `src/signing-keys.ts`
- `tests/m18-signature-suite.test.ts`
- `tests/signing-keys.test.ts`
- `.nvmrc`

Modify:

- `src/events.ts`, `src/anchors.ts`, `src/supply-chain.ts`, `src/updates.ts`,
  `src/key-policy.ts`, `src/signing-keys.ts` (new), `src/cli.ts`,
  `src/testing.ts`, `src/incident.ts`, `src/event-store-pg.ts`,
  `src/audit-query.ts`
- `tests/m3-evidence-hardening.test.ts`, `tests/h10-supply-chain.test.ts`,
  `tests/h11-tamper-evident-evidence.test.ts`,
  `tests/h12-secure-updates.test.ts`, `tests/h13-incident-response.test.ts`,
  `tests/key-policy.test.ts`, `tests/m6-audit-query.test.ts`,
  `tests/persistence-restore.test.ts`, `tests/event-store-pg.test.ts`
- `package.json`, `package-lock.json`, `.github/workflows/verify.yml`,
  `.gitignore`
- `DECISIONS.md`, `SECURITY_CLAIMS.md`, `THREAT_MODEL.md`,
  `threat-models/TM-004-supply-chain-and-operations.md`, `README.md`,
  `DEPLOYMENT.md`, `CURRENT_STATE.md`, `ROADMAP.md`, `CHANGELOG.md`,
  `AGENT-SESSION.md`

Delete:

- The `cachedSigning`/`cachedPublicKey` block at `src/events.ts:346-372`.

## 14. Implementer must not

- Default `allowLegacy` to true.
- Put a suite in a sidecar or accept a sidecar suite as authoritative.
- Generate an ML-DSA key for a production write.
- Add per-event ML-DSA.
- Add a runtime dependency.
- Change the capability HMAC key, evidence sealing key, or tenant isolation.
- Make `AISL_SIGNATURE_SUITE=ed25519` work without also lowering
  `AISL_REQUIRED_SIGNATURES`.
- Weaken an existing security claim to make a test pass.
- Print key material in any output, log, test, or commit.
- Silently fall back from a malformed `.sig.json` to `.sig`.
- Write a v2 artifact from an Ed25519-only process.
