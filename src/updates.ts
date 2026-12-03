/**
 * H12 — Secure updates (ADR-025).
 *
 * The update channel, in one chain: signed update descriptor -> embedded H10
 * build manifest (live tree/SBOM digests recomputed, never trusted) ->
 * persisted high-water mark -> canary rollout state. Each link refuses with a
 * distinct reason and no link can be skipped:
 *
 *   1. Signature proves origin. It does NOT prove freshness — that is the
 *      high-water mark's job. A perfectly signed, perfectly stale descriptor
 *      is refused (`rollback-blocked`).
 *   2. The high-water mark never lowers, including under emergency rollback:
 *      the version you rolled back FROM stays burned, so the emergency path
 *      cannot become the replay path.
 *   3. Emergency rollback is a signed, single-use grant naming the exact
 *      from-version; replay fails `grant-mismatch`. Single-use is enforced by
 *      a monotonic rollback generation carried in the grant and the state —
 *      a used grant stays used even if its from-version becomes current
 *      again.
 *   4. Promotion needs an explicit passing health signal; a failing signal
 *      halts the rollout and the halt is sticky (only a new descriptor or a
 *      rollback grant resolves it).
 *
 * State is code-written only, atomic (temp + rename), and carries no key
 * material — the invariant test enforces that boundary.
 *
 * ponytail: the health signal is a caller-supplied boolean and canary cohort
 * selection is the deployer's — wire per-instance attested health and a
 * descriptor transparency log when a second instance or a release endpoint
 * exists (H11/Stage-3).
 */

import { sign as cryptoSign, verify as cryptoVerify, createPublicKey } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { canonicalJson } from './domain.ts';
import { verifyManifest, type BuildManifestV1, type BuildManifestV2 } from './supply-chain.ts';
import {
  canonicalSuite,
  requiredSignaturesFromEnv,
  signSignatureMap,
  verifySignatureMap,
  type SignatureAlgorithm,
  type SignatureMap,
  type SignaturePrivateKeys,
  type SignaturePublicKeys,
} from './signature-suite.ts';

export type UpdateRefusal =
  | 'not-an-update'
  | 'bad-stages'
  | 'bad-version'
  | 'bad-signature'
  | 'no-verification-key'
  | 'manifest-rejected'
  | 'rollback-blocked'
  | 'state-malformed'
  | 'no-pending-rollout'
  | 'halted'
  | 'not-a-rollback-grant'
  | 'bad-grant-signature'
  | 'grant-mismatch'
  | 'signature-suite-mismatch'
  | 'missing-public-key'
  | 'legacy-refused'
  | 'missing-signature';

export interface UpdateDescriptorV1 {
  readonly type: 'asl-update';
  readonly version: 1;
  /** Monotonic release number (the M11 bundle pattern): ordering decides offline. */
  readonly releaseVersion: number;
  readonly channel: string;
  /** Ascending rollout percentages; the first entry is the canary. */
  readonly stages: readonly number[];
  /** The H10 build manifest of the release this descriptor carries. */
  readonly manifest: BuildManifestV1;
  /** H10 Ed25519 signature over `manifest` — verified against the live tree. */
  readonly manifestSignature: string;
  readonly issuedAt: string;
  readonly issuedBy: string;
}

export interface UpdateDescriptorV2 {
  readonly type: 'asl-update';
  readonly version: 2;
  readonly releaseVersion: number;
  readonly channel: string;
  readonly stages: readonly number[];
  /** v2 only: a v2 descriptor embeds a v2 manifest, never a v1 one. */
  readonly manifest: BuildManifestV2;
  /** One signature per algorithm in the embedded manifest's suite. */
  readonly manifestSignatures: SignatureMap;
  readonly issuedAt: string;
  readonly issuedBy: string;
  /** The descriptor's own signed suite; the sidecar carries only signatures. */
  readonly signatureSuite: readonly SignatureAlgorithm[];
}

export type UpdateDescriptor = UpdateDescriptorV1 | UpdateDescriptorV2;

export interface RollbackGrantV1 {
  readonly type: 'asl-rollback-grant';
  readonly version: 1;
  readonly targetVersion: number;
  readonly fromVersion: number;
  /** The `rollbackGeneration` current when the grant was issued — one use per generation. */
  readonly generation: number;
  readonly reason: string;
  readonly issuedAt: string;
  readonly issuedBy: string;
}

export interface RollbackGrantV2 {
  readonly type: 'asl-rollback-grant';
  readonly version: 2;
  readonly targetVersion: number;
  readonly fromVersion: number;
  readonly generation: number;
  readonly reason: string;
  readonly issuedAt: string;
  readonly issuedBy: string;
  readonly signatureSuite: readonly SignatureAlgorithm[];
}

export type RollbackGrant = RollbackGrantV1 | RollbackGrantV2;

export interface UpdateState {
  readonly type: 'asl-update-state';
  readonly version: 1;
  /** The mark that never lowers. Any descriptor at or below it is a replay. */
  readonly highWaterMark: number;
  /** Monotonic count of applied rollbacks — a grant works at most once per generation. */
  readonly rollbackGeneration: number;
  readonly current: {
    readonly releaseVersion: number;
    /** Channel of the applied release; `null` after a rollback (unknown, recorded honestly). */
    readonly channel: string | null;
    readonly appliedAt: string;
  } | null;
  readonly rollout: {
    readonly status: 'none' | 'canary' | 'promoted' | 'halted';
    readonly stageIndex: number;
    readonly stages: readonly number[];
    readonly pendingVersion: number | null;
    readonly haltReason: string | null;
  };
}

export interface UpdateVerifyResult {
  readonly valid: boolean;
  readonly reason?: UpdateRefusal;
  readonly detail?: string;
  readonly legacy: boolean;
  readonly postQuantum: boolean;
  readonly signatureAlgorithms: readonly SignatureAlgorithm[];
}

function updateVerifyResult(init: {
  valid: boolean;
  reason?: UpdateRefusal;
  detail?: string;
  legacy?: boolean;
  postQuantum?: boolean;
  signatureAlgorithms?: readonly SignatureAlgorithm[];
}): UpdateVerifyResult {
  return {
    valid: init.valid,
    ...(init.reason !== undefined ? { reason: init.reason } : {}),
    ...(init.detail !== undefined ? { detail: init.detail } : {}),
    legacy: init.legacy ?? false,
    postQuantum: init.postQuantum ?? false,
    signatureAlgorithms: init.signatureAlgorithms ?? [],
  };
}

function refusalFor(errors: readonly string[]): UpdateRefusal {
  if (errors.some((error) => error.startsWith('missing-public-key'))) return 'missing-public-key';
  if (errors.some((error) => error.startsWith('signature-suite-mismatch'))) return 'signature-suite-mismatch';
  if (errors.some((error) => error.startsWith('missing-signature'))) return 'missing-signature';
  return 'bad-signature';
}

function mergePublicKeys(opts: {
  publicKeyPem?: string;
  publicKeys?: SignaturePublicKeys;
}): { keys: SignaturePublicKeys; unreadable: boolean } {
  const keys: SignaturePublicKeys = { ...(opts.publicKeys ?? {}) };
  if (opts.publicKeyPem !== undefined && opts.publicKeyPem !== '') {
    try {
      keys.ed25519 = createPublicKey(opts.publicKeyPem);
    } catch {
      return { keys, unreadable: true };
    }
  }
  return { keys, unreadable: false };
}

export interface UpdateResult {
  readonly ok: boolean;
  readonly reason?: UpdateRefusal;
  readonly detail?: string;
  readonly state?: UpdateState;
}

/** Thrown only by `loadState` on a corrupt file — callers surface it as `state-malformed`. */
class UpdateStateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UpdateStateError';
  }
}

function initialState(): UpdateState {
  return {
    type: 'asl-update-state',
    version: 1,
    highWaterMark: 0,
    rollbackGeneration: 0,
    current: null,
    rollout: { status: 'none', stageIndex: 0, stages: [], pendingVersion: null, haltReason: null },
  };
}

function isInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value);
}

/** Structural gate for a descriptor — malformed input is a refusal, never a cast. */
function descriptorStructure(raw: unknown): { descriptor?: UpdateDescriptor; reason?: UpdateRefusal } {
  if (typeof raw !== 'object' || raw === null) return { reason: 'not-an-update' };
  const d = raw as Record<string, unknown>;
  if (d.type !== 'asl-update' || (d.version !== 1 && d.version !== 2)) return { reason: 'not-an-update' };
  if (!isInteger(d.releaseVersion) || d.releaseVersion < 1) return { reason: 'bad-version' };
  const stages = d.stages;
  if (!Array.isArray(stages) || stages.length === 0) return { reason: 'bad-stages' };
  for (let i = 0; i < stages.length; i++) {
    const s = stages[i];
    if (!isInteger(s) || s < 1 || s > 100) return { reason: 'bad-stages' };
    if (i > 0 && s <= (stages[i - 1] as number)) return { reason: 'bad-stages' };
  }
  // A rollout that ends short of full coverage is not a promotion.
  if (stages[stages.length - 1] !== 100) return { reason: 'bad-stages' };
  if (typeof d.manifest !== 'object' || d.manifest === null) return { reason: 'not-an-update' };
  const manifestVersion = (d.manifest as { version?: unknown }).version;
  if (typeof d.channel !== 'string' || d.channel === '') return { reason: 'not-an-update' };
  if (typeof d.issuedAt !== 'string' || typeof d.issuedBy !== 'string') return { reason: 'not-an-update' };

  if (d.version === 1) {
    if (manifestVersion !== 1) return { reason: 'signature-suite-mismatch' };
    if (typeof d.manifestSignature !== 'string' || d.manifestSignature === '') return { reason: 'not-an-update' };
    return { descriptor: raw as UpdateDescriptorV1 };
  }

  // v2: a v2 descriptor embeds a v2 manifest and a manifest signature map.
  if (manifestVersion !== 2) return { reason: 'signature-suite-mismatch' };
  if (typeof d.manifestSignatures !== 'object' || d.manifestSignatures === null || Array.isArray(d.manifestSignatures)) {
    return { reason: 'not-an-update' };
  }
  try {
    canonicalSuite(d.signatureSuite);
  } catch {
    return { reason: 'signature-suite-mismatch' };
  }
  return { descriptor: raw as UpdateDescriptorV2 };
}

/** Ed25519 over the canonical v1 descriptor. A bad key throws — fail closed. */
export function signUpdate(descriptor: UpdateDescriptorV1, privateKeyPem: string): string {
  const data = Buffer.from(canonicalJson(descriptor), 'utf8');
  return cryptoSign(null, data, privateKeyPem).toString('base64');
}

/** Sign a v2 descriptor body with every algorithm in its own suite. */
export function signUpdateV2(
  descriptor: UpdateDescriptorV2,
  keys: SignaturePrivateKeys,
): SignatureMap {
  const suite = canonicalSuite(descriptor.signatureSuite);
  if (descriptor.signatureSuite.some((value, index) => value !== suite[index])) {
    throw new Error('signature suite is not in canonical (sorted) order');
  }
  return signSignatureMap({ ...descriptor }, keys);
}

export function verifyDescriptor(
  raw: unknown,
  signature: SignatureMap | string,
  opts: {
    publicKeyPem?: string;
    publicKeys?: SignaturePublicKeys;
    allowLegacy?: boolean;
    required?: readonly SignatureAlgorithm[];
  } = {},
): UpdateVerifyResult {
  const structure = descriptorStructure(raw);
  if (structure.reason !== undefined || structure.descriptor === undefined) {
    return updateVerifyResult({ valid: false, reason: structure.reason ?? 'not-an-update' });
  }
  const descriptor = structure.descriptor;
  const legacy = descriptor.version === 1;
  let algorithms: readonly SignatureAlgorithm[] = ['ed25519'];
  if (descriptor.version === 2) {
    try {
      algorithms = canonicalSuite(descriptor.signatureSuite);
    } catch {
      algorithms = [];
    }
  }
  const postQuantum = algorithms.includes('ml-dsa-87');
  const merged = mergePublicKeys(opts);
  if (merged.unreadable) {
    return updateVerifyResult({ valid: false, reason: 'bad-signature', legacy, postQuantum, signatureAlgorithms: algorithms });
  }

  if (descriptor.version === 1) {
    if (opts.allowLegacy !== true) {
      return updateVerifyResult({ valid: false, reason: 'legacy-refused', legacy: true, signatureAlgorithms: ['ed25519'] });
    }
    if (typeof signature !== 'string' || signature === '') {
      return updateVerifyResult({ valid: false, reason: 'signature-suite-mismatch', legacy: true, signatureAlgorithms: ['ed25519'] });
    }
    const publicKey = merged.keys.ed25519;
    if (publicKey === undefined) {
      return updateVerifyResult({ valid: false, reason: 'missing-public-key', legacy: true, signatureAlgorithms: ['ed25519'] });
    }
    let verified = false;
    try {
      verified = cryptoVerify(null, Buffer.from(canonicalJson(descriptor), 'utf8'), publicKey, Buffer.from(signature, 'base64'));
    } catch {
      verified = false;
    }
    if (!verified) {
      return updateVerifyResult({ valid: false, reason: 'bad-signature', legacy: true, signatureAlgorithms: ['ed25519'] });
    }
    return updateVerifyResult({ valid: true, legacy: true, signatureAlgorithms: ['ed25519'] });
  }

  if (typeof signature === 'string') {
    return updateVerifyResult({ valid: false, reason: 'signature-suite-mismatch', postQuantum, signatureAlgorithms: algorithms });
  }
  const check = verifySignatureMap(
    { ...descriptor },
    signature,
    merged.keys,
    opts.required ?? requiredSignaturesFromEnv(),
  );
  if (!check.valid) {
    return updateVerifyResult({
      valid: false,
      reason: refusalFor(check.errors),
      detail: check.errors.join('; '),
      postQuantum: check.postQuantum,
      signatureAlgorithms: algorithms,
    });
  }
  return updateVerifyResult({
    valid: true,
    postQuantum: check.postQuantum,
    signatureAlgorithms: algorithms,
  });
}

/**
 * The full chain: descriptor structure + signature, then the embedded H10
 * manifest verified against the LIVE repo (tree/SBOM digests recomputed).
 * A v2 descriptor's embedded manifest is verified with `manifestSignatures`;
 * a v1 descriptor's with `manifestSignature`. An inner refusal surfaces as
 * `manifest-rejected:<reason>`.
 */
export function verifyUpdate(
  raw: unknown,
  signature: SignatureMap | string,
  opts: {
    publicKeyPem?: string;
    publicKeys?: SignaturePublicKeys;
    allowLegacy?: boolean;
    required?: readonly SignatureAlgorithm[];
    repoRoot: string;
  },
): UpdateVerifyResult {
  const descriptorCheck = verifyDescriptor(raw, signature, opts);
  if (!descriptorCheck.valid) return descriptorCheck;
  const structure = descriptorStructure(raw);
  if (structure.descriptor === undefined) {
    return updateVerifyResult({ valid: false, reason: structure.reason ?? 'not-an-update' });
  }
  const descriptor = structure.descriptor;
  const merged = mergePublicKeys(opts);
  const manifestResult = descriptor.version === 2
    ? verifyManifest(descriptor.manifest, descriptor.manifestSignatures, {
      repoRoot: opts.repoRoot,
      publicKeys: merged.keys,
      ...(opts.required !== undefined ? { required: opts.required } : {}),
    })
    : verifyManifest(descriptor.manifest, descriptor.manifestSignature, {
      repoRoot: opts.repoRoot,
      publicKeys: merged.keys,
      allowLegacy: opts.allowLegacy,
    });
  if (!manifestResult.valid) {
    return {
      ...descriptorCheck,
      valid: false,
      reason: 'manifest-rejected',
      detail: manifestResult.reason,
    };
  }
  return descriptorCheck;
}

function stateStructure(raw: unknown): UpdateState | null {
  if (typeof raw !== 'object' || raw === null) return null;
  const s = raw as Record<string, unknown>;
  if (s.type !== 'asl-update-state' || s.version !== 1) return null;
  if (!isInteger(s.highWaterMark) || s.highWaterMark < 0) return null;
  if (!isInteger(s.rollbackGeneration) || s.rollbackGeneration < 0) return null;
  const current = s.current;
  if (current !== null) {
    if (typeof current !== 'object') return null;
    const c = current as Record<string, unknown>;
    if (!isInteger(c.releaseVersion) || c.releaseVersion < 1) return null;
    if (!(typeof c.channel === 'string' || c.channel === null)) return null;
    if (typeof c.appliedAt !== 'string') return null;
  }
  const rollout = s.rollout;
  if (typeof rollout !== 'object' || rollout === null) return null;
  const r = rollout as Record<string, unknown>;
  if (!['none', 'canary', 'promoted', 'halted'].includes(String(r.status))) return null;
  if (!isInteger(r.stageIndex) || r.stageIndex < 0) return null;
  if (!Array.isArray(r.stages) || !r.stages.every((x) => isInteger(x))) return null;
  if (!(r.pendingVersion === null || isInteger(r.pendingVersion))) return null;
  if (!(r.haltReason === null || typeof r.haltReason === 'string')) return null;
  return raw as UpdateState;
}

/**
 * Load persisted update state. Missing file = initial state (first use);
 * a corrupt file throws `UpdateStateError` — a reset must never be a
 * side effect of a parse failure.
 */
export function loadState(path: string): UpdateState {
  if (!existsSync(path)) return initialState();
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    throw new UpdateStateError(`update state at ${path} is not valid JSON — refuse (fail closed)`);
  }
  const state = stateStructure(parsed);
  if (state === null) {
    throw new UpdateStateError(`update state at ${path} does not match the asl-update-state contract — refuse (fail closed)`);
  }
  return state;
}

/** Atomic write: temp file + rename, so a crash cannot truncate the high-water mark. */
function saveState(path: string, state: UpdateState): void {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(state, null, 2)}\n`);
  renameSync(tmp, path);
}

/**
 * Verify the whole chain, enforce the high-water mark, and land the rollout
 * at canary. Raises the mark on success; a replay is refused with
 * `rollback-blocked` regardless of how valid its signature is.
 */
export function applyUpdate(
  raw: unknown,
  signature: SignatureMap | string,
  opts: {
    publicKeyPem?: string;
    publicKeys?: SignaturePublicKeys;
    allowLegacy?: boolean;
    required?: readonly SignatureAlgorithm[];
    repoRoot: string;
    statePath: string;
  },
): UpdateResult {
  const chain = verifyUpdate(raw, signature, {
    ...(opts.publicKeyPem !== undefined ? { publicKeyPem: opts.publicKeyPem } : {}),
    ...(opts.publicKeys !== undefined ? { publicKeys: opts.publicKeys } : {}),
    ...(opts.allowLegacy !== undefined ? { allowLegacy: opts.allowLegacy } : {}),
    ...(opts.required !== undefined ? { required: opts.required } : {}),
    repoRoot: opts.repoRoot,
  });
  if (!chain.valid) return { ok: false, reason: chain.reason, detail: chain.detail };
  const structure = descriptorStructure(raw);
  if (structure.descriptor === undefined) {
    return { ok: false, reason: structure.reason ?? 'not-an-update' };
  }
  const descriptor = structure.descriptor;

  let state: UpdateState;
  try {
    state = loadState(opts.statePath);
  } catch (err) {
    return { ok: false, reason: 'state-malformed', detail: (err as Error).message };
  }

  if (descriptor.releaseVersion <= state.highWaterMark) {
    return { ok: false, reason: 'rollback-blocked', state };
  }

  const next: UpdateState = {
    ...state,
    highWaterMark: descriptor.releaseVersion,
    current: {
      releaseVersion: descriptor.releaseVersion,
      channel: descriptor.channel,
      appliedAt: new Date().toISOString(),
    },
    rollout: {
      status: 'canary',
      stageIndex: 0,
      stages: [...descriptor.stages],
      pendingVersion: descriptor.releaseVersion,
      haltReason: null,
    },
  };
  saveState(opts.statePath, next);
  return { ok: true, state: next };
}

/**
 * Advance the rollout exactly one stage per explicit passing health signal.
 * A failing signal halts and the halt is sticky: no pass clears it — only a
 * new descriptor (apply) or a rollback grant does.
 */
export function promoteUpdate(opts: { statePath: string; healthOk: boolean }): UpdateResult {
  let state: UpdateState;
  try {
    state = loadState(opts.statePath);
  } catch (err) {
    return { ok: false, reason: 'state-malformed', detail: (err as Error).message };
  }

  const rollout = state.rollout;
  if (rollout.status === 'halted') return { ok: false, reason: 'halted', state };
  if (rollout.status !== 'canary') return { ok: false, reason: 'no-pending-rollout', state };

  if (!opts.healthOk) {
    const halted: UpdateState = {
      ...state,
      rollout: { ...rollout, status: 'halted', haltReason: 'health-check-failed' },
    };
    saveState(opts.statePath, halted);
    return { ok: false, reason: 'halted', state: halted };
  }

  const last = rollout.stages.length - 1;
  const stageIndex = Math.min(rollout.stageIndex + 1, last);
  const promoted: UpdateState = {
    ...state,
    rollout: { ...rollout, stageIndex, status: stageIndex >= last ? 'promoted' : 'canary' },
  };
  saveState(opts.statePath, promoted);
  return { ok: true, state: promoted };
}

/** Ed25519 over the canonical v1 grant. */
export function signRollbackGrant(grant: RollbackGrantV1, privateKeyPem: string): string {
  const data = Buffer.from(canonicalJson(grant), 'utf8');
  return cryptoSign(null, data, privateKeyPem).toString('base64');
}

/** Sign a v2 grant body with every algorithm in its own suite. */
export function signRollbackGrantV2(
  grant: RollbackGrantV2,
  keys: SignaturePrivateKeys,
): SignatureMap {
  const suite = canonicalSuite(grant.signatureSuite);
  if (grant.signatureSuite.some((value, index) => value !== suite[index])) {
    throw new Error('signature suite is not in canonical (sorted) order');
  }
  return signSignatureMap({ ...grant }, keys);
}

function grantStructure(raw: unknown): { grant?: RollbackGrant; reason?: UpdateRefusal } {
  if (typeof raw !== 'object' || raw === null) return { reason: 'not-a-rollback-grant' };
  const g = raw as Record<string, unknown>;
  if (g.type !== 'asl-rollback-grant' || (g.version !== 1 && g.version !== 2)) return { reason: 'not-a-rollback-grant' };
  if (!isInteger(g.targetVersion) || g.targetVersion < 1) return { reason: 'not-a-rollback-grant' };
  if (!isInteger(g.fromVersion) || g.fromVersion < 1) return { reason: 'not-a-rollback-grant' };
  if (!isInteger(g.generation) || g.generation < 0) return { reason: 'not-a-rollback-grant' };
  if (typeof g.reason !== 'string' || typeof g.issuedAt !== 'string' || typeof g.issuedBy !== 'string') {
    return { reason: 'not-a-rollback-grant' };
  }
  if (g.version === 2) {
    try {
      canonicalSuite(g.signatureSuite);
    } catch {
      return { reason: 'signature-suite-mismatch' };
    }
  }
  return { grant: raw as RollbackGrant };
}

/**
 * Emergency rollback: signed, single-use, backward-only, and it never lowers
 * the high-water mark. The grant must name the exact version currently
 * applied AND the current `rollbackGeneration`; success increments the
 * generation, so a used grant stays used even if its from-version becomes
 * current again through another rollback.
 *
 * v1 grants require `allowLegacy: true`; v2 grants verify every suite entry.
 */
export function rollbackUpdate(
  raw: unknown,
  signature: SignatureMap | string,
  opts: {
    publicKeyPem?: string;
    publicKeys?: SignaturePublicKeys;
    allowLegacy?: boolean;
    required?: readonly SignatureAlgorithm[];
    statePath: string;
  },
): UpdateResult {
  const structure = grantStructure(raw);
  if (structure.reason !== undefined) return { ok: false, reason: structure.reason };
  const grant = structure.grant;
  if (grant === undefined) return { ok: false, reason: structure.reason ?? 'not-a-rollback-grant' };

  const merged = mergePublicKeys(opts);
  if (merged.unreadable) return { ok: false, reason: 'bad-grant-signature' };

  if (grant.version === 1) {
    if (opts.allowLegacy !== true) return { ok: false, reason: 'legacy-refused' };
    if (typeof signature !== 'string' || signature === '') return { ok: false, reason: 'signature-suite-mismatch' };
    const publicKey = merged.keys.ed25519;
    if (publicKey === undefined) return { ok: false, reason: 'missing-public-key' };
    let verified = false;
    try {
      verified = cryptoVerify(null, Buffer.from(canonicalJson(grant), 'utf8'), publicKey, Buffer.from(signature, 'base64'));
    } catch {
      verified = false;
    }
    if (!verified) return { ok: false, reason: 'bad-grant-signature' };
  } else {
    if (typeof signature === 'string') return { ok: false, reason: 'signature-suite-mismatch' };
    const check = verifySignatureMap(
      { ...grant },
      signature,
      merged.keys,
      opts.required ?? requiredSignaturesFromEnv(),
    );
    if (!check.valid) {
      const mapped = refusalFor(check.errors);
      return {
        ok: false,
        reason: mapped === 'bad-signature' ? 'bad-grant-signature' : mapped,
        detail: check.errors.join('; '),
      };
    }
  }

  let state: UpdateState;
  try {
    state = loadState(opts.statePath);
  } catch (err) {
    return { ok: false, reason: 'state-malformed', detail: (err as Error).message };
  }
  if (state.current === null) return { ok: false, reason: 'grant-mismatch', state };
  if (grant.fromVersion !== state.current.releaseVersion) return { ok: false, reason: 'grant-mismatch', state };
  if (grant.targetVersion >= grant.fromVersion) return { ok: false, reason: 'grant-mismatch', state };
  if (grant.generation !== state.rollbackGeneration) return { ok: false, reason: 'grant-mismatch', state };

  const next: UpdateState = {
    ...state,
    rollbackGeneration: state.rollbackGeneration + 1,
    current: {
      releaseVersion: grant.targetVersion,
      channel: null,
      appliedAt: new Date().toISOString(),
    },
    rollout: { status: 'none', stageIndex: 0, stages: [], pendingVersion: null, haltReason: null },
  };
  saveState(opts.statePath, next);
  return { ok: true, state: next };
}