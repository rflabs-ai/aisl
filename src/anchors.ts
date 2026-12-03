/**
 * H11 (ADR-031): tamper-evident evidence — external anchor sinks, multi-source
 * reconciliation, and operator-held checkpoints.
 *
 * M3 anchored each head hash to a local file inside the runtime's trust domain.
 * This module adds the pieces that make the anchor durable *outside* it:
 *
 * - `AnchorSink`: a publication port. The M3 file stays as-is (events.ts owns
 *   `anchorPath`); `FileAnchorSink` is a second file witness (e.g. a mounted
 *   WORM path), and `HttpAnchorSink` publishes heads to an operator-configured
 *   witness over the built-in fetch. Publication is non-blocking: a dead
 *   witness degrades detection granularity, never availability, and never
 *   silently (counters + `lastError`, draivable with `flush()`).
 * - `verifyAnchoredEvidence`: reconciles a bundle against any number of anchor
 *   sources — binding, head coverage, truncation (a source ahead of the
 *   bundle), and forks (two sources disagreeing at one seq).
 * - `createCheckpoint` / `verifyCheckpoint`: a signed
 *   `asl-anchor-checkpoint` the operator holds off-host, carrying the
 *   Ed25519 + ML-DSA-87 suite (v2) and, in v3, an RFC 6962 Merkle root over
 *   its event batch. This is the offline
 *   external witness: a rewritten or truncated chain fails against it even
 *   when the attacker holds the signing key.
 * - `createInclusionEvidence` / `verifyInclusionEvidence`: the signed v3
 *   checkpoint plus one inclusion proof per batch event, so an event can be
 *   bound to the signed root without an ML-DSA signature per event.
 *
 * Trust boundary: the witness receives `{ seq, headHash, eventCount, eventAt }`
 * only — no event content, no tenant data, no signing key. The optional bearer
 * token lives in config and is never logged or echoed into status/errors.
 */

import { appendFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { createHash, sign as cryptoSign, verify as cryptoVerify, type KeyObject } from 'node:crypto';
import { canonicalJson } from './domain.ts';
import {
  verifyBundle,
  type AuditExport,
  type EventStore,
  type SecurityEvent,
  type VerificationResult,
} from './events.ts';
import { eventPublicKeys, eventSigningKeys } from './signing-keys.ts';
import {
  EMPTY_MERKLE_ROOT,
  MAX_MERKLE_BATCH,
  buildMerkleTree,
  merkleRoot,
  verifyMerkleInclusion,
} from './merkle.ts';
import {
  canonicalSuite,
  requiredSignaturesFromEnv,
  signSignatureMap,
  signatureSuiteFromEnv,
  verifySignatureMap,
  type SignatureAlgorithm,
  type SignatureMap,
  type SignaturePrivateKeys,
  type SignaturePublicKeys,
} from './signature-suite.ts';

const SHA256_HEX = /^[0-9a-f]{64}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

// ---------------------------------------------------------------------------
// Anchor sinks
// ---------------------------------------------------------------------------

/** One published anchor: the chain head at a point in time. */
export interface AnchorPoint {
  readonly seq: number;
  readonly headHash: string;
  /** Number of events in the chain when this point was published (seq + 1). */
  readonly eventCount: number;
  /** Event timestamp of the anchored head (ms epoch). */
  readonly at: number;
}

export interface AnchorSinkStatus {
  readonly name: string;
  readonly published: number;
  readonly failed: number;
  readonly dropped: number;
  readonly pending: number;
  readonly lastPublishedSeq?: number;
  readonly lastError?: string;
}

/**
 * Publication port. `publish` must never throw into the evidence append: a
 * misbehaving sink is the sink's bug, not a reason to lose an event.
 */
export interface AnchorSink {
  readonly name: string;
  publish(point: AnchorPoint): void;
  flush(): Promise<void>;
  status(): AnchorSinkStatus;
}

/** A second anchor file (e.g. a WORM mount). Same `<seq>:<hash>\n` format as M3. */
export class FileAnchorSink implements AnchorSink {
  readonly name: string;
  private readonly path: string;
  private published = 0;
  private lastSeq?: number;

  constructor(path: string, name = 'file') {
    this.path = path;
    this.name = name;
  }

  publish(point: AnchorPoint): void {
    const dir = dirname(this.path);
    if (dir && dir !== '.' && !existsSync(dir)) mkdirSync(dir, { recursive: true });
    appendFileSync(this.path, `${point.seq}:${point.headHash}\n`, 'utf8');
    this.published += 1;
    this.lastSeq = point.seq;
  }

  async flush(): Promise<void> {}

  status(): AnchorSinkStatus {
    return {
      name: this.name,
      published: this.published,
      failed: 0,
      dropped: 0,
      pending: 0,
      ...(this.lastSeq !== undefined ? { lastPublishedSeq: this.lastSeq } : {}),
    };
  }
}

export interface HttpAnchorSinkOptions {
  readonly url: string;
  /** Optional witness bearer token (env-sourced; never logged). */
  readonly token?: string;
  readonly name?: string;
  /** Bounded pending queue; overflow drops the OLDEST point (the newest head still proves truncation). */
  readonly queueLimit?: number;
  readonly fetchFn?: typeof globalThis.fetch;
}

/**
 * Publishes each head to an operator-configured HTTP witness. The queue is
 * drained on publish (fire-and-forget) and on `flush()`. A failed publish
 * keeps the point at the head of the queue for the next attempt and records a
 * fixed-label error — no URL, no token, no response body.
 */
export class HttpAnchorSink implements AnchorSink {
  readonly name: string;
  private readonly url: string;
  private readonly token?: string;
  private readonly fetchFn: typeof globalThis.fetch;
  private readonly queueLimit: number;
  private readonly queue: AnchorPoint[] = [];
  private inflight?: Promise<void>;
  private publishedCount = 0;
  private failedCount = 0;
  private droppedCount = 0;
  private lastSeq?: number;
  private lastError?: string;

  constructor(options: HttpAnchorSinkOptions) {
    if (!options.url) throw new Error('HttpAnchorSink requires a witness url');
    const limit = options.queueLimit ?? 256;
    if (!Number.isSafeInteger(limit) || limit < 1) throw new Error('HttpAnchorSink queueLimit must be a positive integer');
    this.url = options.url;
    if (options.token !== undefined) this.token = options.token;
    this.fetchFn = options.fetchFn ?? globalThis.fetch.bind(globalThis);
    this.queueLimit = limit;
    this.name = options.name ?? 'http-witness';
  }

  publish(point: AnchorPoint): void {
    if (this.queue.length >= this.queueLimit) {
      this.queue.shift();
      this.droppedCount += 1;
    }
    this.queue.push(point);
    // Fire-and-forget: the append path must never await the network.
    void this.flush();
  }

  flush(): Promise<void> {
    if (!this.inflight) {
      this.inflight = this.drain().finally(() => {
        this.inflight = undefined;
      });
    }
    return this.inflight;
  }

  private async drain(): Promise<void> {
    while (this.queue.length > 0) {
      const point = this.queue[0]!;
      const headers: Record<string, string> = { 'content-type': 'application/json' };
      if (this.token !== undefined) headers.authorization = `Bearer ${this.token}`;
      let response: Response;
      try {
        response = await this.fetchFn(this.url, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            version: 1,
            kind: 'asl-anchor-head',
            seq: point.seq,
            headHash: point.headHash,
            eventCount: point.eventCount,
            eventAt: point.at,
          }),
        });
      } catch {
        this.failedCount += 1;
        this.lastError = 'witness request failed (network)';
        return;
      }
      if (!response.ok) {
        this.failedCount += 1;
        this.lastError = `witness refused the anchor (HTTP ${response.status})`;
        return;
      }
      this.queue.shift();
      this.publishedCount += 1;
      this.lastSeq = point.seq;
      this.lastError = undefined;
    }
  }

  status(): AnchorSinkStatus {
    return {
      name: this.name,
      published: this.publishedCount,
      failed: this.failedCount,
      dropped: this.droppedCount,
      pending: this.queue.length,
      ...(this.lastSeq !== undefined ? { lastPublishedSeq: this.lastSeq } : {}),
      ...(this.lastError !== undefined ? { lastError: this.lastError } : {}),
    };
  }
}

// ---------------------------------------------------------------------------
// Witness head protocol (verification side)
// ---------------------------------------------------------------------------

export class WitnessProtocolError extends Error {}

export interface WitnessHead {
  readonly seq: number;
  readonly headHash: string;
  readonly receivedAt?: number;
}

/**
 * ponytail: no paging — one witness response must carry every head, capped to
 * bound memory against a hostile witness. Upgrade: `?fromSeq=` paging when a
 * real chain outgrows the cap.
 */
export const MAX_WITNESS_HEADS = 100_000;

function witnessError(message: string): WitnessProtocolError {
  return new WitnessProtocolError(message);
}

/** Fetch the witness's recorded heads. A malformed response is refused whole — no partial trust. */
export async function fetchWitnessHeads(
  url: string,
  options: { token?: string; fetchFn?: typeof globalThis.fetch } = {},
): Promise<WitnessHead[]> {
  const headers: Record<string, string> = { accept: 'application/json' };
  if (options.token !== undefined) headers.authorization = `Bearer ${options.token}`;
  let response: Response;
  try {
    response = await (options.fetchFn ?? globalThis.fetch.bind(globalThis))(url, { method: 'GET', headers });
  } catch {
    throw witnessError('witness request failed (network)');
  }
  if (!response.ok) throw witnessError(`witness refused the request (HTTP ${response.status})`);
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw witnessError('witness response is not valid JSON');
  }
  if (!isRecord(body)) throw witnessError('witness response is not an object');
  const heads = body.heads;
  if (!Array.isArray(heads)) throw witnessError('witness response has no heads array');
  if (heads.length > MAX_WITNESS_HEADS) throw witnessError('witness response carries too many heads (paging is not implemented)');
  const out: WitnessHead[] = [];
  for (const raw of heads) {
    if (!isRecord(raw)) throw witnessError('witness head is not an object');
    const { seq, headHash, receivedAt } = raw;
    if (typeof seq !== 'number' || !Number.isSafeInteger(seq) || seq < 0) {
      throw witnessError('witness head seq is not a non-negative integer');
    }
    if (typeof headHash !== 'string' || !SHA256_HEX.test(headHash)) {
      throw witnessError('witness head is not a sha256 hex digest');
    }
    if (receivedAt !== undefined && (typeof receivedAt !== 'number' || !Number.isSafeInteger(receivedAt) || receivedAt < 0)) {
      throw witnessError('witness head receivedAt is not a non-negative integer');
    }
    out.push(receivedAt === undefined ? { seq, headHash } : { seq, headHash, receivedAt });
  }
  return out;
}

/** Convert witness heads into M3 anchor-line content so one verifier covers both sources. */
export function witnessHeadsToAnchorContent(heads: readonly WitnessHead[]): string {
  return heads.map((h) => `${h.seq}:${h.headHash}`).join('\n') + (heads.length > 0 ? '\n' : '');
}

// ---------------------------------------------------------------------------
// Anchor parsing + reconciliation
// ---------------------------------------------------------------------------

export interface ParsedAnchorLine {
  readonly seq: number;
  readonly headHash: string;
  /** 1-based line number in the source content. */
  readonly line: number;
}

export interface AnchorParse {
  readonly lines: readonly ParsedAnchorLine[];
  readonly errors: readonly string[];
}

/** Parse M3 anchor content. Malformed lines are reported with their line number; they are never skipped silently. */
export function parseAnchorLines(content: string): AnchorParse {
  const lines: ParsedAnchorLine[] = [];
  const errors: string[] = [];
  const seen = new Set<number>();
  content.split(/\r?\n/).forEach((text, i) => {
    const lineNo = i + 1;
    const trimmed = text.trim();
    if (trimmed === '') return;
    const match = /^(\d+):([0-9a-f]{64})$/.exec(trimmed);
    if (!match) {
      errors.push(`line ${lineNo}: not in <seq>:<sha256-hex> format`);
      return;
    }
    const seq = Number(match[1]);
    if (!Number.isSafeInteger(seq) || seq < 0) {
      errors.push(`line ${lineNo}: seq is not a non-negative integer`);
      return;
    }
    if (seen.has(seq)) {
      errors.push(`line ${lineNo}: duplicate seq ${seq}`);
      return;
    }
    seen.add(seq);
    lines.push({ seq, headHash: match[2]!, line: lineNo });
  });
  return { lines, errors };
}

export interface AnchorSource {
  readonly name: string;
  readonly content: string;
}

export interface AnchorSourceReport {
  readonly name: string;
  readonly lines: number;
  readonly headSeq?: number;
  readonly headHash?: string;
  readonly matchesBundleHead: boolean;
  readonly aheadOfBundle: boolean;
  readonly errors: readonly string[];
}

export interface AnchorFork {
  readonly seq: number;
  readonly hashes: readonly { readonly source: string; readonly headHash: string }[];
}

export interface AnchoredVerification {
  readonly valid: boolean;
  /** True when no external source was presented: the bundle verifies, but is not corroborated. */
  readonly unanchored: boolean;
  readonly bundle: VerificationResult;
  readonly sources: readonly AnchorSourceReport[];
  readonly fork?: AnchorFork;
  readonly checkpoint?: CheckpointVerification;
  readonly inclusion?: InclusionVerification;
  readonly errors: readonly string[];
}

function extractEvents(input: string | AuditExport | readonly SecurityEvent[]): { events: SecurityEvent[]; errors: string[] } {
  try {
    if (typeof input === 'string') {
      const parsed: unknown = JSON.parse(input);
      if (!isRecord(parsed) || !Array.isArray(parsed.events)) return { events: [], errors: ['bundle JSON has no events array'] };
      return { events: parsed.events as SecurityEvent[], errors: [] };
    }
    if (Array.isArray(input)) return { events: [...input], errors: [] };
    // Same narrowing pattern as verifyBundle: the union member is selected
    // here; the hash/signature checks downstream are the actual trust gate.
    const exported = input as AuditExport;
    return { events: [...exported.events], errors: [] };
  } catch {
    return { events: [], errors: ['bundle is not valid JSON'] };
  }
}

/**
 * Reconcile a bundle against zero or more anchor sources.
 *
 * Fail-closed rules: a malformed source, a gap/reorder within a source, a
 * line that disagrees with the event at its seq, a source ahead of the bundle
 * head (tail truncation), cross-source divergence at one seq (fork), or a
 * bundle head no source covers (unanchored tail) each invalidate the result.
 * With no sources the result is `unanchored: true` — never silently anchored.
 */
export function verifyAnchoredEvidence(
  bundle: string | AuditExport | readonly SecurityEvent[],
  options: {
    publicKey?: KeyObject;
    publicKeys?: SignaturePublicKeys;
    allowLegacy?: boolean;
    required?: readonly SignatureAlgorithm[];
    sources?: readonly AnchorSource[];
    checkpoint?: EvidenceCheckpoint;
    inclusion?: EvidenceInclusion;
  } = {},
): AnchoredVerification {
  const publicKeys: SignaturePublicKeys = { ...(options.publicKeys ?? {}) };
  if (options.publicKey !== undefined) publicKeys.ed25519 = options.publicKey;
  const commonKeys = {
    publicKeys,
    ...(options.allowLegacy !== undefined ? { allowLegacy: options.allowLegacy } : {}),
    ...(options.required !== undefined ? { required: options.required } : {}),
  };
  const bundleResult = verifyBundle(bundle, commonKeys);
  const { events, errors: extractErrors } = extractEvents(bundle);
  const errors: string[] = [...extractErrors];
  const head = events.at(-1);
  const bySeq = new Map<number, { source: string; headHash: string }[]>();
  const reports: AnchorSourceReport[] = [];
  const sources = options.sources ?? [];

  const eventHashBySeq = new Map<number, string>();
  for (const e of events) eventHashBySeq.set(e.seq, e.eventHash);

  for (const source of sources) {
    const parsed = parseAnchorLines(source.content);
    const sourceErrors: string[] = [...parsed.errors];

    for (let i = 1; i < parsed.lines.length; i++) {
      const prev = parsed.lines[i - 1]!;
      const cur = parsed.lines[i]!;
      if (cur.seq !== prev.seq + 1) {
        sourceErrors.push(`seq order: line ${cur.line} has seq ${cur.seq} after ${prev.seq} (gap or reorder)`);
      }
    }

    for (const line of parsed.lines) {
      const boundHash = eventHashBySeq.get(line.seq);
      if (boundHash !== undefined && boundHash !== line.headHash) {
        sourceErrors.push(`seq ${line.seq}: anchor hash does not match the event at that seq`);
      }
    }

    const last = parsed.lines.at(-1);
    const aheadOfBundle = head !== undefined && last !== undefined && last.seq > head.seq;
    const matchesBundleHead =
      head !== undefined && parsed.lines.some((l) => l.seq === head.seq && l.headHash === head.eventHash);

    reports.push({
      name: source.name,
      lines: parsed.lines.length,
      ...(last !== undefined ? { headSeq: last.seq, headHash: last.headHash } : {}),
      matchesBundleHead,
      aheadOfBundle,
      errors: sourceErrors,
    });

    for (const line of parsed.lines) {
      const entries = bySeq.get(line.seq);
      const entry = { source: source.name, headHash: line.headHash };
      if (entries) entries.push(entry);
      else bySeq.set(line.seq, [entry]);
    }
  }

  let fork: AnchorFork | undefined;
  for (const [seq, entries] of bySeq) {
    if (new Set(entries.map((e) => e.headHash)).size > 1) {
      fork = { seq, hashes: entries };
      errors.push(`anchor fork at seq ${seq}: ${entries.map((e) => e.source).join(', ')} disagree`);
    }
  }

  const unanchored = sources.length === 0;
  if (!unanchored) {
    if (head === undefined) {
      errors.push('the bundle has no events to anchor');
    } else if (!reports.some((r) => r.matchesBundleHead)) {
      errors.push(`the bundle head (seq ${head.seq}) is not anchored by any source: the tail is unanchored`);
    }
    if (reports.some((r) => r.aheadOfBundle)) {
      errors.push('an anchor source is ahead of the bundle head: tail truncation suspected');
    }
  }
  for (const report of reports) {
    for (const error of report.errors) errors.push(`${report.name}: ${error}`);
  }

  let checkpoint: CheckpointVerification | undefined;
  if (options.checkpoint !== undefined) {
    checkpoint = verifyCheckpoint(options.checkpoint, events, commonKeys);
    if (!checkpoint.valid) errors.push(...checkpoint.errors.map((e) => `checkpoint: ${e}`));
  }

  let inclusion: InclusionVerification | undefined;
  if (options.inclusion !== undefined) {
    inclusion = verifyInclusionEvidence(options.inclusion, events, commonKeys);
    if (!inclusion.valid) errors.push(...inclusion.errors.map((e) => `inclusion: ${e}`));
  }

  const valid = bundleResult.valid && errors.length === 0;
  return {
    valid,
    unanchored,
    bundle: bundleResult,
    sources: reports,
    ...(fork !== undefined ? { fork } : {}),
    ...(checkpoint !== undefined ? { checkpoint } : {}),
    ...(inclusion !== undefined ? { inclusion } : {}),
    errors,
  };
}

// ---------------------------------------------------------------------------
// Shared-chain append precondition (H11 audit ticket 01)
// ---------------------------------------------------------------------------

/**
 * A process that appends to or signs the shared chain must first be able to
 * verify it under its own event public key. When it cannot — most commonly
 * because the process generated an ephemeral key while the chain was signed by
 * the deployment key — appending would produce records the deployment can
 * never verify. The write suite must also be fully configured: a v2 checkpoint
 * signed with an ephemeral ML-DSA key is unverifiable after restart.
 *
 * Returns the refusal message, or undefined when the chain verifies (or is
 * empty) and the suite keys are configured. H13 parity: `incident preserve`
 * refuses the same case with the same hint.
 */
export function chainKeyRefusal(
  store: Pick<EventStore, 'verify'>,
  options: {
    publicKey?: KeyObject;
    publicKeys?: SignaturePublicKeys;
    publicKeyConfigured?: boolean;
    env?: NodeJS.ProcessEnv;
  } = {},
): string | undefined {
  const env = options.env ?? process.env;
  const suite = signatureSuiteFromEnv({ ...env });
  const missing: string[] = [];
  for (const algorithm of suite) {
    const names = algorithm === 'ed25519'
      ? (['EVENT_SIGNING_PRIVATE_KEY_PEM', 'EVENT_SIGNING_PUBLIC_KEY_PEM'] as const)
      : (['EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM', 'EVENT_SIGNING_MLDSA_PUBLIC_KEY_PEM'] as const);
    for (const name of names) {
      const value = env[name];
      if (value === undefined || value.trim() === '') missing.push(name);
    }
  }
  if (missing.length > 0) {
    return `refusing to sign the shared evidence chain: ${missing.join(', ')} unset. `
      + 'Set all four event keys (EVENT_SIGNING_PRIVATE_KEY_PEM, EVENT_SIGNING_PUBLIC_KEY_PEM, '
      + 'EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM, EVENT_SIGNING_MLDSA_PUBLIC_KEY_PEM); '
      + 'npm run keygen:event produces the ML-DSA-87 pair.';
  }
  const check = store.verify(options.publicKey !== undefined ? { publicKey: options.publicKey } : {});
  if (check.valid) return undefined;
  const hint =
    check.detail === 'signature mismatch' && options.publicKeyConfigured !== true
      ? ' (event-signing key mismatch: set EVENT_SIGNING_PRIVATE_KEY_PEM + EVENT_SIGNING_PUBLIC_KEY_PEM + EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM + EVENT_SIGNING_MLDSA_PUBLIC_KEY_PEM on the signing node and in this process)'
      : '';
  return `refusing to append to an evidence chain this process cannot verify: ${check.detail ?? 'invalid chain'}${hint}`;
}

// ---------------------------------------------------------------------------
// Operator-held checkpoints
// ---------------------------------------------------------------------------

/**
 * A signed statement by the operator: "at seq N the chain head was H".
 * Held off-host, this is H11's "append-only store the runtime cannot rewrite".
 * v1 is Ed25519-only (legacy); v2 carries a signed suite and one signature per
 * entry. v2's digest covers the full artifact including its signatures, so the
 * previous checkpoint's signature set is bound into the chain.
 */
export interface EvidenceCheckpointV1 {
  readonly type: 'asl-anchor-checkpoint';
  readonly version: 1;
  readonly seq: number;
  readonly headHash: string;
  readonly eventCount: number;
  readonly createdAt: number;
  readonly previousCheckpointDigest: string | null;
  readonly signature: string;
}

export interface EvidenceCheckpointV2 {
  readonly type: 'asl-anchor-checkpoint';
  readonly version: 2;
  readonly seq: number;
  readonly headHash: string;
  readonly eventCount: number;
  readonly createdAt: number;
  readonly previousCheckpointDigest: string | null;
  readonly signatureSuite: readonly SignatureAlgorithm[];
  readonly signatures: SignatureMap;
}

/**
 * v3: v2 plus a Merkle root over the batch of event hashes. `batchFromSeq` is
 * the first event in the tree, `batchToSeq` is the checkpointed head (equal to
 * `seq`), and `leafCount` is the batch size. A window larger than
 * `MAX_MERKLE_BATCH` keeps the most recent leafCount events. An empty batch
 * (a re-checkpoint at the same head) uses the RFC 6962 empty-tree root.
 */
export interface EvidenceCheckpointV3 {
  readonly type: 'asl-anchor-checkpoint';
  readonly version: 3;
  readonly seq: number;
  readonly headHash: string;
  readonly eventCount: number;
  readonly createdAt: number;
  readonly previousCheckpointDigest: string | null;
  readonly merkleRoot: string;
  readonly batchFromSeq: number;
  readonly batchToSeq: number;
  readonly leafCount: number;
  readonly signatureSuite: readonly SignatureAlgorithm[];
  readonly signatures: SignatureMap;
}

export type EvidenceCheckpoint = EvidenceCheckpointV1 | EvidenceCheckpointV2 | EvidenceCheckpointV3;

function checkpointBodyV1(checkpoint: EvidenceCheckpointV1): Record<string, unknown> {
  return {
    type: checkpoint.type,
    version: checkpoint.version,
    seq: checkpoint.seq,
    headHash: checkpoint.headHash,
    eventCount: checkpoint.eventCount,
    createdAt: checkpoint.createdAt,
    previousCheckpointDigest: checkpoint.previousCheckpointDigest,
  };
}

function checkpointBodyV2(
  checkpoint: EvidenceCheckpointV2,
): Record<string, unknown> & { signatureSuite: readonly SignatureAlgorithm[] } {
  return {
    type: checkpoint.type,
    version: checkpoint.version,
    seq: checkpoint.seq,
    headHash: checkpoint.headHash,
    eventCount: checkpoint.eventCount,
    createdAt: checkpoint.createdAt,
    previousCheckpointDigest: checkpoint.previousCheckpointDigest,
    signatureSuite: checkpoint.signatureSuite,
  };
}

function checkpointBodyV3(
  checkpoint: EvidenceCheckpointV3,
): Record<string, unknown> & { signatureSuite: readonly SignatureAlgorithm[] } {
  return {
    type: checkpoint.type,
    version: checkpoint.version,
    seq: checkpoint.seq,
    headHash: checkpoint.headHash,
    eventCount: checkpoint.eventCount,
    createdAt: checkpoint.createdAt,
    previousCheckpointDigest: checkpoint.previousCheckpointDigest,
    merkleRoot: checkpoint.merkleRoot,
    batchFromSeq: checkpoint.batchFromSeq,
    batchToSeq: checkpoint.batchToSeq,
    leafCount: checkpoint.leafCount,
    signatureSuite: checkpoint.signatureSuite,
  };
}

function checkpointBody(checkpoint: EvidenceCheckpoint): Record<string, unknown> {
  if (checkpoint.version === 3) return checkpointBodyV3(checkpoint);
  if (checkpoint.version === 2) return checkpointBodyV2(checkpoint);
  return checkpointBodyV1(checkpoint);
}

export function checkpointDigest(checkpoint: EvidenceCheckpoint): string {
  // v1 binds the body only (historical format). v2 and v3 bind the full
  // artifact, including the signature map, so a stripped ML-DSA signature
  // changes the digest the next checkpoint chains to.
  const target: unknown = checkpoint.version === 1
    ? checkpointBodyV1(checkpoint)
    : checkpoint;
  return createHash('sha256').update(canonicalJson(target)).digest('hex');
}

interface CheckpointBatch {
  readonly merkleRoot: string;
  readonly batchFromSeq: number;
  readonly batchToSeq: number;
  readonly leafCount: number;
}

/**
 * The Merkle window for a v3 checkpoint: every event since the previous
 * checkpoint, capped at the most recent MAX_MERKLE_BATCH events. The caller has
 * already validated that `events` is the full dense chain from seq 0, so the
 * array index equals the seq.
 */
function checkpointBatch(events: readonly SecurityEvent[], previous?: EvidenceCheckpoint): CheckpointBatch {
  const head = events.at(-1)!;
  if (previous !== undefined) {
    if (!Number.isSafeInteger(previous.seq) || previous.seq < 0) {
      throw new Error('cannot create a checkpoint from a previous checkpoint with an invalid seq');
    }
    if (previous.seq > head.seq) {
      throw new Error(`cannot create a checkpoint at seq ${head.seq} before the previous checkpoint at seq ${previous.seq}`);
    }
  }
  let from = previous !== undefined ? previous.seq + 1 : 0;
  if (head.seq - from + 1 > MAX_MERKLE_BATCH) from = head.seq - MAX_MERKLE_BATCH + 1;
  const hashes = events.slice(from, head.seq + 1).map((event) => event.eventHash);
  return {
    merkleRoot: merkleRoot(hashes),
    batchFromSeq: from,
    batchToSeq: head.seq,
    leafCount: hashes.length,
  };
}

/**
 * Sign the chain head with the event signing keys (no new key, no new
 * authority). Defaults to v3: the signed body also carries a Merkle root over
 * the batch of event hashes, so every batch event has an inclusion proof at
 * one post-quantum signature per batch. The chain must be the full dense chain
 * from seq 0: a checkpoint of a slice would be an unfalsifiable claim about a
 * window. A missing ML-DSA private key throws before signing unless the caller
 * explicitly allows an ephemeral key.
 */
export function createCheckpoint(
  events: readonly SecurityEvent[],
  options: {
    previous?: EvidenceCheckpoint;
    now?: number;
    version?: 1 | 2 | 3;
    suite?: readonly SignatureAlgorithm[];
    privateKeys?: SignaturePrivateKeys;
    allowEphemeral?: boolean;
  } = {},
): EvidenceCheckpoint {
  if (events.length === 0) throw new Error('cannot create an evidence checkpoint for an empty chain');
  if (events[0]!.seq !== 0 || events.some((e, i) => e.seq !== i)) {
    throw new Error('cannot create an evidence checkpoint without the full chain from seq 0');
  }
  const last = events.at(-1)!;
  const previousCheckpointDigest = options.previous !== undefined ? checkpointDigest(options.previous) : null;
  const version = options.version ?? 3;

  if (version === 1) {
    const body = {
      type: 'asl-anchor-checkpoint' as const,
      version: 1 as const,
      seq: last.seq,
      headHash: last.eventHash,
      eventCount: events.length,
      createdAt: options.now ?? Date.now(),
      previousCheckpointDigest,
    };
    const privateKey = options.privateKeys?.ed25519
      ?? eventSigningKeys({ allowEphemeral: true, suite: ['ed25519'] }).private.ed25519;
    if (privateKey === undefined) throw new Error('missing private key for ed25519');
    const signature = cryptoSign(null, Buffer.from(canonicalJson(body), 'utf8'), privateKey).toString('base64');
    return { ...body, signature };
  }

  const suite = options.suite !== undefined ? canonicalSuite(options.suite) : signatureSuiteFromEnv();
  const privateKeys = options.privateKeys
    ?? eventSigningKeys({ allowEphemeral: options.allowEphemeral ?? false }).private;
  const common: Record<string, unknown> & { signatureSuite: readonly SignatureAlgorithm[] } = {
    type: 'asl-anchor-checkpoint',
    seq: last.seq,
    headHash: last.eventHash,
    eventCount: events.length,
    createdAt: options.now ?? Date.now(),
    previousCheckpointDigest,
    signatureSuite: suite,
  };
  if (version === 2) {
    const body = { ...common, version: 2 };
    const signatures = signSignatureMap(body, privateKeys);
    return { ...body, signatures } as EvidenceCheckpointV2;
  }
  const body = { ...common, version: 3, ...checkpointBatch(events, options.previous) };
  const signatures = signSignatureMap(body, privateKeys);
  return { ...body, signatures } as EvidenceCheckpointV3;
}

export interface CheckpointVerification {
  readonly valid: boolean;
  readonly errors: readonly string[];
  readonly legacy: boolean;
  readonly postQuantum: boolean;
  readonly signatureAlgorithms: readonly SignatureAlgorithm[];
}

function checkpointResult(
  valid: boolean,
  errors: readonly string[],
  legacy = false,
  postQuantum = false,
  signatureAlgorithms: readonly SignatureAlgorithm[] = [],
): CheckpointVerification {
  return { valid, errors, legacy, postQuantum, signatureAlgorithms };
}

interface CheckpointAuthentication {
  readonly errors: readonly string[];
  readonly legacy: boolean;
  readonly postQuantum: boolean;
  readonly algorithms: readonly SignatureAlgorithm[];
}

function authenticateCheckpoint(
  checkpoint: EvidenceCheckpoint,
  publicKeys: SignaturePublicKeys,
  required: readonly SignatureAlgorithm[],
  allowLegacy: boolean,
): CheckpointAuthentication {
  if (checkpoint.version === 1) {
    if (!allowLegacy) {
      return {
        errors: ['legacy-refused: a v1 checkpoint (Ed25519 only) requires allowLegacy: true'],
        legacy: true,
        postQuantum: false,
        algorithms: ['ed25519'],
      };
    }
    const errors: string[] = [];
    if (typeof checkpoint.signature !== 'string' || checkpoint.signature === '') {
      errors.push('checkpoint has no signature');
    }
    const publicKey = publicKeys.ed25519;
    if (publicKey === undefined) errors.push('missing-public-key: ed25519');
    if (errors.length === 0) {
      let verified = false;
      try {
        verified = cryptoVerify(
          null,
          Buffer.from(canonicalJson(checkpointBodyV1(checkpoint)), 'utf8'),
          publicKey!,
          Buffer.from(checkpoint.signature, 'base64'),
        );
      } catch {
        verified = false;
      }
      if (!verified) errors.push('checkpoint signature does not verify');
    }
    return { errors, legacy: true, postQuantum: false, algorithms: ['ed25519'] };
  }

  let suite: readonly SignatureAlgorithm[] = [];
  try {
    suite = canonicalSuite(checkpoint.signatureSuite);
  } catch {
    suite = [];
  }
  const body = checkpoint.version === 3 ? checkpointBodyV3(checkpoint) : checkpointBodyV2(checkpoint);
  const check = verifySignatureMap(body, checkpoint.signatures, publicKeys, required);
  return {
    errors: check.errors,
    legacy: false,
    postQuantum: check.postQuantum,
    algorithms: suite,
  };
}

/** Structural checks shared by the chain verifier and the standalone verifier. */
function checkpointStructureErrors(checkpoint: EvidenceCheckpoint): string[] {
  const errors: string[] = [];
  if (!Number.isSafeInteger(checkpoint.seq) || checkpoint.seq < 0) errors.push('checkpoint seq is not a non-negative integer');
  if (typeof checkpoint.headHash !== 'string' || !SHA256_HEX.test(checkpoint.headHash)) errors.push('checkpoint headHash is not a sha256 hex digest');
  if (!Number.isSafeInteger(checkpoint.eventCount) || checkpoint.eventCount <= 0) errors.push('checkpoint eventCount is not a positive integer');
  if (typeof checkpoint.createdAt !== 'number' || !Number.isFinite(checkpoint.createdAt)) errors.push('checkpoint createdAt is not a finite number');
  if (checkpoint.previousCheckpointDigest !== null && (typeof checkpoint.previousCheckpointDigest !== 'string' || !SHA256_HEX.test(checkpoint.previousCheckpointDigest))) {
    errors.push('checkpoint previousCheckpointDigest is neither null nor a sha256 hex digest');
  }

  if (checkpoint.version === 3) {
    if (typeof checkpoint.merkleRoot !== 'string' || !SHA256_HEX.test(checkpoint.merkleRoot)) {
      errors.push('checkpoint merkleRoot is not a sha256 hex digest');
    }
    const numeric =
      Number.isSafeInteger(checkpoint.batchFromSeq) && checkpoint.batchFromSeq >= 0
      && Number.isSafeInteger(checkpoint.batchToSeq) && checkpoint.batchToSeq >= 0
      && Number.isSafeInteger(checkpoint.leafCount) && checkpoint.leafCount >= 0;
    if (!numeric) {
      errors.push('checkpoint merkle batch fields are not non-negative integers');
    } else {
      if (checkpoint.batchToSeq !== checkpoint.seq) errors.push('checkpoint batchToSeq does not equal seq');
      if (checkpoint.leafCount > MAX_MERKLE_BATCH) {
        errors.push(`checkpoint leafCount ${checkpoint.leafCount} exceeds the batch cap ${MAX_MERKLE_BATCH}`);
      }
      if (checkpoint.leafCount === 0) {
        if (checkpoint.batchFromSeq !== checkpoint.batchToSeq + 1) {
          errors.push('an empty checkpoint batch must have batchFromSeq = batchToSeq + 1');
        }
        if (checkpoint.merkleRoot !== EMPTY_MERKLE_ROOT) {
          errors.push('an empty checkpoint batch must use the RFC 6962 empty-tree root');
        }
      } else if (checkpoint.batchFromSeq + checkpoint.leafCount - 1 !== checkpoint.batchToSeq) {
        errors.push('checkpoint batchFromSeq + leafCount - 1 does not equal batchToSeq');
      }
    }
  }
  return errors;
}

function checkpointKeys(options: {
  publicKey?: KeyObject;
  publicKeys?: SignaturePublicKeys;
}): SignaturePublicKeys {
  const explicitKeys = options.publicKeys !== undefined || options.publicKey !== undefined;
  const publicKeys: SignaturePublicKeys = { ...(options.publicKeys ?? {}) };
  if (options.publicKey !== undefined) publicKeys.ed25519 = options.publicKey;
  return explicitKeys ? publicKeys : eventPublicKeys();
}

/**
 * Verify a checkpoint's shape and signature suite without binding it to a
 * chain. v3 additionally checks that the Merkle window arithmetic is
 * self-consistent; it cannot recompute the root without the batch events.
 * Use `verifyCheckpoint` whenever the chain is available.
 */
export function verifyCheckpointBare(
  checkpoint: EvidenceCheckpoint,
  options: {
    publicKey?: KeyObject;
    publicKeys?: SignaturePublicKeys;
    allowLegacy?: boolean;
    required?: readonly SignatureAlgorithm[];
  } = {},
): CheckpointVerification {
  if (!isRecord(checkpoint) || checkpoint.type !== 'asl-anchor-checkpoint') {
    return checkpointResult(false, ['checkpoint type is not asl-anchor-checkpoint']);
  }
  const version = (checkpoint as { version?: unknown }).version;
  if (version !== 1 && version !== 2 && version !== 3) {
    return checkpointResult(false, [`unsupported checkpoint version ${String(version)}`]);
  }
  const structure = checkpointStructureErrors(checkpoint);
  if (structure.length > 0) return checkpointResult(false, structure);
  const allowLegacy = options.allowLegacy === true;
  const required = options.required ?? requiredSignaturesFromEnv();
  const auth = authenticateCheckpoint(checkpoint, checkpointKeys(options), required, allowLegacy);
  return checkpointResult(auth.errors.length === 0, auth.errors, auth.legacy, auth.postQuantum, auth.algorithms);
}

/**
 * Verify a checkpoint against a full chain. Refuses: structural garbage, a bad
 * or missing signature, a chain that is not the full dense chain, a chain
 * shorter than the checkpoint (truncation), a chain whose event at the
 * checkpointed seq hashes differently (rewrite), a broken checkpoint chain
 * (previous digest mismatch), and a same-seq fork against the previous
 * checkpoint. A v3 checkpoint additionally must reproduce its signed
 * merkleRoot from the batch events.
 *
 * v1 requires `allowLegacy: true`. v2 and v3 verify every suite entry. When
 * `previous` is supplied, its own signature map and full digest are verified
 * too (one step; no recursion).
 */
export function verifyCheckpoint(
  checkpoint: EvidenceCheckpoint,
  events: readonly SecurityEvent[],
  options: {
    publicKey?: KeyObject;
    publicKeys?: SignaturePublicKeys;
    allowLegacy?: boolean;
    required?: readonly SignatureAlgorithm[];
    previous?: EvidenceCheckpoint;
  } = {},
): CheckpointVerification {
  if (!isRecord(checkpoint) || checkpoint.type !== 'asl-anchor-checkpoint') {
    return checkpointResult(false, ['checkpoint type is not asl-anchor-checkpoint']);
  }
  const version = (checkpoint as { version?: unknown }).version;
  if (version !== 1 && version !== 2 && version !== 3) {
    return checkpointResult(false, [`unsupported checkpoint version ${String(version)}`]);
  }
  const typed = checkpoint as EvidenceCheckpoint;
  const errors: string[] = [...checkpointStructureErrors(typed)];
  if (errors.length > 0) return checkpointResult(false, errors);

  const allowLegacy = options.allowLegacy === true;
  const required = options.required ?? requiredSignaturesFromEnv();
  const keys = checkpointKeys(options);

  const auth = authenticateCheckpoint(typed, keys, required, allowLegacy);
  errors.push(...auth.errors);
  if (errors.length > 0) {
    return checkpointResult(false, errors, auth.legacy, auth.postQuantum, auth.algorithms);
  }

  if (events.length === 0 || events[0]!.seq !== 0 || events.some((e, i) => e.seq !== i)) {
    return checkpointResult(
      false,
      ['checkpoint verification requires the full chain from seq 0'],
      auth.legacy,
      auth.postQuantum,
      auth.algorithms,
    );
  }
  const head = events.at(-1)!;
  if (typed.seq > head.seq) {
    return checkpointResult(
      false,
      [`checkpoint seq ${typed.seq} is beyond the chain head ${head.seq}: tail truncation`],
      auth.legacy,
      auth.postQuantum,
      auth.algorithms,
    );
  }
  const bound = events[typed.seq]!;
  if (bound.eventHash !== typed.headHash) {
    return checkpointResult(
      false,
      [`checkpoint headHash does not match the event at seq ${typed.seq}: the chain was rewritten`],
      auth.legacy,
      auth.postQuantum,
      auth.algorithms,
    );
  }
  if (typed.eventCount !== typed.seq + 1) {
    errors.push(`checkpoint eventCount ${typed.eventCount} does not equal seq+1 (${typed.seq + 1})`);
  }

  if (typed.version === 3) {
    const batch = events.slice(typed.batchFromSeq, typed.batchToSeq + 1);
    if (batch.length !== typed.leafCount) {
      errors.push(`checkpoint batch ${typed.batchFromSeq}..${typed.batchToSeq} is not fully present in the chain`);
    } else if (merkleRoot(batch.map((event) => event.eventHash)) !== typed.merkleRoot) {
      errors.push('checkpoint merkleRoot does not match the batch events: the batch was rewritten');
    }
    // The batch start is derivable from the chain when the artifact claims no
    // predecessor (start at 0, capped at the window). A checkpoint that
    // claims a predecessor is checked in the previous block below; without
    // that artifact the shorter window is visible but not falsifiable.
    if (options.previous === undefined && typed.previousCheckpointDigest === null) {
      const expectedFrom = Math.max(0, typed.seq - MAX_MERKLE_BATCH + 1);
      if (typed.batchFromSeq !== expectedFrom) {
        errors.push(`checkpoint batchFromSeq ${typed.batchFromSeq} does not match the expected batch start ${expectedFrom}`);
      }
    }
  }

  if (options.previous !== undefined) {
    const previous = options.previous;
    const previousVersion = isRecord(previous) ? (previous as { version?: unknown }).version : undefined;
    if (!isRecord(previous) || previous.type !== 'asl-anchor-checkpoint' || (previousVersion !== 1 && previousVersion !== 2 && previousVersion !== 3)) {
      errors.push('previous checkpoint is not a supported asl-anchor-checkpoint');
    } else {
      const previousTyped = previous as EvidenceCheckpoint;
      const previousStructure = checkpointStructureErrors(previousTyped);
      errors.push(...previousStructure.map((error) => `previous checkpoint: ${error}`));
      if (previousStructure.length === 0) {
        const previousAuth = authenticateCheckpoint(previousTyped, keys, required, allowLegacy);
        errors.push(...previousAuth.errors.map((error) => `previous checkpoint: ${error}`));
        if (typed.previousCheckpointDigest !== checkpointDigest(previousTyped)) {
          errors.push('checkpoint does not chain to the previous checkpoint (digest mismatch)');
        }
        if (typed.seq < previousTyped.seq) errors.push('checkpoint seq is before the previous checkpoint');
        if (typed.seq === previousTyped.seq && typed.headHash !== previousTyped.headHash) {
          errors.push(`checkpoint fork: same seq ${typed.seq} as the previous checkpoint with a different head hash`);
        }
        if (typed.seq > previousTyped.seq) {
          const previousBound = events[previousTyped.seq];
          if (!previousBound || previousBound.eventHash !== previousTyped.headHash) {
            errors.push('the previous checkpoint no longer matches the chain: fork or rewrite detected');
          }
        }
        if (typed.version === 3 && previousTyped.seq <= typed.seq) {
          const expectedFrom = Math.max(previousTyped.seq + 1, typed.seq - MAX_MERKLE_BATCH + 1);
          if (typed.batchFromSeq !== expectedFrom) {
            errors.push(`checkpoint batchFromSeq ${typed.batchFromSeq} does not match the expected batch start ${expectedFrom}`);
          }
        }
      }
    }
  }

  return checkpointResult(errors.length === 0, errors, auth.legacy, auth.postQuantum, auth.algorithms);
}

// ---------------------------------------------------------------------------
// Per-event inclusion evidence (ticket 27, ADR-047)
// ---------------------------------------------------------------------------

function isV3Checkpoint(value: unknown): value is EvidenceCheckpointV3 {
  return isRecord(value) && value.type === 'asl-anchor-checkpoint' && value.version === 3;
}

/** One RFC 6962 inclusion proof, bound to the event by seq and eventHash. */
export interface InclusionProof {
  readonly seq: number;
  readonly eventHash: string;
  readonly index: number;
  readonly path: readonly string[];
}

/**
 * The proof-bearing evidence artifact: the full signed v3 checkpoint plus one
 * inclusion proof per batch event. The checkpoint carries the root and its
 * signature; the proofs are deterministic, so the artifact itself needs no
 * signature. A tampered proof, event, root, or checkpoint fails verification.
 */
export interface EvidenceInclusion {
  readonly type: 'asl-evidence-inclusion';
  readonly version: 1;
  readonly checkpoint: EvidenceCheckpointV3;
  readonly proofs: readonly InclusionProof[];
}

export interface InclusionVerification {
  readonly valid: boolean;
  readonly errors: readonly string[];
  readonly proofCount: number;
  readonly postQuantum: boolean;
  readonly checkpoint: CheckpointVerification;
}

/**
 * Build inclusion evidence for every event in the checkpoint's batch. Refuses a
 * non-v3 checkpoint, a missing or duplicate batch event, and events that do
 * not reproduce the checkpoint's signed merkleRoot (proving a different batch
 * would be a false attestation).
 */
export function createInclusionEvidence(
  events: readonly SecurityEvent[],
  checkpoint: EvidenceCheckpoint,
): EvidenceInclusion {
  if (!isV3Checkpoint(checkpoint)) {
    throw new Error('inclusion evidence requires a v3 checkpoint with a merkleRoot');
  }
  const typed = checkpoint;
  const structure = checkpointStructureErrors(typed);
  if (structure.length > 0) {
    throw new Error(`inclusion evidence refused: the checkpoint is malformed: ${structure.join('; ')}`);
  }

  const bySeq = new Map<number, SecurityEvent>();
  for (const event of events) {
    if (bySeq.has(event.seq)) {
      throw new Error(`inclusion evidence requires one event per seq; duplicate seq ${event.seq}`);
    }
    bySeq.set(event.seq, event);
  }
  const batch: SecurityEvent[] = [];
  for (let seq = typed.batchFromSeq; seq <= typed.batchToSeq; seq++) {
    const event = bySeq.get(seq);
    if (event === undefined) {
      throw new Error(`inclusion evidence requires every event in the batch: seq ${seq} is missing`);
    }
    batch.push(event);
  }
  if (batch.length !== typed.leafCount) {
    throw new Error(`inclusion evidence batch has ${batch.length} events but the checkpoint claims ${typed.leafCount} leaves`);
  }
  const hashes = batch.map((event) => event.eventHash);
  if (merkleRoot(hashes) !== typed.merkleRoot) {
    throw new Error('inclusion evidence refused: the batch events do not reproduce the checkpoint merkleRoot');
  }
  const tree = buildMerkleTree(hashes);
  return {
    type: 'asl-evidence-inclusion',
    version: 1,
    checkpoint: typed,
    proofs: hashes.map((eventHash, index) => ({
      seq: typed.batchFromSeq + index,
      eventHash,
      index,
      path: tree.proof(index).path,
    })),
  };
}

/**
 * Verify the signed checkpoint and every inclusion proof in the artifact, then
 * cross-check the supplied events: an in-batch event without a proof, an
 * eventHash that disagrees with its proof, or a supplied checkpoint head that
 * disagrees with the checkpoint all fail. Extra proofs (a slice verification)
 * are verified standalone against their stored eventHash. Events outside the
 * batch are the bundle verifier's job.
 */
export function verifyInclusionEvidence(
  artifact: EvidenceInclusion,
  events: readonly SecurityEvent[],
  options: {
    publicKey?: KeyObject;
    publicKeys?: SignaturePublicKeys;
    allowLegacy?: boolean;
    required?: readonly SignatureAlgorithm[];
  } = {},
): InclusionVerification {
  const fail = (message: string): InclusionVerification => ({
    valid: false,
    errors: [message],
    proofCount: 0,
    postQuantum: false,
    checkpoint: checkpointResult(false, [message]),
  });

  const raw: unknown = artifact;
  if (!isRecord(raw) || raw.type !== 'asl-evidence-inclusion') {
    return fail('inclusion evidence type is not asl-evidence-inclusion');
  }
  if (raw.version !== 1) {
    return fail(`unsupported inclusion evidence version ${String(raw.version)}`);
  }
  const rawCheckpoint = raw.checkpoint;
  if (!isV3Checkpoint(rawCheckpoint)) {
    return fail('inclusion evidence requires a v3 checkpoint with a merkleRoot');
  }
  const checkpoint = rawCheckpoint;
  const bare = verifyCheckpointBare(checkpoint, options);
  if (!bare.valid) {
    return {
      valid: false,
      errors: bare.errors,
      proofCount: 0,
      postQuantum: bare.postQuantum,
      checkpoint: bare,
    };
  }

  const rawProofs = raw.proofs;
  if (!Array.isArray(rawProofs)) {
    return {
      valid: false,
      errors: ['inclusion evidence has no proofs array'],
      proofCount: 0,
      postQuantum: bare.postQuantum,
      checkpoint: bare,
    };
  }

  const errors: string[] = [];
  const eventsBySeq = new Map<number, SecurityEvent>();
  for (const event of events) {
    if (eventsBySeq.has(event.seq)) errors.push(`duplicate supplied event seq ${event.seq}`);
    eventsBySeq.set(event.seq, event);
  }

  const proofSeqs = new Set<number>();
  let proofCount = 0;
  for (const rawProof of rawProofs as readonly unknown[]) {
    if (!isRecord(rawProof)) {
      errors.push('inclusion proof is not an object');
      continue;
    }
    const { seq, eventHash, index, path } = rawProof as Partial<InclusionProof>;
    if (!Number.isSafeInteger(seq) || seq === undefined || seq < 0) {
      errors.push('inclusion proof seq is not a non-negative integer');
      continue;
    }
    if (typeof eventHash !== 'string' || !SHA256_HEX.test(eventHash)) {
      errors.push(`inclusion proof for seq ${seq} has no sha256 eventHash`);
      continue;
    }
    if (!Number.isSafeInteger(index) || index === undefined || index < 0) {
      errors.push(`inclusion proof for seq ${seq} has no valid index`);
      continue;
    }
    if (!Array.isArray(path)) {
      errors.push(`inclusion proof for seq ${seq} has no path array`);
      continue;
    }
    if (proofSeqs.has(seq)) {
      errors.push(`duplicate inclusion proof for seq ${seq}`);
      continue;
    }
    proofSeqs.add(seq);

    if (seq < checkpoint.batchFromSeq || seq > checkpoint.batchToSeq) {
      errors.push(`inclusion proof for seq ${seq} is outside the checkpoint batch ${checkpoint.batchFromSeq}..${checkpoint.batchToSeq}`);
      continue;
    }
    if (index !== seq - checkpoint.batchFromSeq) {
      errors.push(`inclusion proof for seq ${seq} has index ${index}, expected ${seq - checkpoint.batchFromSeq}`);
      continue;
    }
    const supplied = eventsBySeq.get(seq);
    if (supplied !== undefined && supplied.eventHash !== eventHash) {
      errors.push(`seq ${seq}: proof eventHash does not match the supplied event`);
    }
    if (!verifyMerkleInclusion(eventHash, { index, path }, checkpoint.merkleRoot, checkpoint.leafCount)) {
      errors.push(`seq ${seq}: inclusion proof does not verify against the signed merkleRoot`);
    }
    proofCount += 1;
  }

  if (proofSeqs.size !== checkpoint.leafCount) {
    errors.push(`inclusion evidence carries ${proofSeqs.size} proofs for a batch of ${checkpoint.leafCount} leaves`);
  }

  for (const [seq, event] of eventsBySeq) {
    if (seq >= checkpoint.batchFromSeq && seq <= checkpoint.batchToSeq && !proofSeqs.has(seq)) {
      errors.push(`seq ${seq}: no inclusion proof in the artifact for an in-batch event`);
    }
    if (seq === checkpoint.seq && event.eventHash !== checkpoint.headHash) {
      errors.push(`seq ${seq}: supplied event does not match the checkpoint head`);
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    proofCount,
    postQuantum: bare.postQuantum,
    checkpoint: bare,
  };
}
