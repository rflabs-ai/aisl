/**
 * Evidence plane: append-only, hash-chained, tamper-evident security events.
 *
 * Invariant 7: every decision (allow OR deny) produces an event.
 * Invariant 8: mutating, deleting, or reordering any event breaks `verify()`.
 * M3: each event is also Ed25519-signed, and the head hash is anchored to an
 * external append-only file so an attacker with host access must rewrite both
 * consistently.
 */

import {
  createHash,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  type Action,
  type Decision,
  type DenyReason,
  type PrincipalKind,
  canonicalJson,
} from './domain.ts';
// Type-only: the sink port is implemented in src/anchors.ts (H11, ADR-031).
// A full `import type` statement is erased at runtime — an inline `{ type X }`
// would keep a load edge back to anchors.ts and close a cycle (H13 lesson).
import type { AnchorPoint, AnchorSink } from './anchors.ts';
import { eventPublicKeys, eventSigningKeys } from './signing-keys.ts';
import {
  canonicalSuite,
  requiredSignaturesFromEnv,
  signSignatureMap,
  signatureSuiteFromEnv,
  verifySignatureMap,
  type SignatureAlgorithm,
  type SignaturePrivateKeys,
  type SignaturePublicKeys,
} from './signature-suite.ts';

export type EventResult = 'success' | 'denied' | 'error';

export interface SecurityEvent {
  readonly seq: number;
  readonly timestamp: number;
  readonly tenantId: string;
  readonly principal: string;
  readonly actor: string;
  readonly actorKind: PrincipalKind;
  readonly action: Action;
  readonly resourceId?: string;
  readonly decision?: Decision;
  readonly denyReason?: DenyReason;
  readonly policyId?: string;
  readonly capabilityId?: string;
  readonly result: EventResult;
  readonly metadata?: Readonly<Record<string, unknown>>;
  readonly previousEventHash: string;
  readonly eventHash: string;
  readonly signature?: string;
}

export interface AuditFilters {
  readonly tenantId: string;          // required; tenant-scoped
  readonly fromSeq?: number;          // inclusive
  readonly toSeq?: number;            // inclusive
  readonly fromTime?: number;         // ms epoch, inclusive
  readonly toTime?: number;           // ms epoch, exclusive
  readonly actor?: string;            // exact match
  readonly action?: Action | '*';     // exact or '*'
  readonly decision?: 'allow' | 'deny';
  readonly resourceId?: string;       // exact match
  readonly limit?: number;            // default 100, max 1000
  readonly offset?: number;           // default 0
}

/**
 * Authorized, tenant-scoped audit query result. This is a **query response
 * shape, not an evidence artifact** (ticket 27, ADR-047): it is Ed25519-only,
 * carries no bundle suite, no Merkle root, and no inclusion proof, and
 * `verifyBundle` refuses it unless the caller passes `allowLegacy: true` plus
 * an Ed25519 key. Court/incident-grade export is the v2 portable bundle
 * (`EventLog.bundle()` / `bundleFromEvents`), optionally with an
 * `asl-evidence-inclusion` artifact for per-event Merkle proofs.
 */
export interface AuditExport {
  readonly tenantId: string;
  readonly generatedAt: number;
  /** seq of the first event actually returned (a result bound, not the requested filter bound). */
  readonly fromSeq: number;
  /** seq of the last event actually returned (a result bound, not the requested filter bound). */
  readonly toSeq: number;
  readonly events: readonly SecurityEvent[];  // includes signature + eventHash
  readonly head: string;                        // eventHash of the last event in events
  readonly previousHead: string | null;         // eventHash of the event preceding the first returned event; null when the slice starts at seq 0
}

export type EventInput = Omit<SecurityEvent, 'seq' | 'previousEventHash' | 'eventHash' | 'timestamp' | 'signature'> & {
  readonly timestamp?: number;
};

export const GENESIS_HASH = '0'.repeat(64);

/**
 * H15 fail-closed signal: the event store cannot accept writes because it is
 * unreachable, unmigrated, or a prior write failed — the store is DOWN, not
 * merely slow. Thrown by PostgresEventLog.append; the PDP maps it to the
 * distinct `denyReason: 'store-unavailable'` so an outage is operator-
 * distinguishable from a policy denial or a generic write failure. EventLog
 * (SQLite/in-memory) never throws this class — its failures stay
 * `evidence-write-failure`.
 */
export class StoreUnavailableError extends Error {}

/**
 * The evidence-plane port (ADR-018): exactly the public surface of EventLog.
 * Two implementations: EventLog (SQLite + in-memory, the default for
 * single-node, on-prem, air-gapped, and every run without DATABASE_URL) and
 * PostgresEventLog (src/event-store-pg.ts). Consumers that only need the port
 * are typed against this interface, never the concrete class.
 */
export interface EventStore {
  append(input: EventInput): SecurityEvent;
  all(): readonly SecurityEvent[];
  forTenant(tenantId: string): readonly SecurityEvent[];
  query(filters: AuditFilters): readonly SecurityEvent[];
  exportFor(filters: AuditFilters): AuditExport;
  verify(options?: { publicKey?: KeyObject }): ChainVerification;
  bundle(): string;
  anchor(): string;
  /** H11: drain every configured anchor sink (external witness delivery). */
  flushAnchors(): Promise<void>;
  close(): void;
}

/** Append one `<seq>:<eventHash>` line to the anchor file (M3 format). */
export function appendAnchorLine(anchorPath: string, event: SecurityEvent): void {
  const dir = dirname(anchorPath);
  if (dir && dir !== '.' && !existsSync(dir)) mkdirSync(dir, { recursive: true });
  appendFileSync(anchorPath, `${event.seq}:${event.eventHash}\n`, 'utf8');
}

/** Read the full anchor file content. Empty string when unconfigured or absent. */
export function readAnchor(anchorPath?: string): string {
  if (!anchorPath) return '';
  if (!existsSync(anchorPath)) return '';
  return readFileSync(anchorPath, 'utf8');
}

/**
 * In-memory filter semantics shared by both EventStore backends: tenant is
 * required, seq/time bounds are inclusive/exclusive as documented, and the
 * limit clamp (default 100, max 1000) matches the SQLite query path.
 */
export function filterEvents(
  events: readonly SecurityEvent[],
  filters: AuditFilters,
): readonly SecurityEvent[] {
  let matches = events.filter((e) => e.tenantId === filters.tenantId);
  if (filters.fromSeq !== undefined) matches = matches.filter((e) => e.seq >= filters.fromSeq!);
  if (filters.toSeq !== undefined) matches = matches.filter((e) => e.seq <= filters.toSeq!);
  if (filters.fromTime !== undefined) matches = matches.filter((e) => e.timestamp >= filters.fromTime!);
  if (filters.toTime !== undefined) matches = matches.filter((e) => e.timestamp < filters.toTime!);
  if (filters.actor !== undefined) matches = matches.filter((e) => e.actor === filters.actor);
  if (filters.action !== undefined && filters.action !== '*') matches = matches.filter((e) => e.action === filters.action);
  if (filters.decision !== undefined) matches = matches.filter((e) => e.decision === filters.decision);
  if (filters.resourceId !== undefined) matches = matches.filter((e) => e.resourceId === filters.resourceId);
  const limit = Math.min(filters.limit ?? 100, 1000);
  const offset = filters.offset ?? 0;
  return matches.slice(offset, offset + limit);
}

/** Build the portable export shape from a filtered event slice. */
export function exportFromEvents(
  events: readonly SecurityEvent[],
  filters: AuditFilters,
  generatedAt: number,
): AuditExport {
  if (events.length === 0) {
    return {
      tenantId: filters.tenantId,
      generatedAt,
      fromSeq: filters.fromSeq ?? 0,
      toSeq: filters.toSeq ?? 0,
      events: [],
      head: '',
      previousHead: null,
    };
  }
  const fromSeq = events[0]!.seq;
  const toSeq = events.at(-1)!.seq;
  const head = events.at(-1)!.eventHash;
  const previousHead = events[0]!.seq === 0 ? null : events[0]!.previousEventHash;
  return {
    tenantId: filters.tenantId,
    generatedAt,
    fromSeq,
    toSeq,
    events,
    head,
    previousHead,
  };
}

/** Recompute the whole hash chain (and signatures when a public key is given). */
export function verifyChain(
  events: readonly SecurityEvent[],
  options: { publicKey?: KeyObject } = {},
): ChainVerification {
  for (let i = 0; i < events.length; i++) {
    const e = events[i]!;
    const expectedPrev = i === 0 ? GENESIS_HASH : events[i - 1]!.eventHash;
    if (e.previousEventHash !== expectedPrev) {
      return { valid: false, count: events.length, firstBrokenSeq: e.seq, detail: 'previous hash mismatch' };
    }
    const body: Omit<SecurityEvent, 'eventHash' | 'signature'> = {
      seq: e.seq,
      timestamp: e.timestamp,
      tenantId: e.tenantId,
      principal: e.principal,
      actor: e.actor,
      actorKind: e.actorKind,
      action: e.action,
      resourceId: e.resourceId,
      decision: e.decision,
      denyReason: e.denyReason,
      policyId: e.policyId,
      capabilityId: e.capabilityId,
      result: e.result,
      metadata: e.metadata,
      previousEventHash: e.previousEventHash,
    };
    if (eventHash(body) !== e.eventHash) {
      return { valid: false, count: events.length, firstBrokenSeq: e.seq, detail: 'event hash mismatch' };
    }
    if (options.publicKey) {
      if (!e.signature) {
        return { valid: false, count: events.length, firstBrokenSeq: e.seq, detail: 'missing signature' };
      }
      if (!verifyEventSignature(e, options.publicKey)) {
        return { valid: false, count: events.length, firstBrokenSeq: e.seq, detail: 'signature mismatch' };
      }
    }
  }
  return { valid: true, count: events.length };
}

/** Portable evidence bundle for offline verification, from a full event list. */
export function bundleFromEvents(
  events: readonly SecurityEvent[],
  options: {
    version?: 1 | 2;
    suite?: readonly SignatureAlgorithm[];
    privateKeys?: SignaturePrivateKeys;
    allowEphemeral?: boolean;
  } = {},
): string {
  const version = options.version ?? 2;
  if (version === 1) {
    return canonicalJson({
      algorithm: 'sha256-chain-ed25519-v1',
      genesis: GENESIS_HASH,
      // Normalize each event through the same body used for hashing and signing.
      // canonicalJson turns `undefined` into `null`, while eventBody drops
      // undefined metadata keys through the JSON round trip; exporting the raw
      // event made the bundle hash differently from the signed event (seq 27).
      events: bundleEventBodies(events),
      head: events.at(-1)?.eventHash ?? GENESIS_HASH,
    });
  }

  const suite = options.suite !== undefined ? canonicalSuite(options.suite) : signatureSuiteFromEnv();
  const privateKeys = options.privateKeys
    ?? eventSigningKeys({ allowEphemeral: options.allowEphemeral ?? false }).private;
  const body: Record<string, unknown> & { signatureSuite: readonly SignatureAlgorithm[] } = {
    algorithm: 'sha256-chain-v2',
    // A slice export can start above seq 0: its first event's predecessor is
    // the true genesis of that slice, not the zero hash.
    genesis: events[0]?.previousEventHash ?? GENESIS_HASH,
    events: bundleEventBodies(events),
    head: events.at(-1)?.eventHash ?? GENESIS_HASH,
    signatureSuite: suite,
  };
  const signatures = signSignatureMap(body, privateKeys);
  return canonicalJson({ ...body, signatures });
}

function bundleEventBodies(events: readonly SecurityEvent[]): readonly Record<string, unknown>[] {
  return events.map((e) => ({
    ...eventBody(e),
    eventHash: e.eventHash,
    signature: e.signature,
  }));
}

/**
 * Canonical body used for hashing AND signing. Both must cover the same bytes
 * so a verifier can independently recompute both and detect any tamper.
 *
 * The body must also survive the JSON round trip every persistence backend
 * performs: `JSON.stringify(event)` drops explicit `undefined` values and
 * normalizes Dates, so hashing the raw object would produce a hash the stored
 * event cannot reproduce after a reload (H13 live-Postgres finding). Metadata
 * is normalized through the same round trip before hashing.
 */
export function eventBody(e: Omit<SecurityEvent, 'eventHash' | 'signature'>): Record<string, unknown> {
  return {
    seq: e.seq,
    timestamp: e.timestamp,
    tenantId: e.tenantId,
    principal: e.principal,
    actor: e.actor,
    actorKind: e.actorKind,
    action: e.action,
    resourceId: e.resourceId ?? null,
    decision: e.decision ?? null,
    denyReason: e.denyReason ?? null,
    policyId: e.policyId ?? null,
    capabilityId: e.capabilityId ?? null,
    result: e.result,
    metadata: e.metadata === undefined ? null : JSON.parse(JSON.stringify(e.metadata)),
    previousEventHash: e.previousEventHash,
  };
}

export function eventHash(
  e: Omit<SecurityEvent, 'eventHash' | 'signature'>,
): string {
  return createHash('sha256').update(canonicalJson(eventBody(e))).digest('hex');
}

function signatureBody(e: Omit<SecurityEvent, 'eventHash' | 'signature'>): Buffer {
  return Buffer.from(canonicalJson(eventBody(e)), 'utf8');
}

export interface ChainVerification {
  readonly valid: boolean;
  readonly count: number;
  readonly firstBrokenSeq?: number;
  readonly detail?: string;
}

/**
 * H11 (ADR-031): a signed timestamp that regresses against its predecessor.
 * Reported, never fatal — a legitimate clock step is not an attack, and the
 * hash chain + signature remain the integrity controls.
 */
export interface TimestampAnomaly {
  readonly seq: number;
  readonly previousSeq: number;
  readonly timestamp: number;
  readonly previousTimestamp: number;
}

export function collectTimestampAnomalies(events: readonly SecurityEvent[]): TimestampAnomaly[] {
  const anomalies: TimestampAnomaly[] = [];
  for (let i = 1; i < events.length; i++) {
    const previous = events[i - 1]!;
    const current = events[i]!;
    if (current.timestamp < previous.timestamp) {
      anomalies.push({
        seq: current.seq,
        previousSeq: previous.seq,
        timestamp: current.timestamp,
        previousTimestamp: previous.timestamp,
      });
    }
  }
  return anomalies;
}

export interface SigningKeyPair {
  readonly privateKey: KeyObject;
  readonly publicKey: KeyObject;
}

/**
 * Ed25519 signing key for events (per-event signatures stay Ed25519 in this
 * release). The cache lives in `signing-keys.ts`; this wrapper asks for the
 * Ed25519 entry only, so the bundle's write suite never forces an ML-DSA key
 * onto the per-event path.
 *
 * Production: supply `EVENT_SIGNING_PRIVATE_KEY_PEM` (PKCS8 PEM) plus
 * `EVENT_SIGNING_PUBLIC_KEY_PEM` for verification. Without them we generate an
 * ephemeral key per process — events are still signed, but the key is lost
 * across restarts.
 */
export function eventSigningKeyPair(): SigningKeyPair {
  const material = eventSigningKeys({ allowEphemeral: true, suite: ['ed25519'] });
  const privateKey = material.private.ed25519;
  const publicKey = material.public.ed25519;
  if (privateKey === undefined || publicKey === undefined) {
    throw new Error('Ed25519 event signing key is unavailable: set EVENT_SIGNING_PRIVATE_KEY_PEM');
  }
  return { privateKey, publicKey };
}

export function eventPublicKey(): KeyObject {
  // Wrapper over the Ed25519 event pair: without env vars it returns the same
  // ephemeral key that signs this process's events (historical behavior), so
  // an in-process demo/status check is meaningful. Verification against a
  // chain signed by another process still fails closed on a key mismatch.
  return eventSigningKeyPair().publicKey;
}

export function signEventBody(
  e: Omit<SecurityEvent, 'eventHash' | 'signature'>,
): string {
  const sig = cryptoSign(null, signatureBody(e), eventSigningKeyPair().privateKey);
  return sig.toString('base64');
}

export function verifyEventSignature(
  e: Pick<SecurityEvent, 'seq' | 'timestamp' | 'tenantId' | 'principal' | 'actor' | 'actorKind' | 'action' | 'resourceId' | 'decision' | 'denyReason' | 'policyId' | 'capabilityId' | 'result' | 'metadata' | 'previousEventHash' | 'signature'>,
  publicKey: KeyObject,
): boolean {
  if (!e.signature) return false;
  const body: Omit<SecurityEvent, 'eventHash' | 'signature'> = {
    seq: e.seq,
    timestamp: e.timestamp,
    tenantId: e.tenantId,
    principal: e.principal,
    actor: e.actor,
    actorKind: e.actorKind,
    action: e.action,
    resourceId: e.resourceId,
    decision: e.decision,
    denyReason: e.denyReason,
    policyId: e.policyId,
    capabilityId: e.capabilityId,
    result: e.result,
    metadata: e.metadata,
    previousEventHash: e.previousEventHash,
  };
  let sigBuf: Buffer;
  try {
    sigBuf = Buffer.from(e.signature, 'base64');
  } catch {
    return false;
  }
  return cryptoVerify(null, signatureBody(body), publicKey, sigBuf);
}

export class EventLog implements EventStore {
  private readonly events: SecurityEvent[] = [];
  private readonly db?: DatabaseSync;
  private readonly insert?: ReturnType<DatabaseSync['prepare']>;
  private readonly anchorPath?: string;
  private readonly anchorSinks: readonly AnchorSink[];

  constructor(sqlitePath?: string, options: { anchorPath?: string; sinks?: readonly AnchorSink[] } = {}) {
    if (options.anchorPath) this.anchorPath = options.anchorPath;
    this.anchorSinks = options.sinks ?? [];
    if (!sqlitePath) return;
    this.db = new DatabaseSync(sqlitePath);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS security_events (
        seq INTEGER PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        timestamp INTEGER NOT NULL,
        event_hash TEXT NOT NULL,
        event TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_security_events_tenant_seq ON security_events (tenant_id, seq);
    `);
    // M3: append-only enforcement. Any UPDATE or DELETE on security_events
    // raises — including a direct sqlite3 exec from a script. The runtime
    // has no update() or delete() method by design.
    this.db.exec(`
      CREATE TRIGGER IF NOT EXISTS security_events_no_update
      BEFORE UPDATE ON security_events
      BEGIN
        SELECT RAISE(ABORT, 'security_events is append-only');
      END;
      CREATE TRIGGER IF NOT EXISTS security_events_no_delete
      BEFORE DELETE ON security_events
      BEGIN
        SELECT RAISE(ABORT, 'security_events is append-only');
      END;
    `);
    this.insert = this.db.prepare(
      'INSERT INTO security_events (seq, tenant_id, timestamp, event_hash, event) VALUES (?, ?, ?, ?, ?)',
    );
    this.resume();
  }

  /**
   * Rehydrate the chain so seq continues across restarts. A broken chain means
   * the store was edited or truncated mid-history: refuse to append rather than
   * extend something we can no longer vouch for.
   */
  private resume(): void {
    const rows = this.db!.prepare('SELECT event FROM security_events ORDER BY seq').all() as {
      event: string;
    }[];
    for (const row of rows) this.events.push(JSON.parse(row.event) as SecurityEvent);
    const check = this.verify();
    if (!check.valid) {
      this.db?.close();
      throw new Error(`evidence chain invalid at seq ${check.firstBrokenSeq} (${check.detail}): refusing to append`);
    }
  }

  append(input: EventInput): SecurityEvent {
    const previousEventHash = this.events.at(-1)?.eventHash ?? GENESIS_HASH;
    const partial: Omit<SecurityEvent, 'eventHash' | 'signature'> = {
      ...input,
      seq: this.events.length,
      timestamp: input.timestamp ?? Date.now(), // ponytail: event timestamp at append time, not decision time. upgrade: pass decisionAt explicitly when events need sub-ms precision.
      previousEventHash,
    };
    const signature = signEventBody(partial);
    const eventHashValue = eventHash(partial);
    const event: SecurityEvent = { ...partial, eventHash: eventHashValue, signature };
    this.events.push(event);
    this.insert?.run(event.seq, event.tenantId, event.timestamp, event.eventHash, JSON.stringify(event));
    if (this.anchorPath) this.appendAnchor(event);
    this.publishAnchorPoint(event);
    return event;
  }

  /**
   * H11 (ADR-031): fan the head out to every configured sink. A throwing sink
   * is wrapped — the evidence append must never fail because a witness did.
   */
  private publishAnchorPoint(event: SecurityEvent): void {
    if (this.anchorSinks.length === 0) return;
    const point: AnchorPoint = {
      seq: event.seq,
      headHash: event.eventHash,
      eventCount: event.seq + 1,
      at: event.timestamp,
    };
    for (const sink of this.anchorSinks) {
      try {
        sink.publish(point);
      } catch {
        process.emitWarning?.(`anchor sink '${sink.name}' threw on publish (evidence append unaffected)`);
      }
    }
  }

  /** H11: drain external witness delivery (Postgres/HTTP sinks may be async). */
  async flushAnchors(): Promise<void> {
    await Promise.all(this.anchorSinks.map((sink) => sink.flush()));
  }

  /**
   * Append one line to the anchor file. Format: `<seq>:<eventHash>\n`.
   * The file is a simple external witness — an attacker with host access can
   * rewrite both the SQLite store and this file, but doing so consistently
   * requires knowing the entire chain up to the truncation point.
   *
   * ponytail: per-append `appendFileSync` is fine at low write volume. If
   * throughput grows, batch writes (one flush every N appends or T ms) —
   * the worst case is losing the most recent un-flushed anchor line.
   */
  private appendAnchor(event: SecurityEvent): void {
    appendAnchorLine(this.anchorPath!, event);
  }

  all(): readonly SecurityEvent[] {
    return [...this.events];
  }

  forTenant(tenantId: string): readonly SecurityEvent[] {
    return this.events.filter((e) => e.tenantId === tenantId);
  }

  query(filters: AuditFilters): readonly SecurityEvent[] {
    if (!filters.tenantId || typeof filters.tenantId !== 'string' || filters.tenantId.trim() === '') {
      throw new Error('tenantId is required for audit query');
    }

    if (this.db) {
      const conditions: string[] = ['tenant_id = ?'];
      const params: (string | number)[] = [filters.tenantId];

      if (filters.fromSeq !== undefined) {
        conditions.push('seq >= ?');
        params.push(filters.fromSeq);
      }
      if (filters.toSeq !== undefined) {
        conditions.push('seq <= ?');
        params.push(filters.toSeq);
      }
      if (filters.fromTime !== undefined) {
        conditions.push('timestamp >= ?');
        params.push(filters.fromTime);
      }
      if (filters.toTime !== undefined) {
        conditions.push('timestamp < ?');
        params.push(filters.toTime);
      }
      if (filters.actor !== undefined) {
        conditions.push("json_extract(event, '$.actor') = ?");
        params.push(filters.actor);
      }
      if (filters.action !== undefined && filters.action !== '*') {
        conditions.push("json_extract(event, '$.action') = ?");
        params.push(filters.action);
      }
      if (filters.decision !== undefined) {
        conditions.push("json_extract(event, '$.decision') = ?");
        params.push(filters.decision);
      }
      if (filters.resourceId !== undefined) {
        conditions.push("json_extract(event, '$.resourceId') = ?");
        params.push(filters.resourceId);
      }

      const limit = Math.min(filters.limit ?? 100, 1000);
      const offset = filters.offset ?? 0;
      params.push(limit, offset);

      const sql = `SELECT event FROM security_events WHERE ${conditions.join(' AND ')} ORDER BY seq ASC LIMIT ? OFFSET ?`;
      const rows = this.db.prepare(sql).all(...params) as { event: string }[];
      return rows.map((r) => JSON.parse(r.event) as SecurityEvent);
    }

    return filterEvents(this.events, filters);
  }

  exportFor(filters: AuditFilters): AuditExport {
    return exportFromEvents(this.query(filters), filters, Date.now());
  }

  verify(options: { publicKey?: KeyObject } = {}): ChainVerification {
    return verifyChain(this.events, options);
  }

  /** Read the full anchor file content. Returns empty string if no anchor configured. */
  anchor(): string {
    return readAnchor(this.anchorPath);
  }

  /** Portable evidence bundle for offline verification. */
  bundle(): string {
    return bundleFromEvents(this.events);
  }

  close(): void {
    this.db?.close();
  }
}

export interface VerificationResult {
  readonly valid: boolean;
  readonly eventCount: number;
  readonly signatureValid: boolean;
  readonly anchorMatch: boolean;
  readonly errors: readonly string[];
  /** H11: timestamp regressions across the verified slice (reported, not fatal). */
  readonly timestampAnomalies: readonly TimestampAnomaly[];
  /** True for a v1 artifact (Ed25519 only); never silently true for v2. */
  readonly legacy: boolean;
  /** True when the artifact suite includes ml-dsa-87. */
  readonly postQuantum: boolean;
  /** The algorithms the artifact claims; [] when the artifact is unreadable. */
  readonly signatureAlgorithms: readonly SignatureAlgorithm[];
}

interface ParsedBundle {
  algorithm?: unknown;
  genesis?: string;
  previousHead?: string | null;
  events?: SecurityEvent[];
  head?: string;
  signatureSuite?: unknown;
  signatures?: unknown;
}

function verificationResult(init: {
  eventCount: number;
  errors?: readonly string[];
  valid?: boolean;
  signatureValid?: boolean;
  anchorMatch?: boolean;
  timestampAnomalies?: readonly TimestampAnomaly[];
  legacy?: boolean;
  postQuantum?: boolean;
  signatureAlgorithms?: readonly SignatureAlgorithm[];
}): VerificationResult {
  return {
    valid: init.valid ?? false,
    eventCount: init.eventCount,
    signatureValid: init.signatureValid ?? false,
    anchorMatch: init.anchorMatch ?? false,
    errors: init.errors ?? [],
    timestampAnomalies: init.timestampAnomalies ?? [],
    legacy: init.legacy ?? false,
    postQuantum: init.postQuantum ?? false,
    signatureAlgorithms: init.signatureAlgorithms ?? [],
  };
}

/**
 * Offline verifier. Operates entirely on an exported bundle + optional anchor
 * content + optional public keys. No database access.
 *
 * Strict by default: a v2 bundle verifies its full signature suite AND every
 * per-event Ed25519 signature. A v1 bundle (or a raw event array/AuditExport)
 * is refused unless the caller passes `allowLegacy: true` and an Ed25519 key.
 * A missing key is a refusal, never "valid, unchecked".
 */
export function verifyBundle(
  bundleJson: string | AuditExport | readonly SecurityEvent[],
  options: {
    anchorContent?: string;
    publicKey?: KeyObject;
    publicKeys?: SignaturePublicKeys;
    allowLegacy?: boolean;
    required?: readonly SignatureAlgorithm[];
  } = {},
): VerificationResult {
  const allowLegacy = options.allowLegacy === true;
  const required = options.required ?? requiredSignaturesFromEnv();
  const publicKeys: SignaturePublicKeys = { ...(options.publicKeys ?? {}) };
  if (options.publicKey !== undefined) publicKeys.ed25519 = options.publicKey;

  let parsed: ParsedBundle;
  let legacyInput = false;
  if (typeof bundleJson === 'string') {
    try {
      parsed = JSON.parse(bundleJson) as ParsedBundle;
    } catch (e) {
      return verificationResult({
        eventCount: 0,
        errors: [`bundle is not valid JSON: ${(e as Error).message}`],
      });
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return verificationResult({
        eventCount: 0,
        errors: ['unknown-bundle-algorithm: the bundle is not a JSON object'],
      });
    }
  } else if (Array.isArray(bundleJson)) {
    legacyInput = true;
    const events = bundleJson as readonly SecurityEvent[];
    parsed = {
      events: [...events],
      genesis: events[0]?.previousEventHash ?? GENESIS_HASH,
      head: events.at(-1)?.eventHash,
    };
  } else {
    legacyInput = true;
    const exported = bundleJson as AuditExport;
    parsed = {
      events: exported.events as SecurityEvent[],
      genesis: exported.previousHead ?? GENESIS_HASH,
      head: exported.head,
    };
  }

  let kind: 'v1' | 'v2';
  if (legacyInput) {
    kind = 'v1';
  } else if (parsed.algorithm === 'sha256-chain-v2') {
    kind = 'v2';
  } else if (parsed.algorithm === 'sha256-chain-ed25519-v1') {
    kind = 'v1';
  } else {
    return verificationResult({
      eventCount: parsed.events?.length ?? 0,
      errors: [`unknown-bundle-algorithm: ${typeof parsed.algorithm === 'string' ? parsed.algorithm : '(missing)'}`],
    });
  }

  let suite: readonly SignatureAlgorithm[] = [];
  if (kind === 'v2') {
    try {
      suite = canonicalSuite(parsed.signatureSuite);
    } catch {
      suite = [];
    }
  } else {
    suite = ['ed25519'];
  }
  const postQuantum = suite.includes('ml-dsa-87');
  const legacy = kind === 'v1';

  if (kind === 'v1' && !allowLegacy) {
    return verificationResult({
      eventCount: parsed.events?.length ?? 0,
      errors: ['legacy-refused: a v1 artifact (Ed25519 only) requires allowLegacy: true'],
      legacy: true,
      signatureAlgorithms: ['ed25519'],
    });
  }

  const events = parsed.events ?? [];
  if (events.length === 0) {
    return verificationResult({
      eventCount: 0,
      errors: ['bundle contains no events'],
      legacy,
      postQuantum,
      signatureAlgorithms: suite,
    });
  }
  const timestampAnomalies = collectTimestampAnomalies(events);

  if (publicKeys.ed25519 === undefined) {
    return verificationResult({
      eventCount: events.length,
      errors: ['missing-public-key: ed25519 (per-event signatures remain Ed25519)'],
      timestampAnomalies,
      legacy,
      postQuantum,
      signatureAlgorithms: suite,
    });
  }

  const errors: string[] = [];
  let signatureValid = true;
  if (kind === 'v2') {
    const bundleCheck = verifySignatureMap(
      {
        algorithm: parsed.algorithm,
        genesis: parsed.genesis,
        events: bundleEventBodies(events),
        head: parsed.head,
        signatureSuite: parsed.signatureSuite as readonly SignatureAlgorithm[],
      },
      parsed.signatures,
      publicKeys,
      required,
    );
    signatureValid = bundleCheck.valid;
    errors.push(...bundleCheck.errors);
  }

  let prev = parsed.genesis
    ?? (parsed.previousHead !== undefined && parsed.previousHead !== null ? parsed.previousHead : GENESIS_HASH);
  for (const e of events) {
    if (e.previousEventHash !== prev) {
      errors.push(`seq ${e.seq}: previousEventHash does not match expected predecessor`);
      return verificationResult({
        eventCount: events.length,
        errors,
        signatureValid: false,
        timestampAnomalies,
        legacy,
        postQuantum,
        signatureAlgorithms: suite,
      });
    }
    const body: Omit<SecurityEvent, 'eventHash' | 'signature'> = {
      seq: e.seq,
      timestamp: e.timestamp,
      tenantId: e.tenantId,
      principal: e.principal,
      actor: e.actor,
      actorKind: e.actorKind,
      action: e.action,
      resourceId: e.resourceId,
      decision: e.decision,
      denyReason: e.denyReason,
      policyId: e.policyId,
      capabilityId: e.capabilityId,
      result: e.result,
      metadata: e.metadata,
      previousEventHash: e.previousEventHash,
    };
    const recomputed = eventHash(body);
    if (recomputed !== e.eventHash) {
      errors.push(`seq ${e.seq}: eventHash recomputation mismatch`);
      return verificationResult({
        eventCount: events.length,
        errors,
        signatureValid: false,
        timestampAnomalies,
        legacy,
        postQuantum,
        signatureAlgorithms: suite,
      });
    }
    if (!e.signature || !verifyEventSignature(e, publicKeys.ed25519)) {
      signatureValid = false;
      errors.push(`seq ${e.seq}: signature verification failed`);
    }
    prev = e.eventHash;
  }

  const last = events.at(-1)!;
  if (parsed.head !== undefined && parsed.head !== last.eventHash) {
    errors.push(`bundle head ${parsed.head} does not match last event hash ${last.eventHash}: tail truncation suspected`);
    return verificationResult({
      eventCount: events.length,
      errors,
      signatureValid: false,
      timestampAnomalies,
      legacy,
      postQuantum,
      signatureAlgorithms: suite,
    });
  }

  let anchorMatch = true;
  if (options.anchorContent !== undefined) {
    if (!options.anchorContent.includes(`${last.seq}:${last.eventHash}`)) {
      anchorMatch = false;
      errors.push(`head hash ${last.seq}:${last.eventHash} not present in anchor content`);
    }
  }

  return verificationResult({
    valid: errors.length === 0 && signatureValid,
    eventCount: events.length,
    signatureValid,
    anchorMatch,
    errors,
    timestampAnomalies,
    legacy,
    postQuantum,
    signatureAlgorithms: suite,
  });
}
