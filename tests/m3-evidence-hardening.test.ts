/**
 * M3 — Evidence hardening.
 *
 * Per-event Ed25519 signatures, head-hash anchor file, offline verifier, and
 * append-only enforcement. Each test fails without its control.
 */

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { rmSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { EventLog, verifyBundle, bundleFromEvents, eventPublicKey, eventSigningKeyPair, GENESIS_HASH, type SecurityEvent } from '../src/events.ts';
import { eventPublicKeys } from '../src/signing-keys.ts';
// Pins durable Ed25519 + ML-DSA-87 event keys for this process.
import '../src/testing.ts';

const PUBLIC_KEYS = eventPublicKeys();

function tmp(name: string): string {
  return `${process.env.TEMP ?? '.'}\\ai-security-layer-m3-${name}-${Date.now()}-${Math.random().toString(36).slice(2)}.db`;
}

function appendEvent(log: EventLog, suffix = '') {
  return log.append({
    tenantId: 't',
    principal: 'p',
    actor: 'p',
    actorKind: 'agent',
    action: 'read',
    result: 'success',
    ...(suffix ? { metadata: { note: suffix } } : {}),
  });
}

describe('M3: per-event Ed25519 signatures', () => {
  test('every appended event carries a signature', () => {
    const log = new EventLog();
    const a = appendEvent(log);
    const b = appendEvent(log);
    assert.ok(a.signature, 'first event must have a signature');
    assert.ok(b.signature, 'second event must have a signature');
    assert.notEqual(a.signature, b.signature, 'signatures must differ across events');
  });

  test('tampering with an event field breaks the signature on verification', () => {
    const log = new EventLog();
    appendEvent(log);
    appendEvent(log, 'second');
    appendEvent(log, 'third');
    assert.equal(log.verify({ publicKey: eventPublicKey() }).valid, true);

    const mutable = log.all()[0] as { action: string };
    mutable.action = 'delete';

    const result = log.verify({ publicKey: eventPublicKey() });
    assert.equal(result.valid, false);
    assert.match(result.detail ?? '', /signature|hash/);
  });

  test('metadata with an explicit undefined value survives a persist/reload round trip', () => {
    const path = tmp('undefined-metadata');
    const log = new EventLog(path);
    log.append({
      tenantId: 't',
      principal: 'p',
      actor: 'p',
      actorKind: 'agent',
      action: 'secret.use',
      result: 'denied',
      metadata: { phase: 'secret-broker', label: 'model provider key', encrypted: true, value: undefined },
    });
    log.close();

    // The stored JSON drops `value`; the hash must be recomputable from it
    // (H13 live-Postgres finding: hashing the raw object broke chain reload).
    const reopened = new EventLog(path);
    assert.equal(reopened.verify({ publicKey: eventPublicKey() }).valid, true);
    reopened.close();
    rmSync(path, { force: true });
  });

  test('a signature produced by the wrong key is rejected by verify', () => {
    const path = tmp('wrong-key');
    const log = new EventLog(path);
    appendEvent(log);
    log.close();

    const db = new DatabaseSync(path);
    const row = db.prepare('SELECT event FROM security_events WHERE seq = 0').get() as { event: string };
    const parsed = JSON.parse(row.event) as { signature: string };
    parsed.signature = Buffer.alloc(64, 7).toString('base64');
    db.close();
    void parsed;

    const reopened = new EventLog(path);
    const fake = generateOtherKeyPair();
    const result = reopened.verify({ publicKey: fake.publicKey });
    assert.equal(result.valid, false);
    assert.match(result.detail ?? '', /signature|missing/);
    fake.cleanup();
    reopened.close();
    rmSync(path, { force: true });
  });

  test('EventLog has no update() or delete() methods (structural test)', () => {
    const log = new EventLog();
    const proto = Object.getPrototypeOf(log);
    assert.equal(typeof (proto as Record<string, unknown>).update, 'undefined', 'update() must not exist');
    assert.equal(typeof (proto as Record<string, unknown>).delete, 'undefined', 'delete() must not exist');
    assert.equal(typeof (proto as Record<string, unknown>).remove, 'undefined', 'remove() must not exist');
    assert.equal(typeof proto.append, 'function', 'append() must exist');
    assert.equal(typeof proto.verify, 'function', 'verify() must exist');
    assert.equal(typeof proto.bundle, 'function', 'bundle() must exist');
    assert.equal(typeof proto.anchor, 'function', 'anchor() must exist');
    assert.equal(typeof proto.close, 'function', 'close() must exist');
  });
});

describe('M3: head-hash anchor file', () => {
  test('each append writes one line to the anchor file', () => {
    const path = tmp('anchor');
    const anchorPath = path.replace('.db', '.anchor');
    const log = new EventLog(path, { anchorPath });
    appendEvent(log);
    appendEvent(log);
    appendEvent(log);
    log.close();

    const content = log.anchor();
    const lines = content.trim().split('\n');
    assert.equal(lines.length, 3);
    assert.match(lines[2]!, /^\d+:[0-9a-f]{64}$/);
    assert.ok(content.includes(':'));
    rmSync(path, { force: true });
    rmSync(anchorPath, { force: true });
  });

  test('anchor() returns empty string when no anchorPath was configured', () => {
    const log = new EventLog();
    appendEvent(log);
    assert.equal(log.anchor(), '');
  });
});

describe('M3: tail truncation detection', () => {
  test('a bundle missing the last event is detected by the v2 bundle signature', () => {
    const log = new EventLog();
    appendEvent(log);
    appendEvent(log, 'two');
    appendEvent(log, 'three');
    appendEvent(log, 'four');
    const all = log.bundle();
    const parsed = JSON.parse(all) as { events: unknown[]; head: string };
    const truncated = JSON.stringify({ ...parsed, events: parsed.events.slice(0, -1) });
    const result = verifyBundle(truncated, { publicKeys: PUBLIC_KEYS });
    assert.equal(result.valid, false);
    assert.equal(result.eventCount, 3);
    assert.match(result.errors.join('|'), /head|signature|truncat/i);
  });

  test('v2 refuses a rewritten head because the signed suite binds it', () => {
    const log = new EventLog();
    appendEvent(log);
    appendEvent(log, 'two');
    appendEvent(log, 'three');
    const parsed = JSON.parse(log.bundle()) as { events: Array<{ seq: number; eventHash: string }>; head: string };
    const truncatedEvents = parsed.events.slice(0, -1);
    const truncated = JSON.stringify({ ...parsed, head: truncatedEvents.at(-1)!.eventHash, events: truncatedEvents });
    const result = verifyBundle(truncated, { publicKeys: PUBLIC_KEYS });
    assert.equal(result.valid, false, 'a rewritten head must break the v2 suite signature');
    assert.equal(result.eventCount, 2);
    assert.match(result.errors.join('|'), /signature|head|truncat/i);
  });

  test('a v1 fixture still accepts the truncated prefix with allowLegacy only', () => {
    const log = new EventLog();
    appendEvent(log);
    appendEvent(log, 'two');
    appendEvent(log, 'three');
    const parsed = JSON.parse(bundleFromEvents(log.all(), { version: 1 })) as {
      events: Array<{ seq: number; eventHash: string }>;
      head: string;
    };
    const truncatedEvents = parsed.events.slice(0, -1);
    const truncated = JSON.stringify({ ...parsed, head: truncatedEvents.at(-1)!.eventHash, events: truncatedEvents });

    const refused = verifyBundle(truncated, { publicKeys: PUBLIC_KEYS });
    assert.equal(refused.valid, false);
    assert.match(refused.errors.join('|'), /legacy-refused/);

    const legacy = verifyBundle(truncated, { publicKeys: PUBLIC_KEYS, allowLegacy: true });
    assert.equal(legacy.valid, true, `v1 legacy must still verify when opted in; got: ${legacy.errors.join(' | ')}`);
    assert.equal(legacy.eventCount, 2);
    assert.equal(legacy.legacy, true);
    assert.equal(legacy.postQuantum, false);
  });
});

describe('M3: anchor reconciliation', () => {
  test('a bundle + matching anchor verifies; tampering the anchor is detected', () => {
    const path = tmp('reconcile');
    const anchorPath = path.replace('.db', '.anchor');
    const log = new EventLog(path, { anchorPath });
    appendEvent(log);
    appendEvent(log, 'two');
    appendEvent(log, 'three');
    const bundle = log.bundle();
    const anchor = log.anchor();
    log.close();

    const ok = verifyBundle(bundle, { anchorContent: anchor, publicKeys: PUBLIC_KEYS });
    assert.equal(ok.valid, true);
    assert.equal(ok.anchorMatch, true);

    const tamperedAnchor = anchor.split('\n').slice(0, -2).concat('9999:deadbeef\n').join('\n');
    const bad = verifyBundle(bundle, { anchorContent: tamperedAnchor, publicKeys: PUBLIC_KEYS });
    assert.equal(bad.anchorMatch, false);
    assert.equal(bad.valid, false);

    rmSync(path, { force: true });
    rmSync(anchorPath, { force: true });
  });
});

describe('M3: offline verifier (no database access)', () => {
  test('an exported v2 bundle verifies offline against both public keys', () => {
    const log = new EventLog();
    appendEvent(log);
    appendEvent(log, 'two');
    appendEvent(log, 'three');
    const bundle = log.bundle();

    const result = verifyBundle(bundle, { publicKeys: PUBLIC_KEYS });
    assert.equal(result.valid, true);
    assert.equal(result.eventCount, 3);
    assert.equal(result.signatureValid, true);
    assert.equal(result.legacy, false);
    assert.equal(result.postQuantum, true);
    assert.deepEqual([...result.signatureAlgorithms], ['ed25519', 'ml-dsa-87']);
  });

  test('a tampered bundle fails offline verification without touching the database', () => {
    const log = new EventLog();
    appendEvent(log);
    appendEvent(log, 'two');
    const bundle = log.bundle();
    const parsed = JSON.parse(bundle) as { events: Array<{ action: string }> };
    parsed.events[0]!.action = 'delete';
    const tampered = JSON.stringify(parsed);

    const result = verifyBundle(tampered, { publicKeys: PUBLIC_KEYS });
    assert.equal(result.valid, false);
    assert.match(result.errors.join('|'), /hash|signature|previousEventHash/i);
  });

  test('a bundle with a forged per-event signature is rejected', () => {
    const log = new EventLog();
    appendEvent(log);
    appendEvent(log, 'two');
    const bundle = log.bundle();
    const parsed = JSON.parse(bundle) as { events: Array<{ signature?: string }> };
    parsed.events[0]!.signature = Buffer.alloc(64, 9).toString('base64');
    const tampered = JSON.stringify(parsed);

    const result = verifyBundle(tampered, { publicKeys: PUBLIC_KEYS });
    assert.equal(result.valid, false);
    assert.equal(result.signatureValid, false);
  });

  test('dropping the ML-DSA signature fails with a named algorithm', () => {
    const log = new EventLog();
    appendEvent(log);
    const parsed = JSON.parse(log.bundle()) as { signatures: Record<string, string> };
    delete parsed.signatures['ml-dsa-87'];
    const result = verifyBundle(JSON.stringify(parsed), { publicKeys: PUBLIC_KEYS });
    assert.equal(result.valid, false);
    assert.match(result.errors.join('|'), /missing-signature: ml-dsa-87/);
  });

  test('per-event signatures remain Ed25519', () => {
    const log = new EventLog();
    const event = appendEvent(log);
    assert.ok(event.signature);
    assert.equal(Buffer.from(event.signature, 'base64').length, 64, 'Ed25519 signatures are 64 bytes');
  });

  test('a raw event array and an AuditExport require allowLegacy and a key', () => {
    const log = new EventLog();
    appendEvent(log);
    appendEvent(log, 'two');
    const exported = log.exportFor({ tenantId: 't' });

    for (const input of [log.all(), exported]) {
      const refused = verifyBundle(input, { publicKeys: PUBLIC_KEYS });
      assert.equal(refused.valid, false);
      assert.match(refused.errors.join('|'), /legacy-refused/);

      const noKey = verifyBundle(input, { allowLegacy: true });
      assert.match(noKey.errors.join('|'), /missing-public-key/);

      const legacy = verifyBundle(input, { allowLegacy: true, publicKeys: PUBLIC_KEYS });
      assert.equal(legacy.valid, true, legacy.errors.join('; '));
      assert.equal(legacy.legacy, true);
      assert.deepEqual([...legacy.signatureAlgorithms], ['ed25519']);
    }
  });

  test('a v2 bundle relabeled v1 and stripped of its suite is refused by default', () => {
    const log = new EventLog();
    appendEvent(log);
    const parsed = JSON.parse(log.bundle()) as Record<string, unknown>;
    const relabeled = {
      algorithm: 'sha256-chain-ed25519-v1',
      genesis: parsed.genesis,
      events: parsed.events,
      head: parsed.head,
    };
    const result = verifyBundle(JSON.stringify(relabeled), { publicKeys: PUBLIC_KEYS });
    assert.equal(result.valid, false);
    assert.match(result.errors.join('|'), /legacy-refused/);
  });

  test('a v2 bundle whose suite omits the required ML-DSA is refused', () => {
    const log = new EventLog();
    appendEvent(log);
    const edOnly = bundleFromEvents(log.all(), {
      suite: ['ed25519'],
      privateKeys: { ed25519: eventSigningKeyPair().privateKey },
    });
    const result = verifyBundle(edOnly, { publicKeys: PUBLIC_KEYS });
    assert.equal(result.valid, false);
    assert.match(result.errors.join('|'), /signature-suite-mismatch/);
    const lowered = verifyBundle(edOnly, { publicKeys: PUBLIC_KEYS, required: ['ed25519'] });
    assert.equal(lowered.valid, true, lowered.errors.join('; '));
  });

  test('an undefined metadata value does not change the exported hash', () => {
    const log = new EventLog();
    log.append({
      tenantId: 't',
      principal: 'p',
      actor: 'p',
      actorKind: 'agent',
      action: 'secret.use',
      resourceId: 'secret:test',
      decision: 'deny',
      denyReason: 'no-capability',
      result: 'denied',
      metadata: { phase: 'secret-broker', label: 'test key', encrypted: true, value: undefined },
    });

    const result = verifyBundle(log.bundle(), { publicKeys: PUBLIC_KEYS });
    assert.equal(result.valid, true, result.errors.join('; '));
    assert.equal(result.eventCount, 1);
  });
});

describe('M3: signature forgery resistance', () => {
  test('a forged event injected into the in-memory log breaks verify()', () => {
    const log = new EventLog();
    const good = appendEvent(log);
    appendEvent(log, 'second');
    assert.equal(log.verify({ publicKey: eventPublicKey() }).valid, true);

    const internal = (log as unknown as { events: Array<Record<string, unknown>> }).events;
    const forged = {
      ...good,
      action: 'delete',
      eventHash: createHash('sha256').update(`forged-${good.seq}`).digest('hex'),
      signature: Buffer.alloc(64, 1).toString('base64'),
    };
    internal.push(forged);

    const result = log.verify({ publicKey: eventPublicKey() });
    assert.equal(result.valid, false);
  });
});

function generateOtherKeyPair(): { publicKey: ReturnType<typeof eventPublicKey>; cleanup: () => void } {
  const kp = generateKeyPairSync('ed25519');
  return { publicKey: kp.publicKey, cleanup: () => {} };
}
