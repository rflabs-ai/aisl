/**
 * H13 ticket 33/34 acceptance: incident bundle v2 carries the Ed25519 +
 * ML-DSA-87 suite and v3 checkpoint inclusion proofs.
 *
 * Written against the ticket contract: v2 signs canonicalJson(body) where the
 * body excludes `signatures` and includes `digest`; `digest` stays sha256 over
 * content without `digest`/`signatures`; per-event signatures stay Ed25519;
 * inclusion proves bundle events against the full-chain checkpoint batch, not
 * a root built over the tenant-filtered slice.
 */

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  bundleDigest,
  signIncidentBundle,
  verifyIncidentBundle,
  type IncidentBundle,
  type IncidentBundleDraftV2,
  type IncidentBundleV2,
  type SeqRange,
} from '../src/incident.ts';
import { createCheckpoint, createInclusionEvidence, type EvidenceCheckpointV3 } from '../src/anchors.ts';
import { eventPrivateKeys, eventPublicKeys, resetSigningKeysForTest } from '../src/signing-keys.ts';
import { signSignatureMap } from '../src/signature-suite.ts';
import { testWorld } from '../src/testing.ts';
import { TENANT_A, type World } from '../src/scenario.ts';

const T0 = Date.UTC(2026, 0, 1);

function issueAuditCapability(world: World): void {
  world.authorization.issue(world.root, {
    subject: world.user.id,
    tenantId: TENANT_A,
    resourceIds: [`audit-log:${TENANT_A}`],
    actions: ['query.audit', 'audit.export'],
    maxClassification: 'internal',
    expiresAt: world.clock.now() + 3_600_000,
    provenance: { source: 'policy-grant', note: 'incident bundle v2 test authority' },
  });
}

function appendEvents(world: World, count: number, prefix: string): void {
  for (let i = 0; i < count; i++) {
    world.clock.advance(1);
    world.eventLog.append({
      tenantId: TENANT_A,
      principal: 'system',
      actor: 'system',
      actorKind: 'authorization',
      action: 'read',
      resourceId: `doc:${prefix}-${i}`,
      decision: 'allow',
      result: 'success',
      metadata: { phase: 'decision', i },
    });
  }
}

function tempDir(prefix: string): { dir: string; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

function preserve(world: World, options: {
  outPath: string;
  fromSeq?: number;
  toSeq?: number;
  version?: 1 | 2;
  checkpoints?: readonly EvidenceCheckpointV3[];
}): IncidentBundle {
  const toSeq = options.toSeq ?? world.eventLog.all().at(-1)!.seq;
  world.incident.preserve({
    principal: world.user,
    tenantId: TENANT_A,
    fromSeq: options.fromSeq ?? 0,
    toSeq,
    outPath: options.outPath,
    ...(options.version !== undefined ? { version: options.version } : {}),
    ...(options.checkpoints !== undefined ? { checkpoints: options.checkpoints } : {}),
  });
  return JSON.parse(readFileSync(options.outPath, 'utf8')) as IncidentBundle;
}

function checkpointAt(world: World, seq?: number): EvidenceCheckpointV3 {
  const events = world.eventLog.all();
  const head = seq === undefined ? events.at(-1)! : events[seq]!;
  const checkpoint = createCheckpoint(events.slice(0, head.seq + 1), {
    privateKeys: eventPrivateKeys(),
    now: T0,
  });
  assert.equal(checkpoint.version, 3);
  return checkpoint as EvidenceCheckpointV3;
}

function resignCheckpoint(
  checkpoint: EvidenceCheckpointV3,
  patch: Partial<Omit<EvidenceCheckpointV3, 'signatures'>>,
): EvidenceCheckpointV3 {
  const body = {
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
    ...patch,
  };
  return { ...body, signatures: signSignatureMap(body, eventPrivateKeys()) };
}

function rebuildBundle(
  bundle: IncidentBundleV2,
  patch: Partial<IncidentBundleDraftV2>,
): IncidentBundleV2 {
  const draft: IncidentBundleDraftV2 = { ...bundle, ...patch, digest: '' };
  return signIncidentBundle(
    { ...draft, digest: bundleDigest(draft) },
    { suite: bundle.signatureSuite, privateKeys: eventPrivateKeys() },
  );
}

function v2(bundle: IncidentBundle): IncidentBundleV2 {
  assert.equal(bundle.version, 2);
  return bundle as IncidentBundleV2;
}

describe('incident bundle v2: suite', () => {
  test('preserve writes v2 with both suite entries and verifies offline', () => {
    const world = testWorld();
    issueAuditCapability(world);
    const { dir, cleanup } = tempDir('h13-v2-suite-');
    try {
      const bundle = v2(preserve(world, { outPath: join(dir, 'bundle.json') }));
      assert.deepEqual(bundle.signatureSuite, ['ed25519', 'ml-dsa-87']);
      assert.deepEqual(Object.keys(bundle.signatures).sort(), ['ed25519', 'ml-dsa-87']);
      assert.equal(bundle.digest, bundleDigest(bundle));
      assert.equal(bundle.inclusionStatus, 'partial', 'no checkpoint supplied means partial coverage');
      assert.deepEqual(bundle.inclusion, []);

      const verified = verifyIncidentBundle(bundle, { publicKeys: eventPublicKeys() });
      assert.equal(verified.valid, true, verified.errors.join('; '));
      assert.equal(verified.digestMatches, true);
      assert.equal(verified.suiteValid, true);
      assert.equal(verified.bundleValid, true);
      assert.equal(verified.inclusionValid, true);
      assert.equal(verified.legacy, false);
    } finally {
      cleanup();
    }
  });

  test('dropping either suite signature fails with the named algorithm', () => {
    const world = testWorld();
    issueAuditCapability(world);
    const { dir, cleanup } = tempDir('h13-v2-drop-');
    try {
      const bundle = v2(preserve(world, { outPath: join(dir, 'bundle.json') }));
      const withoutMl = { ...bundle, signatures: { ed25519: bundle.signatures.ed25519 } };
      const ml = verifyIncidentBundle(withoutMl, { publicKeys: eventPublicKeys() });
      assert.equal(ml.valid, false);
      assert.equal(ml.suiteValid, false);
      assert.ok(ml.errors.some((error) => error.includes('ml-dsa-87')), ml.errors.join('; '));

      const withoutEd = { ...bundle, signatures: { 'ml-dsa-87': bundle.signatures['ml-dsa-87'] } };
      const ed = verifyIncidentBundle(withoutEd, { publicKeys: eventPublicKeys() });
      assert.equal(ed.valid, false);
      assert.ok(ed.errors.some((error) => error.includes('ed25519')), ed.errors.join('; '));
    } finally {
      cleanup();
    }
  });

  test('a tampered event fails even after the attacker re-signs the bundle suite', () => {
    const world = testWorld();
    issueAuditCapability(world);
    const { dir, cleanup } = tempDir('h13-v2-tamper-');
    try {
      const bundle = v2(preserve(world, { outPath: join(dir, 'bundle.json') }));
      const tampered = rebuildBundle(bundle, {
        events: bundle.events.map((event, i) =>
          i === 0 ? { ...event, decision: event.decision === 'allow' ? 'deny' : 'allow' } : event),
      });
      const verified = verifyIncidentBundle(tampered, { publicKeys: eventPublicKeys() });
      assert.equal(verified.valid, false);
      assert.equal(verified.suiteValid, true, 'the attacker holds the bundle keys in this test');
      assert.equal(verified.digestMatches, true, 'the digest was recomputed after the edit');
      assert.ok(
        verified.errors.some((error) => error.includes('event hash mismatch') || error.includes('signature verification failed')),
        verified.errors.join('; '),
      );
    } finally {
      cleanup();
    }
  });

  test('a v1-only reader refuses v2 (no ML-DSA public key, no silent downgrade)', () => {
    const world = testWorld();
    issueAuditCapability(world);
    const { dir, cleanup } = tempDir('h13-v2-reader-');
    try {
      const bundle = v2(preserve(world, { outPath: join(dir, 'bundle.json') }));
      const edOnly = eventPublicKeys().ed25519;
      assert.ok(edOnly);
      const verified = verifyIncidentBundle(bundle, { publicKey: edOnly });
      assert.equal(verified.valid, false);
      assert.equal(verified.suiteValid, false);
      assert.ok(
        verified.errors.some((error) => error.includes('missing-public-key: ml-dsa-87')),
        verified.errors.join('; '),
      );
    } finally {
      cleanup();
    }
  });

  test('an unknown bundle version is refused', () => {
    const world = testWorld();
    issueAuditCapability(world);
    const { dir, cleanup } = tempDir('h13-v2-version-');
    try {
      const bundle = v2(preserve(world, { outPath: join(dir, 'bundle.json') }));
      const future = { ...bundle, version: 3 } as unknown as IncidentBundle;
      const verified = verifyIncidentBundle(future, { publicKeys: eventPublicKeys() });
      assert.equal(verified.valid, false);
      assert.ok(verified.errors.some((error) => error.includes('unsupported incident bundle version 3')));
    } finally {
      cleanup();
    }
  });

  test('preserve refuses v2 without both private keys and writes no file', () => {
    const world = testWorld();
    issueAuditCapability(world);
    const { dir, cleanup } = tempDir('h13-v2-nokeys-');
    const savedEd = process.env.EVENT_SIGNING_PRIVATE_KEY_PEM;
    const savedEdPublic = process.env.EVENT_SIGNING_PUBLIC_KEY_PEM;
    const savedMl = process.env.EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM;
    try {
      const mlPath = join(dir, 'missing-ml.json');
      delete process.env.EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM;
      resetSigningKeysForTest();
      assert.throws(
        () => preserve(world, { outPath: mlPath }),
        /missing ml-dsa-87/,
        'the refusal names the missing algorithm, never key material',
      );
      assert.equal(existsSync(mlPath), false, 'a refused preserve writes no artifact');

      process.env.EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM = savedMl;
      const edPath = join(dir, 'missing-ed.json');
      // Remove the public half too: a public-only Ed25519 configuration
      // refuses the event append before preserve can name the key, which is a
      // different (also fail-closed) path.
      delete process.env.EVENT_SIGNING_PRIVATE_KEY_PEM;
      delete process.env.EVENT_SIGNING_PUBLIC_KEY_PEM;
      resetSigningKeysForTest();
      assert.throws(() => preserve(world, { outPath: edPath }), /missing ed25519/);
      assert.equal(existsSync(edPath), false);
    } finally {
      if (savedEd === undefined) delete process.env.EVENT_SIGNING_PRIVATE_KEY_PEM;
      else process.env.EVENT_SIGNING_PRIVATE_KEY_PEM = savedEd;
      if (savedEdPublic === undefined) delete process.env.EVENT_SIGNING_PUBLIC_KEY_PEM;
      else process.env.EVENT_SIGNING_PUBLIC_KEY_PEM = savedEdPublic;
      if (savedMl === undefined) delete process.env.EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM;
      else process.env.EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM = savedMl;
      resetSigningKeysForTest();
      cleanup();
    }
  });

  test('v1 stays legacy behind allowLegacy; it carries no suite or inclusion', () => {
    const world = testWorld();
    issueAuditCapability(world);
    const { dir, cleanup } = tempDir('h13-v1-legacy-');
    try {
      const bundle = preserve(world, { outPath: join(dir, 'bundle-v1.json'), version: 1 });
      assert.equal(bundle.version, 1);
      assert.equal('signatures' in bundle, false);
      assert.equal('inclusion' in bundle, false);

      const refused = verifyIncidentBundle(bundle, { publicKeys: eventPublicKeys() });
      assert.equal(refused.valid, false);
      assert.equal(refused.legacy, true);
      assert.ok(refused.errors.some((error) => error.includes('legacy-refused')));

      const ed = eventPublicKeys().ed25519;
      assert.ok(ed);
      const accepted = verifyIncidentBundle(bundle, { publicKey: ed, allowLegacy: true });
      assert.equal(accepted.valid, true, accepted.errors.join('; '));
      assert.equal(accepted.legacy, true);

      const noKey = verifyIncidentBundle(bundle, { allowLegacy: true });
      assert.equal(noKey.valid, false, 'no Ed25519 key must be a refusal, not valid-unchecked');
      assert.ok(noKey.errors.some((error) => error.includes('missing-public-key: ed25519')));
    } finally {
      cleanup();
    }
  });

  test('a v1 preserve refuses to carry inclusion evidence', () => {
    const world = testWorld();
    issueAuditCapability(world);
    const checkpoint = checkpointAt(world);
    const { dir, cleanup } = tempDir('h13-v1-inclusion-');
    try {
      assert.throws(
        () => preserve(world, {
          outPath: join(dir, 'bundle-v1.json'),
          version: 1,
          checkpoints: [checkpoint],
        }),
        /v1 incident bundle cannot carry inclusion evidence/,
      );
    } finally {
      cleanup();
    }
  });
});

describe('incident bundle v2: inclusion', () => {
  test('a full checkpoint batch proves every bundle event against the signed root', () => {
    const world = testWorld();
    issueAuditCapability(world);
    appendEvents(world, 12, 'full');
    const checkpoint = checkpointAt(world);
    const { dir, cleanup } = tempDir('h13-v2-full-');
    try {
      const bundle = v2(preserve(world, {
        outPath: join(dir, 'bundle.json'),
        toSeq: checkpoint.seq,
        checkpoints: [checkpoint],
      }));
      assert.equal(bundle.inclusionStatus, 'full');
      assert.deepEqual(bundle.uncoveredSeqRanges, []);
      assert.equal(bundle.inclusion.length, 1);
      assert.equal(bundle.inclusion[0]!.checkpoint.merkleRoot, checkpoint.merkleRoot);
      assert.equal(bundle.inclusion[0]!.proofs.length, bundle.events.length);

      const verified = verifyIncidentBundle(bundle, { publicKeys: eventPublicKeys() });
      assert.equal(verified.valid, true, verified.errors.join('; '));
      assert.equal(verified.inclusionValid, true);
      assert.equal(verified.inclusionStatus, 'full');
    } finally {
      cleanup();
    }
  });

  test('a window outside the checkpoint batch is partial and names the uncovered seq ranges', () => {
    const world = testWorld();
    issueAuditCapability(world);
    appendEvents(world, 8, 'before');
    const checkpoint = checkpointAt(world);
    appendEvents(world, 5, 'after');
    const { dir, cleanup } = tempDir('h13-v2-partial-');
    try {
      const bundle = v2(preserve(world, {
        outPath: join(dir, 'bundle.json'),
        checkpoints: [checkpoint],
      }));
      const expected: SeqRange[] = [{ fromSeq: checkpoint.seq + 1, toSeq: bundle.toSeq }];
      assert.equal(bundle.inclusionStatus, 'partial');
      assert.deepEqual(bundle.uncoveredSeqRanges, expected);
      assert.equal(bundle.inclusion[0]!.proofs.length, checkpoint.leafCount);

      const verified = verifyIncidentBundle(bundle, { publicKeys: eventPublicKeys() });
      assert.equal(verified.valid, true, verified.errors.join('; '));
      assert.equal(verified.inclusionStatus, 'partial');
    } finally {
      cleanup();
    }
  });

  test('a foreign proof fails against the bundle event', () => {
    const world = testWorld();
    issueAuditCapability(world);
    appendEvents(world, 6, 'local');
    const checkpoint = checkpointAt(world);
    const { dir, cleanup } = tempDir('h13-v2-foreign-');
    try {
      const bundle = v2(preserve(world, { outPath: join(dir, 'bundle.json'), checkpoints: [checkpoint] }));
      const other = testWorld();
      appendEvents(other, 6, 'foreign');
      const foreignCheckpoint = checkpointAt(other);
      const foreignEvidence = createInclusionEvidence(other.eventLog.all(), foreignCheckpoint);
      const foreignProof = foreignEvidence.proofs[0]!;
      const foreignBundle = rebuildBundle(bundle, {
        inclusion: [{
          checkpoint,
          proofs: bundle.inclusion[0]!.proofs.map((proof, i) => (i === 0 ? foreignProof : proof)),
        }],
      });
      const verified = verifyIncidentBundle(foreignBundle, { publicKeys: eventPublicKeys() });
      assert.equal(verified.valid, false);
      assert.ok(
        verified.errors.some((error) => error.includes('proof eventHash does not match') || error.includes('inclusion proof does not verify')),
        verified.errors.join('; '),
      );
    } finally {
      cleanup();
    }
  });

  test('a re-signed wrong root fails every proof', () => {
    const world = testWorld();
    issueAuditCapability(world);
    appendEvents(world, 5, 'root');
    const checkpoint = checkpointAt(world);
    const { dir, cleanup } = tempDir('h13-v2-root-');
    try {
      const bundle = v2(preserve(world, { outPath: join(dir, 'bundle.json'), checkpoints: [checkpoint] }));
      const wrong = resignCheckpoint(checkpoint, { merkleRoot: '0'.repeat(64) });
      const wrongBundle = rebuildBundle(bundle, {
        inclusion: [{ checkpoint: wrong, proofs: bundle.inclusion[0]!.proofs }],
      });
      const verified = verifyIncidentBundle(wrongBundle, { publicKeys: eventPublicKeys() });
      assert.equal(verified.valid, false);
      assert.equal(verified.inclusionValid, false);
      assert.ok(
        verified.errors.some((error) => error.includes('inclusion proof does not verify against the signed merkleRoot')),
        verified.errors.join('; '),
      );
    } finally {
      cleanup();
    }
  });

  test('a missing proof for an in-batch event fails', () => {
    const world = testWorld();
    issueAuditCapability(world);
    appendEvents(world, 4, 'missing');
    const checkpoint = checkpointAt(world);
    const { dir, cleanup } = tempDir('h13-v2-missing-');
    try {
      const bundle = v2(preserve(world, { outPath: join(dir, 'bundle.json'), checkpoints: [checkpoint] }));
      const missing = rebuildBundle(bundle, {
        inclusion: [{ checkpoint, proofs: bundle.inclusion[0]!.proofs.slice(1) }],
      });
      const verified = verifyIncidentBundle(missing, { publicKeys: eventPublicKeys() });
      assert.equal(verified.valid, false);
      assert.ok(
        verified.errors.some((error) => error.includes('no inclusion proof for an in-batch bundle event')),
        verified.errors.join('; '),
      );
    } finally {
      cleanup();
    }
  });

  test('a re-signed checkpoint whose head disagrees with the bundle event fails the head binding', () => {
    const world = testWorld();
    issueAuditCapability(world);
    appendEvents(world, 4, 'head');
    const checkpoint = checkpointAt(world);
    const { dir, cleanup } = tempDir('h13-v2-head-');
    try {
      const bundle = v2(preserve(world, { outPath: join(dir, 'bundle.json'), checkpoints: [checkpoint] }));
      const wrongHead = resignCheckpoint(checkpoint, { headHash: '1'.repeat(64) });
      const wrongBundle = rebuildBundle(bundle, {
        inclusion: [{ checkpoint: wrongHead, proofs: bundle.inclusion[0]!.proofs }],
      });
      const verified = verifyIncidentBundle(wrongBundle, { publicKeys: eventPublicKeys() });
      assert.equal(verified.valid, false);
      assert.ok(
        verified.errors.some((error) => error.includes('headHash does not match the bundle event at that seq')),
        verified.errors.join('; '),
      );
    } finally {
      cleanup();
    }
  });

  test('the bundle records no key material and the refusal errors carry none', () => {
    const world = testWorld();
    issueAuditCapability(world);
    const { dir, cleanup } = tempDir('h13-v2-nosecret-');
    const savedMl = process.env.EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM;
    try {
      const bundle = preserve(world, { outPath: join(dir, 'bundle.json') });
      assert.equal(JSON.stringify(bundle).includes('PRIVATE KEY'), false);

      delete process.env.EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM;
      resetSigningKeysForTest();
      let refusal = '';
      try {
        preserve(world, { outPath: join(dir, 'refused.json') });
      } catch (error) {
        refusal = (error as Error).message;
      }
      assert.ok(refusal.includes('ml-dsa-87'));
      assert.equal(refusal.includes('PRIVATE KEY'), false);
    } finally {
      if (savedMl === undefined) delete process.env.EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM;
      else process.env.EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM = savedMl;
      resetSigningKeysForTest();
      cleanup();
    }
  });
});
