/**
 * M19 / ticket 27 - Merkle batch root and per-event inclusion proofs.
 *
 * The v3 checkpoint signs one Merkle root over the batch of event hashes with
 * the existing Ed25519 + ML-DSA-87 suite. An `asl-evidence-inclusion` artifact
 * carries that signed checkpoint plus one RFC 6962 proof per batch event, so a
 * verifier binds any event to the signed root without an ML-DSA signature per
 * event. v2 checkpoints keep verifying; v1 stays behind `allowLegacy`.
 *
 * Written before `src/merkle.ts` and the v3 checkpoint exist: the red run is
 * the proof the contract drives the implementation.
 */

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { EventLog, bundleFromEvents } from '../src/events.ts';
import {
  MAX_MERKLE_BATCH,
  merkleLeafHash,
  merkleNodeHash,
  merkleProof,
  merkleRoot,
  verifyMerkleInclusion,
} from '../src/merkle.ts';
import {
  createCheckpoint,
  createInclusionEvidence,
  verifyAnchoredEvidence,
  verifyCheckpoint,
  verifyCheckpointBare,
  verifyInclusionEvidence,
  type EvidenceCheckpoint,
  type EvidenceCheckpointV3,
  type EvidenceInclusion,
} from '../src/anchors.ts';
import {
  signSignatureMap,
  type SignatureAlgorithm,
  type SignaturePrivateKeys,
  type SignaturePublicKeys,
} from '../src/signature-suite.ts';
import { eventPublicKeys, eventSigningKeys } from '../src/signing-keys.ts';
// Pins durable Ed25519 + ML-DSA-87 event keys for this process.
import '../src/testing.ts';

const PRIVATE: SignaturePrivateKeys = eventSigningKeys({ allowEphemeral: false }).private;
const PUBLIC: SignaturePublicKeys = eventPublicKeys();
const ED_PRIVATE = PRIVATE.ed25519!;
const SUITE: readonly SignatureAlgorithm[] = ['ed25519', 'ml-dsa-87'];

function sha256(data: Buffer | string): string {
  return createHash('sha256').update(data).digest('hex');
}

/** Independent RFC 6962 leaf/node formulas used to cross-check the module. */
function manualLeaf(eventHash: string): string {
  return sha256(Buffer.concat([Buffer.from([0x00]), Buffer.from(eventHash, 'hex')]));
}

function manualNode(left: string, right: string): string {
  return sha256(Buffer.concat([Buffer.from([0x01]), Buffer.from(left, 'hex'), Buffer.from(right, 'hex')]));
}

function makeEvents(count: number, note = 'm19'): EventLog {
  const log = new EventLog();
  for (let i = 0; i < count; i++) {
    log.append({
      tenantId: 'acme',
      principal: 'agent:m19',
      actor: 'agent:m19',
      actorKind: 'agent',
      action: 'read',
      result: 'success',
      metadata: { note: `${note}-${i}` },
    });
  }
  return log;
}

function hashesOf(log: EventLog): string[] {
  return log.all().map((e) => e.eventHash);
}

function v3(checkpoint: EvidenceCheckpoint): EvidenceCheckpointV3 {
  assert.equal(checkpoint.version, 3);
  return checkpoint as EvidenceCheckpointV3;
}

/** Re-sign a v3 checkpoint over a patched body: the host attacker's capability. */
function resign(checkpoint: EvidenceCheckpointV3, patch: Partial<Omit<EvidenceCheckpointV3, 'signatures'>>): EvidenceCheckpointV3 {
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
  return { ...body, signatures: signSignatureMap(body, PRIVATE) };
}

describe('M19: RFC 6962 Merkle primitives', () => {
  test('an empty batch has the RFC 6962 empty-tree root', () => {
    assert.equal(merkleRoot([]), sha256(''));
  });

  test('one leaf is the domain-separated leaf hash, not the raw event hash', () => {
    const h = 'a'.repeat(64);
    assert.equal(merkleRoot([h]), manualLeaf(h));
    assert.notEqual(merkleRoot([h]), h);
    assert.notEqual(merkleLeafHash(h), merkleNodeHash(h, h));
  });

  test('two leaves match the manual internal-node formula', () => {
    const a = '1'.repeat(64);
    const b = '2'.repeat(64);
    assert.equal(merkleRoot([a, b]), manualNode(manualLeaf(a), manualLeaf(b)));
  });

  test('three leaves split at the largest power of two (RFC 6962, not pair-promote)', () => {
    const [a, b, c] = ['1'.repeat(64), '2'.repeat(64), '3'.repeat(64)];
    const left = manualNode(manualLeaf(a!), manualLeaf(b!));
    const expected = manualNode(left, manualLeaf(c!));
    assert.equal(merkleRoot([a, b, c]), expected);
  });

  test('five leaves split 4+1 at the top level', () => {
    const [a, b, c, d, e] = ['1', '2', '3', '4', '5'].map((x) => x.repeat(64));
    const four = manualNode(
      manualNode(manualLeaf(a!), manualLeaf(b!)),
      manualNode(manualLeaf(c!), manualLeaf(d!)),
    );
    assert.equal(merkleRoot([a!, b!, c!, d!, e!]), manualNode(four, manualLeaf(e!)));
  });

  test('every leaf has a verifying proof for batch sizes 1..17', () => {
    for (let size = 1; size <= 17; size++) {
      const leaves = Array.from({ length: size }, (_, i) => sha256(`leaf-${size}-${i}`));
      const root = merkleRoot(leaves);
      for (let i = 0; i < size; i++) {
        const proof = merkleProof(leaves, i);
        assert.equal(proof.index, i);
        assert.equal(
          verifyMerkleInclusion(leaves[i]!, proof, root, size),
          true,
          `size ${size} index ${i}`,
        );
      }
    }
  });

  test('a proof path is at most ceil(log2(n)) siblings', () => {
    const leaves = Array.from({ length: 1_000 }, (_, i) => sha256(`cap-${i}`));
    const root = merkleRoot(leaves);
    for (const index of [0, 1, 499, 500, 998, 999]) {
      const proof = merkleProof(leaves, index);
      assert.ok(proof.path.length <= 10, `index ${index} path ${proof.path.length}`);
      assert.equal(verifyMerkleInclusion(leaves[index]!, proof, root, 1_000), true);
    }
  });

  test('a tampered leaf, a wrong root, a foreign proof, or a wrong index fails', () => {
    const leaves = Array.from({ length: 9 }, (_, i) => sha256(`tamper-${i}`));
    const root = merkleRoot(leaves);
    const proof = merkleProof(leaves, 4);
    const tampered = sha256('tampered');
    assert.equal(verifyMerkleInclusion(tampered, proof, root, 9), false);
    assert.equal(verifyMerkleInclusion(leaves[4]!, proof, sha256('wrong-root'), 9), false);
    assert.equal(verifyMerkleInclusion(leaves[4]!, merkleProof(leaves, 5), root, 9), false);
    assert.equal(verifyMerkleInclusion(leaves[4]!, proof, root, 8), false);
    assert.equal(verifyMerkleInclusion(leaves[4]!, { ...proof, index: 5 }, root, 9), false);
    assert.equal(verifyMerkleInclusion(leaves[4]!, { ...proof, path: proof.path.slice(0, -1) }, root, 9), false);
    assert.equal(verifyMerkleInclusion(leaves[4]!, { ...proof, path: [...proof.path, sha256('extra')] }, root, 9), false);
  });

  test('an index outside the batch is refused at creation', () => {
    const leaves = [sha256('only')];
    assert.throws(() => merkleProof(leaves, 1), /index/i);
    assert.throws(() => merkleProof(leaves, -1), /index/i);
  });
});

describe('M19: v3 checkpoint with a Merkle batch root', () => {
  test('the default checkpoint is v3 and binds the batch window', () => {
    const log = makeEvents(5);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE, now: 1234 }));
    assert.equal(checkpoint.seq, 4);
    assert.equal(checkpoint.headHash, events[4]!.eventHash);
    assert.equal(checkpoint.eventCount, 5);
    assert.equal(checkpoint.batchFromSeq, 0);
    assert.equal(checkpoint.batchToSeq, 4);
    assert.equal(checkpoint.leafCount, 5);
    assert.equal(checkpoint.merkleRoot, merkleRoot(hashesOf(log)));
    assert.deepEqual([...checkpoint.signatureSuite], SUITE);

    const verified = verifyCheckpoint(checkpoint, events, { publicKeys: PUBLIC });
    assert.equal(verified.valid, true, verified.errors.join('; '));
    assert.equal(verified.postQuantum, true);
    assert.deepEqual([...verified.signatureAlgorithms], SUITE);
  });

  test('dropping either suite signature fails with the named algorithm', () => {
    const log = makeEvents(3);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE }));
    for (const algorithm of SUITE) {
      const signatures = { ...checkpoint.signatures };
      delete signatures[algorithm];
      const result = verifyCheckpoint({ ...checkpoint, signatures }, events, { publicKeys: PUBLIC });
      assert.equal(result.valid, false, `${algorithm} removal must fail`);
      assert.match(result.errors.join('; '), new RegExp(`missing-signature: ${algorithm}`));
    }
  });

  test('a re-signed wrong merkleRoot is refused against the chain', () => {
    const log = makeEvents(4);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE }));
    const wrongRoot = resign(checkpoint, { merkleRoot: sha256('attacker root') });
    const result = verifyCheckpoint(wrongRoot, events, { publicKeys: PUBLIC });
    assert.equal(result.valid, false);
    assert.match(result.errors.join('; '), /merkleRoot|merkle root/i);
  });

  test('a re-signed batch window that does not describe the chain is refused', () => {
    const log = makeEvents(4);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE }));
    const moved = resign(checkpoint, { batchFromSeq: 1, leafCount: 3 });
    const result = verifyCheckpoint(moved, events, { publicKeys: PUBLIC });
    assert.equal(result.valid, false);
    assert.match(result.errors.join('; '), /batch|leafCount|merkleRoot/i);
  });

  test('a re-signed short batch window is refused when there is no predecessor', () => {
    const log = makeEvents(5);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE }));
    const headOnly = resign(checkpoint, {
      batchFromSeq: 4,
      leafCount: 1,
      merkleRoot: merkleRoot([events[4]!.eventHash]),
    });
    const result = verifyCheckpoint(headOnly, events, { publicKeys: PUBLIC });
    assert.equal(result.valid, false);
    assert.match(result.errors.join('; '), /expected batch start/i);
  });

  test('a leafCount above the batch cap is refused', () => {
    const log = makeEvents(3);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE }));
    const oversized = resign(checkpoint, { leafCount: MAX_MERKLE_BATCH + 1 });
    const result = verifyCheckpoint(oversized, events, { publicKeys: PUBLIC });
    assert.equal(result.valid, false);
    assert.match(result.errors.join('; '), /batch cap/i);
  });

  test('an empty batch with a non-empty root is refused', () => {
    const log = makeEvents(3);
    const events = log.all();
    const first = v3(createCheckpoint(events, { privateKeys: PRIVATE, now: 1000 }));
    const empty = v3(createCheckpoint(events, { privateKeys: PRIVATE, now: 2000, previous: first }));
    assert.equal(empty.leafCount, 0);
    const wrongRoot = resign(empty, { merkleRoot: sha256('not empty') });
    const result = verifyCheckpoint(wrongRoot, events, { publicKeys: PUBLIC });
    assert.equal(result.valid, false);
    assert.match(result.errors.join('; '), /empty-tree root/i);
  });

  test('verifyCheckpointBare authenticates the suite but does not bind the chain', () => {
    const log = makeEvents(3);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE }));
    const bare = verifyCheckpointBare(checkpoint, { publicKeys: PUBLIC });
    assert.equal(bare.valid, true, bare.errors.join('; '));

    const stripped = { ...checkpoint, signatures: { ed25519: checkpoint.signatures.ed25519 } };
    assert.equal(verifyCheckpointBare(stripped, { publicKeys: PUBLIC }).valid, false);

    const wrongRoot = resign(checkpoint, { merkleRoot: sha256('wrong root') });
    assert.equal(
      verifyCheckpointBare(wrongRoot, { publicKeys: PUBLIC }).valid,
      true,
      'bare verification has no batch to recompute from; it must not pretend to bind the root',
    );
    assert.equal(verifyCheckpoint(wrongRoot, events, { publicKeys: PUBLIC }).valid, false);
  });

  test('v2 checkpoints still verify with the full suite', () => {
    const log = makeEvents(3);
    const events = log.all();
    const checkpoint = createCheckpoint(events, { version: 2, privateKeys: PRIVATE });
    assert.equal(checkpoint.version, 2);
    const result = verifyCheckpoint(checkpoint, events, { publicKeys: PUBLIC });
    assert.equal(result.valid, true, result.errors.join('; '));
    assert.equal(result.postQuantum, true);
  });

  test('v1 checkpoints remain legacy behind allowLegacy', () => {
    const log = makeEvents(3);
    const events = log.all();
    const checkpoint = createCheckpoint(events, {
      version: 1,
      privateKeys: { ed25519: ED_PRIVATE },
    });
    const refused = verifyCheckpoint(checkpoint, events, { publicKeys: PUBLIC });
    assert.equal(refused.valid, false);
    assert.match(refused.errors.join('; '), /legacy-refused/);
    const legacy = verifyCheckpoint(checkpoint, events, { publicKeys: PUBLIC, allowLegacy: true });
    assert.equal(legacy.valid, true, legacy.errors.join('; '));
  });

  test('a chained v3 checkpoint covers only the new batch and verifies with its predecessor', () => {
    const log = makeEvents(6);
    const events = log.all();
    const first = v3(createCheckpoint(events.slice(0, 2), { privateKeys: PRIVATE, now: 1000 }));
    assert.equal(first.batchFromSeq, 0);
    assert.equal(first.leafCount, 2);

    const second = v3(createCheckpoint(events, { privateKeys: PRIVATE, now: 2000, previous: first }));
    assert.equal(second.batchFromSeq, 2);
    assert.equal(second.batchToSeq, 5);
    assert.equal(second.leafCount, 4);
    assert.equal(second.merkleRoot, merkleRoot(events.slice(2).map((e) => e.eventHash)));

    const verified = verifyCheckpoint(second, events, { publicKeys: PUBLIC, previous: first });
    assert.equal(verified.valid, true, verified.errors.join('; '));

    const broken = v3(createCheckpoint(events, {
      privateKeys: PRIVATE,
      now: 3000,
      previous: v3(createCheckpoint(events.slice(0, 2), { privateKeys: PRIVATE, now: 9999 })),
    }));
    const brokenResult = verifyCheckpoint(broken, events, { publicKeys: PUBLIC, previous: first });
    assert.equal(brokenResult.valid, false);
    assert.match(brokenResult.errors.join('; '), /chain|digest mismatch/i);
  });

  test('a batch is capped at MAX_MERKLE_BATCH leaves, keeping the most recent', () => {
    const log = makeEvents(MAX_MERKLE_BATCH + 5);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE }));
    assert.equal(checkpoint.leafCount, MAX_MERKLE_BATCH);
    assert.equal(checkpoint.batchToSeq, events.length - 1);
    assert.equal(checkpoint.batchFromSeq, events.length - MAX_MERKLE_BATCH);
    assert.equal(
      checkpoint.merkleRoot,
      merkleRoot(events.slice(checkpoint.batchFromSeq).map((e) => e.eventHash)),
    );
    const result = verifyCheckpoint(checkpoint, events, { publicKeys: PUBLIC });
    assert.equal(result.valid, true, result.errors.join('; '));
  });

  test('a same-head re-checkpoint has an empty batch and still detects a fork', () => {
    const log = makeEvents(3);
    const events = log.all();
    const first = v3(createCheckpoint(events, { privateKeys: PRIVATE, now: 1000 }));
    const again = v3(createCheckpoint(events, { privateKeys: PRIVATE, now: 2000, previous: first }));
    assert.equal(again.leafCount, 0);
    assert.equal(again.batchFromSeq, again.batchToSeq + 1);
    assert.equal(again.merkleRoot, sha256(''));
    assert.equal(verifyCheckpoint(again, events, { publicKeys: PUBLIC }).valid, true);
  });

  test('an empty chain still cannot be checkpointed', () => {
    assert.throws(() => createCheckpoint([]), /empty/i);
  });
});

describe('M19: per-event inclusion evidence', () => {
  test('a 1,000-event batch carries one verifying proof per event', () => {
    const log = makeEvents(MAX_MERKLE_BATCH);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE }));
    const artifact = createInclusionEvidence(events, checkpoint);
    assert.equal(artifact.type, 'asl-evidence-inclusion');
    assert.equal(artifact.version, 1);
    assert.equal(artifact.proofs.length, MAX_MERKLE_BATCH);
    for (const proof of artifact.proofs) {
      assert.equal(proof.seq, proof.index);
      assert.ok(proof.path.length <= 10);
    }
    const verified = verifyInclusionEvidence(artifact, events, { publicKeys: PUBLIC });
    assert.equal(verified.valid, true, verified.errors.join('; '));
    assert.equal(verified.proofCount, MAX_MERKLE_BATCH);
    assert.equal(verified.checkpoint.valid, true);
    assert.equal(verified.postQuantum, true);
  });

  test('a slice verifies: only the supplied in-window events need proofs, extras are checked standalone', () => {
    const log = makeEvents(8);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE }));
    const artifact = createInclusionEvidence(events, checkpoint);
    const slice = events.slice(2, 5);
    const verified = verifyInclusionEvidence(artifact, slice, { publicKeys: PUBLIC });
    assert.equal(verified.valid, true, verified.errors.join('; '));
  });

  test('a tampered event fails its inclusion proof', () => {
    const log = makeEvents(6);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE }));
    const artifact = createInclusionEvidence(events, checkpoint);
    const tampered = events.map((e, i) => (i === 3 ? { ...e, eventHash: sha256('rewritten') } : e));
    const verified = verifyInclusionEvidence(artifact, tampered, { publicKeys: PUBLIC });
    assert.equal(verified.valid, false);
    assert.match(verified.errors.join('; '), /eventHash|proof/i);
  });

  test('a proof from another batch fails', () => {
    const logA = makeEvents(5, 'batch-a');
    const logB = makeEvents(5, 'batch-b');
    const checkpointA = v3(createCheckpoint(logA.all(), { privateKeys: PRIVATE }));
    const checkpointB = v3(createCheckpoint(logB.all(), { privateKeys: PRIVATE }));
    const artifactA = createInclusionEvidence(logA.all(), checkpointA);
    const artifactB = createInclusionEvidence(logB.all(), checkpointB);
    const mixed: EvidenceInclusion = {
      ...artifactA,
      proofs: artifactA.proofs.map((proof, i) => (i === 2 ? artifactB.proofs[2]! : proof)),
    };
    const verified = verifyInclusionEvidence(mixed, logA.all(), { publicKeys: PUBLIC });
    assert.equal(verified.valid, false);
  });

  test('a wrong root fails even when every proof is internally consistent', () => {
    const log = makeEvents(5);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE }));
    const artifact = createInclusionEvidence(events, checkpoint);
    const unsignedWrongRoot: EvidenceInclusion = {
      ...artifact,
      checkpoint: { ...checkpoint, merkleRoot: sha256('wrong root') },
    };
    const verified = verifyInclusionEvidence(unsignedWrongRoot, events, { publicKeys: PUBLIC });
    assert.equal(verified.valid, false);
    assert.match(verified.errors.join('; '), /signature|merkle/i);

    // Even a host attacker with both private keys cannot make a wrong root
    // verify: every proof is checked against the signed root.
    const resignedWrongRoot: EvidenceInclusion = {
      ...artifact,
      checkpoint: resign(checkpoint, { merkleRoot: sha256('wrong root') }),
    };
    const resigned = verifyInclusionEvidence(resignedWrongRoot, events, { publicKeys: PUBLIC });
    assert.equal(resigned.valid, false);
    assert.match(resigned.errors.join('; '), /inclusion proof does not verify/i);
  });

  test('zero proofs for a non-empty batch is refused', () => {
    const log = makeEvents(5);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE }));
    const artifact = createInclusionEvidence(events, checkpoint);
    const empty: EvidenceInclusion = { ...artifact, proofs: [] };
    const verified = verifyInclusionEvidence(empty, [], { publicKeys: PUBLIC });
    assert.equal(verified.valid, false);
    assert.match(verified.errors.join('; '), /proofs for a batch/i);
  });

  test('missing, duplicate, and mis-indexed proofs are refused', () => {
    const log = makeEvents(5);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE }));
    const artifact = createInclusionEvidence(events, checkpoint);

    const missing: EvidenceInclusion = { ...artifact, proofs: artifact.proofs.slice(1) };
    assert.equal(verifyInclusionEvidence(missing, events, { publicKeys: PUBLIC }).valid, false);

    const duplicate: EvidenceInclusion = { ...artifact, proofs: [artifact.proofs[0]!, ...artifact.proofs] };
    assert.equal(verifyInclusionEvidence(duplicate, events, { publicKeys: PUBLIC }).valid, false);

    const shifted: EvidenceInclusion = {
      ...artifact,
      proofs: artifact.proofs.map((proof, i) => (i === 2 ? { ...proof, index: 3 } : proof)),
    };
    assert.equal(verifyInclusionEvidence(shifted, events, { publicKeys: PUBLIC }).valid, false);
  });

  test('only a v3 checkpoint can produce inclusion evidence', () => {
    const log = makeEvents(3);
    const events = log.all();
    const v2 = createCheckpoint(events, { version: 2, privateKeys: PRIVATE });
    assert.throws(() => createInclusionEvidence(events, v2), /v3|merkle/i);
  });

  test('events that do not reproduce the signed root are refused at creation', () => {
    const log = makeEvents(4);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE }));
    const tampered = events.map((e, i) => (i === 1 ? { ...e, eventHash: sha256('other') } : e));
    assert.throws(() => createInclusionEvidence(tampered, checkpoint), /root|batch/i);
  });

  test('verifyAnchoredEvidence carries the inclusion result into the anchored verdict', () => {
    const log = makeEvents(4);
    const events = log.all();
    const checkpoint = v3(createCheckpoint(events, { privateKeys: PRIVATE }));
    const inclusion = createInclusionEvidence(events, checkpoint);
    const bundle = bundleFromEvents(events, { privateKeys: PRIVATE });
    const anchored = verifyAnchoredEvidence(bundle, { publicKeys: PUBLIC, inclusion });
    assert.equal(anchored.valid, true, anchored.errors.join('; '));
    assert.equal(anchored.inclusion?.valid, true);

    const tampered = events.map((e, i) => (i === 2 ? { ...e, eventHash: sha256('swap') } : e));
    const refused = verifyAnchoredEvidence(bundleFromEvents(tampered, { privateKeys: PRIVATE }), {
      publicKeys: PUBLIC,
      inclusion,
    });
    assert.equal(refused.valid, false);
    assert.match(refused.errors.join('; '), /inclusion/i);
  });
});
