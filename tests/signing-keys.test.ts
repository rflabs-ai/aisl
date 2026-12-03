/**
 * Signing-key material (ADR-046): one cache, explicit ephemeral rules,
 * derivation when only the private half is configured, and no key material in
 * artifacts or errors.
 */

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, type KeyObject } from 'node:crypto';
import { bundleFromEvents, EventLog } from '../src/events.ts';
import { signSignatureMap } from '../src/signature-suite.ts';
import {
  buildSigningKeys,
  eventPublicKeys,
  eventSigningKeys,
  resetSigningKeysForTest,
} from '../src/signing-keys.ts';

const ED = generateKeyPairSync('ed25519');
const ML = generateKeyPairSync('ml-dsa-87');

function pemOf(key: KeyObject): string {
  const exported = key.type === 'private'
    ? key.export({ type: 'pkcs8', format: 'pem' })
    : key.export({ type: 'spki', format: 'pem' });
  return typeof exported === 'string' ? exported : exported.toString('utf8');
}

const ED_PRIVATE = pemOf(ED.privateKey);
const ED_PUBLIC = pemOf(ED.publicKey);
const ML_PRIVATE = pemOf(ML.privateKey);
const ML_PUBLIC = pemOf(ML.publicKey);

function env(record: Record<string, string>): NodeJS.ProcessEnv {
  return record as NodeJS.ProcessEnv;
}

describe('signing keys', () => {
  test('1. derives the public key from the private key when the public PEM is absent', () => {
    const material = eventSigningKeys({
      env: env({ EVENT_SIGNING_PRIVATE_KEY_PEM: ED_PRIVATE }),
      suite: ['ed25519'],
    });
    assert.ok(material.private.ed25519);
    assert.ok(material.public.ed25519);
    assert.equal(material.public.ed25519!.equals(createPublicKey(ED_PRIVATE)), true);
  });

  test('2. partial buildSigningKeys returns only what is set', () => {
    const material = buildSigningKeys(env({ BUILD_SIGNING_PRIVATE_PEM: ED_PRIVATE, AISL_SIGNATURE_SUITE: 'ed25519,ml-dsa-87' }));
    assert.ok(material.private.ed25519);
    assert.ok(material.public.ed25519);
    assert.equal(material.private['ml-dsa-87'], undefined);
    assert.equal(material.public['ml-dsa-87'], undefined);
  });

  test('3. eventSigningKeys({ allowEphemeral: false }) with only Ed25519 env throws naming the ML-DSA var', () => {
    assert.throws(
      () => eventSigningKeys({
        env: env({
          EVENT_SIGNING_PRIVATE_KEY_PEM: ED_PRIVATE,
          EVENT_SIGNING_PUBLIC_KEY_PEM: ED_PUBLIC,
        }),
      }),
      /EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM/,
    );
  });

  test('4. eventPublicKeys() never generates', () => {
    const empty = eventPublicKeys(env({ AISL_SIGNATURE_SUITE: 'ed25519' }));
    assert.deepEqual(Object.keys(empty), []);
    const again = eventPublicKeys(env({ AISL_SIGNATURE_SUITE: 'ed25519' }));
    assert.deepEqual(Object.keys(again), []);

    const derived = eventPublicKeys(env({
      AISL_SIGNATURE_SUITE: 'ed25519',
      EVENT_SIGNING_PRIVATE_KEY_PEM: ED_PRIVATE,
    }));
    assert.equal(derived.ed25519!.equals(createPublicKey(ED_PRIVATE)), true);
  });

  test('5. cache reset makes an ephemeral-key test deterministic', () => {
    const savedPrivate = process.env.EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM;
    const savedPublic = process.env.EVENT_SIGNING_MLDSA_PUBLIC_KEY_PEM;
    delete process.env.EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM;
    delete process.env.EVENT_SIGNING_MLDSA_PUBLIC_KEY_PEM;
    resetSigningKeysForTest();
    try {
      const first = eventSigningKeys({ allowEphemeral: true, suite: ['ml-dsa-87'] });
      const second = eventSigningKeys({ allowEphemeral: true, suite: ['ml-dsa-87'] });
      assert.equal(first.public['ml-dsa-87']!.equals(second.public['ml-dsa-87']!), true, 'the cache reuses one pair');
      resetSigningKeysForTest();
      const third = eventSigningKeys({ allowEphemeral: true, suite: ['ml-dsa-87'] });
      assert.equal(first.public['ml-dsa-87']!.equals(third.public['ml-dsa-87']!), false, 'a reset re-resolves');
    } finally {
      if (savedPrivate !== undefined) process.env.EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM = savedPrivate;
      if (savedPublic !== undefined) process.env.EVENT_SIGNING_MLDSA_PUBLIC_KEY_PEM = savedPublic;
      resetSigningKeysForTest();
    }
  });

  test('5b. an ephemeral ML-DSA pair is not reusable by a strict write', () => {
    const savedPrivate = process.env.EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM;
    const savedPublic = process.env.EVENT_SIGNING_MLDSA_PUBLIC_KEY_PEM;
    delete process.env.EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM;
    delete process.env.EVENT_SIGNING_MLDSA_PUBLIC_KEY_PEM;
    resetSigningKeysForTest();
    try {
      eventSigningKeys({ allowEphemeral: true, suite: ['ml-dsa-87'] });
      assert.throws(
        () => eventSigningKeys({ allowEphemeral: false, suite: ['ml-dsa-87'] }),
        /EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM/,
        'an ephemeral pair must never satisfy a production write',
      );
    } finally {
      if (savedPrivate !== undefined) process.env.EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM = savedPrivate;
      if (savedPublic !== undefined) process.env.EVENT_SIGNING_MLDSA_PUBLIC_KEY_PEM = savedPublic;
      resetSigningKeysForTest();
    }
  });

  test('6. no PEM or private-key fragment appears in a signed body or a thrown error', () => {
    const body = { type: 'signing-keys-test', signatureSuite: ['ed25519', 'ml-dsa-87'] as const };
    const signatures = signSignatureMap(body, {
      ed25519: ED.privateKey,
      'ml-dsa-87': ML.privateKey,
    });
    const serialized = JSON.stringify({ ...body, signatures });
    for (const material of [ED_PRIVATE, ML_PRIVATE, 'BEGIN PRIVATE KEY']) {
      assert.equal(serialized.includes(material), false);
    }

    const log = new EventLog();
    log.append({
      tenantId: 't',
      principal: 'p',
      actor: 'p',
      actorKind: 'agent',
      action: 'read',
      result: 'success',
    });
    const artifact = bundleFromEvents(log.all(), {
      privateKeys: { ed25519: ED.privateKey, 'ml-dsa-87': ML.privateKey },
    });
    for (const material of [ED_PRIVATE, ML_PRIVATE, 'BEGIN PRIVATE KEY']) {
      assert.equal(artifact.includes(material), false, 'a v2 artifact carries no key material');
    }

    let message = '';
    try {
      eventSigningKeys({ env: env({ EVENT_SIGNING_PRIVATE_KEY_PEM: ED_PRIVATE }) });
    } catch (err) {
      message = (err as Error).message;
    }
    assert.match(message, /EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM/);
    assert.equal(message.includes('BEGIN PRIVATE KEY'), false);
    assert.equal(message.includes(ML_PRIVATE.slice(0, 32)), false);
  });
});
