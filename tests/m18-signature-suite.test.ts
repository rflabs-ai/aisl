/**
 * M18 — signature suites (ADR-046).
 *
 * One signed suite per artifact, verify every entry, fail closed on an
 * unknown/duplicate/missing/extra algorithm, and keep the verifier floor
 * independent of the artifact. Native ML-DSA-87 only (Node >= 24.18).
 */

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import {
  assertCryptoRuntime,
  assertSuitePolicy,
  canonicalSuite,
  requiredSignaturesFromEnv,
  signSignatureMap,
  signatureSuiteFromEnv,
  verifySignatureMap,
  type SignatureAlgorithm,
  type SignaturePrivateKeys,
  type SignaturePublicKeys,
} from '../src/signature-suite.ts';

const ED = generateKeyPairSync('ed25519');
const ML = generateKeyPairSync('ml-dsa-87');

const PRIVATE: SignaturePrivateKeys = { ed25519: ED.privateKey, 'ml-dsa-87': ML.privateKey };
const PUBLIC: SignaturePublicKeys = { ed25519: ED.publicKey, 'ml-dsa-87': ML.publicKey };
const SUITE: readonly SignatureAlgorithm[] = ['ed25519', 'ml-dsa-87'];

function body(value: unknown = 1, suite: readonly SignatureAlgorithm[] = SUITE) {
  return { type: 'm18-test', value, signatureSuite: suite };
}

function sign(value: unknown = 1): ReturnType<typeof signSignatureMap> {
  return signSignatureMap(body(value), PRIVATE);
}

describe('M18: signature suite primitives', () => {
  test('1. both algorithms sign and verify the same body', () => {
    const sig = sign();
    assert.deepEqual(Object.keys(sig).sort(), ['ed25519', 'ml-dsa-87']);
    const result = verifySignatureMap(body(), sig, PUBLIC, ['ml-dsa-87']);
    assert.equal(result.valid, true, result.errors.join('; '));
    assert.equal(result.postQuantum, true);
  });

  test('2. a missing ML-DSA signature is refused', () => {
    const sig = { ed25519: sign().ed25519 };
    const result = verifySignatureMap(body(), sig, PUBLIC, ['ml-dsa-87']);
    assert.equal(result.valid, false);
    assert.match(result.errors.join('|'), /missing-signature: ml-dsa-87/);
  });

  test('3. a missing Ed25519 signature is refused', () => {
    const sig = { 'ml-dsa-87': sign()['ml-dsa-87'] };
    const result = verifySignatureMap(body(), sig, PUBLIC, ['ed25519']);
    assert.equal(result.valid, false);
    assert.match(result.errors.join('|'), /missing-signature: ed25519/);
  });

  test('4. an extra signature key is refused', () => {
    const sig = sign();
    const extra = { ...sig, 'ml-dsa-87': sig['ml-dsa-87'], ed25519: sig.ed25519 };
    const single = verifySignatureMap(body(1, ['ed25519']), extra, PUBLIC, ['ed25519']);
    assert.equal(single.valid, false);
    assert.match(single.errors.join('|'), /unexpected-signature: ml-dsa-87/);
  });

  test('5. an unknown algorithm is refused', () => {
    assert.throws(() => canonicalSuite(['ed25519', 'rsa-sha256']), /unknown signature algorithm/);
    const invalid = body(1, ['ed25519', 'rsa-sha256'] as unknown as SignatureAlgorithm[]);
    const result = verifySignatureMap(invalid, sign(), PUBLIC, ['ed25519']);
    assert.equal(result.valid, false);
    assert.match(result.errors.join('|'), /signature-suite-invalid/);
  });

  test('6. a duplicate algorithm is refused', () => {
    assert.throws(() => canonicalSuite(['ed25519', 'ed25519']), /duplicate signature algorithm/);
  });

  test('7. a non-canonical suite order is refused', () => {
    const sig = sign();
    const result = verifySignatureMap(body(1, ['ml-dsa-87', 'ed25519']), sig, PUBLIC, ['ed25519']);
    assert.equal(result.valid, false);
    assert.match(result.errors.join('|'), /canonical/);
  });

  test('8. a corrupt Ed25519 signature is refused', () => {
    const sig = { ...sign(), ed25519: Buffer.alloc(64, 9).toString('base64') };
    const result = verifySignatureMap(body(), sig, PUBLIC, ['ed25519']);
    assert.equal(result.valid, false);
    assert.match(result.errors.join('|'), /signature-invalid: ed25519/);
  });

  test('9. a corrupt ML-DSA signature is refused', () => {
    const sig = { ...sign(), 'ml-dsa-87': Buffer.alloc(4627, 7).toString('base64') };
    const result = verifySignatureMap(body(), sig, PUBLIC, ['ml-dsa-87']);
    assert.equal(result.valid, false);
    assert.match(result.errors.join('|'), /signature-invalid: ml-dsa-87/);
  });

  test('10. a signature from another body is refused', () => {
    const result = verifySignatureMap(body(2), sign(1), PUBLIC, ['ml-dsa-87']);
    assert.equal(result.valid, false);
    assert.match(result.errors.join('|'), /signature-invalid/);
  });

  test('11. a required suite that is not a subset is refused', () => {
    const sig = signSignatureMap(body(1, ['ed25519']), PRIVATE);
    const result = verifySignatureMap(body(1, ['ed25519']), sig, PUBLIC, ['ml-dsa-87']);
    assert.equal(result.valid, false);
    assert.match(result.errors.join('|'), /signature-suite-mismatch/);
  });

  test('12. a missing public key is refused', () => {
    const result = verifySignatureMap(body(), sign(), { ed25519: ED.publicKey }, ['ml-dsa-87']);
    assert.equal(result.valid, false);
    assert.match(result.errors.join('|'), /missing-public-key: ml-dsa-87/);
  });

  test('13. signing with a missing private key throws', () => {
    assert.throws(
      () => signSignatureMap(body(), { ed25519: ED.privateKey }),
      /missing private key for ml-dsa-87/,
    );
  });

  test('14. signing with a wrong-type key throws', () => {
    assert.throws(
      () => signSignatureMap(body(1, ['ed25519']), { ed25519: ED.publicKey as unknown as KeyObject }),
      /private key for ed25519 is the wrong type/,
    );
  });

  test('15. AISL_SIGNATURE_SUITE=ed25519 produces one signature', () => {
    const suite = signatureSuiteFromEnv({ AISL_SIGNATURE_SUITE: 'ed25519' } as NodeJS.ProcessEnv);
    assert.deepEqual([...suite], ['ed25519']);
    const sig = signSignatureMap({ ...body(), signatureSuite: suite }, PRIVATE);
    assert.deepEqual(Object.keys(sig), ['ed25519']);
  });

  test('16. AISL_SIGNATURE_SUITE=ml-dsa-87 produces one signature', () => {
    const suite = signatureSuiteFromEnv({ AISL_SIGNATURE_SUITE: 'ml-dsa-87' } as NodeJS.ProcessEnv);
    assert.deepEqual([...suite], ['ml-dsa-87']);
    const sig = signSignatureMap({ ...body(), signatureSuite: suite }, PRIVATE);
    assert.deepEqual(Object.keys(sig), ['ml-dsa-87']);
  });

  test('17. an unknown suite value throws', () => {
    assert.throws(
      () => signatureSuiteFromEnv({ AISL_SIGNATURE_SUITE: 'rsa-sha256' } as NodeJS.ProcessEnv),
      /AISL_SIGNATURE_SUITE: unknown signature algorithm/,
    );
    assert.throws(
      () => requiredSignaturesFromEnv({ AISL_REQUIRED_SIGNATURES: 'ed25519,ed25519' } as NodeJS.ProcessEnv),
      /duplicate/,
    );
  });

  test('18. assertSuitePolicy refuses a write suite that omits a required algorithm', () => {
    assert.throws(() => assertSuitePolicy(['ed25519'], ['ml-dsa-87']), /required ml-dsa-87/);
    assert.doesNotThrow(() => assertSuitePolicy(SUITE, ['ml-dsa-87']));
  });

  test('19. assertCryptoRuntime passes on this host', () => {
    assert.doesNotThrow(() => assertCryptoRuntime());
  });
});
