/**
 * Signature suites (ADR-046): one ordered set of algorithms per artifact.
 *
 * A v2 artifact carries `signatureSuite` inside its signed body and one
 * signature per entry. Verification requires every entry and rejects unknown,
 * duplicate, missing, or extra algorithms. The verifier's minimum is a
 * separate setting (`AISL_REQUIRED_SIGNATURES`), so an artifact cannot lower
 * its own floor.
 *
 * Native ML-DSA needs Node >= 24.18 (OpenSSL 3.5). The runtime floor is
 * asserted once at CLI/server startup; the package `engines` field is advisory.
 */

import {
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import { canonicalJson } from './domain.ts';

/** First Node release this package supports (native ML-DSA-87). */
export const MIN_NODE_VERSION = '24.18.0';

export const SIGNATURE_ALGORITHMS = ['ed25519', 'ml-dsa-87'] as const;
export type SignatureAlgorithm = (typeof SIGNATURE_ALGORITHMS)[number];

/** Signed suite for every new anchor: classical + post-quantum. */
export const DEFAULT_SIGNATURE_SUITE: readonly SignatureAlgorithm[] = ['ed25519', 'ml-dsa-87'];

/** The verifier's floor. An artifact cannot lower it; only config can. */
export const DEFAULT_REQUIRED_SIGNATURES: readonly SignatureAlgorithm[] = ['ml-dsa-87'];

export const SIGNATURE_SUITE_ENV = 'AISL_SIGNATURE_SUITE';
export const REQUIRED_SIGNATURES_ENV = 'AISL_REQUIRED_SIGNATURES';

export type SignatureMap = Readonly<Partial<Record<SignatureAlgorithm, string>>>;
export type SignaturePrivateKeys = Partial<Record<SignatureAlgorithm, KeyObject>>;
export type SignaturePublicKeys = Partial<Record<SignatureAlgorithm, KeyObject>>;

/**
 * Validate a suite and return a lexicographically sorted copy. Rejects an
 * empty array, non-strings, unknown values, and duplicates. Sorting makes one
 * canonical encoding per suite; verification rejects any other order.
 */
export function canonicalSuite(raw: unknown): readonly SignatureAlgorithm[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error('signature suite must be a non-empty array');
  }
  const seen = new Set<string>();
  for (const value of raw) {
    if (typeof value !== 'string') throw new Error('signature suite entries must be strings');
    if (!(SIGNATURE_ALGORITHMS as readonly string[]).includes(value)) {
      throw new Error(`unknown signature algorithm '${value}'`);
    }
    if (seen.has(value)) throw new Error(`duplicate signature algorithm '${value}'`);
    seen.add(value);
  }
  return [...(raw as SignatureAlgorithm[])].sort();
}

function suiteFromEnv(
  raw: string | undefined,
  fallback: readonly SignatureAlgorithm[],
  variable: string,
): readonly SignatureAlgorithm[] {
  if (raw === undefined || raw.trim() === '') return fallback;
  try {
    return canonicalSuite(raw.split(',').map((part) => part.trim()));
  } catch (err) {
    throw new Error(`${variable}: ${(err as Error).message}`);
  }
}

export function signatureSuiteFromEnv(env: NodeJS.ProcessEnv = process.env): readonly SignatureAlgorithm[] {
  return suiteFromEnv(env[SIGNATURE_SUITE_ENV], DEFAULT_SIGNATURE_SUITE, SIGNATURE_SUITE_ENV);
}

export function requiredSignaturesFromEnv(env: NodeJS.ProcessEnv = process.env): readonly SignatureAlgorithm[] {
  return suiteFromEnv(env[REQUIRED_SIGNATURES_ENV], DEFAULT_REQUIRED_SIGNATURES, REQUIRED_SIGNATURES_ENV);
}

/**
 * The startup invariant: the write suite must satisfy the verifier floor.
 * A deployment that writes Ed25519-only must lower `AISL_REQUIRED_SIGNATURES`
 * explicitly; silence is not a downgrade.
 */
export function assertSuitePolicy(
  write: readonly SignatureAlgorithm[],
  required: readonly SignatureAlgorithm[],
): void {
  const missing = required.filter((algorithm) => !write.includes(algorithm));
  if (missing.length === 0) return;
  throw new Error(
    `signature suite policy: required ${missing.join(', ')} is not in the write suite ${write.join(', ')}; `
    + `set ${SIGNATURE_SUITE_ENV} to include it, or lower ${REQUIRED_SIGNATURES_ENV} explicitly (a documented downgrade)`,
  );
}

/**
 * Sign the canonical body with every algorithm in `body.signatureSuite`.
 * Returns base64 map entries. The suite is read from the body only: there is
 * no second suite argument a caller could use to override it.
 */
export function signSignatureMap(
  body: Record<string, unknown> & { signatureSuite: readonly SignatureAlgorithm[] },
  keys: SignaturePrivateKeys,
): SignatureMap {
  const suite = canonicalSuite(body.signatureSuite);
  const data = Buffer.from(canonicalJson(body), 'utf8');
  const signatures: Partial<Record<SignatureAlgorithm, string>> = {};
  for (const algorithm of suite) {
    const key = keys[algorithm];
    if (key === undefined) throw new Error(`missing private key for ${algorithm}`);
    if (key.type !== 'private') throw new Error(`private key for ${algorithm} is the wrong type`);
    signatures[algorithm] = cryptoSign(null, data, key).toString('base64');
  }
  return signatures;
}

export interface SignatureMapVerification {
  readonly valid: boolean;
  readonly errors: readonly string[];
  readonly postQuantum: boolean;
}

/**
 * Verify every entry in the stored suite. Fail-closed rules:
 * - the suite must be canonical (sorted, known, unique, non-empty);
 * - the signature object keys must equal the suite exactly;
 * - every required algorithm must be in the artifact suite;
 * - every suite entry needs a public key;
 * - every entry must verify against `canonicalJson(body)`.
 * A cross-algorithm signature returns false; it never throws.
 */
export function verifySignatureMap(
  body: Record<string, unknown> & { signatureSuite: readonly SignatureAlgorithm[] },
  signatures: unknown,
  keys: SignaturePublicKeys,
  required: readonly SignatureAlgorithm[],
): SignatureMapVerification {
  const errors: string[] = [];
  let suite: readonly SignatureAlgorithm[];
  try {
    suite = canonicalSuite(body.signatureSuite);
  } catch (err) {
    return { valid: false, errors: [`signature-suite-invalid: ${(err as Error).message}`], postQuantum: false };
  }
  const raw = body.signatureSuite as readonly unknown[];
  if (raw.some((value, index) => value !== suite[index])) {
    errors.push('signature-suite-invalid: suite is not in canonical (sorted) order');
  }

  const postQuantum = suite.includes('ml-dsa-87');

  for (const algorithm of required) {
    if (!suite.includes(algorithm)) {
      errors.push(`signature-suite-mismatch: required ${algorithm} is absent from the artifact suite`);
    }
  }

  if (typeof signatures !== 'object' || signatures === null || Array.isArray(signatures)) {
    errors.push('missing-signature: the signature map is absent or not an object');
  } else {
    const stored = signatures as Record<string, unknown>;
    for (const algorithm of suite) {
      if (!(algorithm in stored)) errors.push(`missing-signature: ${algorithm}`);
    }
    for (const key of Object.keys(stored)) {
      if (!(SIGNATURE_ALGORITHMS as readonly string[]).includes(key)) {
        errors.push(`signature-suite-invalid: unknown signature entry '${key}'`);
      } else if (!suite.includes(key as SignatureAlgorithm)) {
        errors.push(`unexpected-signature: ${key}`);
      }
    }
  }

  for (const algorithm of suite) {
    if (keys[algorithm] === undefined) errors.push(`missing-public-key: ${algorithm}`);
  }

  const data = Buffer.from(canonicalJson(body), 'utf8');
  if (typeof signatures === 'object' && signatures !== null && !Array.isArray(signatures)) {
    const stored = signatures as Record<string, unknown>;
    for (const algorithm of suite) {
      const encoded = stored[algorithm];
      const key = keys[algorithm];
      if (typeof encoded !== 'string' || encoded === '') continue;
      if (key === undefined) continue;
      let verified = false;
      try {
        verified = cryptoVerify(null, data, key, Buffer.from(encoded, 'base64'));
      } catch {
        verified = false;
      }
      if (!verified) errors.push(`signature-invalid: ${algorithm}`);
    }
  }

  return { valid: errors.length === 0, errors, postQuantum };
}

function parseNodeVersion(raw: string): readonly [number, number, number] {
  const match = /^v?(\d+)\.(\d+)\.(\d+)/.exec(raw);
  if (!match) throw new Error(`cannot parse Node version '${raw}'`);
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

/**
 * Refuse a runtime that cannot do native ML-DSA-87. The version check is the
 * cheap gate; one keygen/sign/verify proves OpenSSL actually supports the
 * algorithm (a patched build can report the version without the algorithm).
 */
export function assertCryptoRuntime(): void {
  const [major, minor, patch] = parseNodeVersion(process.versions.node);
  const [wantMajor, wantMinor, wantPatch] = parseNodeVersion(MIN_NODE_VERSION);
  const older =
    major < wantMajor
    || (major === wantMajor && minor < wantMinor)
    || (major === wantMajor && minor === wantMinor && patch < wantPatch);
  if (older) {
    throw new Error(
      `aisl requires Node >= ${MIN_NODE_VERSION} for native ML-DSA-87 (running ${process.versions.node}); upgrade Node before starting`,
    );
  }
  let verified = false;
  try {
    const { privateKey, publicKey } = generateKeyPairSync('ml-dsa-87');
    const probe = Buffer.from('aisl-crypto-runtime-probe', 'utf8');
    const signature = cryptoSign(null, probe, privateKey);
    verified = cryptoVerify(null, probe, publicKey, signature);
  } catch (err) {
    throw new Error(
      `aisl requires native ML-DSA-87 (Node >= ${MIN_NODE_VERSION} with OpenSSL 3.5): ${(err as Error).message}`,
    );
  }
  if (!verified) {
    throw new Error(`aisl requires native ML-DSA-87 (Node >= ${MIN_NODE_VERSION}): the runtime probe did not verify`);
  }
}
