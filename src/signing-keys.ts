/**
 * Signing-key material for the evidence plane (ADR-046).
 *
 * This module owns the only event-key cache. It imports nothing from
 * `events.ts`, so there is no cycle. Two rules keep production honest:
 *
 * - Ed25519 may generate an ephemeral pair with a warning, preserving the
 *   demo/test behavior that predates the suite.
 * - ML-DSA-87 generates only when `allowEphemeral: true` is passed explicitly.
 *   A production write therefore fails before signing when the post-quantum
 *   private key is missing, instead of minting an artifact no deployment can
 *   verify after a restart.
 *
 * `eventPublicKeys` and `buildSigningKeys` never generate. They return what is
 * configured or derivable, so a verifier fails closed instead of inventing a
 * key that cannot match the artifact.
 */

import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type KeyObject,
} from 'node:crypto';
import {
  signatureSuiteFromEnv,
  type SignatureAlgorithm,
  type SignaturePrivateKeys,
  type SignaturePublicKeys,
} from './signature-suite.ts';

export interface SigningKeyMaterial {
  readonly private: SignaturePrivateKeys;
  readonly public: SignaturePublicKeys;
}

const EVENT_PRIVATE_ENV: Readonly<Record<SignatureAlgorithm, string>> = {
  ed25519: 'EVENT_SIGNING_PRIVATE_KEY_PEM',
  'ml-dsa-87': 'EVENT_SIGNING_MLDSA_PRIVATE_KEY_PEM',
};

const EVENT_PUBLIC_ENV: Readonly<Record<SignatureAlgorithm, string>> = {
  ed25519: 'EVENT_SIGNING_PUBLIC_KEY_PEM',
  'ml-dsa-87': 'EVENT_SIGNING_MLDSA_PUBLIC_KEY_PEM',
};

const BUILD_PRIVATE_ENV: Readonly<Record<SignatureAlgorithm, string>> = {
  ed25519: 'BUILD_SIGNING_PRIVATE_PEM',
  'ml-dsa-87': 'BUILD_SIGNING_MLDSA_PRIVATE_PEM',
};

const BUILD_PUBLIC_ENV: Readonly<Record<SignatureAlgorithm, string>> = {
  ed25519: 'BUILD_SIGNING_PUBLIC_PEM',
  'ml-dsa-87': 'BUILD_SIGNING_MLDSA_PUBLIC_PEM',
};

interface ResolvedPair {
  privateKey?: KeyObject;
  publicKey?: KeyObject;
}

/** The one cache: per algorithm and per mode, so an ephemeral pair can never satisfy a strict request. */
const cachedEventKeys = new Map<string, ResolvedPair>();

function nonEmpty(value: string | undefined): string | undefined {
  return value !== undefined && value.trim() !== '' ? value : undefined;
}

function readPrivate(pem: string, algorithm: SignatureAlgorithm): KeyObject {
  let key: KeyObject;
  try {
    key = createPrivateKey(pem);
  } catch (err) {
    throw new Error(`cannot parse the private key for ${algorithm}: ${(err as Error).message}`);
  }
  if (key.type !== 'private') throw new Error(`private key for ${algorithm} is the wrong type`);
  return key;
}

function readPublic(pem: string, algorithm: SignatureAlgorithm): KeyObject {
  let key: KeyObject;
  try {
    key = createPublicKey(pem);
  } catch (err) {
    throw new Error(`cannot parse the public key for ${algorithm}: ${(err as Error).message}`);
  }
  if (key.type !== 'public') throw new Error(`public key for ${algorithm} is the wrong type`);
  return key;
}

/** Derive the SPKI public key from a PKCS8 private key, without printing it. */
function derivePublic(privateKey: KeyObject): KeyObject {
  return createPublicKey(privateKey);
}

function resolveEventPair(
  algorithm: SignatureAlgorithm,
  env: NodeJS.ProcessEnv,
  allowEphemeral: boolean,
): ResolvedPair {
  const privatePem = nonEmpty(env[EVENT_PRIVATE_ENV[algorithm]]);
  const publicPem = nonEmpty(env[EVENT_PUBLIC_ENV[algorithm]]);

  if (privatePem !== undefined) {
    const privateKey = readPrivate(privatePem, algorithm);
    const publicKey = publicPem !== undefined ? readPublic(publicPem, algorithm) : derivePublic(privateKey);
    return { privateKey, publicKey };
  }

  if (algorithm === 'ed25519') {
    if (publicPem !== undefined) {
      // Verification-only configuration: no private half to sign with.
      return { publicKey: readPublic(publicPem, algorithm) };
    }
    const pair = generateKeyPairSync('ed25519');
    process.emitWarning?.(
      'EVENT_SIGNING_*_PEM unset: using ephemeral Ed25519 event signing key (not durable across restarts)',
    );
    return { privateKey: pair.privateKey, publicKey: pair.publicKey };
  }

  if (allowEphemeral) {
    const pair = generateKeyPairSync(algorithm);
    process.emitWarning?.(
      `${EVENT_PRIVATE_ENV[algorithm]} unset: using ephemeral ${algorithm} key (demo only; not durable across restarts)`,
    );
    return { privateKey: pair.privateKey, publicKey: pair.publicKey };
  }

  throw new Error(
    `missing private key for ${algorithm}: set ${EVENT_PRIVATE_ENV[algorithm]} `
    + `(an ML-DSA-87 PKCS8 PEM produced by npm run keygen:event)`,
  );
}

/**
 * Resolve event signing material for the write suite (or an explicit subset).
 * `allowEphemeral` gates ML-DSA generation only; Ed25519 keeps its historical
 * ephemeral fallback with a warning. Public keys are derived when the public
 * PEM is absent.
 */
export function eventSigningKeys(
  options: { allowEphemeral?: boolean; env?: NodeJS.ProcessEnv; suite?: readonly SignatureAlgorithm[] } = {},
): SigningKeyMaterial {
  const env = options.env ?? process.env;
  const cacheable = options.env === undefined;
  const suite = options.suite ?? signatureSuiteFromEnv(env);
  const privateKeys: SignaturePrivateKeys = {};
  const publicKeys: SignaturePublicKeys = {};

  for (const algorithm of suite) {
    const mode = options.allowEphemeral === true ? 'ephemeral' : 'strict';
    const cacheKey = `${algorithm}:${mode}`;
    let pair = cacheable ? cachedEventKeys.get(cacheKey) : undefined;
    if (pair === undefined) {
      pair = resolveEventPair(algorithm, env, options.allowEphemeral === true);
      if (cacheable) cachedEventKeys.set(cacheKey, pair);
    }
    if (pair.privateKey !== undefined) privateKeys[algorithm] = pair.privateKey;
    if (pair.publicKey !== undefined) publicKeys[algorithm] = pair.publicKey;
  }

  return { private: privateKeys, public: publicKeys };
}

/**
 * Public event keys for verification. Never generates and never reads the
 * private key cache: a verifier that invents a key would accept nothing real.
 * Ed25519 is always resolved because per-event signatures remain Ed25519 even
 * when the write suite is ML-DSA-only.
 */
export function eventPublicKeys(env: NodeJS.ProcessEnv = process.env): SignaturePublicKeys {
  const suite = new Set<SignatureAlgorithm>(['ed25519', ...signatureSuiteFromEnv(env)]);
  const keys: SignaturePublicKeys = {};
  for (const algorithm of suite) {
    const publicPem = nonEmpty(env[EVENT_PUBLIC_ENV[algorithm]]);
    const privatePem = nonEmpty(env[EVENT_PRIVATE_ENV[algorithm]]);
    if (publicPem !== undefined) {
      keys[algorithm] = readPublic(publicPem, algorithm);
    } else if (privatePem !== undefined) {
      keys[algorithm] = derivePublic(readPrivate(privatePem, algorithm));
    }
  }
  return keys;
}

/**
 * Event private keys exactly as configured: no generation, no ephemeral
 * fallback. An evidence writer that must not mint an unverifiable artifact
 * calls this and refuses when an entry is absent.
 */
export function eventPrivateKeys(
  options: { suite?: readonly SignatureAlgorithm[]; env?: NodeJS.ProcessEnv } = {},
): SignaturePrivateKeys {
  const env = options.env ?? process.env;
  const suite = options.suite ?? signatureSuiteFromEnv(env);
  const keys: SignaturePrivateKeys = {};
  for (const algorithm of suite) {
    const pem = nonEmpty(env[EVENT_PRIVATE_ENV[algorithm]]);
    if (pem !== undefined) keys[algorithm] = readPrivate(pem, algorithm);
  }
  return keys;
}

/**
 * Build/release signing material. Partial by design: a caller that requires a
 * pair checks for it and fails closed. Keys are read for the write suite.
 */
export function buildSigningKeys(env: NodeJS.ProcessEnv = process.env): SigningKeyMaterial {  const privateKeys: SignaturePrivateKeys = {};
  const publicKeys: SignaturePublicKeys = {};
  for (const algorithm of signatureSuiteFromEnv(env)) {
    const privatePem = nonEmpty(env[BUILD_PRIVATE_ENV[algorithm]]);
    const publicPem = nonEmpty(env[BUILD_PUBLIC_ENV[algorithm]]);
    if (privatePem !== undefined) {
      const privateKey = readPrivate(privatePem, algorithm);
      privateKeys[algorithm] = privateKey;
      publicKeys[algorithm] = publicPem !== undefined ? readPublic(publicPem, algorithm) : derivePublic(privateKey);
    } else if (publicPem !== undefined) {
      publicKeys[algorithm] = readPublic(publicPem, algorithm);
    }
  }
  return { private: privateKeys, public: publicKeys };
}

/**
 * Private build keys only. Signing paths that do not need to verify (the
 * rollback grant) use this so a malformed or absent public PEM cannot block a
 * signing operation.
 */
export function buildPrivateSigningKeys(env: NodeJS.ProcessEnv = process.env): SignaturePrivateKeys {
  const keys: SignaturePrivateKeys = {};
  for (const algorithm of signatureSuiteFromEnv(env)) {
    const privatePem = nonEmpty(env[BUILD_PRIVATE_ENV[algorithm]]);
    if (privatePem !== undefined) keys[algorithm] = readPrivate(privatePem, algorithm);
  }
  return keys;
}

/** Clear the event-key cache (tests that vary the environment). */
export function resetSigningKeysForTest(): void {
  cachedEventKeys.clear();
}
