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

import { generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';

/** First Node release this package supports (native ML-DSA-87). */
export const MIN_NODE_VERSION = '24.18.0';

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
