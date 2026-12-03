/**
 * RFC 6962 Merkle tree over event hashes (ticket 27, ADR-047).
 *
 * The v3 checkpoint signs one Merkle root over a batch of event hashes with the
 * existing Ed25519 + ML-DSA-87 suite, so each event gets an inclusion proof at
 * one post-quantum signature per batch instead of 4,627 bytes per event.
 *
 * Domain separation is the RFC 6962 shape:
 * - leaf:   SHA-256(0x00 || eventHash)
 * - node:   SHA-256(0x01 || left || right)
 *
 * The split at each level is the largest power of two strictly below the range
 * size. That is what makes a proof a short audit path; a pair-promote tree with
 * promoted odd nodes would produce a different root for non-power-of-two sizes.
 * `node:crypto` only; no runtime dependency.
 */

import { createHash } from 'node:crypto';

/** Batch ceiling for one checkpoint; the deployment interval is 1,000 / 24h. */
export const MAX_MERKLE_BATCH = 1_000;

/** RFC 6962 MTH({}) = SHA-256 of the empty string. */
export const EMPTY_MERKLE_ROOT = createHash('sha256').update(Buffer.alloc(0)).digest('hex');

const SHA256_HEX = /^[0-9a-f]{64}$/;
const MAX_PROOF_LEVELS = 64;

function assertHash(value: unknown, label: string): asserts value is string {
  if (typeof value !== 'string' || !SHA256_HEX.test(value)) {
    throw new Error(`merkle ${label} is not a sha256 hex digest`);
  }
}

export interface MerkleProof {
  /** Leaf position in the batch, 0-based. */
  readonly index: number;
  /** Sibling hashes from the leaf level up; 32 bytes each, hex-encoded here. */
  readonly path: readonly string[];
}

export function merkleLeafHash(eventHash: string): string {
  assertHash(eventHash, 'leaf event hash');
  return createHash('sha256')
    .update(Buffer.concat([Buffer.from([0x00]), Buffer.from(eventHash, 'hex')]))
    .digest('hex');
}

export function merkleNodeHash(left: string, right: string): string {
  assertHash(left, 'left node');
  assertHash(right, 'right node');
  return createHash('sha256')
    .update(Buffer.concat([Buffer.from([0x01]), Buffer.from(left, 'hex'), Buffer.from(right, 'hex')]))
    .digest('hex');
}

/** Largest power of two strictly below `size` (RFC 6962 split point). */
function splitPoint(size: number): number {
  let k = 1;
  while (k * 2 < size) k *= 2;
  return k;
}

/**
 * One RFC 6962 tree for a batch. Build it once and call `proof` per event;
 * the subtree cache keeps the whole batch linear in the number of nodes.
 */
export class MerkleTree {
  readonly leafCount: number;
  private readonly leaves: readonly string[];
  private readonly cache = new Map<string, string>();

  constructor(eventHashes: readonly string[]) {
    this.leaves = eventHashes.map(merkleLeafHash);
    this.leafCount = this.leaves.length;
  }

  get root(): string {
    return this.subtree(0, this.leafCount);
  }

  proof(index: number): MerkleProof {
    if (!Number.isSafeInteger(index) || index < 0 || index >= this.leafCount) {
      throw new Error(`merkle proof index ${String(index)} is outside the batch of ${this.leafCount} leaves`);
    }
    const path: string[] = [];
    let lo = 0;
    let hi = this.leafCount;
    while (hi - lo > 1) {
      const mid = lo + splitPoint(hi - lo);
      if (index < mid) {
        path.push(this.subtree(mid, hi));
        hi = mid;
      } else {
        path.push(this.subtree(lo, mid));
        lo = mid;
      }
    }
    // The walk above collects siblings root-first; an audit path is leaf-first.
    return { index, path: path.reverse() };
  }

  private subtree(lo: number, hi: number): string {
    const key = `${lo}:${hi}`;
    const cached = this.cache.get(key);
    if (cached !== undefined) return cached;
    const size = hi - lo;
    let value: string;
    if (size === 0) {
      value = EMPTY_MERKLE_ROOT;
    } else if (size === 1) {
      value = this.leaves[lo]!;
    } else {
      const mid = lo + splitPoint(size);
      value = merkleNodeHash(this.subtree(lo, mid), this.subtree(mid, hi));
    }
    this.cache.set(key, value);
    return value;
  }
}

/** Build one tree for a batch; reuse it to produce every proof in one pass. */
export function buildMerkleTree(eventHashes: readonly string[]): MerkleTree {
  return new MerkleTree(eventHashes);
}

export function merkleRoot(eventHashes: readonly string[]): string {
  return buildMerkleTree(eventHashes).root;
}

export function merkleProof(eventHashes: readonly string[], index: number): MerkleProof {
  return buildMerkleTree(eventHashes).proof(index);
}

/**
 * Recompute the leaf from the event hash, walk the proof, and compare the root.
 * Fails closed on a malformed hash, an out-of-range index, a wrong path length,
 * or an index/leaf mismatch. The caller supplies `leafCount` (the signed batch
 * size), because the tree shape depends on it.
 *
 * The walk follows RFC 6962 PATH order: the sub-path for the containing
 * subtree is consumed first, then that level's sibling. A root-first loop
 * would combine the leaf with the wrong sibling on a non-perfect tree.
 */
export function verifyMerkleInclusion(
  eventHash: string,
  proof: MerkleProof,
  root: string,
  leafCount: number,
): boolean {
  if (typeof eventHash !== 'string' || !SHA256_HEX.test(eventHash)) return false;
  if (typeof root !== 'string' || !SHA256_HEX.test(root)) return false;
  if (!Number.isSafeInteger(leafCount) || leafCount < 1) return false;
  if (!Number.isSafeInteger(proof.index) || proof.index < 0 || proof.index >= leafCount) return false;
  if (!Array.isArray(proof.path) || proof.path.length > MAX_PROOF_LEVELS) return false;
  if (proof.path.some((hash) => typeof hash !== 'string' || !SHA256_HEX.test(hash))) return false;

  let consumed = 0;
  const walk = (node: string, index: number, size: number): string | undefined => {
    if (size === 1) return node;
    const k = splitPoint(size);
    const left = index < k
      ? walk(node, index, k)
      : walk(node, index - k, size - k);
    if (left === undefined) return undefined;
    const sibling = proof.path[consumed];
    if (sibling === undefined) return undefined;
    consumed += 1;
    return index < k ? merkleNodeHash(left, sibling) : merkleNodeHash(sibling, left);
  };

  const computed = walk(merkleLeafHash(eventHash), proof.index, leafCount);
  return computed !== undefined && consumed === proof.path.length && computed === root;
}
