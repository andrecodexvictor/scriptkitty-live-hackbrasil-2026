/**
 * @file packages/runtime-guardian/src/scan-gate/levels.ts
 * @description Difficulty ladder for the anti-scan gate. Each level asks the client for a
 * SHA-256 proof of work with more leading zero bits; checking an answer costs one hash.
 * Design follows the Cerberus gate (see docs/GATE_ANTI_VARREDURA.md, PROVENANCE.md).
 */

import { createHash } from 'node:crypto';

export interface GateLevel {
  index: number;
  minScore: number;
  bits: number;
  passTtlMs: number;
  /** A pass at this level is good for one request only. */
  once: boolean;
}

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

/** Times assume a phone computing about 2 million SHA-256 per second. */
export const GATE_LEVELS: readonly GateLevel[] = Object.freeze([
  { index: 0, minScore: 0, bits: 14, passTtlMs: 12 * HOUR, once: false }, // ~10 ms, only in ALL mode
  { index: 1, minScore: 3, bits: 18, passTtlMs: 2 * HOUR, once: false }, // ~0.1 s
  { index: 2, minScore: 8, bits: 21, passTtlMs: 30 * MINUTE, once: false }, // ~1 s
  { index: 3, minScore: 15, bits: 24, passTtlMs: 5 * MINUTE, once: false }, // ~8 s
  { index: 4, minScore: 25, bits: 26, passTtlMs: MINUTE, once: false }, // ~30 s
  { index: 5, minScore: 40, bits: 28, passTtlMs: MINUTE, once: true }, // ~2 min
]);

/** Score at which the gate stops offering puzzles and restricts the subject. */
export const GATE_CEILING_SCORE = 60;

/** Assumed client speed, used for challenge lifetimes. */
export const GATE_HASH_RATE = 2_000_000;

export function levelForScore(score: number): GateLevel {
  let level = GATE_LEVELS[0];
  for (const candidate of GATE_LEVELS) {
    if (score >= candidate.minScore) level = candidate;
  }
  return level;
}

/** Three times the expected solve time, between 2 and 15 minutes. */
export function challengeTtlMs(level: GateLevel): number {
  const expectedMs = (2 ** level.bits / GATE_HASH_RATE) * 1000;
  return Math.min(Math.max(3 * expectedMs, 2 * MINUTE), 15 * MINUTE);
}

export function leadingZeroBits(digest: Uint8Array): number {
  let count = 0;
  for (const byte of digest) {
    if (byte === 0) {
      count += 8;
      continue;
    }
    return count + Math.clz32(byte) - 24;
  }
  return count;
}

/** True when SHA-256(challenge ":" counter) starts with `bits` zero bits. Counter: up to 20 digits. */
export function solutionValid(challenge: string, counter: string, bits: number): boolean {
  if (typeof counter !== 'string' || !/^\d{1,20}$/.test(counter)) return false;
  const digest = createHash('sha256').update(`${challenge}:${counter}`).digest();
  return leadingZeroBits(digest) >= bits;
}

/** Brute-force solver used by the LAB verifier (the browser uses a worker with the same rule). */
export function solveChallenge(challenge: string, bits: number, maxAttempts = 50_000_000): string | undefined {
  for (let counter = 0; counter < maxAttempts; counter += 1) {
    const candidate = String(counter);
    if (solutionValid(challenge, candidate, bits)) return candidate;
  }
  return undefined;
}
