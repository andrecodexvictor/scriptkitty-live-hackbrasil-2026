/**
 * @file packages/runtime-guardian/src/scan-gate/tokens.ts
 * @description Stateless challenge and pass tokens: `b64url(fields) "." b64url(HMAC-SHA256)`.
 * The token type is mixed into the MAC, so a challenge can never be replayed as a pass.
 */

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { GATE_LEVELS } from './levels.js';

export type TokenError = 'MALFORMED' | 'SIGNATURE' | 'EXPIRED';

export interface ChallengeClaims {
  /** Binding key of the subject (pseudonym or network-block pseudonym). */
  bind: string;
  level: number;
  bits: number;
  issuedAt: number;
  expiresAt: number;
  nonce: string;
}

export interface PassClaims {
  bind: string;
  /** Hash of the user agent that solved the challenge. */
  agent: string;
  level: number;
  issuedAt: number;
  expiresAt: number;
  id: string;
  once: boolean;
}

const TYPE_CHALLENGE = 'scan-gate.challenge.v1';
const TYPE_PASS = 'scan-gate.pass.v1';
const MAX_TOKEN_LENGTH = 1024;

function mac(key: Buffer, type: string, payload: string): Buffer {
  return createHmac('sha256', key).update(`${type}.${payload}`).digest();
}

function seal(key: Buffer, type: string, fields: Array<string | number>): string {
  const payload = Buffer.from(fields.map(String).join('|')).toString('base64url');
  return `${payload}.${mac(key, type, payload).toString('base64url')}`;
}

function open(key: Buffer, type: string, token: unknown, count: number): { fields: string[] } | { error: TokenError } {
  if (typeof token !== 'string' || token.length > MAX_TOKEN_LENGTH) return { error: 'MALFORMED' };
  const parts = token.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) return { error: 'MALFORMED' };
  const fields = Buffer.from(parts[0], 'base64url').toString('utf8').split('|');
  if (fields.length !== count) return { error: 'MALFORMED' };
  const expected = mac(key, type, parts[0]);
  const given = Buffer.from(parts[1], 'base64url');
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return { error: 'SIGNATURE' };
  return { fields };
}

function integer(value: string | undefined): number {
  return value !== undefined && /^\d{1,15}$/.test(value) ? Number(value) : Number.NaN;
}

export function randomTokenId(bytes = 12): string {
  return randomBytes(bytes).toString('base64url');
}

export function sealChallenge(key: Buffer, claims: ChallengeClaims): string {
  return seal(key, TYPE_CHALLENGE, [claims.bind, claims.level, claims.bits, claims.issuedAt, claims.expiresAt, claims.nonce]);
}

export function openChallenge(key: Buffer, token: unknown, nowMs: number): { claims: ChallengeClaims } | { error: TokenError } {
  const opened = open(key, TYPE_CHALLENGE, token, 6);
  if ('error' in opened) return opened;
  const [bind, level, bits, issuedAt, expiresAt, nonce] = opened.fields;
  const claims: ChallengeClaims = {
    bind: bind ?? '', level: integer(level), bits: integer(bits),
    issuedAt: integer(issuedAt), expiresAt: integer(expiresAt), nonce: nonce ?? '',
  };
  if (!GATE_LEVELS[claims.level] || !Number.isFinite(claims.expiresAt) || !claims.bind || !claims.nonce) return { error: 'MALFORMED' };
  return nowMs > claims.expiresAt ? { error: 'EXPIRED' } : { claims };
}

export function sealPass(key: Buffer, claims: PassClaims): string {
  return seal(key, TYPE_PASS, [claims.bind, claims.agent, claims.level, claims.issuedAt, claims.expiresAt, claims.id, claims.once ? 1 : 0]);
}

export function openPass(key: Buffer, token: unknown, nowMs: number): { claims: PassClaims } | { error: TokenError } {
  const opened = open(key, TYPE_PASS, token, 7);
  if ('error' in opened) return opened;
  const [bind, agent, level, issuedAt, expiresAt, id, once] = opened.fields;
  const claims: PassClaims = {
    bind: bind ?? '', agent: agent ?? '', level: integer(level), issuedAt: integer(issuedAt),
    expiresAt: integer(expiresAt), id: id ?? '', once: once === '1',
  };
  if (!GATE_LEVELS[claims.level] || !Number.isFinite(claims.expiresAt) || !claims.bind || !claims.id) return { error: 'MALFORMED' };
  return nowMs > claims.expiresAt ? { error: 'EXPIRED' } : { claims };
}
