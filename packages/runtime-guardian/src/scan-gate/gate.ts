/**
 * @file packages/runtime-guardian/src/scan-gate/gate.ts
 * @description Anti-scan gate. Every subject carries a decaying suspicion score; from level 1 it
 * must solve a SHA-256 proof of work, harder at each level; at the ceiling it is restricted for a
 * while and a block is recommended to a person. Scanner-only paths get a decoy.
 *
 * Modes (per route, rolled out in this order):
 *  - OBSERVE: nothing visible changes; decisions are recommendations and counters only (default).
 *  - SUSPECT: only subjects with a score (level 1+) are challenged.
 *  - ALL: every browser without a pass solves once (level 0, ~10 ms).
 */

import { createHash, createHmac } from 'node:crypto';
import { challengeTtlMs, GATE_CEILING_SCORE, GATE_LEVELS, levelForScore, solutionValid } from './levels.js';
import { routeTemplateMatcher } from './route-template.js';
import { DecayingScores } from './score.js';
import {
  DEFAULT_ROBOT_PATHS,
  DEFAULT_TRAP_PATHS,
  DEFAULT_TRAP_SUFFIXES,
  GATE_POINTS,
  GATE_RESERVED_PREFIX,
  isScannerAgent,
  isTrapPath,
  matchesPrefix,
  matchesRoute,
  normalizePath,
  statusPoints,
} from './signals.js';
import { buildCidrList, inCidrList, subjectKeys, type GateSubject, type SubjectKeys } from './subject.js';
import { openChallenge, openPass, randomTokenId, sealChallenge, sealPass } from './tokens.js';

export type ScanGateMode = 'OBSERVE' | 'SUSPECT' | 'ALL';
export type GateAction = 'PASS' | 'CHALLENGE' | 'DECOY' | 'RESTRICT';
export type GateReason =
  | 'EXEMPT' | 'ROBOT' | 'GATE_ENDPOINT' | 'ALLOWLISTED' | 'AT_CAPACITY' | 'TRAP'
  | 'RESTRICTED' | 'CEILING' | 'PASS_TOKEN' | 'CLEAN' | 'SCORED' | 'NO_PASS';

export interface ScanGateOptions {
  /** HMAC key of at least 32 bytes; keep it per service and out of the repository. */
  key: Uint8Array;
  mode?: ScanGateMode;
  trapPaths?: readonly string[];
  trapSuffixes?: readonly string[];
  /** Real routes, as templates ("/exports/:id.sql"), that a trap suffix must not catch. Trap paths still win. */
  servedRoutes?: readonly string[];
  robotPaths?: readonly string[];
  /** Webhooks, health checks and machine APIs: never scored, never challenged. */
  exemptPaths?: readonly string[];
  /** Networks never scored (the team's own servers, office). */
  allowlistCidrs?: readonly string[];
  /** How long a subject at the ceiling is restricted. 1 s to 1 h, default 10 min. */
  restrictMs?: number;
  capacity?: number;
  now?: () => number;
}

export interface GateRequest {
  subject: GateSubject;
  method: string;
  path: string;
  userAgent?: string;
  passToken?: string;
}

export interface GateChallenge {
  token: string;
  bits: number;
  level: number;
  expiresAt: number;
}

export interface GateDecision {
  action: GateAction;
  recommendedAction: GateAction;
  reason: GateReason;
  score: number;
  level: number;
  challenge?: GateChallenge;
  retryAfterSeconds?: number;
  /** A person should consider a longer block: the subject reached the ceiling. */
  blockRecommended?: true;
  /** A refreshed pass token for low levels past half their life. */
  renewedPass?: string;
  atCapacity?: true;
}

export type VerifyResult =
  | { ok: true; passToken: string; level: number; expiresInSeconds: number; once: boolean }
  | { ok: false; reason: 'EXPIRED' | 'FORGED' | 'FOREIGN' | 'WRONG_SOLUTION' | 'REPLAYED' };

export interface ScanGateStats {
  mode: ScanGateMode;
  trackedByLevel: number[];
  activeRestrictions: number;
  challenges: number;
  wouldChallenge: number;
  solved: number;
  failedSolutions: number;
  traps: number;
  restrictions: number;
  forgedTokens: number;
}

function bounded(value: number, min: number, max: number, label: string): number {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new RangeError(`${label} must be an integer between ${min} and ${max}, got ${value}.`);
  }
  return value;
}

function agentHash(userAgent: string | undefined): string {
  return createHash('sha256').update(userAgent ?? '').digest('hex').slice(0, 16);
}

export class ScanGate {
  readonly mode: ScanGateMode;
  private readonly key: Buffer;
  private readonly now: () => number;
  private readonly trapPaths: readonly string[];
  private readonly trapSuffixes: readonly string[];
  private readonly isServedRoute: (path: string) => boolean;
  private readonly robotPaths: readonly string[];
  private readonly exemptPaths: readonly string[];
  private readonly allowlist;
  private readonly restrictMs: number;
  private readonly scores: DecayingScores;
  private readonly restricted = new Map<string, number>();
  private readonly spent = new Map<string, number>();
  private readonly counters = {
    challenges: 0, wouldChallenge: 0, solved: 0, failedSolutions: 0, traps: 0, restrictions: 0, forgedTokens: 0,
  };

  constructor(options: ScanGateOptions) {
    if (!options.key || options.key.byteLength < 32) {
      throw new Error('The scan gate requires an HMAC key of at least 32 bytes.');
    }
    this.key = createHmac('sha256', Buffer.from(options.key)).update('scriptkitty.scan-gate.key.v1').digest();
    this.mode = options.mode ?? 'OBSERVE';
    if (!['OBSERVE', 'SUSPECT', 'ALL'].includes(this.mode)) throw new Error(`Unknown scan gate mode "${this.mode}".`);
    this.now = options.now ?? Date.now;
    this.trapPaths = options.trapPaths ?? DEFAULT_TRAP_PATHS;
    this.trapSuffixes = options.trapSuffixes ?? DEFAULT_TRAP_SUFFIXES;
    this.isServedRoute = routeTemplateMatcher(options.servedRoutes ?? []);
    this.robotPaths = options.robotPaths ?? DEFAULT_ROBOT_PATHS;
    this.exemptPaths = options.exemptPaths ?? [];
    this.allowlist = options.allowlistCidrs?.length ? buildCidrList(options.allowlistCidrs) : undefined;
    this.restrictMs = bounded(options.restrictMs ?? 600_000, 1_000, 3_600_000, 'Restriction');
    this.scores = new DecayingScores(this.now, bounded(options.capacity ?? 10_000, 1, 1_000_000, 'Capacity'));
  }

  /** Decides one request before the application sees it. */
  inspect(request: GateRequest): GateDecision {
    const path = normalizePath(request.path);
    if (path.startsWith(GATE_RESERVED_PREFIX)) return this.result('PASS', 'GATE_ENDPOINT', 0);
    const trap = this.isTrap(path);
    // A trap under an exempt route ("/health/.env") is still a trap.
    if (!trap && matchesRoute(path, this.exemptPaths)) return this.result('PASS', 'EXEMPT', 0);
    if (!trap && matchesRoute(path, this.robotPaths)) return this.result('PASS', 'ROBOT', 0);

    const keys = subjectKeys(this.key, request.subject);
    if (inCidrList(this.allowlist, keys.address)) return this.result('PASS', 'ALLOWLISTED', 0);
    if (!this.scores.hasRoomFor(keys.scoreKey)) return { ...this.atCapacity(request, keys, trap), atCapacity: true };

    if (isScannerAgent(request.userAgent)) this.scores.add(keys.scoreKey, GATE_POINTS.scannerAgent);
    if (trap) {
      // A decoy is always scored; a subject at the ceiling or already restricted gets 429 instead.
      this.counters.traps += 1;
      const score = this.scores.add(keys.scoreKey, GATE_POINTS.trap);
      return this.activeRestriction(keys) ?? this.checkCeiling(keys, score) ?? this.result('DECOY', 'TRAP', score);
    }

    const restriction = this.activeRestriction(keys);
    if (restriction) return restriction;
    const score = this.scores.get(keys.scoreKey);
    const ceiling = this.checkCeiling(keys, score);
    if (ceiling) return ceiling;

    const level = levelForScore(score);
    const pass = this.readPass(request, keys, level.index);
    if (pass.ok) return { ...this.result('PASS', 'PASS_TOKEN', score), ...(pass.renewed ? { renewedPass: pass.renewed } : {}) };
    if (this.mode !== 'ALL' && score < GATE_LEVELS[1].minScore) return this.result('PASS', 'CLEAN', score);

    if (this.mode === 'OBSERVE') {
      this.counters.wouldChallenge += 1;
      return this.result('CHALLENGE', score > 0 ? 'SCORED' : 'NO_PASS', score);
    }
    const charged = this.scores.add(keys.scoreKey, GATE_POINTS.challengeServed);
    const challenged = levelForScore(charged);
    this.counters.challenges += 1;
    return {
      ...this.result('CHALLENGE', charged > 0 ? 'SCORED' : 'NO_PASS', charged),
      level: challenged.index,
      challenge: this.issueChallenge(keys, challenged.index),
    };
  }

  /** Scores what the response revealed: 404/405/400 and enumeration bursts. */
  record(subject: GateSubject, path: string, status: number): number {
    const normalized = normalizePath(path);
    if (!this.isTrap(normalized) &&
      (matchesRoute(normalized, this.exemptPaths) || matchesRoute(normalized, this.robotPaths))) return 0;
    const keys = subjectKeys(this.key, subject);
    if (inCidrList(this.allowlist, keys.address) || !this.scores.hasRoomFor(keys.scoreKey)) return 0;
    let score = this.scores.add(keys.scoreKey, statusPoints(status));
    if (this.scores.burst(keys.scoreKey, normalized, status === 404)) score = this.scores.add(keys.scoreKey, GATE_POINTS.burst);
    this.checkCeiling(keys, score);
    return score;
  }

  /** Checks a solution, cheapest test first, and issues a pass bound to the same subject and agent. */
  verify(subject: GateSubject, userAgent: string | undefined, challengeToken: unknown, counter: unknown): VerifyResult {
    const keys = subjectKeys(this.key, subject);
    const now = this.now();
    const opened = openChallenge(this.key, challengeToken, now);
    const fail = (reason: Exclude<VerifyResult, { ok: true }>['reason'], points: number): VerifyResult => {
      this.counters.failedSolutions += 1;
      if (points > 0) this.scores.add(keys.scoreKey, points);
      return { ok: false, reason };
    };
    if ('error' in opened) {
      if (opened.error === 'EXPIRED') return fail('EXPIRED', 0);
      this.counters.forgedTokens += 1;
      return fail('FORGED', GATE_POINTS.forgedToken);
    }
    const { claims } = opened;
    if (claims.bind !== keys.bindKey) return fail('FOREIGN', GATE_POINTS.badSolution);
    if (typeof counter !== 'string' || !solutionValid(String(challengeToken), counter, claims.bits)) {
      return fail('WRONG_SOLUTION', GATE_POINTS.badSolution);
    }
    if (!this.spend(`c:${claims.nonce}`, claims.expiresAt)) return fail('REPLAYED', GATE_POINTS.badSolution);

    const level = GATE_LEVELS[claims.level];
    const passToken = this.issuePass(keys, agentHash(userAgent), level.index, now);
    this.counters.solved += 1;
    return { ok: true, passToken, level: level.index, expiresInSeconds: Math.round(level.passTtlMs / 1000), once: level.once };
  }

  /** Aggregates only: no keys, pseudonyms or addresses leave the gate. */
  stats(): ScanGateStats {
    const now = this.now();
    let activeRestrictions = 0;
    for (const until of this.restricted.values()) if (until > now) activeRestrictions += 1;
    return { mode: this.mode, trackedByLevel: this.scores.levelCounts(), activeRestrictions, ...this.counters };
  }

  /** Drops decayed scores, spent tokens and finished restrictions. */
  prune(): void {
    const now = this.now();
    this.scores.prune();
    for (const [id, expiresAt] of this.spent) if (expiresAt < now) this.spent.delete(id);
    for (const [key, until] of this.restricted) if (until <= now) this.restricted.delete(key);
  }

  /**
   * The score table is full, so this subject cannot be scored: fail closed. Traps still get the decoy,
   * a valid level-1 pass still passes, and everyone else is challenged at level 1 (never a silent PASS).
   */
  private atCapacity(request: GateRequest, keys: SubjectKeys, trap: boolean): GateDecision {
    if (trap) {
      this.counters.traps += 1;
      return this.result('DECOY', 'AT_CAPACITY', 0);
    }
    if (this.readPass(request, keys, 1).ok) return this.result('PASS', 'AT_CAPACITY', 0);
    if (this.mode === 'OBSERVE') {
      this.counters.wouldChallenge += 1;
      return this.result('CHALLENGE', 'AT_CAPACITY', 0);
    }
    this.counters.challenges += 1;
    return { ...this.result('CHALLENGE', 'AT_CAPACITY', 0), level: 1, challenge: this.issueChallenge(keys, 1) };
  }

  /** A catalog path is always a trap; a suffix is one only where the application serves no route. */
  private isTrap(path: string): boolean {
    if (!isTrapPath(path, this.trapPaths, this.trapSuffixes)) return false;
    return matchesPrefix(path, this.trapPaths) || !this.isServedRoute(path);
  }

  private result(recommendedAction: GateAction, reason: GateReason, score: number): GateDecision {
    return {
      action: this.mode === 'OBSERVE' ? 'PASS' : recommendedAction,
      recommendedAction,
      reason,
      score: Math.round(score * 10) / 10,
      level: levelForScore(score).index,
    };
  }

  private activeRestriction(keys: SubjectKeys): GateDecision | undefined {
    const until = this.restricted.get(keys.scoreKey);
    if (until === undefined || until <= this.now()) return undefined;
    return {
      ...this.result('RESTRICT', 'RESTRICTED', this.scores.get(keys.scoreKey)),
      retryAfterSeconds: Math.max(1, Math.ceil((until - this.now()) / 1000)),
    };
  }

  private checkCeiling(keys: SubjectKeys, score: number): GateDecision | undefined {
    if (score < GATE_CEILING_SCORE) return undefined;
    if (!this.restricted.has(keys.scoreKey) || (this.restricted.get(keys.scoreKey) ?? 0) <= this.now()) {
      this.restricted.set(keys.scoreKey, this.now() + this.restrictMs);
      this.counters.restrictions += 1;
    }
    return {
      ...this.result('RESTRICT', 'CEILING', score),
      retryAfterSeconds: Math.ceil(this.restrictMs / 1000),
      blockRecommended: true,
    };
  }

  private readPass(request: GateRequest, keys: SubjectKeys, levelIndex: number): { ok: boolean; renewed?: string } {
    if (!request.passToken) return { ok: false };
    const now = this.now();
    const opened = openPass(this.key, request.passToken, now);
    if ('error' in opened) {
      if (opened.error !== 'EXPIRED') {
        this.counters.forgedTokens += 1;
        this.scores.add(keys.scoreKey, GATE_POINTS.forgedToken);
      }
      return { ok: false };
    }
    const { claims } = opened;
    const fits = claims.bind === keys.bindKey && claims.agent === agentHash(request.userAgent) && claims.level >= levelIndex;
    if (!fits) return { ok: false };
    if (claims.once && !this.spend(`p:${claims.id}`, claims.expiresAt)) return { ok: false };
    const ttl = GATE_LEVELS[claims.level].passTtlMs;
    const renew = levelIndex <= 1 && !claims.once && now > claims.issuedAt + ttl / 2;
    return { ok: true, ...(renew ? { renewed: this.issuePass(keys, claims.agent, levelIndex, now) } : {}) };
  }

  private issueChallenge(keys: SubjectKeys, levelIndex: number): GateChallenge {
    const level = GATE_LEVELS[levelIndex];
    const now = this.now();
    const expiresAt = now + challengeTtlMs(level);
    const token = sealChallenge(this.key, {
      bind: keys.bindKey, level: level.index, bits: level.bits, issuedAt: now, expiresAt, nonce: randomTokenId(),
    });
    return { token, bits: level.bits, level: level.index, expiresAt };
  }

  private issuePass(keys: SubjectKeys, agent: string, levelIndex: number, now: number): string {
    const level = GATE_LEVELS[levelIndex];
    return sealPass(this.key, {
      bind: keys.bindKey, agent, level: level.index, issuedAt: now, expiresAt: now + level.passTtlMs,
      id: randomTokenId(9), once: level.once,
    });
  }

  private spend(id: string, expiresAt: number): boolean {
    if (this.spent.has(id)) return false;
    this.spent.set(id, expiresAt);
    return true;
  }
}
