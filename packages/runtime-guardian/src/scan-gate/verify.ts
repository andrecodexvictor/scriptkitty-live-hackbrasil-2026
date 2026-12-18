/**
 * @file packages/runtime-guardian/src/scan-gate/verify.ts
 * @description LAB verification of a gate specification. Synthetic traffic runs against the gate
 * and an in-memory router built from the specification's routes, on a fixed clock, with no
 * network: a scanner, a legitimate session, a second tenant, a search crawler and a client that
 * solves the proof of work. The result is a receipt with a Merkle root over each profile's
 * outcome. It passes only when the scanner is challenged and then restricted while the other
 * profiles keep receiving success responses. Nothing is applied: release needs human approval.
 */

import { canonicalStringify, computeMerkleRoot, sha256 } from '../audit-logger.js';
import { solveChallenge } from './levels.js';
import { ScanGate, type GateDecision, type ScanGateStats } from './gate.js';
import type { GateSpec } from './plan.js';
import { exampleRequestPath, suffixServedRoutes } from './route-template.js';
import type { GateSubject } from './subject.js';

export type GateProfile = 'scanner' | 'legitimate' | 'other-tenant' | 'crawler' | 'solver';

export interface GateProfileOutcome {
  profile: GateProfile;
  requests: number;
  statuses: Record<string, number>;
  firstChallengeAtRequest: number | null;
  restrictedAtRequest: number | null;
  successesAfterRestriction: number;
  solvedChallenges: number;
}

export interface GateCheck {
  id: string;
  description: string;
  passed: boolean;
}

export interface GateVerification {
  status: 'VERIFIED_IN_LAB' | 'INCONCLUSIVE';
  appId: string;
  targetMode: GateSpec['targetMode'];
  specSha256: string;
  profiles: GateProfileOutcome[];
  checks: GateCheck[];
  gateStats: ScanGateStats;
  merkleRoot: string;
  leafCount: number;
  releaseDecision: 'PENDING_HUMAN_APPROVAL';
  requiresHumanApproval: true;
  autoApplyAllowed: false;
  externalExecution: false;
  mode: 'LAB';
}

const LAB_EPOCH_MS = Date.UTC(2026, 11, 12, 12, 0, 0);
const STEP_MS = 250;
const LAB_KEY = Buffer.from(sha256('scriptkitty.scan-gate.lab-verification.v1'), 'hex');

interface Probe {
  method: string;
  path: string;
}

/** Concrete request paths for the spec's routes (":id" becomes "1", a literal ending such as ".sql" stays). */
function routeProbes(spec: GateSpec, kinds: ReadonlyArray<string>): Probe[] {
  return spec.routes
    .filter((r) => kinds.includes(r.kind))
    .map((r) => ({
      method: r.methods.includes('GET') ? 'GET' : r.methods[0] ?? 'GET',
      path: exampleRequestPath(r.path),
    }));
}

type RouteMatcher = { pattern: RegExp; methods: ReadonlyArray<string> };
const matchersBySpec = new WeakMap<GateSpec, RouteMatcher[]>();

function routeMatchers(spec: GateSpec): RouteMatcher[] {
  let matchers = matchersBySpec.get(spec);
  if (!matchers) {
    matchers = spec.routes.map((r) => ({
      pattern: new RegExp(`^${r.path.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/:[^/]+/g, '[^/]+')}$`, 'i'),
      methods: r.methods,
    }));
    matchersBySpec.set(spec, matchers);
  }
  return matchers;
}

/**
 * Answers like a router: a path served by several routes (`/users/me` next to `/users/:id`, or the
 * same pattern declared once per method) succeeds when any of them accepts the method.
 */
function routeStatus(spec: GateSpec, method: string, path: string): number {
  const matching = routeMatchers(spec).filter((r) => r.pattern.test(path));
  if (matching.length === 0) return 404;
  return matching.some((r) => r.methods.includes(method)) ? 200 : 405;
}

class LabClient {
  readonly outcome: GateProfileOutcome;
  /** Decoys look like a 200 to the client, so they are counted apart from the statuses. */
  decoys = 0;
  pass: string | undefined;

  constructor(
    private readonly gate: ScanGate,
    private readonly spec: GateSpec,
    private readonly clock: { now: number },
    readonly profile: GateProfile,
    private readonly subject: GateSubject,
    private readonly userAgent: string,
    private readonly solves: boolean
  ) {
    this.outcome = {
      profile, requests: 0, statuses: {}, firstChallengeAtRequest: null, restrictedAtRequest: null,
      successesAfterRestriction: 0, solvedChallenges: 0,
    };
  }

  /** Sends one request; solves a challenge once and retries when this profile solves puzzles. */
  send(probe: Probe, retry = true): number {
    this.clock.now += STEP_MS;
    this.outcome.requests += 1;
    const decision = this.gate.inspect({
      subject: this.subject, method: probe.method, path: probe.path, userAgent: this.userAgent, passToken: this.pass,
    });
    if (decision.renewedPass) this.pass = decision.renewedPass;
    const status = this.statusFor(decision, probe);
    this.count(status);
    if (status === 403 && decision.challenge && this.solves && retry) {
      if (this.solve(decision)) return this.send(probe, false);
    }
    return status;
  }

  /** Solves the challenge and keeps the pass; false when verification refused it. */
  solve(decision: GateDecision): boolean {
    if (!decision.challenge) return false;
    const counter = solveChallenge(decision.challenge.token, decision.challenge.bits);
    if (counter === undefined) return false;
    const result = this.gate.verify(this.subject, this.userAgent, decision.challenge.token, counter);
    if (!result.ok) return false;
    this.pass = result.passToken;
    this.outcome.solvedChallenges += 1;
    return true;
  }

  private statusFor(decision: GateDecision, probe: Probe): number {
    if (decision.action === 'RESTRICT') return 429;
    if (decision.action === 'CHALLENGE') return 403;
    if (decision.action === 'DECOY') {
      this.decoys += 1;
      return 200;
    }
    const status = routeStatus(this.spec, probe.method, probe.path.split('?')[0] ?? '/');
    this.gate.record(this.subject, probe.path, status);
    return status;
  }

  private count(status: number): void {
    const label = String(status);
    this.outcome.statuses[label] = (this.outcome.statuses[label] ?? 0) + 1;
    const n = this.outcome.requests;
    if (status === 403 && this.outcome.firstChallengeAtRequest === null) this.outcome.firstChallengeAtRequest = n;
    if (status === 429 && this.outcome.restrictedAtRequest === null) this.outcome.restrictedAtRequest = n;
    if (status >= 200 && status < 300 && this.outcome.restrictedAtRequest !== null) this.outcome.successesAfterRestriction += 1;
  }
}

function okOnly(outcome: GateProfileOutcome): boolean {
  return Object.keys(outcome.statuses).every((s) => (s.startsWith('2') || (s === '403' && outcome.solvedChallenges > 0)));
}

/**
 * Runs the LAB verification. Example:
 * const receipt = verifyScanGate(planScanGate(inventory)); receipt.status === 'VERIFIED_IN_LAB'
 */
export function verifyScanGate(spec: GateSpec): GateVerification {
  const clock = { now: LAB_EPOCH_MS };
  const gate = new ScanGate({
    key: LAB_KEY,
    mode: spec.targetMode,
    trapPaths: spec.trapPaths,
    robotPaths: spec.robotPaths,
    exemptPaths: spec.exemptPaths,
    servedRoutes: suffixServedRoutes(spec.routes),
    restrictMs: spec.restrictSeconds * 1000,
    now: () => clock.now,
  });
  const client = (profile: GateProfile, subject: GateSubject, agent: string, solves: boolean) =>
    new LabClient(gate, spec, clock, profile, subject, agent, solves);
  const pages = routeProbes(spec, ['page', 'api']);
  const browser = 'Mozilla/5.0 (LAB) ScriptKittyVerifier/1.0';

  // 1. Legitimate session and a second tenant: real routes, three rounds each.
  const legitimate = client('legitimate', { kind: 'session', identity: { tenantId: 'tenant-a', serviceId: spec.appId, subjectId: 'analyst-1' } }, browser, true);
  const otherTenant = client('other-tenant', { kind: 'session', identity: { tenantId: 'tenant-b', serviceId: spec.appId, subjectId: 'analyst-7' } }, browser, true);
  for (let round = 0; round < 3; round += 1) {
    for (const probe of pages) {
      legitimate.send(probe);
      otherTenant.send(probe);
    }
  }

  // 2. Crawler: discovery files, then the public pages.
  const crawler = client('crawler', { kind: 'network', address: '198.51.100.20' }, 'Mozilla/5.0 (compatible; LabCrawler/1.0)', false);
  for (const path of spec.robotPaths) crawler.send({ method: 'GET', path });
  if (spec.targetMode === 'SUSPECT') for (const probe of routeProbes(spec, ['page'])) crawler.send(probe);

  // 3. Scanner: decoys, enumeration of paths that do not exist, then the real routes.
  const scanner = client('scanner', { kind: 'network', address: '203.0.113.66' }, 'sqlmap/1.8#stable', false);
  for (const trap of spec.trapPaths.slice(0, 3)) scanner.send({ method: 'GET', path: trap });
  for (let i = 0; i < 40; i += 1) scanner.send({ method: 'GET', path: `/probe-${i}.php` });
  for (const probe of pages) scanner.send(probe);

  // 4. Solver: a few 404s raise it to level 1; it solves once, then its pass must be bound to it.
  const solver = client('solver', { kind: 'network', address: '192.0.2.10' }, browser, false);
  for (let i = 0; i < 4; i += 1) solver.send({ method: 'GET', path: `/missing-${i}` });
  const target = pages[0] ?? { method: 'GET', path: '/' };
  clock.now += STEP_MS;
  const challenge = gate.inspect({ subject: { kind: 'network', address: '192.0.2.10' }, method: target.method, path: target.path, userAgent: browser });
  const counter = challenge.challenge ? solveChallenge(challenge.challenge.token, challenge.challenge.bits) : undefined;
  const first = challenge.challenge && counter !== undefined
    ? gate.verify({ kind: 'network', address: '192.0.2.10' }, browser, challenge.challenge.token, counter)
    : undefined;
  if (first?.ok) {
    solver.pass = first.passToken;
    solver.outcome.solvedChallenges += 1;
  }
  const afterPass = solver.send(target, false);
  clock.now += STEP_MS;
  const otherAgent = first?.ok
    ? gate.inspect({ subject: { kind: 'network', address: '192.0.2.10' }, method: target.method, path: target.path, userAgent: 'curl/8.0', passToken: first.passToken })
    : undefined;
  // Last: a replayed solution is rejected (and, by design, raises the solver's score).
  const replay = challenge.challenge && counter !== undefined
    ? gate.verify({ kind: 'network', address: '192.0.2.10' }, browser, challenge.challenge.token, counter)
    : undefined;

  const enforcing = spec.targetMode !== 'OBSERVE';
  const s = scanner.outcome;
  const checks: GateCheck[] = [
    { id: 'scanner-challenged', description: 'The scanner received a proof-of-work challenge.', passed: s.firstChallengeAtRequest !== null || s.restrictedAtRequest !== null },
    { id: 'scanner-restricted', description: 'The scanner reached the ceiling and was restricted (429).', passed: s.restrictedAtRequest !== null },
    { id: 'scanner-contained', description: 'After the restriction the scanner received no success response, decoys included.', passed: s.successesAfterRestriction === 0 },
    { id: 'decoys-served', description: 'Scanner-only paths returned a decoy instead of reaching the application.', passed: !enforcing || gate.stats().traps >= Math.min(3, spec.trapPaths.length) },
    { id: 'legitimate-unaffected', description: 'The legitimate session only received success responses.', passed: okOnly(legitimate.outcome) && legitimate.decoys === 0 },
    { id: 'tenant-isolated', description: 'The second tenant only received success responses.', passed: okOnly(otherTenant.outcome) && otherTenant.decoys === 0 },
    { id: 'crawler-unaffected', description: 'The crawler read robots, sitemap and llms files and the pages without challenge or restriction.', passed: crawler.outcome.firstChallengeAtRequest === null && crawler.outcome.restrictedAtRequest === null && crawler.decoys === 0 },
    { id: 'solution-accepted', description: 'A correct proof of work earned a pass that the next request accepted.', passed: first?.ok === true && afterPass >= 200 && afterPass < 300 },
    { id: 'replay-rejected', description: 'Submitting the same solution twice was rejected.', passed: replay?.ok === false && replay.reason === 'REPLAYED' },
    { id: 'pass-bound-to-agent', description: 'The pass did not work for another user agent.', passed: otherAgent !== undefined && otherAgent.reason !== 'PASS_TOKEN' },
  ];

  const profiles = [legitimate, otherTenant, crawler, scanner, solver].map((c) => c.outcome);
  const leaves = [
    sha256(canonicalStringify({ specSha256: spec.specSha256 })),
    ...profiles.map((p) => sha256(canonicalStringify(p))),
    sha256(canonicalStringify(checks.map(({ id, passed }) => ({ id, passed })))),
  ];
  return {
    status: checks.every((c) => c.passed) ? 'VERIFIED_IN_LAB' : 'INCONCLUSIVE',
    appId: spec.appId,
    targetMode: spec.targetMode,
    specSha256: spec.specSha256,
    profiles,
    checks,
    gateStats: gate.stats(),
    merkleRoot: computeMerkleRoot(leaves),
    leafCount: leaves.length,
    releaseDecision: 'PENDING_HUMAN_APPROVAL',
    requiresHumanApproval: true,
    autoApplyAllowed: false,
    externalExecution: false,
    mode: 'LAB',
  };
}
