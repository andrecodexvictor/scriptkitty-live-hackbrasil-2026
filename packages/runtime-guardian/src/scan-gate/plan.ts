/**
 * @file packages/runtime-guardian/src/scan-gate/plan.ts
 * @description Assembles an anti-scan gate specification for one application from its route
 * inventory: which routes are guarded and how, which are exempt, which decoys can be served
 * without colliding with a real route, the difficulty ladder, the rollout phases and the
 * configuration snippets. The specification is a proposal: it requires human approval and is
 * never applied automatically.
 */

import { canonicalStringify, sha256 } from '../audit-logger.js';
import { GATE_CEILING_SCORE, GATE_LEVELS } from './levels.js';
import { DEFAULT_ROBOT_PATHS, DEFAULT_TRAP_PATHS, GATE_RESERVED_PREFIX } from './signals.js';
import { suffixServedRoutes } from './route-template.js';
import type { ScanGateMode } from './gate.js';

export type GateRouteKind = 'page' | 'api' | 'machine' | 'health';

export interface GateRouteInput {
  path: string;
  methods: string[];
  kind: GateRouteKind;
  /** The route already requires a server-side authenticated session. */
  authenticated?: boolean;
  description?: string;
}

export interface GateInventory {
  appId: string;
  routes: GateRouteInput[];
}

export interface GateRoutePlan {
  path: string;
  methods: string[];
  kind: GateRouteKind;
  mode: ScanGateMode | 'EXEMPT';
  /** How a challenged client is answered: a puzzle page, or JSON `pow_required` for fetch and APIs. */
  challengeAs: 'PAGE' | 'JSON' | 'NONE';
  reason: string;
}

export interface GatePlanIssue {
  code: 'RESERVED_PATH' | 'INVALID_PATH' | 'TRAP_COLLISION' | 'DUPLICATE_ROUTE';
  path: string;
  message: string;
}

export interface GateSpec {
  specVersion: 'scriptkitty.scan-gate.spec.v1';
  appId: string;
  targetMode: ScanGateMode;
  routes: GateRoutePlan[];
  exemptPaths: string[];
  robotPaths: string[];
  trapPaths: string[];
  ladder: Array<{ level: number; minScore: number; bits: number; passTtlSeconds: number; once: boolean }>;
  ceilingScore: number;
  restrictSeconds: number;
  rollout: Array<{ phase: number; mode: ScanGateMode; exitCriteria: string }>;
  identity: { sessions: 'HMAC_PSEUDONYM'; unauthenticated: 'TRUSTED_PROXY_ADDRESS'; fallback: 'SHARED_BUCKET_NEVER_EXEMPT' };
  failureMode: { verdictWhenGateDown: 'INCONCLUSIVE'; trafficWhenGateDown: 'CLIENT_DECISION' };
  issues: GatePlanIssue[];
  config: { node: string; nginx: string };
  mode: 'LAB';
  requiresHumanApproval: true;
  autoApplyAllowed: false;
  specSha256: string;
}

export interface PlanScanGateOptions {
  targetMode?: Exclude<ScanGateMode, 'OBSERVE'>;
  restrictSeconds?: number;
}

const PATH_PATTERN = /^\/[A-Za-z0-9._~\-/:]*$/;

/** A decoy collides when the app really serves that path, or something under its prefix. */
function routeConflictsWithTrap(routePath: string, trap: string): boolean {
  const route = routePath.toLowerCase();
  const t = trap.toLowerCase();
  return route === t || route.startsWith(t) || (t.endsWith('/') && route === t.slice(0, -1));
}

function planRoute(route: GateRouteInput, targetMode: ScanGateMode): GateRoutePlan {
  const base = { path: route.path, methods: [...route.methods].sort(), kind: route.kind };
  if (route.kind === 'machine') {
    return { ...base, mode: 'EXEMPT', challengeAs: 'NONE', reason: 'Machine client (webhook, partner API): cannot solve a puzzle.' };
  }
  if (route.kind === 'health') {
    return { ...base, mode: 'EXEMPT', challengeAs: 'NONE', reason: 'Health check used by the platform.' };
  }
  if (route.kind === 'page') {
    return { ...base, mode: targetMode, challengeAs: 'PAGE', reason: 'Browser navigation: answered with the puzzle page.' };
  }
  return {
    ...base,
    mode: targetMode,
    challengeAs: 'JSON',
    reason: route.authenticated
      ? 'Authenticated API: correlated by session pseudonym, answered with JSON pow_required.'
      : 'Public API: answered with JSON pow_required.',
  };
}

function nodeSnippet(spec: Pick<GateSpec, 'routes' | 'trapPaths' | 'robotPaths' | 'exemptPaths' | 'restrictSeconds'>): string {
  const served = suffixServedRoutes(spec.routes);
  return [
    "import { ScanGate, protectWithScanGate } from '@script-kitty/runtime-guardian/scan-gate';",
    '',
    'const gate = new ScanGate({',
    "  key: Buffer.from(process.env.SCAN_GATE_KEY_HEX ?? '', 'hex'), // 32+ bytes, per service",
    "  mode: 'OBSERVE', // phase 1; move to the target mode after the rollout criteria",
    `  exemptPaths: ${JSON.stringify(spec.exemptPaths)},`,
    `  trapPaths: ${JSON.stringify(spec.trapPaths)},`,
    `  robotPaths: ${JSON.stringify(spec.robotPaths)},`,
    ...(served.length > 0 ? [`  servedRoutes: ${JSON.stringify(served)}, // real routes a decoy suffix must not catch`] : []),
    `  restrictMs: ${spec.restrictSeconds * 1000},`,
    '});',
    '',
    'export const handler = protectWithScanGate({',
    '  gate,',
    '  // Authenticated session first; a network address only from a proxy you trust.',
    '  resolveSubject: (req) => resolveTrustedSubject(req),',
    '  handleApplication: (req, res) => app(req, res),',
    '});',
  ].join('\n');
}

function nginxSnippet(spec: Pick<GateSpec, 'exemptPaths'>): string {
  const exempt = spec.exemptPaths.map((p) => `    location ^~ ${p} { proxy_pass http://app; }`);
  return [
    'upstream scan_gate { server 127.0.0.1:8095; keepalive 16; }',
    '',
    'server {',
    '    location = /__gate/check { internal; proxy_pass http://scan_gate; proxy_pass_request_body off;',
    '        proxy_set_header Content-Length ""; proxy_set_header X-Original-URI $request_uri; }',
    `    location ^~ ${GATE_RESERVED_PREFIX} { proxy_pass http://scan_gate; client_max_body_size 4k; }`,
    ...exempt,
    '    location / {',
    '        auth_request /__gate/check;',
    '        error_page 401 = @scan_gate_challenge;',
    '        # Gate down: the ScriptKitty verdict is INCONCLUSIVE. Whether traffic passes is the',
    '        # client decision recorded in failureMode; uncomment to fail open only on status 500.',
    '        # error_page 500 = @app;',
    '        proxy_pass http://app;',
    '    }',
    '    location @scan_gate_challenge { rewrite ^ /__gate/challenge break; proxy_pass http://scan_gate; }',
    '}',
  ].join('\n');
}

/**
 * Builds the gate specification. Example:
 * planScanGate({ appId: 'lab-app', routes: [{ path: '/api/search', methods: ['GET'], kind: 'api' }] })
 */
export function planScanGate(inventory: GateInventory, options: PlanScanGateOptions = {}): GateSpec {
  const targetMode = options.targetMode ?? 'SUSPECT';
  const restrictSeconds = options.restrictSeconds ?? 600;
  const issues: GatePlanIssue[] = [];
  const seen = new Set<string>();
  const routes: GateRoutePlan[] = [];

  for (const route of inventory.routes) {
    if (!PATH_PATTERN.test(route.path) || route.path.startsWith('//')) {
      issues.push({ code: 'INVALID_PATH', path: route.path, message: 'Route path must be an absolute URL path.' });
      continue;
    }
    if (route.path.toLowerCase().startsWith(GATE_RESERVED_PREFIX)) {
      issues.push({ code: 'RESERVED_PATH', path: route.path, message: `${GATE_RESERVED_PREFIX} is reserved for the gate.` });
      continue;
    }
    const key = route.path.toLowerCase();
    if (seen.has(key)) {
      issues.push({ code: 'DUPLICATE_ROUTE', path: route.path, message: 'Route listed twice; the first entry is kept.' });
      continue;
    }
    seen.add(key);
    routes.push(planRoute(route, targetMode));
  }

  const trapPaths: string[] = [];
  for (const trap of DEFAULT_TRAP_PATHS) {
    const collision = routes.find((r) => routeConflictsWithTrap(r.path, trap));
    if (collision) {
      issues.push({ code: 'TRAP_COLLISION', path: trap, message: `Not used as a decoy: the app serves ${collision.path}.` });
      continue;
    }
    trapPaths.push(trap);
  }

  const exemptPaths = routes.filter((r) => r.mode === 'EXEMPT').map((r) => r.path).sort();
  const robotPaths = DEFAULT_ROBOT_PATHS.filter((p) => !routes.some((r) => r.path.toLowerCase() === p)).concat().sort();

  const body: Omit<GateSpec, 'specSha256'> = {
    specVersion: 'scriptkitty.scan-gate.spec.v1',
    appId: inventory.appId,
    targetMode,
    routes: routes.sort((a, b) => a.path.localeCompare(b.path)),
    exemptPaths,
    robotPaths,
    trapPaths,
    ladder: GATE_LEVELS.map((l) => ({
      level: l.index, minScore: l.minScore, bits: l.bits, passTtlSeconds: Math.round(l.passTtlMs / 1000), once: l.once,
    })),
    ceilingScore: GATE_CEILING_SCORE,
    restrictSeconds,
    rollout: [
      { phase: 1, mode: 'OBSERVE', exitCriteria: '24 h of real traffic; would-challenge counts reviewed for legitimate clients.' },
      { phase: 2, mode: 'SUSPECT', exitCriteria: 'Legitimate error rate unchanged; challenges only for scored subjects.' },
      ...(targetMode === 'ALL'
        ? [{ phase: 3, mode: 'ALL' as const, exitCriteria: 'Browser-only app; every client solves once (~10 ms).' }]
        : []),
    ],
    identity: { sessions: 'HMAC_PSEUDONYM', unauthenticated: 'TRUSTED_PROXY_ADDRESS', fallback: 'SHARED_BUCKET_NEVER_EXEMPT' },
    failureMode: { verdictWhenGateDown: 'INCONCLUSIVE', trafficWhenGateDown: 'CLIENT_DECISION' },
    issues,
    config: { node: '', nginx: '' },
    mode: 'LAB',
    requiresHumanApproval: true,
    autoApplyAllowed: false,
  };
  body.config = { node: nodeSnippet(body), nginx: nginxSnippet({ exemptPaths }) };
  return { ...body, specSha256: sha256(canonicalStringify(body)) };
}
