import type { IncomingMessage, ServerResponse } from 'node:http';
import type { RuntimeTrafficGuard, TrafficDecision, TrustedTrafficIdentity } from './traffic-guard.js';

export interface ProtectedTraffic {
  /** Report the application's authoritative policy denial for this request. */
  recordPolicyDenial(): TrafficDecision;
}

export interface TrafficHttpOptions {
  guard: RuntimeTrafficGuard;
  decoyPath: string;
  resolveIdentity(request: IncomingMessage): TrustedTrafficIdentity | undefined;
  handleApplication(request: IncomingMessage, response: ServerResponse, traffic: ProtectedTraffic): void;
  onDecision?(decision: TrafficDecision): void;
}

const DECOY_BODY = JSON.stringify({ service: 'inventory', entries: [] });

export function validateDecoyPath(path: string): void {
  if (!/^\/[a-z0-9/_-]+$/.test(path) || path.startsWith('//')) {
    throw new Error('The decoy must be a reserved application path.');
  }
}

export function respondToRuntimeTraffic(request: IncomingMessage, response: ServerResponse,
  decision: Pick<TrafficDecision, 'action' | 'retryAfterSeconds'>, decoyRoute: boolean): boolean {
  if (decision.action === 'BLOCK' && decision.retryAfterSeconds !== undefined) {
    response.writeHead(429, { 'Retry-After': decision.retryAfterSeconds, 'Cache-Control': 'no-store' }).end();
    return true;
  }
  if (decoyRoute) {
    const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' };
    if (decision.action !== 'DECOY') {
      response.writeHead(404, headers).end();
      return true;
    }
    response.writeHead(200, headers).end(request.method === 'HEAD' ? undefined : DECOY_BODY);
    return true;
  }

  return false;
}

export function protectRuntimeHttp(options: TrafficHttpOptions): (request: IncomingMessage, response: ServerResponse) => void {
  validateDecoyPath(options.decoyPath);

  return (request, response) => {
    const decoyRoute = request.url?.split('?', 1)[0] === options.decoyPath;
    const servesDecoy = decoyRoute && (request.method === 'GET' || request.method === 'HEAD');
    let identity: TrustedTrafficIdentity | undefined;
    try {
      identity = options.resolveIdentity(request);
    } catch {
      response.writeHead(503, { 'Cache-Control': 'no-store' }).end();
      return;
    }

    const decision = options.guard.inspect(identity, servesDecoy);
    if (decision.recommendedAction !== 'PASS' || decision.atCapacity) options.onDecision?.(decision);

    if (respondToRuntimeTraffic(request, response, decision, decoyRoute)) return;

    options.handleApplication(request, response, {
      recordPolicyDenial() {
        const denial = options.guard.recordPolicyDenial(identity);
        options.onDecision?.(denial);
        return denial;
      },
    });
  };
}
