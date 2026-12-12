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

export function reservedPath(path: string) {
  if (!/^\/(?!\/)[a-z0-9/_-]+$/.test(path)) throw new Error('Invalid decoy route');
  return (req: IncomingMessage) => req.url?.split('?')[0] === path;
}

export function serveTrafficDecision(req: IncomingMessage, res: ServerResponse, reserved: boolean,
  verdict: Pick<TrafficDecision, 'action' | 'retryAfterSeconds'>) {
  if (verdict.action === 'BLOCK') {
    if (!verdict.retryAfterSeconds) throw new Error('Missing block duration');
    res.writeHead(429, { 'Cache-Control': 'no-store', 'Retry-After': verdict.retryAfterSeconds }).end();
    return true;
  }
  if (!reserved) return false;
  const show = verdict.action === 'DECOY' && (req.method === 'GET' || req.method === 'HEAD');
  res.writeHead(show ? 200 : 404, { 'Cache-Control': 'no-store', 'Content-Type': 'application/json' });
  res.end(show && req.method === 'GET' ? DECOY_BODY : undefined);
  return true;
}

export function protectRuntimeHttp(options: TrafficHttpOptions): (request: IncomingMessage, response: ServerResponse) => void {
  const match = reservedPath(options.decoyPath);
  return (request, response) => {
    const decoyRoute = match(request);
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

    if (serveTrafficDecision(request,response,decoyRoute,decision)) return;

    options.handleApplication(request, response, {
      recordPolicyDenial() {
        const denial = options.guard.recordPolicyDenial(identity);
        options.onDecision?.(denial);
        return denial;
      },
    });
  };
}
