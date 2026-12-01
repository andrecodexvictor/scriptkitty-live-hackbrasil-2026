import { validateDecoyPath, respondToRuntimeTraffic } from '../../runtime-guardian/dist/traffic-http.js';
import { randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  DefenseDecisionSchema,
  type DefenseSource,
  type DefensePolicy,
} from '../../company-context/dist/index.js';

type Decision = ReturnType<typeof DefenseDecisionSchema.parse>;

/** Backend-only client for the hub's authenticated stateless MCP endpoint. */
export function createDefenseSensor(url: string, token: string) {
  const endpoint = new URL(url);
  const local = ['127.0.0.1', 'localhost', '[::1]'].includes(endpoint.hostname);
  if (
    endpoint.username ||
    endpoint.password ||
    (endpoint.protocol !== 'https:' && !(local && endpoint.protocol === 'http:'))
  ) {
    throw new Error('Use HTTPS or a loopback HTTP MCP endpoint.');
  }
  async function call(name: string, args: Record<string, unknown>): Promise<Decision> {
    const id = randomUUID();
    const response = await fetch(endpoint, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(2000),
      headers: {
        Authorization: 'Bearer ' + token,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }),
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error('Hub HTTP ' + response.status);
    }
    const rpc = (await response.json()) as {
      id?: string;
      result?: { isError?: boolean; structuredContent?: unknown };
    };
    if (rpc.id !== id || !rpc.result || rpc.result.isError)
      throw new Error('Hub rejected sensor observation or decision lookup.');
    return DefenseDecisionSchema.parse(rpc.result.structuredContent);
  }
  return {
    inspect(source: DefenseSource) {
      return call('runtime.inspect', { source });
    },
    ingress(
      source: DefenseSource,
      signal: 'DECOY_TOUCHED' | 'POLICY_DENIED',
      eventId = randomUUID(),
      observedAt = Date.now(),
    ) {
      return call('runtime.ingress_event', { source, signal, eventId, observedAt });
    },
    // Pass the actual driver error at the database boundary and the originating request identity.
    async postgres(
      source: DefenseSource,
      database: string,
      driverError: unknown,
      eventId = randomUUID(),
      observedAt = Date.now(),
    ) {
      if (
        !driverError ||
        typeof driverError !== 'object' ||
        !('code' in driverError) ||
        driverError.code !== '42501'
      )
        return;
      return call('runtime.postgres_denial', { source, database, sqlState: '42501', eventId, observedAt });
    },
  };
}

export type DefenseSensor = ReturnType<typeof createDefenseSensor>;

export function ingressSource(
  request: IncomingMessage,
  mode: DefensePolicy['identityMode'],
  authenticatedSubject?: string,
): DefenseSource | undefined {
  if (mode === 'SESSION_AND_DIRECT_IP' && authenticatedSubject && request.socket.remoteAddress) {
    return {
      kind: 'SESSION_AND_DIRECT_IP',
      value: authenticatedSubject,
      peerIp: request.socket.remoteAddress,
    };
  }
  if (mode !== 'SESSION') {
    const value = request.socket.remoteAddress;
    return value ? { kind: 'DIRECT_IP', value } : undefined;
  }
  return authenticatedSubject ? { kind: 'SESSION', value: authenticatedSubject } : undefined;
}

/** Install before the app handler and its own authorization. An unavailable configured hub returns 503. */
export function protectHubHttp(options: {
  sensor: Pick<DefenseSensor, 'inspect' | 'ingress'>;
  decoyPath: string;
  resolveSource(request: IncomingMessage): DefenseSource | undefined;
  application(
    req: IncomingMessage,
    res: ServerResponse,
    reportDenial: () => Promise<Decision | undefined>,
  ): void | Promise<void>;
}) {
  const decoyPath = options.decoyPath;
  validateDecoyPath(decoyPath);
  return async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const source = options.resolveSource(req);
      const reserved = req.url?.split('?', 1)[0] === decoyPath;
      const visit = reserved && (req.method === 'GET' || req.method === 'HEAD');
      const decision =
        source &&
        (visit
          ? await options.sensor.ingress(source, 'DECOY_TOUCHED')
          : await options.sensor.inspect(source));
      if (respondToRuntimeTraffic(req, res, decision ?? { action: 'PASS' }, reserved)) return;
      await options.application(req, res, async () => {
        if (!source) return;
        const denial = await options.sensor.ingress(source, 'POLICY_DENIED');
        if (denial.mode === 'LAB_ENFORCE' && denial.action !== 'BLOCK' && !res.headersSent) {
          res.appendHeader('Link', '<' + decoyPath + '>; rel="alternate"');
        }
        return denial;
      });
    } catch {
      if (res.headersSent) res.destroy();
      else res.writeHead(503, { 'Cache-Control': 'no-store' }).end();
    }
  };
}
