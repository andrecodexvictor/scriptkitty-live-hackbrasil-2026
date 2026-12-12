import { randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { z } from 'zod/v3';
import {
  DefenseDecisionSchema,
  type DefensePolicy,
  type DefenseSource,
} from '../../company-context/dist/index.js';
import { reservedPath, serveTrafficDecision } from '../../runtime-guardian/dist/traffic-http.js';

type Decision = z.infer<typeof DefenseDecisionSchema>;
const envelope = z.object({
  id: z.string(),
  result: z.object({ isError: z.literal(false).optional(), structuredContent: DefenseDecisionSchema }),
});

export function createDefenseSensor(endpoint: string, credential: string) {
  const url = new URL(endpoint);
  const local = ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
  if (
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    !credential ||
    !(url.protocol === 'https:' || (local && url.protocol === 'http:'))
  )
    throw new Error('Invalid sensor connection');
  const headers = {
    authorization: 'Bearer ' + credential,
    accept: 'application/json, text/event-stream',
    'content-type': 'application/json',
  };
  async function request(tool: string, data: object) {
    const id = randomUUID();
    const params = { name: 'runtime.' + tool, arguments: data };
    const response = await fetch(url, {
      method: 'POST',
      headers,
      redirect: 'error',
      signal: AbortSignal.timeout(2000),
      body: JSON.stringify({ id, jsonrpc: '2.0', method: 'tools/call', params }),
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error('Sensor HTTP ' + response.status);
    }
    const rpc = envelope.safeParse(await response.json());
    if (!rpc.success || rpc.data.id !== id) throw new Error('Invalid decision or rejected observation');
    return rpc.data.result.structuredContent;
  }
  return {
    inspect: (source: DefenseSource) => request('inspect', { source }),
    ingress: (
      source: DefenseSource,
      signal: 'DECOY_TOUCHED' | 'POLICY_DENIED',
      eventId: string = randomUUID(),
      observedAt = Date.now(),
    ) => request('ingress_event', { eventId, observedAt, source, signal }),
    async postgres(
      source: DefenseSource,
      database: string,
      failure: unknown,
      eventId: string = randomUUID(),
      observedAt = Date.now(),
    ) {
      if ((failure as { code?: unknown } | null)?.code === '42501')
        return request('postgres_denial', { eventId, observedAt, source, database, sqlState: '42501' });
    },
  };
}
export type DefenseSensor = ReturnType<typeof createDefenseSensor>;

export function ingressSource(
  req: IncomingMessage,
  kind: DefensePolicy['identityMode'],
  session?: string,
): DefenseSource | undefined {
  if (kind === 'SESSION') return session ? { kind, value: session } : undefined;
  const peerIp = req.socket.remoteAddress;
  if (!peerIp) throw new Error('Direct peer unavailable');
  if (kind === 'SESSION_AND_DIRECT_IP' && session) return { kind, value: session, peerIp };
  return { kind: 'DIRECT_IP', value: peerIp };
}

export function protectHubHttp({
  sensor,
  resolveSource,
  decoyPath,
  application,
}: {
  sensor: Pick<DefenseSensor, 'inspect' | 'ingress'>;
  resolveSource: (req: IncomingMessage) => DefenseSource | undefined;
  decoyPath: string;
  application: (
    req: IncomingMessage,
    res: ServerResponse,
    deny: () => Promise<Decision | undefined>,
  ) => unknown;
}) {
  const isReserved = reservedPath(decoyPath);
  return async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const source = resolveSource(req);
      const decoy = isReserved(req);
      const visit = decoy && ['GET', 'HEAD'].includes(req.method ?? '');
      const decision = source
        ? await (visit ? sensor.ingress(source, 'DECOY_TOUCHED') : sensor.inspect(source))
        : { action: 'PASS' as const };
      if (serveTrafficDecision(req, res, decoy, decision)) return;
      await application(req, res, async () => {
        if (!source) return;
        const result = await sensor.ingress(source, 'POLICY_DENIED');
        if (result.mode === 'LAB_ENFORCE' && result.action === 'PASS' && !res.headersSent)
          res.appendHeader('Link', '<' + decoyPath + '>; rel="alternate"');
        return result;
      });
    } catch {
      if (res.headersSent) res.destroy();
      else res.writeHead(503, { 'Cache-Control': 'no-store' }).end();
    }
  };
}
