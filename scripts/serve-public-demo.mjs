import { MockTypeSafeJevProvider } from '@script-kitty/jev-judge';
import express from 'express';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createSecurityActionRuntime, startMcpHttpServer } from '@script-kitty/security-actions';
import { agentCatalog } from './edge/agent-catalog.mjs';
import { accessControl } from './edge/access.mjs';

const limit = 65536;
const config = {
  publicDemo: true,
  mode: 'LAB',
  mcpUrl: '/mcp',
  agentUrl: '/agent/mcp',
  defaultFixture: 'payments-lab/baseline',
  productionTested: false,
  deployAllowed: false,
  mergeAllowed: false,
};

function sameHost(req) {
  const origin = req.get('origin');
  if (origin === undefined) return true;
  try {
    const url = new URL(origin);
    return (
      ['https:', 'http:'].includes(url.protocol) && url.origin === origin && url.host === req.get('host')
    );
  } catch {
    return false;
  }
}

function bridge(url, token, allowed) {
  const api = express.Router();
  api.use((req, res, next) => {
    if (!sameHost(req) || req.get('sec-fetch-site') === 'cross-site') {
      res.locals.score(2);
      return res.status(403).json({ error: 'origin_denied' });
    }
    next();
  });
  api
    .route('/')
    .post(express.json({ limit, inflate: false }), forward)
    .delete(forward)
    // Streamable HTTP permits 405 when the server does not push unsolicited events.
    .get((req, res) => {
      // The SDK checks for an optional SSE stream on every new session.
      res.locals.mcpStreamUnsupported = req.method === 'GET';
      res.set('Allow', 'POST, DELETE').status(405).end();
    });
  async function forward(req, res) {
    const headers = new Headers({
      Authorization: 'Bearer ' + token,
      Accept: 'application/json, text/event-stream',
    });
    for (const header of ['mcp-session-id', 'mcp-protocol-version']) {
      if (req.get(header)) headers.set(header, req.get(header));
    }
    let body;
    if (req.method === 'POST') {
      if (!req.body || Array.isArray(req.body) || typeof req.body.method !== 'string')
        return res.status(400).json({ error: 'invalid_request' });
      if (req.body.method === 'tools/call' && !allowed.has(req.body.params?.name)) {
        res.locals.score(4);
        return res.status(403).json({ error: 'tool_disabled' });
      }
      headers.set('Content-Type', 'application/json');
      body = JSON.stringify(req.body);
    }
    const abort = new AbortController();
    res.once('close', () => abort.abort());
    const result = await fetch(url, {
      headers,
      method: req.method,
      body,
      redirect: 'error',
      signal: AbortSignal.any([abort.signal, AbortSignal.timeout(30000)]),
    });
    for (const header of ['content-type', 'mcp-session-id', 'mcp-protocol-version', 'retry-after']) {
      if (result.headers.has(header)) res.set(header, result.headers.get(header));
    }
    res.status(result.status);
    if (!result.body) return res.end();
    await pipeline(Readable.fromWeb(result.body), res);
  }
  return api;
}

function site(directory) {
  return express.static(fileURLToPath(new URL(directory, import.meta.url)), {
    cacheControl: false,
    redirect: false,
    setHeaders(res, file) {
      if (res.req.headers.range) return;
      const hashed = /\/assets\/[^/]+-[\w-]{8,}\.(js|css)$/.test(file);
      res.setHeader('Cache-Control', hashed ? 'public, max-age=31536000, immutable' : 'no-cache');
    },
  });
}

export async function startPublicDemo(env = process.env) {
  const app = express();
  app.disable('x-powered-by');
  app.use((req, res, next) => {
    res.set({
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'SAMEORIGIN',
      'Referrer-Policy': 'same-origin',
    });
    next();
  });
  app.get('/healthz', (req, res) => res.type('text').send('ok\n'));
  app.use(accessControl(env));
  app.get('/api/demo-config', (req, res) => res.json(config));

  const token = randomBytes(32).toString('hex');
  const runtime = createSecurityActionRuntime({
    publicDemo: true,
    jevProvider: new MockTypeSafeJevProvider(),
    dbPath: ':memory:',
  });
  let mcp, agents, server;
  const close = async () => {
    if (server?.listening) {
      const stopped = once(server, 'close');
      server.close();
      server.closeAllConnections();
      await stopped;
    }
    await Promise.all([mcp?.close(), agents?.close()]);
    runtime.close();
  };
  try {
    const options = {
      host: '127.0.0.1',

      maxRequestBodyBytes: limit,
      rateLimit: { maxRequests: 6000, windowMs: 60000 },
      tokens: {
        [token]: {
          tenantId: 'payments-lab',
          principalId: 'public-demo',
          roles: ['security-operator'],
          scopes: [
            'security:analyze',
            'security:read',
            'security:judge',
            'security:status',
            'security:remediate',
          ],
        },
      },
    };
    const consoleCatalog = agentCatalog(runtime.engine, { portable: false });
    mcp = await startMcpHttpServer(consoleCatalog, { ...options, port: Number(env.MCP_PORT ?? 3847) });
    const catalog = agentCatalog(runtime.engine);
    agents = await startMcpHttpServer(catalog, { ...options, port: 0 });
    app.use(config.agentUrl, bridge(agents.url, token, new Set(catalog.list().map((tool) => tool.id))));
    app.use(config.mcpUrl, bridge(mcp.url, token, new Set(consoleCatalog.list().map((c) => c.id))));
    app.get(/^\/console$/, (req, res) => res.redirect(301, '/console/'));
    app.use('/console', site('../apps/ui/dist/'));
    app.use(site('../vercel-app/dist/'));
    app.use((req, res) => res.status(404).end());
    app.use((error, req, res, next) => {
      if (res.headersSent) return next(error);
      const status = error.status >= 400 && error.status < 500 ? error.status : 500;
      if (status === 416 && error.headers?.['Content-Range'])
        res.set('Content-Range', error.headers['Content-Range']);
      res.set('Cache-Control', 'no-store').status(status).end();
    });
    server = app.listen(Number(env.PORT ?? 8080), env.HOST ?? '127.0.0.1');
    await once(server, 'listening');
    return { port: server.address().port, close };
  } catch (error) {
    await close();
    throw error;
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const demo = await startPublicDemo();
  console.log('ScriptKitty Live LAB · port ' + demo.port);
  for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, demo.close);
}
