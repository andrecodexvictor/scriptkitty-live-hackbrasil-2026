import { MockTypeSafeJevProvider } from '@script-kitty/jev-judge';
import express from 'express';
import { createHmac, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import * as securityActions from '@script-kitty/security-actions';
import { agentCatalog } from './edge/agent-catalog.mjs';
import { accessControl, routeLimit } from './edge/access.mjs';

const { createSecurityActionRuntime, startMcpHttpServer } = securityActions;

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

function parseOptionalHttpsUrl(raw, label, { allowLoopbackHttp = false } = {}) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return undefined;
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid URL for ${label}`);
  }
  const loopback = ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(parsed.hostname);
  if (parsed.protocol !== 'https:' && !(allowLoopbackHttp && parsed.protocol === 'http:' && loopback)) {
    throw new Error(`${label} must use https:// (got ${parsed.protocol})`);
  }
  if (parsed.username || parsed.password || parsed.hash || parsed.search)
    throw new Error('Invalid OAuth URL for ' + label);
  return trimmed;
}

export function buildOAuthMetadataConfig(env = process.env, { allowLoopbackHttp = false } = {}) {
  const auth = securityActions.oauthConfigFromEnv(env);
  if (!auth || !env.OAUTH_TENANT_PLANS?.trim()) return null;
  const assignments = JSON.parse(env.OAUTH_TENANT_PLANS);
  if (!assignments || Array.isArray(assignments) || typeof assignments !== 'object' ||
      Object.keys(assignments).some(id => !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id) || id === 'payments-lab') ||
      Object.values(assignments).some(plan => typeof plan !== 'string'))
    throw new Error('Invalid OAUTH_TENANT_PLANS');
  const plans = new securityActions.PlanLedger({ assignments });
  if (!Object.keys(assignments).some(id => plans.planFor(id).remoteMcp)) return null;
  const issuer = parseOptionalHttpsUrl(auth.issuer, 'OAUTH_ISSUER', { allowLoopbackHttp });
  const base = issuer.replace(/\/+$/, '');
  const resource = parseOptionalHttpsUrl(auth.audience, 'OAUTH_AUDIENCE', { allowLoopbackHttp });
  const jwksUri = parseOptionalHttpsUrl(auth.jwksUrl, 'OAUTH_JWKS_URL');
  const publicBaseUrl = parseOptionalHttpsUrl(env.PUBLIC_BASE_URL ?? env.SITE_ORIGIN,
    'PUBLIC_BASE_URL', { allowLoopbackHttp }) ?? new URL(resource).origin;
  const authorizationEndpoint =
    parseOptionalHttpsUrl(env.OAUTH_AUTHORIZATION_ENDPOINT, 'OAUTH_AUTHORIZATION_ENDPOINT', {
      allowLoopbackHttp,
    }) ?? `${base}/authorize`;
  const tokenEndpoint =
    parseOptionalHttpsUrl(env.OAUTH_TOKEN_ENDPOINT, 'OAUTH_TOKEN_ENDPOINT', {
      allowLoopbackHttp,
    }) ?? `${base}/oauth/token`;
  const registrationEndpoint = parseOptionalHttpsUrl(
    env.OAUTH_REGISTRATION_ENDPOINT,
    'OAUTH_REGISTRATION_ENDPOINT',
    { allowLoopbackHttp }
  );

  const scopesSupported = securityActions.OAUTH_SUPPORTED_SCOPES;
  return {
    auth, plans, issuer, resource, publicBaseUrl: publicBaseUrl.replace(/\/+$/, ''),
    authorizationServer: {
      issuer,
      authorization_endpoint: authorizationEndpoint,
      token_endpoint: tokenEndpoint,
      jwks_uri: jwksUri,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post'],
      scopes_supported: scopesSupported,
      ...(registrationEndpoint ? { registration_endpoint: registrationEndpoint } : {}),
    },
  };
}

class TokenRateLimiter {
  constructor({ maxRequests = 60, windowMs = 60_000, maxBuckets = 10_000, key = randomBytes(32) } = {}) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.maxBuckets = maxBuckets;
    this.key = key;
    this.buckets = new Map();
  }

  check(rawKey, now = Date.now()) {
    const id = createHmac('sha256', this.key).update(rawKey, 'utf8').digest('hex').slice(0, 32);
    const entry = this.buckets.get(id);
    if (!entry || entry.resetAt <= now) {
      if (!entry && this.buckets.size >= this.maxBuckets) {
        this.prune(now);
        if (this.buckets.size >= this.maxBuckets) {
          return { allowed: false, retryAfterSeconds: Math.ceil(this.windowMs / 1000) };
        }
      }
      this.buckets.set(id, { count: 1, resetAt: now + this.windowMs });
      return { allowed: true };
    }
    if (entry.count >= this.maxRequests) {
      return {
        allowed: false,
        retryAfterSeconds: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)),
      };
    }
    entry.count += 1;
    return { allowed: true };
  }

  prune(now = Date.now()) {
    for (const [id, entry] of this.buckets) {
      if (entry.resetAt <= now) this.buckets.delete(id);
    }
  }
}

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

function bridge(url, token, allowed, { oauthConfig = null, tokenLimiter = null, allowRemoteOAuth = false } = {}) {
  const api = express.Router();
  api.use((req, res, next) => {
    const clientAuth = req.get('authorization');
    const isRemoteOAuth = Boolean(allowRemoteOAuth && oauthConfig && clientAuth);
    if (!isRemoteOAuth && (!sameHost(req) || req.get('sec-fetch-site') === 'cross-site')) {
      res.locals.score?.(2);
      return res.status(403).json({ error: 'origin_denied' });
    }
    if (isRemoteOAuth && req.get('origin') !== undefined && !sameHost(req)) {
      res.locals.score?.(2);
      return res.status(403).json({ error: 'origin_denied' });
    }
    next();
  });
  const requestLimit = routeLimit();
  api
    .route('/')
    .post(requestLimit, express.json({ limit, inflate: false }), forward)
    .delete(requestLimit, forward)
    // Streamable HTTP permits 405 when the server does not push unsolicited events.
    .get((req, res) => {
      // The SDK checks for an optional SSE stream on every new session.
      res.locals.mcpStreamUnsupported = req.method === 'GET';
      res.set('Allow', 'POST, DELETE').status(405).end();
    });
  async function forward(req, res) {
    const clientAuth = req.get('authorization');
    const isRemoteOAuth = Boolean(allowRemoteOAuth && oauthConfig && clientAuth);

    if (isRemoteOAuth && tokenLimiter) {
      const rate = tokenLimiter.check(`oauth:${clientAuth}`);
      if (!rate.allowed) {
        return res
          .set('Retry-After', String(rate.retryAfterSeconds))
          .set('Cache-Control', 'no-store')
          .status(429)
          .json({ error: 'token_rate_limited' });
      }
    }

    const headers = new Headers({
      // Forward Authorization untouched for Remote MCP OAuth; otherwise inject server-side boot token.
      Authorization: isRemoteOAuth ? clientAuth : 'Bearer ' + token,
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
        res.locals.score?.(4);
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
    for (const header of ['content-type', 'mcp-session-id', 'mcp-protocol-version', 'retry-after', 'www-authenticate']) {
      if (result.headers.has(header)) res.set(header, result.headers.get(header));
    }
    if (
      result.status === 401 &&
      oauthConfig &&
      !(result.headers.get('www-authenticate') ?? '').includes('resource_metadata=')
    ) {
      const challenge =
        typeof securityActions.oauthChallengeHeader === 'function'
          ? securityActions.oauthChallengeHeader(
              `${oauthConfig.publicBaseUrl}/.well-known/oauth-protected-resource`
            )
          : `Bearer resource_metadata="${oauthConfig.publicBaseUrl}/.well-known/oauth-protected-resource"`;
      res.set('WWW-Authenticate', challenge);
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

  // `/healthz` is always exempt from the anti-scan gate.
  app.get('/healthz', (req, res) => res.type('text').send('ok\n'));

  const oauthConfig = buildOAuthMetadataConfig(env, {
    allowLoopbackHttp: env.OAUTH_ALLOW_LOOPBACK_HTTP === 'true',
  });
  const maxRequests = Number(env.MCP_TOKEN_RATE_LIMIT ?? 60);
  if (!Number.isSafeInteger(maxRequests) || maxRequests < 1) throw new Error('Invalid MCP_TOKEN_RATE_LIMIT');
  const tokenLimiter = new TokenRateLimiter({ maxRequests });
  app.use(accessControl(env));

  // RFC 9728 & RFC 8414 OAuth discovery for Remote MCP (Frente 7)
  const serveOAuthMeta = (kind) => (req, res) => {
    if (!oauthConfig) {
      return res.set('Cache-Control', 'no-store').status(503).json({
        status: 'NOT_CONFIGURED',
        error: 'oauth_not_configured',
        message: 'Remote MCP OAuth provider is not configured.',
      });
    }
    const payload = kind === 'protected'
      ? securityActions.protectedResourceMetadata(oauthConfig)
      : oauthConfig.authorizationServer;
    return res.set('Cache-Control', 'public, max-age=300').json(payload);
  };
  app.get('/.well-known/oauth-protected-resource', serveOAuthMeta('protected'));
  app.get('/.well-known/oauth-protected-resource/mcp', serveOAuthMeta('protected'));
  app.get('/.well-known/oauth-authorization-server', serveOAuthMeta('authorization'));

  app.get('/api/demo-config', (req, res) => res.json(config));

  const token = randomBytes(32).toString('hex');
  const plans = oauthConfig?.plans;
  const runtime = createSecurityActionRuntime({
    publicDemo: true,
    jevProvider: new MockTypeSafeJevProvider(),
    dbPath: ':memory:',
    plans,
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
    const staticTokens = {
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
    };
    const options = {
      host: '127.0.0.1',
      maxRequestBodyBytes: limit,
      rateLimit: { maxRequests: 6000, windowMs: 60000 },
      tokens: staticTokens,
    };
    const mcpOptions = { ...options, port: Number(env.MCP_PORT ?? 3847) };
    if (oauthConfig) {
      delete mcpOptions.tokens;
      mcpOptions.authenticateToken = securityActions.combineAuthenticators(
        staticTokens, securityActions.createOAuthAuthenticator(oauthConfig.auth, { plans })
      );
      mcpOptions.wwwAuthenticate = securityActions.oauthChallengeHeader(
        oauthConfig.publicBaseUrl + '/.well-known/oauth-protected-resource'
      );
    }
    const consoleCatalog = agentCatalog(runtime.engine, { portable: false });
    mcp = await startMcpHttpServer(consoleCatalog, mcpOptions);
    const catalog = agentCatalog(runtime.engine);
    agents = await startMcpHttpServer(catalog, { ...options, port: 0 });
    const allowedAgentTools = new Set(catalog.list().map((tool) => tool.id));
    const allowedMcpTools = new Set(consoleCatalog.list().map((tool) => tool.id));
    app.use(config.agentUrl, bridge(agents.url, token, allowedAgentTools));
    app.use(
      '/mcp',
      bridge(mcp.url, token, allowedMcpTools, {
        oauthConfig,
        tokenLimiter,
        allowRemoteOAuth: true,
      })
    );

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
