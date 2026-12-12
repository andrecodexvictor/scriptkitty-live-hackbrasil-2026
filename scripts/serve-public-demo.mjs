import { MockTypeSafeJevProvider } from '@script-kitty/jev-judge';
import express from 'express';
import { createHmac, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import * as securityActions from '@script-kitty/security-actions';
import { agentCatalog } from './edge/agent-catalog.mjs';
import { accessControl } from './edge/access.mjs';

const { createSecurityActionRuntime, startMcpHttpServer } = securityActions;

const limit = 65536;
const DEFAULT_NPM_PROXY_CIDRS = ['198.51.100.1/32'];
const EXTRA_ROBOT_PATHS = [
  '/index.md',
  '/.well-known/oauth-protected-resource',
  '/.well-known/oauth-protected-resource/mcp',
  '/.well-known/oauth-authorization-server',
];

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

function parseCidrListEnv(raw, fallback = []) {
  if (!raw || !String(raw).trim()) return [...fallback];
  return String(raw)
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean);
}

function parseScanGateMode(raw) {
  const value = String(raw ?? 'OBSERVE').trim().toUpperCase();
  if (value === 'OBSERVE' || value === 'SUSPECT' || value === 'ALL') return value;
  throw new Error(`Invalid SCAN_GATE_MODE '${raw}': expected OBSERVE, SUSPECT, or ALL`);
}

function resolveGateKey(rawHex) {
  const trimmed = String(rawHex ?? '').trim();
  if (!trimmed) return randomBytes(32);
  if (!/^[0-9a-fA-F]{64,}$/.test(trimmed) || trimmed.length % 2 !== 0) {
    throw new Error('SCAN_GATE_KEY_HEX must be at least 32 bytes (64+ even hex chars)');
  }
  return Buffer.from(trimmed, 'hex');
}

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
  return parsed.toString().replace(/\/+$/, '');
}

/**
 * Builds RFC 9728 (`oauth-protected-resource`) and RFC 8414 (`oauth-authorization-server`)
 * metadata from env vars. Returns `null` (fail-closed NOT_CONFIGURED) when `OAUTH_ISSUER` is unset.
 */
export function buildOAuthMetadataConfig(env = process.env, { allowLoopbackHttp = false } = {}) {
  const issuer = parseOptionalHttpsUrl(env.OAUTH_ISSUER, 'OAUTH_ISSUER', { allowLoopbackHttp });
  if (!issuer) return null;

  const publicBaseUrl =
    parseOptionalHttpsUrl(env.PUBLIC_BASE_URL ?? env.SITE_ORIGIN, 'PUBLIC_BASE_URL', {
      allowLoopbackHttp,
    }) ?? 'https://scriptkitty.live';
  const resource =
    parseOptionalHttpsUrl(env.OAUTH_AUDIENCE, 'OAUTH_AUDIENCE', { allowLoopbackHttp }) ??
    `${publicBaseUrl}/mcp`;
  const jwksUri =
    parseOptionalHttpsUrl(env.OAUTH_JWKS_URL ?? env.OAUTH_JWKS_URI, 'OAUTH_JWKS_URL', {
      allowLoopbackHttp,
    }) ?? `${issuer}/.well-known/jwks.json`;
  const authorizationEndpoint =
    parseOptionalHttpsUrl(env.OAUTH_AUTHORIZATION_ENDPOINT, 'OAUTH_AUTHORIZATION_ENDPOINT', {
      allowLoopbackHttp,
    }) ?? `${issuer}/authorize`;
  const tokenEndpoint =
    parseOptionalHttpsUrl(env.OAUTH_TOKEN_ENDPOINT, 'OAUTH_TOKEN_ENDPOINT', {
      allowLoopbackHttp,
    }) ?? `${issuer}/oauth/token`;
  const registrationEndpoint = parseOptionalHttpsUrl(
    env.OAUTH_REGISTRATION_ENDPOINT,
    'OAUTH_REGISTRATION_ENDPOINT',
    { allowLoopbackHttp }
  );

  const scopesSupported = [
    'security:status',
    'security:analyze',
    'security:read',
    'security:judge',
    'security:remediate',
  ];

  return {
    issuer,
    resource,
    publicBaseUrl,
    protectedResource: {
      resource,
      authorization_servers: [issuer],
      bearer_methods_supported: ['header'],
      scopes_supported: scopesSupported,
    },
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

/**
 * Resolves the scan-gate subject from an HTTP request.
 * - Nginx Proxy Manager (`198.51.100.1` by default) always resolves to `{ kind: 'unattributed' }`.
 * - Team proxies in `TRUSTED_PROXY_CIDRS` may supply `CF-Connecting-IP`.
 * - Any other peer uses its socket address and ignores `CF-Connecting-IP`.
 */
export function createSubjectResolver(
  scanGateMod,
  { trustedProxyCidrs = [], unattributedProxyCidrs = DEFAULT_NPM_PROXY_CIDRS } = {}
) {
  const { buildCidrList, inCidrList, parseAddress } = scanGateMod;
  const trustedList = trustedProxyCidrs.length ? buildCidrList(trustedProxyCidrs) : undefined;
  const unattributedList = unattributedProxyCidrs.length
    ? buildCidrList(unattributedProxyCidrs)
    : undefined;

  return function resolveSubject(req) {
    const peer = parseAddress(String(req.socket?.remoteAddress ?? ''));
    if (!peer) return { kind: 'unattributed' };
    if (inCidrList(unattributedList, peer)) return { kind: 'unattributed' };
    if (inCidrList(trustedList, peer)) {
      const raw = req.headers?.['cf-connecting-ip'];
      const first = Array.isArray(raw) ? raw[0] : raw;
      const cfIp = typeof first === 'string' ? parseAddress(first) : undefined;
      return cfIp ? { kind: 'network', address: cfIp } : { kind: 'unattributed' };
    }
    return { kind: 'network', address: peer };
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

async function loadScanGateModule() {
  try {
    return await import('@script-kitty/runtime-guardian/scan-gate');
  } catch {
    return null;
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
  api
    .route('/')
    .post(express.json({ limit, inflate: false }), forward)
    .delete(forward)
    // Streamable HTTP permits 405 when the server does not push unsolicited events.
    .get((req, res) => res.set('Allow', 'POST, DELETE').status(405).end());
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

function isPublicDemoToolAllowed(toolId) {
  if (typeof toolId !== 'string') return false;
  if (toolId.startsWith('security.kali.')) return false;
  // Never expose external issue/notification write tools in the unauthenticated public demo.
  if (toolId === 'security.tasks.sync') return false;
  return true;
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
  const gateKey = resolveGateKey(env.SCAN_GATE_KEY_HEX);
  const tokenLimiter = new TokenRateLimiter({
    maxRequests: Number(env.MCP_TOKEN_RATE_LIMIT ?? 60) || 60,
    windowMs: 60_000,
    key: gateKey,
  });

  const scanGateMod = await loadScanGateModule();
  let gatePruneTimer;
  if (scanGateMod) {
    const trustedProxyCidrs = parseCidrListEnv(env.TRUSTED_PROXY_CIDRS);
    const unattributedProxyCidrs = parseCidrListEnv(env.NPM_PROXY_CIDRS, DEFAULT_NPM_PROXY_CIDRS);
    const resolveSubject = createSubjectResolver(scanGateMod, {
      trustedProxyCidrs,
      unattributedProxyCidrs,
    });
    const trustedList = trustedProxyCidrs.length
      ? scanGateMod.buildCidrList(trustedProxyCidrs)
      : undefined;
    const npmList = unattributedProxyCidrs.length
      ? scanGateMod.buildCidrList(unattributedProxyCidrs)
      : undefined;

    const gate = new scanGateMod.ScanGate({
      key: gateKey,
      mode: parseScanGateMode(env.SCAN_GATE_MODE ?? env.CERBERUS_MODE ?? 'OBSERVE'),
      exemptPaths: ['/healthz'],
      robotPaths: [...scanGateMod.DEFAULT_ROBOT_PATHS, ...EXTRA_ROBOT_PATHS],
    });

    const isSecureCookie = (req) => {
      if (env.PUBLIC_HTTPS === 'true') return true;
      const peer = scanGateMod.parseAddress(String(req.socket?.remoteAddress ?? ''));
      if (!peer) return false;
      if (!scanGateMod.inCidrList(trustedList, peer) && !scanGateMod.inCidrList(npmList, peer)) {
        return false;
      }
      return String(req.headers['x-forwarded-proto'] ?? '').toLowerCase() === 'https';
    };

    const guarded = scanGateMod.protectWithScanGate({
      gate,
      resolveSubject,
      secureCookie: isSecureCookie,
      exposeStats: false,
      handleApplication: (_req, res) => {
        res.locals.__gateNext?.();
      },
    });

    app.use((req, res, next) => {
      res.locals.score = () => {};
      // `/mcp` and `/agent/mcp` enter the gate as machine routes: exempt from PoW challenges, still scored.
      if (req.path === '/mcp' || req.path === config.agentUrl) {
        const subject = resolveSubject(req);
        const decision = gate.inspect({
          subject,
          method: req.method,
          path: req.path,
          userAgent: req.get('user-agent'),
        });
        if (decision.action === 'RESTRICT') {
          return res
            .set('Retry-After', String(decision.retryAfterSeconds ?? 60))
            .set('Cache-Control', 'no-store')
            .status(429)
            .json({ error: 'restricted' });
        }
        res.once('finish', () => gate.record(subject, req.path, res.statusCode));
        return next();
      }

      res.locals.__gateNext = next;
      void guarded(req, res).catch(next);
    });

    gatePruneTimer = setInterval(() => {
      gate.prune();
      tokenLimiter.prune();
    }, 60_000);
    gatePruneTimer.unref();
  } else {
    app.use(accessControl({ ...env, CERBERUS_MODE: env.CERBERUS_MODE ?? 'observe' }));
    gatePruneTimer = setInterval(() => tokenLimiter.prune(), 60_000);
    gatePruneTimer.unref();
  }

  // RFC 9728 & RFC 8414 OAuth discovery for Remote MCP (Frente 7)
  const serveOAuthMeta = (kind) => (req, res) => {
    if (!oauthConfig) {
      return res.set('Cache-Control', 'no-store').status(503).json({
        status: 'NOT_CONFIGURED',
        error: 'oauth_not_configured',
        message: 'Remote MCP OAuth provider is not configured (set OAUTH_ISSUER).',
      });
    }
    const payload =
      kind === 'protected'
        ? typeof securityActions.protectedResourceMetadata === 'function'
          ? securityActions.protectedResourceMetadata({
              resource: oauthConfig.resource,
              issuer: oauthConfig.issuer,
            })
          : oauthConfig.protectedResource
        : oauthConfig.authorizationServer;
    return res.set('Cache-Control', 'public, max-age=300').json(payload);
  };
  app.get('/.well-known/oauth-protected-resource', serveOAuthMeta('protected'));
  app.get('/.well-known/oauth-protected-resource/mcp', serveOAuthMeta('protected'));
  app.get('/.well-known/oauth-authorization-server', serveOAuthMeta('authorization'));

  app.get('/api/demo-config', (req, res) => res.json(config));

  const token = randomBytes(32).toString('hex');
  const plans =
    typeof securityActions.PlanLedger === 'function' ? new securityActions.PlanLedger() : undefined;
  const runtimeOptions = {
    publicDemo: true,
    jevProvider: new MockTypeSafeJevProvider(),
    dbPath: ':memory:',
  };
  if (typeof securityActions.integrationsFromEnv === 'function') {
    runtimeOptions.integrations = securityActions.integrationsFromEnv(env);
  }
  if (plans) {
    runtimeOptions.plans = plans;
  }
  const runtime = createSecurityActionRuntime(runtimeOptions);

  let mcp, agents, server;
  const close = async () => {
    if (gatePruneTimer) clearInterval(gatePruneTimer);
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
    const engineOAuthCfg =
      typeof securityActions.oauthConfigFromEnv === 'function'
        ? securityActions.oauthConfigFromEnv(env)
        : undefined;
    const mcpOptions = { ...options, port: Number(env.MCP_PORT ?? 3847) };
    if (
      engineOAuthCfg &&
      typeof securityActions.createOAuthAuthenticator === 'function' &&
      typeof securityActions.combineAuthenticators === 'function'
    ) {
      delete mcpOptions.tokens;
      mcpOptions.authenticateToken = securityActions.combineAuthenticators(
        staticTokens,
        securityActions.createOAuthAuthenticator(engineOAuthCfg, { plans })
      );
      if (oauthConfig && typeof securityActions.oauthChallengeHeader === 'function') {
        mcpOptions.wwwAuthenticate = securityActions.oauthChallengeHeader(
          `${oauthConfig.publicBaseUrl}/.well-known/oauth-protected-resource`
        );
      }
    }
    mcp = await startMcpHttpServer(runtime.engine, mcpOptions);
    const catalog = agentCatalog(runtime.engine);
    agents = await startMcpHttpServer(catalog, { ...options, port: 0 });
    const allowedAgentTools = new Set(
      catalog
        .list()
        .map((tool) => tool.id)
        .filter((id) => !id.endsWith('tasks_sync'))
    );
    const allowedMcpTools = new Set(
      runtime.engine
        .list()
        .map((c) => c.id)
        .filter(isPublicDemoToolAllowed)
    );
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
