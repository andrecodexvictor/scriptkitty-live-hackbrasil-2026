import { MockTypeSafeJevProvider, resolveDefaultJevProvider } from '@script-kitty/jev-judge';
import express from 'express';
import { createHmac, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import * as securityActions from '@script-kitty/security-actions';
import { agentCatalog } from './edge/agent-catalog.mjs';
import { accessControl, routeLimit } from './edge/access.mjs';
import { createMcpAdminRouter } from './mcp-admin.mjs';
import { createApprovalRouter } from './edge/approval-page.mjs';
import { createPortalRouter } from './edge/portal-pages.mjs';
import { createAsaasWebhookRouter, createSignupRouter } from './edge/billing-pages.mjs';
import { rateLimit } from 'express-rate-limit';

const { createSecurityActionRuntime, startMcpHttpServer } = securityActions;

const limit = 65536;
// Production accepts a customer graph (up to 200 kB) plus its JSON-RPC envelope.
const productionLimit = 262144;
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

// SERVICE_MODE=lab (default): public demo, anonymous visitors use the synthetic tenant.
// SERVICE_MODE=production: every MCP call needs a customer credential and records are kept on disk.
export function serviceSettings(env = process.env) {
  const mode = String(env.SERVICE_MODE ?? 'lab').trim().toLowerCase();
  if (mode !== 'lab' && mode !== 'production') throw new Error('SERVICE_MODE must be "lab" or "production"');
  const dataDir = env.SERVICE_DATA_DIR?.trim() ? path.resolve(env.SERVICE_DATA_DIR.trim()) : null;
  if (mode === 'production' && !dataDir) throw new Error('SERVICE_MODE=production exige SERVICE_DATA_DIR');
  return { production: mode === 'production', dataDir };
}

// Customer content (graphs, analyses, findings queued for delivery) is encrypted before it is
// written to disk. Production refuses to start without the secret: a server that would store a
// customer's graph in clear text must not come up. DATA_ENCRYPTION_SECRET_PREVIOUS (comma
// separated) keeps old values readable during a rotation; they are resealed at startup.
export function buildAtRestCipher(env, service) {
  if (!service.production) return undefined;
  const secret = env.DATA_ENCRYPTION_SECRET?.trim();
  const minimum = securityActions.AT_REST_SECRET_MIN_LENGTH;
  if (!secret) throw new Error('SERVICE_MODE=production exige DATA_ENCRYPTION_SECRET');
  if (secret.length < minimum) throw new Error(`DATA_ENCRYPTION_SECRET precisa ter pelo menos ${minimum} caracteres`);
  const previousSecrets = String(env.DATA_ENCRYPTION_SECRET_PREVIOUS ?? '').split(',').map((item) => item.trim()).filter(Boolean);
  if (previousSecrets.some((item) => item.length < minimum)) {
    throw new Error(`DATA_ENCRYPTION_SECRET_PREVIOUS precisa ter pelo menos ${minimum} caracteres em cada valor`);
  }
  return securityActions.createAtRestCipher({ secret, previousSecrets });
}

// Retention: with DATA_RETENTION_DAYS set, production deletes graphs, analyses and deliveries older
// than that many days, for every customer, whatever the plan's history says. Unset keeps today's
// behaviour (only the plan's history applies, and only to stored graphs).
export function retentionDays(env, service) {
  const raw = env.DATA_RETENTION_DAYS?.trim();
  if (!service.production || !raw) return null;
  const days = Number(raw);
  if (!Number.isInteger(days) || days < 1 || days > 3650) {
    throw new Error('DATA_RETENTION_DAYS precisa ser um número inteiro de dias entre 1 e 3650');
  }
  return days;
}

// Deletes what is older than the retention period. Logs counts only, never content.
export function purgeExpired({ days, now = () => new Date(), store, customerGraphs, deliveries, log = console.log }) {
  const cutoff = new Date(now().getTime() - days * 86_400_000).toISOString();
  const analyses = store.purgeBefore(cutoff);
  const removed = {
    analyses: analyses.security_analyses ?? 0,
    derived: Object.entries(analyses).reduce((sum, [table, count]) => sum + (table === 'security_analyses' ? 0 : count), 0),
    graphs: customerGraphs?.purgeAllBefore(cutoff) ?? 0,
    deliveries: deliveries?.purgeBefore(cutoff) ?? 0,
  };
  if (Object.values(removed).some((count) => count > 0)) log('retention_purge', JSON.stringify({ cutoff, ...removed }));
  return { cutoff, ...removed };
}

// The advisory judge is simulated unless production has a provider key. The anonymous LAB demo
// never calls an external provider: visitors must not spend the operator's credits.
export function buildJudgeProvider(env = process.env, { production = false } = {}) {
  const apiKey = env.TYPESAFE_API_KEY?.trim();
  if (!production || !apiKey) return new MockTypeSafeJevProvider();
  if (apiKey.length < 16) throw new Error('TYPESAFE_API_KEY parece inválida (menos de 16 caracteres)');
  const baseURL = parseOptionalHttpsUrl(env.TYPESAFE_BASE_URL, 'TYPESAFE_BASE_URL', {
    allowLoopbackHttp: env.TYPESAFE_ALLOW_LOOPBACK_HTTP === 'true',
  });
  return resolveDefaultJevProvider({ apiKey, baseURL });
}

// The customer area (sign-in by emailed link) exists only in production, with managed keys and
// every setting present. A half configuration refuses to start.
export function buildAccountService(env, service, { fetchImpl, managedKeys } = {}) {
  const secret = env.PORTAL_SECRET?.trim();
  if (!service.production || !secret) return undefined;
  if (secret.length < 32) throw new Error('PORTAL_SECRET precisa ter pelo menos 32 caracteres');
  const missing = ['PUBLIC_BASE_URL', 'RESEND_API_KEY', 'RESEND_FROM'].filter((name) => !env[name]?.trim());
  if (missing.length > 0) throw new Error(`PORTAL_SECRET exige ${missing.join(', ')}`);
  if (!managedKeys) throw new Error('PORTAL_SECRET exige chaves gerenciadas (MCP_KEY_HASH_SECRET e MCP_ACCESS_DB_PATH)');
  const publicBaseUrl = parseOptionalHttpsUrl(env.PUBLIC_BASE_URL, 'PUBLIC_BASE_URL', {
    allowLoopbackHttp: env.PUBLIC_BASE_URL_ALLOW_LOOPBACK_HTTP === 'true',
  });
  return new securityActions.AccountService({
    dbPath: path.join(service.dataDir, 'accounts.sqlite'),
    secret,
    publicBaseUrl,
    email: { apiKey: env.RESEND_API_KEY.trim(), from: env.RESEND_FROM.trim() },
    fetchImpl,
  });
}

// Self-service subscriptions billed through Asaas exist only in production, on top of the customer
// area. The environment defaults to the Asaas sandbox: charging real money takes ASAAS_ENV=production.
export function buildBillingService(env, service, { fetchImpl, accounts, store, plans } = {}) {
  const apiKey = env.ASAAS_API_KEY?.trim();
  if (!service.production || !apiKey) return undefined;
  if (!accounts) throw new Error('ASAAS_API_KEY exige a área do cliente (PORTAL_SECRET)');
  const webhookToken = env.ASAAS_WEBHOOK_TOKEN?.trim() ?? '';
  if (webhookToken.length < 32 || /\s/.test(webhookToken)) throw new Error('ASAAS_WEBHOOK_TOKEN precisa ter pelo menos 32 caracteres, sem espaços');
  if (webhookToken === apiKey) throw new Error('ASAAS_WEBHOOK_TOKEN não pode ser a chave da API');
  const environment = env.ASAAS_ENV?.trim() || 'sandbox';
  if (environment !== 'sandbox' && environment !== 'production') throw new Error('ASAAS_ENV deve ser sandbox ou production');
  const billing = new securityActions.BillingService({
    dbPath: path.join(service.dataDir, 'billing.sqlite'),
    secret: env.PORTAL_SECRET.trim(),
    publicBaseUrl: accounts.publicBaseUrl,
    email: { apiKey: env.RESEND_API_KEY.trim(), from: env.RESEND_FROM.trim() },
    asaas: new securityActions.AsaasClient({ apiKey, environment, fetchImpl }),
    accounts, store, plans, fetchImpl,
  });
  return { billing, webhookToken, sandbox: environment === 'sandbox' };
}

// Deliveries to a customer's Linear or Slack exist only in production and only when every piece
// is configured: a secret to encrypt customer credentials, the public address used in approval
// links and a sender for the approval email. A half configuration refuses to start.
export function buildDeliveryService(env, service, { fetchImpl, cipher } = {}) {
  const secret = env.INTEGRATIONS_SECRET?.trim();
  if (!service.production || !secret) return undefined;
  if (secret.length < 32) throw new Error('INTEGRATIONS_SECRET precisa ter pelo menos 32 caracteres');
  const missing = ['PUBLIC_BASE_URL', 'RESEND_API_KEY', 'RESEND_FROM'].filter((name) => !env[name]?.trim());
  if (missing.length > 0) throw new Error(`INTEGRATIONS_SECRET exige ${missing.join(', ')}`);
  const publicBaseUrl = parseOptionalHttpsUrl(env.PUBLIC_BASE_URL, 'PUBLIC_BASE_URL', {
    allowLoopbackHttp: env.PUBLIC_BASE_URL_ALLOW_LOOPBACK_HTTP === 'true',
  });
  return new securityActions.DeliveryService({
    dbPath: path.join(service.dataDir, 'deliveries.sqlite'),
    secret,
    publicBaseUrl,
    email: { apiKey: env.RESEND_API_KEY.trim(), from: env.RESEND_FROM.trim() },
    fetchImpl,
    cipher,
  });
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
  if (parsed.username || parsed.password || parsed.hash || parsed.search)
    throw new Error('Invalid OAuth URL for ' + label);
  return trimmed;
}

export function buildOAuthMetadataConfig(env = process.env, { allowLoopbackHttp = false, usageStore } = {}) {
  const auth = securityActions.oauthConfigFromEnv(env);
  if (!auth || !env.OAUTH_TENANT_PLANS?.trim()) return null;
  const assignments = JSON.parse(env.OAUTH_TENANT_PLANS);
  if (!assignments || Array.isArray(assignments) || typeof assignments !== 'object' ||
      Object.keys(assignments).some(id => !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id) || id === 'payments-lab') ||
      Object.values(assignments).some(plan => typeof plan !== 'string'))
    throw new Error('Invalid OAUTH_TENANT_PLANS');
  // The anonymous LAB demo (payments-lab) is operator-owned: not charged, and still refused remote MCP.
  const plans = new securityActions.PlanLedger({ assignments, unmeteredTenants: ['payments-lab'], usageStore });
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

export class TokenRateLimiter {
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
        // The key is an unauthenticated header: refusing new keys when full would let random bearer
        // strings lock every real token out. Evict the oldest bucket instead; the edge per-IP limit
        // and the engine's per-principal limit still apply.
        if (this.buckets.size >= this.maxBuckets) this.buckets.delete(this.buckets.keys().next().value);
      }
      this.buckets.delete(id);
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

// Must match the engine's session TTL (passed explicitly below).
const SESSION_TTL_MS = 900_000;

const MAX_MCP_SESSIONS = 512;

// Caps open MCP sessions per client and per network so no visitor can take all engine slots.
// A client at its cap reuses its own oldest slot (page reloads, shared venue Wi-Fi); a network at
// its cap is refused. ponytail: an attacker needs MAX_MCP_SESSIONS / perNetwork distinct networks.
export class SessionQuota {
  constructor({ perClient = 32, perNetwork = 96, ttlMs = SESSION_TTL_MS } = {}) {
    Object.assign(this, { perClient, perNetwork, ttlMs });
    this.sessions = new Map();
  }

  // ponytail: O(open sessions) scan, bounded by MAX_MCP_SESSIONS.
  admit(owner, now = Date.now()) {
    let client = 0;
    let network = 0;
    let oldest;
    for (const [id, s] of this.sessions) {
      if (now - s.seen >= this.ttlMs) this.sessions.delete(id);
      else {
        if (s.key === owner.key) {
          client++;
          if (!oldest || s.seen < this.sessions.get(oldest).seen) oldest = id;
        }
        if (s.network === owner.network) network++;
      }
    }
    if (client >= this.perClient) return { ok: true, evict: oldest };
    return { ok: network < this.perNetwork };
  }

  add(id, owner, now = Date.now()) {
    this.sessions.set(id, { key: owner.key, network: owner.network, seen: now });
  }

  touch(id, now = Date.now()) {
    const session = this.sessions.get(id);
    if (session) session.seen = now;
  }

  remove(id) {
    this.sessions.delete(id);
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

function bridge(url, token, allowed, { oauthConfig = null, tokenLimiter = null, allowRemoteOAuth = false, managedKeysConfigured = false, requireCredential = false, bodyLimit = limit } = {}) {
  const challenge = () => oauthConfig
    ? securityActions.oauthChallengeHeader(`${oauthConfig.publicBaseUrl}/.well-known/oauth-protected-resource`)
    : 'Bearer realm="ScriptKitty MCP"';
  const api = express.Router();
  const quota = new SessionQuota();
  const tokenOwner = (clientAuth) => {
    const key = 'oauth:' + createHmac('sha256', token).update(clientAuth).digest('hex').slice(0, 32);
    return { key, network: key };
  };
  api.use((req, res, next) => {
    const clientAuth = req.get('authorization');
    // Production: no anonymous path. The server-side boot token is never lent to a caller.
    if (requireCredential && !clientAuth) {
      res.locals.score?.(1);
      return res.set('WWW-Authenticate', challenge()).set('Cache-Control', 'no-store').status(401).json({ error: 'unauthorized' });
    }
    const isRemoteOAuth = Boolean(allowRemoteOAuth && (oauthConfig || managedKeysConfigured) && clientAuth);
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
    .post(requestLimit, express.json({ limit: bodyLimit, inflate: false }), forward)
    .delete(requestLimit, forward)
    // Streamable HTTP permits 405 when the server does not push unsolicited events.
    .get((req, res) => {
      // The SDK checks for an optional SSE stream on every new session.
      res.locals.mcpStreamUnsupported = req.method === 'GET';
      res.set('Allow', 'POST, DELETE').status(405).end();
    });
  async function forward(req, res) {
    const clientAuth = req.get('authorization');
    const isRemoteOAuth = Boolean(allowRemoteOAuth && (oauthConfig || managedKeysConfigured) && clientAuth);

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
    // A valid OAuth token owns its sessions; anonymous visitors own theirs by edge address and network.
    const owner = isRemoteOAuth ? tokenOwner(clientAuth) : res.locals.visit?.origin ?? { key: 'unattributed', network: 'unattributed' };
    let opening = false;
    if (req.method === 'POST') {
      if (!req.body || Array.isArray(req.body) || typeof req.body.method !== 'string')
        return res.status(400).json({ error: 'invalid_request' });
      if (req.body.method === 'tools/call' && !allowed.has(req.body.params?.name)) {
        res.locals.score?.(4);
        return res.status(403).json({ error: 'tool_disabled' });
      }
      opening = req.body.method === 'initialize';
      if (opening) {
        const slot = quota.admit(owner);
        if (!slot.ok) {
          res.locals.score?.(1);
          return res.set('Retry-After', '60').status(429).json({ error: 'session_quota_exceeded' });
        }
        if (slot.evict) {
          quota.remove(slot.evict);
          // Same credentials that opened it, so the engine accepts the close.
          await fetch(url, {
            method: 'DELETE',
            headers: { Authorization: headers.get('Authorization'), 'mcp-session-id': slot.evict },
            redirect: 'error',
            signal: AbortSignal.timeout(5000),
          }).catch(() => {});
        }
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
    const sessionId = result.headers.get('mcp-session-id') ?? req.get('mcp-session-id');
    if (sessionId && result.ok) {
      if (req.method === 'DELETE') quota.remove(sessionId);
      else if (opening) quota.add(sessionId, owner);
      else quota.touch(sessionId);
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
      // serve-static hands a filesystem path: backslashes on Windows.
      const hashed = /\/assets\/[^/]+-[\w-]{8,}\.(js|css)$/.test(file.replaceAll('\\', '/'));
      res.setHeader('Cache-Control', hashed ? 'public, max-age=31536000, immutable' : 'no-cache');
    },
  });
}

export async function startPublicDemo(env = process.env, { deliveryFetch } = {}) {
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

  const service = serviceSettings(env);
  const publicConfig = {
    ...config,
    serviceMode: service.production ? 'PRODUCTION' : 'LAB',
    anonymousAccess: !service.production,
  };
  // Usage and audit survive restarts whenever a data directory is configured.
  const serviceStore = service.dataDir
    ? new securityActions.ServiceStore({ dbPath: path.join(service.dataDir, 'service.sqlite') })
    : null;
  const oauthConfig = buildOAuthMetadataConfig(env, {
    allowLoopbackHttp: env.OAUTH_ALLOW_LOOPBACK_HTTP === 'true',
    usageStore: serviceStore ?? undefined,
  });
  const maxRequests = Number(env.MCP_TOKEN_RATE_LIMIT ?? 60);
  if (!Number.isSafeInteger(maxRequests) || maxRequests < 1) throw new Error('Invalid MCP_TOKEN_RATE_LIMIT');
  const tokenLimiter = new TokenRateLimiter({ maxRequests });
  // MCP and OAuth discovery are machine routes: remote clients cannot run the browser PoW worker.
  // They stay rate limited, scored, trapped and banned like any other route.
  app.use(accessControl(env, {
    machinePaths: ['/mcp', config.agentUrl, '/.well-known/oauth-protected-resource',
      '/.well-known/oauth-protected-resource/mcp', '/.well-known/oauth-authorization-server'],
    machinePathPrefixes: ['/api/admin', '/aprovar', '/conta', '/assinar', '/api/billing'],
  }));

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

  app.get('/api/demo-config', (req, res) => res.json(publicConfig));

  const token = randomBytes(32).toString('hex');
  const accessDbPath = env.MCP_ACCESS_DB_PATH?.trim();
  const accessHashSecret = env.MCP_KEY_HASH_SECRET?.trim();
  const adminToken = env.MCP_ADMIN_TOKEN?.trim() || null;
  if (adminToken && adminToken.length < 32) throw new Error('MCP_ADMIN_TOKEN precisa ter pelo menos 32 caracteres');
  // Configuração pela metade não pode passar em silêncio: o painel ficaria fora do ar sem ninguém saber.
  // MCP_ACCESS_DB_PATH sozinho é aceito porque a imagem já traz um caminho padrão no volume.
  if (accessHashSecret && !accessDbPath) throw new Error('MCP_KEY_HASH_SECRET exige MCP_ACCESS_DB_PATH');
  if (adminToken && !accessHashSecret) throw new Error('MCP_ADMIN_TOKEN exige MCP_KEY_HASH_SECRET e MCP_ACCESS_DB_PATH');
  const accessStore = accessDbPath && accessHashSecret
    ? new securityActions.McpAccessStore({ dbPath: accessDbPath, hashSecret: accessHashSecret })
    : null;
  if (service.production && !accessStore && !oauthConfig) {
    serviceStore?.close();
    throw new Error('SERVICE_MODE=production exige chaves gerenciadas (MCP_KEY_HASH_SECRET e MCP_ACCESS_DB_PATH) ou OAuth configurado');
  }
  const plans = oauthConfig?.plans ?? (accessStore
    ? new securityActions.PlanLedger({ unmeteredTenants: ['payments-lab'], usageStore: serviceStore ?? undefined })
    : undefined);
  if (accessStore && plans) accessStore.applyPlanAssignments(plans);
  const atRestCipher = buildAtRestCipher(env, service);
  const keepDays = retentionDays(env, service);
  const deliveries = buildDeliveryService(env, service, { fetchImpl: deliveryFetch, cipher: atRestCipher });
  const recordAudit = (entry) => {
    try {
      serviceStore?.appendAudit(entry);
    } catch (error) {
      console.error('audit_write_failed', error?.message ?? error);
    }
  };
  if (deliveries) {
    app.use('/aprovar', createApprovalRouter({
      deliveries,
      requestLimit: routeLimit(),
      // The human decision is part of the trail: who asked is in the proposal, this is who decided.
      onDecision: ({ tenantId, delivery, decision, durationMs }) => recordAudit({
        timestamp: new Date().toISOString(),
        correlationId: delivery.deliveryId,
        capabilityId: decision === 'approve' ? 'delivery.approved' : 'delivery.rejected',
        principalId: 'approver-email-link',
        tenantId,
        source: 'approval-link',
        status: delivery.status === 'FAILED' ? 'ERROR' : 'SUCCESS',
        ...(delivery.status === 'FAILED' ? { errorCode: 'EXECUTION_FAILED' } : {}),
        durationMs,
        costUnits: 0,
      }),
    }));
  }
  const accounts = buildAccountService(env, service, { fetchImpl: deliveryFetch, managedKeys: Boolean(accessStore) });
  const customerEvent = (source) => ({ tenantId, action }) => recordAudit({
    timestamp: new Date().toISOString(),
    correlationId: randomBytes(8).toString('hex'),
    capabilityId: action,
    principalId: source,
    tenantId,
    source,
    status: 'SUCCESS',
    durationMs: 0,
    costUnits: 0,
  });
  const charging = buildBillingService(env, service, { fetchImpl: deliveryFetch, accounts, store: accessStore, plans });
  const billing = charging?.billing;
  let billingSweep;
  if (charging) {
    // Faturas vencidas há mais de 7 dias suspendem o acesso; o pagamento reativa pelo webhook.
    const sweep = () => {
      for (const tenantId of billing.sweep()) customerEvent('billing')({ tenantId, action: 'billing.access.suspended' });
    };
    sweep();
    billingSweep = setInterval(sweep, 3_600_000);
    billingSweep.unref();
    const fewPerOrigin = () => rateLimit({
      windowMs: 15 * 60_000, limit: 10, legacyHeaders: false,
      keyGenerator: (_req, res) => res.locals.visit.origin.key,
      handler: (_req, res) => res.status(429).type('text').send('Muitos pedidos. Aguarde 15 minutos.\n'),
    });
    app.use('/assinar', createSignupRouter({
      billing,
      planCatalog: securityActions.PLAN_CATALOG,
      trialDays: securityActions.TRIAL_DAYS,
      priceBrl: securityActions.priceBrl,
      sandbox: charging.sandbox,
      requestLimit: routeLimit(),
      signupLimit: fewPerOrigin(),
      onEvent: customerEvent('signup'),
    }));
    app.use('/api/billing/asaas', createAsaasWebhookRouter({
      billing, webhookToken: charging.webhookToken, requestLimit: routeLimit(), afterEvent: sweep,
    }));
  }
  if (accounts) {
    app.use('/conta', createPortalRouter({
      accounts,
      billing,
      store: accessStore,
      plans,
      planCatalog: securityActions.PLAN_CATALOG,
      serviceStore,
      deliveries,
      requestLimit: routeLimit(),
      // Pedidos de link de acesso: 5 a cada 15 minutos por origem.
      loginLimit: rateLimit({
        windowMs: 15 * 60_000, limit: 5, legacyHeaders: false,
        keyGenerator: (_req, res) => res.locals.visit.origin.key,
        handler: (_req, res) => res.status(429).type('text').send('Muitos pedidos de link. Aguarde 15 minutos.\n'),
      }),
      secureCookies: accounts.publicBaseUrl.startsWith('https://'),
      onEvent: customerEvent('customer-area'),
    }));
  }
  app.use('/api/admin', createMcpAdminRouter({
    billing,
    accounts,
    AccountError: securityActions.AccountError,
    deliveries,
    DeliveryError: securityActions.DeliveryError,
    store: accessStore,
    adminToken,
    plans,
    requestLimit: routeLimit(),
    McpAccessError: securityActions.McpAccessError,
    serviceStore,
    serviceMode: publicConfig.serviceMode,
  }));
  // Customer graphs exist only in production: the anonymous LAB demo analyzes fixtures alone.
  const customerGraphs = service.production
    ? new securityActions.CustomerGraphStore({ dbPath: path.join(service.dataDir, 'graphs.sqlite'), cipher: atRestCipher })
    : undefined;
  const runtime = createSecurityActionRuntime({
    customerGraphs,
    // Like customer graphs: the gate is planned for a customer's own routes only in production.
    customerInventories: service.production,
    deliveries,
    publicDemo: true,
    jevProvider: buildJudgeProvider(env, service),
    // The anonymous LAB demo keeps analyses in memory: visitors must not fill the disk.
    dbPath: service.production ? path.join(service.dataDir, 'analyses.sqlite') : ':memory:',
    cipher: atRestCipher,
    plans,
    onAuditEvent: serviceStore
      ? (entry) => {
          if (entry.principalId === 'public-demo') return;
          recordAudit(entry);
        }
      : undefined,
  });

  let retentionSweep;
  if (keepDays !== null) {
    const sweep = () => {
      try {
        purgeExpired({ days: keepDays, store: runtime.store, customerGraphs, deliveries });
      } catch (error) {
        console.error('retention_purge_failed', error?.message ?? error);
      }
    };
    sweep();
    retentionSweep = setInterval(sweep, 6 * 3_600_000);
    retentionSweep.unref();
  }

  let mcp, agents, server;
  const close = async () => {
    clearInterval(retentionSweep);

    if (server?.listening) {
      const stopped = once(server, 'close');
      server.close();
      server.closeAllConnections();
      await stopped;
    }
    await Promise.all([mcp?.close(), agents?.close()]);
    runtime.close();
    customerGraphs?.close();
    clearInterval(billingSweep);
    billing?.close();
    deliveries?.close();
    accounts?.close();
    serviceStore?.close();
  };
  try {
    const staticTokens = service.production ? {} : {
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
      maxRequestBodyBytes: service.production ? productionLimit : limit,
      sessionTtlMs: SESSION_TTL_MS,
      maxSessions: MAX_MCP_SESSIONS,
      rateLimit: { maxRequests: 6000, windowMs: 60000 },
      tokens: staticTokens,
    };
    const mcpOptions = { ...options, port: Number(env.MCP_PORT ?? 3847) };
    if (oauthConfig || accessStore) {
      delete mcpOptions.tokens;
      const oauthAuthenticator = oauthConfig
        ? securityActions.createOAuthAuthenticator(oauthConfig.auth, { plans })
        : null;
      const remoteAuthenticator = async (presented) => {
        const managedPrincipal = accessStore?.authenticateToken(presented) ?? null;
        if (managedPrincipal) return managedPrincipal;
        return oauthAuthenticator ? oauthAuthenticator(presented) : null;
      };
      mcpOptions.authenticateToken = securityActions.combineAuthenticators(staticTokens, remoteAuthenticator);
      mcpOptions.wwwAuthenticate = oauthConfig
        ? securityActions.oauthChallengeHeader(oauthConfig.publicBaseUrl + '/.well-known/oauth-protected-resource')
        : 'Bearer realm="ScriptKitty MCP"';
    }
    const consoleCatalog = agentCatalog(runtime.engine, { portable: false });
    mcp = await startMcpHttpServer(consoleCatalog, mcpOptions);
    const catalog = agentCatalog(runtime.engine, service.production ? { name: 'scriptkitty-live' } : {});
    const agentOptions = { ...options, port: 0 };
    if (service.production) {
      delete agentOptions.tokens;
      agentOptions.authenticateToken = mcpOptions.authenticateToken;
      agentOptions.wwwAuthenticate = mcpOptions.wwwAuthenticate;
    }
    agents = await startMcpHttpServer(catalog, agentOptions);
    const allowedAgentTools = new Set(catalog.list().map((tool) => tool.id));
    const allowedMcpTools = new Set(consoleCatalog.list().map((tool) => tool.id));
    const remote = {
      oauthConfig,
      tokenLimiter,
      allowRemoteOAuth: true,
      managedKeysConfigured: Boolean(accessStore),
      requireCredential: service.production,
      bodyLimit: service.production ? productionLimit : limit,
    };
    app.use(config.agentUrl, bridge(agents.url, token, allowedAgentTools, service.production ? remote : {}));
    app.use(
      '/mcp',
      bridge(mcp.url, token, allowedMcpTools, remote)
    );

    app.get(/^\/admin$/, (req, res) => res.redirect(301, '/admin/'));
    app.use('/admin', site('../apps/ui/dist/admin/'));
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
    return { port: server.address().port, close, serviceMode: publicConfig.serviceMode };
  } catch (error) {
    await close();
    throw error;
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const demo = await startPublicDemo();
  console.log('ScriptKitty Live ' + demo.serviceMode + ' · port ' + demo.port);
  for (const signal of ['SIGTERM', 'SIGINT']) process.once(signal, demo.close);
}
