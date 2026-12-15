import { createHash, timingSafeEqual } from 'node:crypto';
import express from 'express';
import { rateLimit } from 'express-rate-limit';

// Tentativas erradas do token de administração: 10 a cada 15 minutos por origem já identificada pela borda.
// Só respostas 401 contam: erros comuns do administrador (cliente duplicado, por exemplo) não bloqueiam o painel.
function failedAuthLimit() {
  return rateLimit({
    windowMs: 15 * 60_000, limit: 10, legacyHeaders: false, skipSuccessfulRequests: true,
    requestWasSuccessful: (_req, res) => res.statusCode !== 401,
    keyGenerator: (_req, res) => res.locals.visit.origin.key,
    handler: (_req, res) => res.status(429).json({
      error: 'too_many_attempts',
      message: 'Muitas tentativas com token inválido. Aguarde 15 minutos.',
    }),
  });
}

function sameSecret(presented, configured) {
  const left = createHash('sha256').update(presented, 'utf8').digest();
  const right = createHash('sha256').update(configured, 'utf8').digest();
  return timingSafeEqual(left, right);
}

function sameHost(req) {
  const origin = req.get('origin');
  if (origin === undefined) return true;
  try {
    const parsed = new URL(origin);
    return ['https:', 'http:'].includes(parsed.protocol) && parsed.origin === origin && parsed.host === req.get('host');
  } catch {
    return false;
  }
}

function bearer(req) {
  const match = /^Bearer\s+(.+)$/i.exec(req.get('authorization')?.trim() ?? '');
  return match?.[1]?.trim() ?? '';
}

/**
 * Administration is disabled unless both an independent admin token and a configured access store
 * exist. Customer keys never grant access to these routes.
 */
export function createMcpAdminRouter({ store, adminToken, plans, requestLimit, McpAccessError, serviceStore = null, serviceMode = 'LAB', deliveries = null, DeliveryError = null, accounts = null, AccountError = null, billing = null }) {
  const api = express.Router();
  api.use((_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  // O limite vem antes da autenticação: senão tentativas com token errado ficariam sem teto.
  api.use(requestLimit);
  api.use(failedAuthLimit());
  api.use((req, res, next) => {
    if (!store || !adminToken) {
      return res.status(503).json({
        status: 'NOT_CONFIGURED',
        error: 'mcp_admin_not_configured',
        message: 'Configure MCP_ADMIN_TOKEN, MCP_KEY_HASH_SECRET e MCP_ACCESS_DB_PATH.',
      });
    }
    if (!sameHost(req) || req.get('sec-fetch-site') === 'cross-site') {
      return res.status(403).json({ error: 'origin_denied' });
    }
    const credential = bearer(req);
    if (!credential || !sameSecret(credential, adminToken)) {
      res.locals.score?.(2);
      return res.set('WWW-Authenticate', 'Bearer realm="ScriptKitty administration"').status(401).json({ error: 'unauthorized' });
    }
    next();
  });
  api.use(express.json({ limit: 16_384, inflate: false }));

  api.get('/overview', (_req, res) => {
    res.json({
      mode: 'LAB',
      serviceMode,
      productionTested: false,
      externalExecution: false,
      deployAllowed: false,
      mcpPath: '/mcp',
      connections: store.listConnections().map((connection) => ({
        ...connection,
        usage: plans ? plans.usage(connection.tenantId) : null,
        integrations: deliveries ? deliveries.integrationsView(connection.tenantId) : null,
        members: accounts ? accounts.listMembers(connection.tenantId) : [],
        billing: billing ? billing.view(connection.tenantId) : null,
      })),
      deliveriesEnabled: Boolean(deliveries),
      customerAreaEnabled: Boolean(accounts),
      billingEnabled: Boolean(billing),
      keys: store.listKeys(),
      auditDurable: Boolean(serviceStore),
    });
  });

  // Who called what and how it ended. Never inputs, outputs or credentials.
  api.get('/audit', (req, res) => {
    if (!serviceStore) {
      return res.status(503).json({ status: 'NOT_CONFIGURED', error: 'audit_not_configured', message: 'Configure SERVICE_DATA_DIR.' });
    }
    const tenantId = typeof req.query.tenantId === 'string' ? req.query.tenantId : undefined;
    if (tenantId !== undefined && !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(tenantId)) {
      return res.status(400).json({ error: 'invalid_request' });
    }
    const limit = req.query.limit === undefined ? 100 : Number(req.query.limit);
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 500) return res.status(400).json({ error: 'invalid_request' });
    res.json({ entries: serviceStore.listAudit({ tenantId, limit }) });
  });

  api.post('/connections', (req, res, next) => {
    try {
      const connection = store.createConnection({
        name: req.body?.name,
        tenantId: req.body?.tenantId,
        planId: req.body?.planId,
      }, plans);
      res.status(201).json({ connection });
    } catch (error) {
      next(error);
    }
  });

  api.patch('/connections/:id', (req, res, next) => {
    try {
      res.json({ connection: store.setConnectionStatus(req.params.id, req.body?.status) });
    } catch (error) {
      next(error);
    }
  });

  api.post('/connections/:id/keys', (req, res, next) => {
    try {
      const created = store.createKey({
        connectionId: req.params.id,
        name: req.body?.name,
        durationMinutes: req.body?.durationMinutes,
        scopes: req.body?.scopes,
      });
      res.set('Cache-Control', 'no-store').status(201).json({
        ...created,
        mcpPath: '/mcp',
        notice: 'A chave só é exibida esta vez.',
      });
    } catch (error) {
      next(error);
    }
  });

  // Credenciais do Linear e do Slack de um cliente. Entram cifradas e nunca voltam por esta API.
  const tenantOf = (id) => store.listConnections().find((connection) => connection.id === id)?.tenantId;
  const integrations = (handler) => (req, res, next) => {
    if (!deliveries) {
      return res.status(503).json({ status: 'NOT_CONFIGURED', error: 'deliveries_not_configured', message: 'Configure INTEGRATIONS_SECRET, PUBLIC_BASE_URL, RESEND_API_KEY e RESEND_FROM em production.' });
    }
    const tenantId = tenantOf(req.params.id);
    if (!tenantId) return res.status(404).json({ error: 'not_found', message: 'Cliente não encontrado.' });
    try {
      handler(tenantId, req, res);
    } catch (error) {
      next(error);
    }
  };
  api.put('/connections/:id/integrations', integrations((tenantId, req, res) => {
    if (plans && !plans.integrationsAllowed(tenantId)) {
      return res.status(409).json({ error: 'plan_not_included', message: 'O plano deste cliente não inclui integrações.' });
    }
    res.json({ integrations: deliveries.setIntegrations(tenantId, {
      approverEmail: req.body?.approverEmail,
      linear: req.body?.linear ?? null,
      slack: req.body?.slack ?? null,
    }) });
  }));
  api.delete('/connections/:id/integrations', integrations((tenantId, _req, res) => {
    deliveries.removeIntegrations(tenantId);
    res.json({ integrations: null });
  }));
  api.get('/connections/:id/deliveries', integrations((tenantId, _req, res) => {
    res.json({ deliveries: deliveries.list(tenantId) });
  }));

  // Quem do cliente pode entrar na área do cliente. O acesso é por link enviado ao e-mail.
  const members = (handler) => (req, res, next) => {
    if (!accounts) {
      return res.status(503).json({ status: 'NOT_CONFIGURED', error: 'customer_area_not_configured', message: 'Configure PORTAL_SECRET, PUBLIC_BASE_URL, RESEND_API_KEY e RESEND_FROM em production.' });
    }
    const tenantId = tenantOf(req.params.id);
    if (!tenantId) return res.status(404).json({ error: 'not_found', message: 'Cliente não encontrado.' });
    try {
      handler(tenantId, req, res);
    } catch (error) {
      next(error);
    }
  };
  api.post('/connections/:id/members', members((tenantId, req, res) => {
    accounts.addMember(tenantId, req.body?.email);
    res.status(201).json({ members: accounts.listMembers(tenantId) });
  }));
  api.delete('/connections/:id/members', members((tenantId, req, res) => {
    accounts.removeMember(tenantId, req.body?.email);
    res.json({ members: accounts.listMembers(tenantId) });
  }));

  api.post('/keys/:id/revoke', (req, res, next) => {
    try {
      res.json({ key: store.revokeKey(req.params.id) });
    } catch (error) {
      next(error);
    }
  });

  api.use((error, _req, res, _next) => {
    if (AccountError && error instanceof AccountError) {
      return res.status(error.code === 'CONFLICT' ? 409 : 400).json({ error: 'invalid_request', message: error.message });
    }
    if (DeliveryError && error instanceof DeliveryError) {
      return res.status(400).json({ error: 'invalid_request', message: error.message });
    }
    if (error instanceof McpAccessError) {
      return res.status(error.httpStatus).json({ error: error.code, message: error.message });
    }
    if (error?.type === 'entity.parse.failed' || error?.type === 'entity.too.large') {
      return res.status(error.type === 'entity.too.large' ? 413 : 400).json({ error: 'invalid_request' });
    }
    res.status(500).json({ error: 'administration_failed', message: 'Não foi possível concluir a operação de administração.' });
  });
  return api;
}
