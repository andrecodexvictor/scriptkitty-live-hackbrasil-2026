// Área do cliente (`/conta`): consumo do mês, chaves de acesso e destinos do Linear e do Slack.
// A pessoa entra por um link enviado ao e-mail dela. O cliente da sessão vem sempre do cadastro
// no servidor; nenhum formulário escolhe de qual cliente são os dados.
import { createHash, timingSafeEqual } from 'node:crypto';
import express from 'express';
import { rateLimit } from 'express-rate-limit';
import { escapeHtml, page, privatePageHeaders } from './html-page.mjs';

const COOKIE = 'sk_conta';
const MAX_ACTIVE_KEYS = 10;
const DURATIONS = [[1440, '24 horas'], [10080, '7 dias'], [43200, '30 dias'], [129600, '90 dias']];
const SCOPES = [
  ['security:status', 'Ver status', true],
  ['security:read', 'Ler análises e evidências', true],
  ['security:analyze', 'Rodar análises', true],
  ['security:judge', 'Pedir avaliação consultiva (envia um resumo sem segredos a um provedor de IA externo, se houver um configurado)', false],
  ['security:remediate', 'Gerar proposta de correção e pedir entregas no Linear e no Slack (cada entrega espera aprovação)', false],
];
const KEY_STATUS = { active: 'Ativa', expired: 'Expirada', revoked: 'Revogada', connection_suspended: 'Suspensa' };
const DELIVERY_STATUS = {
  PENDING_HUMAN_APPROVAL: 'Aguardando aprovação', SENDING: 'Enviando', REJECTED: 'Recusada',
  EXPIRED: 'Expirada', SENT: 'Entregue', FAILED: 'Falhou',
};
const FLASH = {
  'chave-revogada': 'Chave revogada.',
  'destinos-salvos': 'Destinos salvos. As entregas passam a pedir aprovação por e-mail.',
  'destinos-removidos': 'Destinos removidos.',
  'assinatura-cancelada': 'Assinatura cancelada. Nenhuma nova fatura será gerada.',
};

function cookieValue(req, name) {
  for (const part of (req.get('cookie') ?? '').split(';')) {
    const index = part.indexOf('=');
    if (index > 0 && part.slice(0, index).trim() === name) return part.slice(index + 1).trim();
  }
  return undefined;
}

function sameText(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  const a = createHash('sha256').update(left).digest();
  const b = createHash('sha256').update(right).digest();
  return timingSafeEqual(a, b);
}

const BILLING_STATUS = {
  TRIAL: 'Em período de teste', ACTIVE: 'Em dia', OVERDUE: 'Fatura em atraso',
  SUSPENDED: 'Suspensa por falta de pagamento', CANCELLED: 'Cancelada',
};
const day = (iso) => iso ? escapeHtml(String(iso).slice(0, 10).split('-').reverse().join('/')) : '—';
const date = (iso) => iso ? escapeHtml(String(iso).slice(0, 16).replace('T', ' ')) + ' UTC' : '—';
const number = (value) => Number(value).toLocaleString('pt-BR');

function loginPage(message = '') {
  return page('Área do cliente · ScriptKitty Live', [
    '<h1>Área do cliente</h1>',
    '<p class="muted">Informe o e-mail cadastrado para a sua empresa. Enviamos um link de acesso que vale por 15 minutos.</p>',
    message ? `<p class="status">${escapeHtml(message)}</p>` : '',
    '<form method="post" action="/conta/entrar" class="stack">',
    '<label>E-mail<input type="email" name="email" required maxlength="254" autocomplete="email"></label>',
    '<button class="primary">Enviar link de acesso</button></form>',
  ].join(''));
}

/**
 * `store` (chaves), `plans` (consumo) e `accounts` (sessões) são obrigatórios. `serviceStore`
 * (atividade) e `deliveries` (Linear e Slack) são opcionais: sem eles a seção não aparece.
 */
export function createPortalRouter({
  accounts, store, plans, planCatalog, serviceStore = null, deliveries = null, billing = null,
  requestLimit, loginLimit, secureCookies = true, onEvent = () => {},
}) {
  const router = express.Router();
  router.use(requestLimit);
  // Limite próprio da área do cliente, além do limite geral do servidor: 120 pedidos por minuto por origem.
  router.use(rateLimit({
    windowMs: 60_000, limit: 120, legacyHeaders: false,
    keyGenerator: (req, res) => res.locals.visit?.origin?.key ?? req.ip ?? 'unknown',
  }));
  router.use(privatePageHeaders);
  router.use(express.urlencoded({ extended: false, limit: 4096 }));
  // Um site de terceiros não envia formulários em nome da pessoa.
  router.use((req, res, next) => {
    if (req.method !== 'GET' && req.get('sec-fetch-site') === 'cross-site') return res.status(403).type('text').send('Origem recusada.\n');
    next();
  });

  const cookieFlags = `Path=/conta; HttpOnly; SameSite=Lax${secureCookies ? '; Secure' : ''}`;
  const session = (req) => accounts.session(cookieValue(req, COOKIE));
  const connectionOf = (tenantId) => store.listConnections().find((item) => item.tenantId === tenantId);
  const keysOf = (connection) => store.listKeys().filter((key) => key.connectionId === connection.id);
  const scopesFrom = (body) => [body.scopes].flat().filter((scope) => typeof scope === 'string');

  /** Exige sessão e, em formulários, o valor anti-falsificação dela. */
  const signedIn = (handler) => async (req, res) => {
    const current = session(req);
    if (!current) return req.method === 'GET' ? res.redirect(303, '/conta') : res.status(401).type('html').send(loginPage('Sua sessão terminou. Peça um novo link.'));
    if (req.method !== 'GET' && !sameText(req.body?.csrf, current.csrf)) return res.status(403).type('text').send('Formulário inválido. Recarregue a página.\n');
    const connection = connectionOf(current.tenantId);
    if (!connection) return res.status(403).type('html').send(page('Conta indisponível', '<h1>Conta indisponível</h1><p class="muted">Esta conta não está mais ativa. Fale com o suporte.</p>'));
    try {
      await handler(req, res, { ...current, connection });
    } catch (error) {
      const known = ['McpAccessError', 'DeliveryError', 'AccountError', 'BillingError'].includes(error?.name);
      if (!known) console.error('portal_failed', error?.message ?? error);
      res.status(known ? 400 : 500).type('html')
        .send(dashboard({ ...current, connection }, { error: known ? error.message : 'Não foi possível concluir a operação.' }));
    }
  };

  function dashboard(ctx, { flash = '', error = '', createdKey = null } = {}) {
    const { connection, csrf } = ctx;
    const hidden = `<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">`;
    const usage = plans.usage(ctx.tenantId);
    const plan = planCatalog[usage.planId];
    const limited = usage.monthlyCostUnits !== null;
    const keys = keysOf(connection);
    const activity = serviceStore ? serviceStore.listAudit({ tenantId: ctx.tenantId, limit: 20 }) : [];
    const integrations = deliveries?.integrationsView(ctx.tenantId) ?? null;
    const recentDeliveries = deliveries ? deliveries.list(ctx.tenantId, 10) : [];
    const integrationsAllowed = plans.integrationsAllowed(ctx.tenantId);

    const sections = [
      `<div class="topbar"><div><h1>${escapeHtml(connection.name)}</h1>`
        + `<p class="muted">Plano ${escapeHtml(plan.name)} · ${escapeHtml(ctx.email)}</p></div>`
        + `<form method="post" action="/conta/sair" class="inline">${hidden}<button class="small">Sair</button></form></div>`,
      connection.status === 'active' ? '' : '<p class="status error">O acesso desta conta está suspenso. As chaves não funcionam até a reativação.</p>',
      flash ? `<p class="status ok" role="status">${escapeHtml(flash)}</p>` : '',
      error ? `<p class="status error" role="alert">${escapeHtml(error)}</p>` : '',
      createdKey
        ? '<section><h2>Chave criada</h2><p class="muted">Copie agora. Ela não será exibida de novo.</p>'
          + `<pre>${escapeHtml(createdKey.token)}</pre>`
          + `<p class="muted note">Endereço do servidor MCP: <span class="mono">${escapeHtml(accounts.publicBaseUrl)}/mcp</span>. Envie a chave no cabeçalho <span class="mono">Authorization: Bearer</span>.</p></section>`
        : '',

      '<section><h2>Consumo do mês</h2>',
      `<p class="muted">Mês ${escapeHtml(usage.month)} (UTC). Uma análise consome 10 unidades.</p>`,
      limited
        ? `<p class="figure">${number(usage.usedCostUnits)} <span class="muted">de ${number(usage.monthlyCostUnits)} unidades</span></p>`
          + `<progress max="${usage.monthlyCostUnits}" value="${Math.min(usage.usedCostUnits, usage.monthlyCostUnits)}">${number(usage.usedCostUnits)} de ${number(usage.monthlyCostUnits)}</progress>`
          + `<p class="muted">Restam ${number(usage.remainingCostUnits)} unidades, o equivalente a ${number(Math.floor(usage.remainingCostUnits / 10))} análises.</p>`
        : `<p class="figure">${number(usage.usedCostUnits)} <span class="muted">unidades</span></p><p class="muted">Seu plano não tem limite mensal fixo.</p>`,
      serviceStore
        ? '<h3>Atividade recente</h3>' + (activity.length === 0
          ? '<p class="muted">Nenhuma chamada registrada ainda.</p>'
          : '<div class="table-wrap"><table><thead><tr><th>Quando</th><th>Ferramenta</th><th>Resultado</th><th class="num">Unidades</th></tr></thead><tbody>'
            + activity.map((entry) => `<tr><td>${date(entry.timestamp)}</td><td class="mono">${escapeHtml(entry.capabilityId)}</td>`
              + `<td>${entry.status === 'SUCCESS' ? 'Concluída' : `Recusada (${escapeHtml(entry.errorCode ?? 'erro')})`}</td><td class="num">${number(entry.costUnits)}</td></tr>`).join('')
            + '</tbody></table></div>')
        : '',
      '</section>',

      '<section><h2>Chaves de acesso</h2>',
      '<p class="muted">Cada chave liga um assistente de IA ao servidor. Guardamos só o início dela para identificação.</p>',
      keys.length === 0
        ? '<p class="muted">Nenhuma chave criada.</p>'
        : '<div class="table-wrap"><table><thead><tr><th>Nome</th><th>Início</th><th>Expira</th><th>Situação</th><th>Último uso</th><th></th></tr></thead><tbody>'
          + keys.map((key) => `<tr><td>${escapeHtml(key.name)}</td><td class="mono">${escapeHtml(key.prefix)}</td><td>${date(key.expiresAt)}</td>`
            + `<td>${escapeHtml(KEY_STATUS[key.status] ?? key.status)}</td><td>${date(key.lastUsedAt)}</td><td>`
            + (key.status === 'active' || key.status === 'connection_suspended'
              ? `<form method="post" action="/conta/chaves/${escapeHtml(key.id)}/revogar" class="inline">${hidden}<button class="small">Revogar</button></form>` : '')
            + '</td></tr>').join('')
          + '</tbody></table></div>',
      '<h3>Nova chave</h3>',
      `<form method="post" action="/conta/chaves" class="stack">${hidden}`,
      '<label>Nome<input type="text" name="name" required minlength="2" maxlength="80" placeholder="Ex.: Claude do time de plataforma"></label>',
      `<label>Validade<select name="durationMinutes">${DURATIONS.map(([value, label], index) => `<option value="${value}"${index === 2 ? ' selected' : ''}>${label}</option>`).join('')}</select></label>`,
      `<fieldset><legend>Permissões</legend>${SCOPES.map(([value, label, checked]) =>
        `<label class="check"><input type="checkbox" name="scopes" value="${value}"${checked ? ' checked' : ''}><span>${escapeHtml(label)}</span></label>`).join('')}</fieldset>`,
      '<button class="primary">Criar chave</button></form></section>',
    ];

    if (deliveries) {
      sections.push(
        '<section><h2>Linear e Slack</h2>',
        '<p class="muted">Seu assistente pode pedir uma tarefa no Linear e um aviso no Slack para um achado. Nada é enviado antes de a pessoa aprovadora decidir pelo link que recebe por e-mail.</p>',
      );
      if (!integrationsAllowed) {
        sections.push('<p class="status">O plano atual não inclui integrações.</p></section>');
      } else {
        sections.push(
          integrations
            ? `<dl><dt>Quem aprova</dt><dd>${escapeHtml(integrations.approverEmail)}</dd>`
              + `<dt>Linear</dt><dd>${integrations.linear.configured ? `time <span class="mono">${escapeHtml(integrations.linear.teamId)}</span>` : 'não configurado'}</dd>`
              + `<dt>Slack</dt><dd>${integrations.slack.configured ? `canal <span class="mono">${escapeHtml(integrations.slack.channelId)}</span>` : 'não configurado'}</dd></dl>`
            : '<p class="muted">Nenhum destino configurado.</p>',
          `<h3>${integrations ? 'Substituir destinos' : 'Configurar destinos'}</h3>`,
          `<form method="post" action="/conta/destinos" class="stack" autocomplete="off">${hidden}`,
          `<label>E-mail de quem aprova<input type="email" name="approverEmail" required maxlength="254" value="${escapeHtml(integrations?.approverEmail ?? '')}"></label>`,
          '<label>Chave de API do Linear<input type="password" name="linearApiKey" maxlength="300" autocomplete="off"></label>',
          '<label>ID do time no Linear<input type="text" name="linearTeamId" maxlength="36" placeholder="UUID do time" autocomplete="off"></label>',
          '<label>Token de bot do Slack<input type="password" name="slackBotToken" maxlength="300" autocomplete="off"></label>',
          '<label>ID do canal no Slack<input type="text" name="slackChannelId" maxlength="21" placeholder="Ex.: C0123ABCDEF" autocomplete="off"></label>',
          '<p class="muted">Preencha o Linear, o Slack ou os dois. Salvar substitui o que estava cadastrado. As credenciais ficam cifradas e não são exibidas de novo.</p>',
          '<button class="primary">Salvar destinos</button></form>',
          integrations ? `<form method="post" action="/conta/destinos/remover" class="actions">${hidden}<button>Remover destinos</button></form>` : '',
          '<h3>Pedidos recentes</h3>',
          recentDeliveries.length === 0
            ? '<p class="muted">Nenhum pedido de entrega ainda.</p>'
            : '<div class="table-wrap"><table><thead><tr><th>Quando</th><th>Achado</th><th>Destinos</th><th>Situação</th></tr></thead><tbody>'
              + recentDeliveries.map((item) => `<tr><td>${date(item.createdAt)}</td><td>[${escapeHtml(item.severity)}] ${escapeHtml(item.title)}</td>`
                + `<td>${escapeHtml(item.targets.join(', '))}</td><td>${escapeHtml(DELIVERY_STATUS[item.status] ?? item.status)}</td></tr>`).join('')
              + '</tbody></table></div>',
          '</section>',
        );
      }
    }
    const subscription = billing?.view(ctx.tenantId) ?? null;
    if (subscription) {
      const money = 'R$ ' + Number(subscription.valueBrl).toLocaleString('pt-BR', { minimumFractionDigits: 2 });
      sections.push(
        '<section><h2>Assinatura</h2>',
        subscription.environment === 'sandbox' ? '<p class="muted">Ambiente de testes: nenhuma cobrança real é feita.</p>' : '',
        '<dl>',
        `<dt>Situação</dt><dd>${escapeHtml(BILLING_STATUS[subscription.status] ?? subscription.status)}</dd>`,
        `<dt>Plano</dt><dd>${escapeHtml(plan.name)}, ${money} por ${subscription.cycle === 'YEARLY' ? 'ano' : 'mês'}</dd>`,
        subscription.status === 'TRIAL' ? `<dt>Teste até</dt><dd>${day(subscription.trialEndsAt)}</dd>` : '',
        subscription.status === 'CANCELLED' ? '' : `<dt>Próximo vencimento</dt><dd>${day(subscription.nextDueDate)}</dd>`,
        subscription.overdueSince && subscription.status !== 'CANCELLED' ? `<dt>Em atraso desde</dt><dd>${day(subscription.overdueSince)}</dd>` : '',
        '</dl>',
        subscription.status === 'OVERDUE' ? '<p class="status error note">Sem pagamento até 7 dias depois do vencimento, o acesso é suspenso. Ele volta quando a fatura é paga.</p>' : '',
        subscription.invoiceUrl && subscription.status !== 'CANCELLED'
          ? `<p class="note"><a href="${escapeHtml(subscription.invoiceUrl)}" rel="noopener noreferrer">Abrir a fatura no Asaas</a> <span class="muted">(Pix, boleto ou cartão)</span></p>` : '',
        subscription.status === 'CANCELLED' ? '' : '<h3>Cancelar assinatura</h3>'
          + '<p class="muted">O acesso termina na hora, as faturas em aberto são removidas e nenhuma nova é gerada. Valores já pagos não são devolvidos automaticamente.</p>'
          + `<form method="post" action="/conta/assinatura/cancelar" class="stack">${hidden}`
          + '<label class="check"><input type="checkbox" name="confirmar" value="sim" required><span>Quero cancelar a assinatura e encerrar o acesso agora.</span></label>'
          + '<button>Cancelar assinatura</button></form>',
        '</section>',
      );
    }
    sections.push(`<section><h2>Pessoas com acesso</h2><p class="muted">${accounts.listMembers(ctx.tenantId).map(escapeHtml).join(' · ')}</p>`
      + '<p class="muted">Para incluir ou remover alguém, fale com o suporte.</p></section>');
    return page(`${connection.name} · Área do cliente`, sections.join(''), { wide: true });
  }

  router.get('/', (req, res) => {
    const current = session(req);
    if (!current) return res.type('html').send(loginPage());
    return signedIn((_req, response, ctx) => {
      response.type('html').send(dashboard(ctx, { flash: FLASH[String(req.query.ok ?? '')] ?? '' }));
    })(req, res);
  });

  router.post('/entrar', loginLimit, async (req, res) => {
    await accounts.requestLogin(req.body?.email);
    // A mesma resposta para qualquer e-mail: a página não revela quem é cliente.
    res.type('html').send(page('Confira seu e-mail', '<h1>Confira seu e-mail</h1>'
      + '<p class="muted">Se este e-mail tiver acesso a uma conta, enviamos um link válido por 15 minutos.</p>'));
  });

  const invalidLink = (res) => res.status(404).type('html').send(page('Link inválido', '<h1>Link inválido</h1>'
    + '<p class="muted">Este link expirou ou já foi usado.</p><p><a href="/conta">Pedir um novo link</a></p>'));
  // Abrir o link não entra: leitores de e-mail abrem links sozinhos. Só o botão entra.
  router.get('/entrar/:id/:token', (req, res) => {
    if (!accounts.loginLinkValid(req.params.id, req.params.token)) return invalidLink(res);
    res.type('html').send(page('Entrar · ScriptKitty Live', '<h1>Entrar na área do cliente</h1>'
      + '<p class="muted">Confirme para abrir a sessão neste navegador. Ela dura 12 horas.</p>'
      + '<form method="post" class="actions"><button class="primary">Entrar</button></form>'));
  });
  router.post('/entrar/:id/:token', (req, res) => {
    const opened = accounts.redeemLogin(req.params.id, req.params.token);
    if (!opened) return invalidLink(res);
    res.set('Set-Cookie', `${COOKIE}=${opened.sessionToken}; Max-Age=${opened.maxAgeSeconds}; ${cookieFlags}`);
    res.redirect(303, '/conta');
  });

  router.post('/sair', (req, res) => {
    const current = session(req);
    if (current && sameText(req.body?.csrf, current.csrf)) accounts.endSession(cookieValue(req, COOKIE));
    res.set('Set-Cookie', `${COOKIE}=; Max-Age=0; ${cookieFlags}`);
    res.redirect(303, '/conta');
  });

  router.post('/chaves', signedIn((req, res, ctx) => {
    if (keysOf(ctx.connection).filter((key) => key.status === 'active').length >= MAX_ACTIVE_KEYS) {
      return res.status(400).type('html').send(dashboard(ctx, { error: `Há ${MAX_ACTIVE_KEYS} chaves ativas. Revogue uma antes de criar outra.` }));
    }
    const durationMinutes = Number(req.body.durationMinutes);
    if (!DURATIONS.some(([value]) => value === durationMinutes)) {
      return res.status(400).type('html').send(dashboard(ctx, { error: 'Validade inválida.' }));
    }
    const created = store.createKey({ connectionId: ctx.connection.id, name: req.body.name, durationMinutes, scopes: scopesFrom(req.body) });
    onEvent({ tenantId: ctx.tenantId, action: 'portal.key.created' });
    res.type('html').send(dashboard(ctx, { createdKey: created }));
  }));

  router.post('/chaves/:id/revogar', signedIn((req, res, ctx) => {
    // Só chaves do próprio cliente: o identificador vem do endereço, a posse vem do servidor.
    if (!keysOf(ctx.connection).some((key) => key.id === req.params.id)) {
      return res.status(404).type('html').send(dashboard(ctx, { error: 'Chave não encontrada.' }));
    }
    store.revokeKey(req.params.id);
    onEvent({ tenantId: ctx.tenantId, action: 'portal.key.revoked' });
    res.redirect(303, '/conta?ok=chave-revogada');
  }));

  if (billing) {
    router.post('/assinatura/cancelar', signedIn(async (req, res, ctx) => {
      if (req.body.confirmar !== 'sim') {
        return res.status(400).type('html').send(dashboard(ctx, { error: 'Marque a confirmação para cancelar.' }));
      }
      await billing.cancel(ctx.tenantId);
      onEvent({ tenantId: ctx.tenantId, action: 'billing.subscription.cancelled' });
      res.redirect(303, '/conta?ok=assinatura-cancelada');
    }));
  }

  if (deliveries) {
    router.post('/destinos', signedIn((req, res, ctx) => {
      if (!plans.integrationsAllowed(ctx.tenantId)) {
        return res.status(400).type('html').send(dashboard(ctx, { error: 'O plano atual não inclui integrações.' }));
      }
      const text = (name) => (typeof req.body[name] === 'string' ? req.body[name].trim() : '');
      const linear = { apiKey: text('linearApiKey'), teamId: text('linearTeamId') };
      const slack = { botToken: text('slackBotToken'), channelId: text('slackChannelId') };
      const partial = (pair) => Object.values(pair).filter(Boolean).length === 1;
      if (partial(linear) || partial(slack)) {
        return res.status(400).type('html').send(dashboard(ctx, { error: 'Preencha a credencial e o destino juntos: chave e time do Linear, token e canal do Slack.' }));
      }
      deliveries.setIntegrations(ctx.tenantId, {
        approverEmail: text('approverEmail'),
        linear: linear.apiKey ? linear : null,
        slack: slack.botToken ? slack : null,
      });
      onEvent({ tenantId: ctx.tenantId, action: 'portal.integrations.saved' });
      res.redirect(303, '/conta?ok=destinos-salvos');
    }));
    router.post('/destinos/remover', signedIn((_req, res, ctx) => {
      deliveries.removeIntegrations(ctx.tenantId);
      onEvent({ tenantId: ctx.tenantId, action: 'portal.integrations.removed' });
      res.redirect(303, '/conta?ok=destinos-removidos');
    }));
  }
  return router;
}
