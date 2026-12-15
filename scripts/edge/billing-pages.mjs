// Assinatura pelo site (`/assinar`) e avisos de pagamento do Asaas (`/api/billing/asaas`).
// O cadastro só cria conta e assinatura depois que a pessoa confirma o e-mail. A forma de
// pagamento é escolhida na fatura hospedada pelo Asaas: este servidor não recebe dados de cartão.
import { createHash, timingSafeEqual } from 'node:crypto';
import express from 'express';
import { rateLimit } from 'express-rate-limit';
import { escapeHtml, page, privatePageHeaders } from './html-page.mjs';

// Limite próprio destas rotas, além do limite geral do servidor.
const ownLimit = (limit) => rateLimit({
  windowMs: 60_000, limit, legacyHeaders: false,
  keyGenerator: (req, res) => res.locals.visit?.origin?.key ?? req.ip ?? 'unknown',
});

const CYCLES = { mensal: 'MONTHLY', anual: 'YEARLY' };
const brl = (value) => 'R$ ' + Number(value).toLocaleString('pt-BR', { minimumFractionDigits: 2 });
const day = (iso) => String(iso).slice(0, 10).split('-').reverse().join('/');

function sameText(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  return timingSafeEqual(createHash('sha256').update(left).digest(), createHash('sha256').update(right).digest());
}

/**
 * `billing` é o serviço de cobrança. `planCatalog`, `trialDays` e `priceBrl` vêm do mesmo pacote,
 * para a página mostrar exatamente o que será cobrado.
 */
export function createSignupRouter({ billing, planCatalog, trialDays, priceBrl, sandbox, requestLimit, signupLimit, onEvent = () => {} }) {
  const router = express.Router();
  router.use(requestLimit);
  router.use(ownLimit(60));
  router.use(privatePageHeaders);
  router.use(express.urlencoded({ extended: false, limit: 4096 }));
  router.use((req, res, next) => {
    if (req.method !== 'GET' && req.get('sec-fetch-site') === 'cross-site') return res.status(403).type('text').send('Origem recusada.\n');
    next();
  });

  const sandboxNote = sandbox ? '<p class="status">Ambiente de testes: nenhuma cobrança real é feita neste endereço.</p>' : '';
  const plans = ['team', 'business'];

  function form({ values = {}, error = '' } = {}) {
    const plan = plans.includes(values.planId) ? values.planId : 'team';
    const cycle = values.cycle === 'YEARLY' ? 'YEARLY' : 'MONTHLY';
    const text = (name) => escapeHtml(typeof values[name] === 'string' ? values[name].slice(0, 254) : '');
    const radio = (name, value, current, label) =>
      `<label class="check"><input type="radio" name="${name}" value="${value}"${value === current ? ' checked' : ''} required><span>${label}</span></label>`;
    return page('Assinar · ScriptKitty Live', [
      '<h1>Assinar o ScriptKitty Live</h1>',
      '<p class="muted">Você confirma o e-mail, a conta é criada e o período de teste começa. A primeira fatura vence no fim do teste.</p>',
      sandboxNote,
      error ? `<p class="status error" role="alert">${escapeHtml(error)}</p>` : '',
      '<form method="post" action="/assinar" class="stack">',
      '<fieldset><legend>Plano</legend>',
      ...plans.map((id) => radio('plano', id, plan,
        `<strong>${escapeHtml(planCatalog[id].name)}</strong> · ${brl(priceBrl(id, 'MONTHLY'))} por mês · ${trialDays[id]} dias de teste`)),
      '</fieldset>',
      '<fieldset><legend>Cobrança</legend>',
      radio('ciclo', 'mensal', cycle === 'MONTHLY' ? 'mensal' : 'anual', 'Mensal'),
      radio('ciclo', 'anual', cycle === 'MONTHLY' ? 'mensal' : 'anual', 'Anual, pagando 10 meses'),
      '</fieldset>',
      `<label>Nome da empresa<input type="text" name="empresa" required minlength="2" maxlength="80" autocomplete="organization" value="${text('company')}"></label>`,
      `<label>CNPJ ou CPF<input type="text" name="documento" required maxlength="24" inputmode="text" autocomplete="off" value="${text('cpfCnpj')}"></label>`,
      `<label>E-mail de trabalho<input type="email" name="email" required maxlength="254" autocomplete="email" value="${text('email')}"></label>`,
      '<label class="check"><input type="checkbox" name="termos" value="sim" required><span>Li e aceito os <a href="/termos/">termos de uso</a> e a <a href="/privacidade/">política de privacidade</a>.</span></label>',
      '<button class="primary">Continuar</button></form>',
      '<p class="muted note">O pagamento é feito na fatura do Asaas, por Pix, boleto ou cartão. Não pedimos dados de cartão aqui. '
        + 'Sem pagamento até 7 dias depois do vencimento, o acesso é suspenso e volta quando a fatura é paga.</p>',
      '<p class="muted">Já é cliente? <a href="/conta">Entrar na área do cliente</a>.</p>',
    ].join(''));
  }

  router.get('/', (req, res) => {
    res.type('html').send(form({ values: { planId: String(req.query.plano ?? ''), cycle: CYCLES[String(req.query.ciclo ?? '')] } }));
  });

  router.post('/', signupLimit, async (req, res) => {
    const body = req.body ?? {};
    const values = {
      company: body.empresa, cpfCnpj: body.documento, email: body.email,
      planId: body.plano, cycle: CYCLES[body.ciclo], acceptedTerms: body.termos === 'sim',
    };
    try {
      await billing.startSignup(values);
    } catch (error) {
      if (error?.name !== 'BillingError') console.error('signup_failed', error?.message ?? error);
      return res.status(error?.name === 'BillingError' ? 400 : 500).type('html')
        .send(form({ values, error: error?.name === 'BillingError' ? error.message : 'Não foi possível concluir o pedido.' }));
    }
    // A mesma resposta para qualquer e-mail ou documento: a página não revela quem já é cliente.
    res.type('html').send(page('Confira seu e-mail', '<h1>Confira seu e-mail</h1>'
      + '<p class="muted">Enviamos uma mensagem para o endereço informado. Siga as instruções dela para continuar. O link vale por 24 horas.</p>'));
  });

  const invalidLink = (res) => res.status(404).type('html').send(page('Link inválido', '<h1>Link inválido</h1>'
    + '<p class="muted">Este link expirou ou já foi usado.</p><p><a href="/assinar">Fazer um novo pedido</a></p>'));

  // Abrir o link não cria nada: leitores de e-mail abrem links sozinhos. Só o botão cria.
  router.get('/confirmar/:id/:token', (req, res) => {
    const preview = billing.signupPreview(req.params.id, req.params.token);
    if (!preview) return invalidLink(res);
    res.type('html').send(page('Confirmar assinatura · ScriptKitty Live', [
      '<h1>Confirmar assinatura</h1>', sandboxNote,
      '<dl>',
      `<dt>Empresa</dt><dd>${escapeHtml(preview.company)}</dd>`,
      `<dt>E-mail</dt><dd>${escapeHtml(preview.email)}</dd>`,
      `<dt>Plano</dt><dd>${escapeHtml(preview.planName)}, ${preview.cycle === 'YEARLY' ? 'anual' : 'mensal'}</dd>`,
      `<dt>Valor</dt><dd>${brl(preview.valueBrl)} por ${preview.cycle === 'YEARLY' ? 'ano' : 'mês'}</dd>`,
      `<dt>Teste</dt><dd>${preview.trialDays} dias, sem cobrança</dd>`,
      `<dt>Primeira fatura</dt><dd>vence em ${day(preview.firstDueDate)}</dd>`,
      '</dl>',
      '<p class="muted note">Ao confirmar, criamos a conta e a assinatura no Asaas. Você pode cancelar na área do cliente antes do vencimento, sem custo.</p>',
      '<form method="post" class="actions"><button class="primary">Confirmar e criar a conta</button></form>',
    ].join('')));
  });

  router.post('/confirmar/:id/:token', signupLimit, async (req, res) => {
    try {
      const created = await billing.confirmSignup(req.params.id, req.params.token);
      if (!created) return invalidLink(res);
      onEvent({ tenantId: created.tenantId, action: 'billing.subscription.created' });
      res.type('html').send(page('Conta criada · ScriptKitty Live', '<h1>Conta criada</h1>'
        + `<p>O teste vai até ${day(created.trialEndsAt)}. Enviamos ao seu e-mail um link para entrar na área do cliente, onde você cria as chaves de acesso.</p>`
        + '<p><a href="/conta">Ir para a área do cliente</a></p>'));
    } catch (error) {
      const known = error?.name === 'BillingError';
      if (!known) console.error('signup_confirm_failed', error?.message ?? error);
      const message = known && error.code === 'CONFLICT' ? error.message
        : known && error.code === 'PROVIDER_FAILED' && error.message.startsWith('Não') ? error.message
        : 'Não foi possível falar com o provedor de pagamentos. Nada foi cobrado. Tente de novo em alguns minutos pelo mesmo link.';
      res.status(known && error.code === 'CONFLICT' ? 409 : 502).type('html')
        .send(page('Não foi possível concluir', `<h1>Não foi possível concluir</h1><p class="status error" role="alert">${escapeHtml(message)}</p>`));
    }
  });
  return router;
}

/**
 * Avisos do Asaas. O token do cabeçalho autentica a origem; o estado do pagamento é relido na
 * API do Asaas pelo serviço antes de mudar qualquer coisa. Falha de leitura responde 500 para o
 * Asaas reenviar.
 */
export function createAsaasWebhookRouter({ billing, webhookToken, requestLimit, afterEvent = () => {} }) {
  const router = express.Router();
  router.use(requestLimit);
  router.use(ownLimit(300));
  router.post('/', express.json({ limit: '64kb', inflate: false }), async (req, res) => {
    if (!sameText(req.get('asaas-access-token'), webhookToken)) return res.status(401).json({ error: 'unauthorized' });
    try {
      const outcome = await billing.handleWebhook(req.body);
      afterEvent();
      res.json({ received: true, outcome });
    } catch (error) {
      if (error?.name === 'BillingError' && error.code === 'INVALID_INPUT') return res.status(400).json({ error: 'invalid_event' });
      console.error('asaas_webhook_failed', error?.name === 'BillingError' ? error.message : 'unexpected');
      res.status(500).json({ error: 'retry_later' });
    }
  });
  router.use((error, _req, res, _next) => res.status(400).json({ error: 'invalid_body' }));
  return router;
}
