// Página que a pessoa aprovadora abre pelo link do e-mail. Abrir a página não decide nada:
// só o envio do formulário aprova ou recusa, e cada pedido só pode ser decidido uma vez.
import { createHash } from 'node:crypto';
import express from 'express';

const STYLE = `
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#0C121A;color:#E6EDF3;font:16px/1.55 "IBM Plex Sans",system-ui,sans-serif}
main{max-width:640px;margin:0 auto;padding:48px 24px}
h1{font-size:24px;line-height:1.25;margin:0 0 8px;text-wrap:balance}
h2{font-size:14px;margin:32px 0 8px;color:#9FB0C0;font-weight:600}
p{margin:0 0 12px}
.muted{color:#9FB0C0}
.note{margin-top:24px}
dl{margin:0;display:grid;grid-template-columns:max-content 1fr;gap:6px 16px}
dt{color:#9FB0C0}
dd{margin:0;overflow-wrap:anywhere}
pre{margin:0;padding:16px;background:#111A24;border:1px solid #223041;border-radius:8px;white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.5 "IBM Plex Mono",ui-monospace,monospace}
form{display:flex;gap:12px;flex-wrap:wrap;margin-top:32px}
button{font:inherit;font-weight:600;padding:10px 18px;border-radius:8px;border:1px solid #223041;background:#111A24;color:#E6EDF3;cursor:pointer}
button.primary{background:#79B7F3;border-color:#79B7F3;color:#0C121A}
button:focus-visible{outline:2px solid #79B7F3;outline-offset:2px}
.status{padding:12px 16px;border:1px solid #223041;border-radius:8px;background:#111A24}
`;
const STYLE_HASH = createHash('sha256').update(STYLE).digest('base64');

const escapeHtml = (value) => String(value)
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

const TARGET_LABEL = { linear: 'Criar uma tarefa no Linear', slack: 'Enviar um aviso no Slack' };
const STATUS_TEXT = {
  SENDING: 'Aprovado. A entrega está em andamento; recarregue em instantes.',
  REJECTED: 'Pedido recusado. Nada foi enviado.',
  EXPIRED: 'Este pedido expirou. Nada foi enviado.',
  SENT: 'Aprovado e entregue.',
  FAILED: 'Aprovado, mas a entrega falhou. Veja o resultado abaixo.',
};

function page(title, body) {
  return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">`
    + `<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">`
    + `<title>${escapeHtml(title)}</title><style>${STYLE}</style></head><body><main>${body}</main></body></html>`;
}

function render(preview) {
  const { delivery, ticket, destinations } = preview;
  const targets = delivery.targets.map((target) =>
    `<dt>${escapeHtml(TARGET_LABEL[target])}</dt><dd>${escapeHtml(destinations[target] ?? 'não configurado')}</dd>`).join('');
  const content = [ticket.summary, '', ...ticket.details.map((line) => `- ${line}`), '', ticket.footer ?? ''].join('\n');
  const results = Object.entries(delivery.results).map(([target, result]) =>
    `<dt>${escapeHtml(target)}</dt><dd>${escapeHtml([result.state, result.reference, result.error].filter(Boolean).join(' · '))}</dd>`).join('');
  const pending = delivery.status === 'PENDING_HUMAN_APPROVAL';
  return page('Aprovação de entrega · ScriptKitty Live', [
    `<h1>[${escapeHtml(delivery.severity)}] ${escapeHtml(delivery.title)}</h1>`,
    `<p class="muted">Pedido feito por ${escapeHtml(delivery.requestedBy)} em ${escapeHtml(delivery.createdAt)}. Vale até ${escapeHtml(delivery.expiresAt)}.</p>`,
    pending ? '' : `<p class="status">${escapeHtml(STATUS_TEXT[delivery.status] ?? delivery.status)}</p>`,
    `<h2>${pending ? 'O que será feito' : 'O que foi pedido'}</h2><dl>${targets}</dl>`,
    `<h2>${pending ? 'Conteúdo que será enviado' : 'Conteúdo do pedido'}</h2><pre>${escapeHtml(content)}</pre>`,
    results ? `<h2>Resultado</h2><dl>${results}</dl>` : '',
    pending
      ? `<p class="muted note">Aprovar cria a tarefa e envia o aviso. Não fecha tarefas, não faz merge e não faz deploy.</p>`
        + `<form method="post"><button class="primary" name="decision" value="approve">Aprovar e enviar</button>`
        + `<button name="decision" value="reject">Recusar</button></form>`
      : '',
  ].join(''));
}

/** Rotas `/aprovar/:id/:token`. `onDecision` registra a decisão na auditoria. */
export function createApprovalRouter({ deliveries, requestLimit, onDecision = () => {} }) {
  const router = express.Router();
  router.use(requestLimit);
  router.use((_req, res, next) => {
    res.set({
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
      'X-Robots-Tag': 'noindex, nofollow',
      'X-Frame-Options': 'DENY',
      'Content-Security-Policy': `default-src 'none'; style-src 'sha256-${STYLE_HASH}'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
    });
    next();
  });
  const notFound = (res) => res.status(404).type('html')
    .send(page('Link inválido', '<h1>Link inválido</h1><p class="muted">Este link de aprovação não existe ou não é mais válido.</p>'));

  router.get('/:id/:token', (req, res) => {
    const preview = deliveries.preview(req.params.id, req.params.token);
    return preview ? res.type('html').send(render(preview)) : notFound(res);
  });

  router.post('/:id/:token', express.urlencoded({ extended: false, limit: 1024 }), async (req, res) => {
    const decision = req.body?.decision;
    if (decision !== 'approve' && decision !== 'reject') return res.status(400).type('text').send('Decisão inválida.\n');
    // Um site de terceiros não pode enviar este formulário em nome da pessoa.
    if (req.get('sec-fetch-site') === 'cross-site') return res.status(403).type('text').send('Origem recusada.\n');
    const before = deliveries.preview(req.params.id, req.params.token);
    if (!before) return notFound(res);
    const wasPending = before.delivery.status === 'PENDING_HUMAN_APPROVAL';
    const started = Date.now();
    const delivery = await deliveries.decide(req.params.id, req.params.token, decision);
    if (!delivery) return notFound(res);
    if (wasPending) onDecision({ tenantId: before.tenantId, delivery, decision, durationMs: Date.now() - started });
    res.redirect(303, req.originalUrl);
  });
  return router;
}
