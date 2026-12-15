// Página que a pessoa aprovadora abre pelo link do e-mail. Abrir a página não decide nada:
// só o envio do formulário aprova ou recusa, e cada pedido só pode ser decidido uma vez.
import express from 'express';
import { escapeHtml, page, privatePageHeaders } from './html-page.mjs';

const TARGET_LABEL = { linear: 'Criar uma tarefa no Linear', slack: 'Enviar um aviso no Slack' };
const STATUS_TEXT = {
  SENDING: 'Aprovado. A entrega está em andamento; recarregue em instantes.',
  REJECTED: 'Pedido recusado. Nada foi enviado.',
  EXPIRED: 'Este pedido expirou. Nada foi enviado.',
  SENT: 'Aprovado e entregue.',
  FAILED: 'Aprovado, mas a entrega falhou. Veja o resultado abaixo.',
};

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
        + `<form method="post" class="actions"><button class="primary" name="decision" value="approve">Aprovar e enviar</button>`
        + `<button name="decision" value="reject">Recusar</button></form>`
      : '',
  ].join(''));
}

/** Rotas `/aprovar/:id/:token`. `onDecision` registra a decisão na auditoria. */
export function createApprovalRouter({ deliveries, requestLimit, onDecision = () => {} }) {
  const router = express.Router();
  router.use(requestLimit);
  router.use(privatePageHeaders);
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
