// Páginas pré-renderizadas: caminhos, títulos, descrições e conteúdo em blocos.
// Todo conteúdo técnico segue docs/CLAIMS_MATRIX.md (modo LAB, dados sintéticos,
// aprovação humana obrigatória). Linguagem simples primeiro, detalhes técnicos recolhidos.

import {
  ANNUAL_PAID_MONTHS,
  CONTACT_URL,
  PLANS,
  PLANS_COPY,
  REPO_URL,
  TRIAL_DAYS,
  renderPlanCards,
  renderPlanNotes,
} from '../src/plans.ts';

const planMarkdown = (lang) =>
  PLANS.map((plan) => {
    const c = plan.copy[lang];
    const href = plan.ctaHref === 'repo' ? REPO_URL : CONTACT_URL;
    return [
      `### ${c.name}${plan.recommended ? (lang === 'pt' ? ' (recomendado)' : ' (recommended)') : ''}`,
      `${c.price}, ${c.period}.${c.annual ? ' ' + c.annual.charAt(0).toUpperCase() + c.annual.slice(1) + '.' : ''} ${c.tagline}`,
      c.features.map((f) => '- ' + f).join('\n'),
      `[${c.cta}](${href})${c.note ? ' · ' + c.note : ''}`,
    ].join('\n\n');
  }).join('\n\n');

const plansBlocks = (lang) => [
  {
    html: renderPlanCards(lang, 'h2') + renderPlanNotes(lang),
    md:
      planMarkdown(lang) +
      '\n\n' +
      PLANS_COPY[lang].annualNote +
      ' ' +
      PLANS_COPY[lang].labNote +
      '\n\n' +
      PLANS_COPY[lang].launchNote,
  },
];

export const PAGES = [
  {
    key: 'home',
    paths: { pt: '/', en: '/en/' },
    nav: { pt: 'Início', en: 'Home' },
  },
  {
    key: 'pricing',
    paths: { pt: '/precos/', en: '/en/pricing/' },
    nav: { pt: 'Preços', en: 'Pricing' },
    pt: {
      title: 'Planos e preços | ScriptKitty Live',
      description:
        'Comece grátis com o ScriptKitty Live no seu computador. Planos Time (R$ 490/mês, 14 dias grátis), Empresa (R$ 1.990/mês) e Enterprise sob contrato.',
      h1: 'Planos e preços',
      blocks: [
        { lead: PLANS_COPY.pt.lead },
        ...plansBlocks('pt'),
        { h2: 'Perguntas sobre os planos', id: 'perguntas' },
        {
          faq: [
            {
              q: 'Como funciona o teste grátis?',
              a: `O plano Time tem ${TRIAL_DAYS} dias de teste, sem cartão de crédito. Use o botão "Testar ${TRIAL_DAYS} dias" para falar com a equipe.`,
            },
            {
              q: 'Posso pagar por ano?',
              a: `Sim. No plano anual você paga ${ANNUAL_PAID_MONTHS} meses e leva 12: 2 meses saem grátis.`,
            },
            {
              q: 'Já posso pagar pelo site?',
              a: 'Ainda não. O pagamento online está em preparação. Por enquanto, fale com a equipe pelo botão do plano.',
            },
            {
              q: 'O plano Comunidade é grátis para sempre?',
              a: `Sim. O código é aberto e está no [GitHub](${REPO_URL}). Ele roda no seu computador, em modo laboratório, com 1 projeto.`,
            },
            {
              q: 'Isso substitui um pentest?',
              a: 'Não. O ScriptKitty ajuda você a encontrar e corrigir problemas antes, a cada mudança. Uma auditoria completa feita por especialistas continua importante.',
            },
          ],
        },
        { h2: 'Ainda com dúvida?', id: 'contato' },
        { p: 'Veja [como o PatchCat funciona](/#como-funciona) ou fale com a equipe.' },
        {
          cta: [
            { text: 'Começar grátis', href: REPO_URL, primary: true },
            { text: 'Falar com vendas', href: CONTACT_URL },
          ],
        },
      ],
    },
    en: {
      title: 'Plans and pricing | ScriptKitty Live',
      description:
        'Start free with ScriptKitty Live on your own computer. Team (US$ 99/month, 14-day free trial), Business (US$ 399/month) and Enterprise on contract.',
      h1: 'Plans and pricing',
      blocks: [
        { lead: PLANS_COPY.en.lead },
        ...plansBlocks('en'),
        { h2: 'Questions about plans', id: 'questions' },
        {
          faq: [
            {
              q: 'How does the free trial work?',
              a: `The Team plan has a ${TRIAL_DAYS}-day trial, no credit card. Use the "Try ${TRIAL_DAYS} days free" button to reach the team.`,
            },
            {
              q: 'Can I pay yearly?',
              a: `Yes. On the yearly plan you pay ${ANNUAL_PAID_MONTHS} months and get 12: 2 months are free.`,
            },
            {
              q: 'Can I pay on the website?',
              a: 'Not yet. Online payment is being prepared. For now, reach the team through the plan button.',
            },
            {
              q: 'Is the Community plan free forever?',
              a: `Yes. The code is open source on [GitHub](${REPO_URL}). It runs on your own computer, in lab mode, with 1 project.`,
            },
            {
              q: 'Does this replace a pentest?',
              a: 'No. ScriptKitty helps you find and fix problems earlier, on every change. A full audit by specialists is still important.',
            },
          ],
        },
        { h2: 'Still unsure?', id: 'contact' },
        { p: 'See [how PatchCat works](/en/#como-funciona) or talk to the team.' },
        {
          cta: [
            { text: 'Start for free', href: REPO_URL, primary: true },
            { text: 'Talk to sales', href: CONTACT_URL },
          ],
        },
      ],
    },
  },
];
