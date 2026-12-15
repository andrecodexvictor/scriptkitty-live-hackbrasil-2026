// Planos do ScriptKitty Live: fonte única para a seção "Planos" da página
// principal, para a página /precos/ e para o JSON-LD (offers).
// O dono do produto ajusta aqui preços, limites e textos.
// Este módulo não importa nada e não usa sintaxe exclusiva do TypeScript,
// para que o script de pré-renderização (Node) também possa importá-lo.

export type PlanLang = 'pt' | 'en';

/** Repositório público: destino do botão "Começar grátis". */
export const REPO_URL = 'https://github.com/andrecodexvictor/scriptkitty-live-hackbrasil-2026';

/**
 * Destino do botão "Falar com vendas" e do contato da página de assinatura.
 * TROCAR por um formulário ou e-mail comercial antes de divulgar a página.
 */
export const CONTACT_URL = 'https://github.com/andrecodexvictor/scriptkitty-live-hackbrasil-2026/issues/new';

/** Meses pagos no plano anual (2 meses grátis). */
export const ANNUAL_PAID_MONTHS = 10;
/** Dias de teste sem cartão, por plano. Iguais aos do servidor (packages/security-actions/src/billing.ts). */
export const TRIAL_DAYS = { team: 7, business: 14 };

export interface PlanCopy {
  name: string;
  tagline: string;
  price: string;
  period: string;
  annual?: string;
  features: string[];
  cta: string;
  badge?: string;
  note?: string;
}

export interface Plan {
  id: 'community' | 'team' | 'business' | 'enterprise';
  recommended: boolean;
  /** Preço mensal em reais, usado no JSON-LD. `null` = sob contrato. */
  monthlyBrl: number | null;
  /** Preço mensal em dólares, usado no JSON-LD. `null` = sob contrato. */
  monthlyUsd: number | null;
  /** Valor mínimo em reais para planos sob contrato. */
  fromBrl?: number;
  /** `subscribe` abre a página de assinatura; no servidor com cobrança ligada, ela é o cadastro. */
  ctaHref: 'repo' | 'contact' | 'subscribe';
  copy: Record<PlanLang, PlanCopy>;
}

const brl = (value: number) => 'R$ ' + value.toLocaleString('pt-BR');
const usd = (value: number) => 'US$ ' + value.toLocaleString('en-US');

export const PLANS: Plan[] = [
  {
    id: 'community',
    recommended: false,
    monthlyBrl: 0,
    monthlyUsd: 0,
    ctaHref: 'repo',
    copy: {
      pt: {
        name: 'Comunidade',
        tagline: 'Para conhecer e testar sozinho.',
        price: 'Grátis',
        period: 'código aberto',
        features: [
          'Roda no seu computador, em modo laboratório',
          '1 projeto',
          'Sem integrações com outras ferramentas',
        ],
        cta: 'Começar grátis',
      },
      en: {
        name: 'Community',
        tagline: 'To try it on your own.',
        price: 'Free',
        period: 'open source',
        features: [
          'Runs on your own computer, in lab mode',
          '1 project',
          'No integrations with other tools',
        ],
        cta: 'Start for free',
      },
    },
  },
  {
    id: 'team',
    recommended: true,
    monthlyBrl: 490,
    monthlyUsd: 99,
    ctaHref: 'subscribe',
    copy: {
      pt: {
        name: 'Time',
        tagline: 'Para pequenas empresas e quem publica apps toda semana.',
        price: brl(490),
        period: 'por mês',
        annual: `ou ${brl(490 * ANNUAL_PAID_MONTHS)} por ano (2 meses grátis)`,
        features: [
          'Até 5 projetos',
          'Confere a segurança a cada mudança no código',
          'Avisos no Slack e tarefas no Linear',
          'Funciona dentro do ChatGPT e do Claude',
          'Proteção contra robôs que varrem seu site, em 3 apps',
          '2.000 análises por mês',
          'Histórico de 90 dias',
        ],
        cta: `Testar ${TRIAL_DAYS.team} dias`,
        badge: 'Recomendado',
        note: `${TRIAL_DAYS.team} dias grátis, sem cartão de crédito.`,
      },
      en: {
        name: 'Team',
        tagline: 'For small businesses and people who ship apps every week.',
        price: usd(99),
        period: 'per month',
        annual: `or ${usd(99 * ANNUAL_PAID_MONTHS)} per year (2 months free)`,
        features: [
          'Up to 5 projects',
          'Checks security on every code change',
          'Alerts in Slack and tasks in Linear',
          'Works inside ChatGPT and Claude',
          'Protection against bots that sweep your site, on 3 apps',
          '2,000 checks per month',
          '90 days of history',
        ],
        cta: `Try ${TRIAL_DAYS.team} days free`,
        badge: 'Recommended',
        note: `${TRIAL_DAYS.team}-day free trial, no credit card.`,
      },
    },
  },
  {
    id: 'business',
    recommended: false,
    monthlyBrl: 1990,
    monthlyUsd: 399,
    ctaHref: 'subscribe',
    copy: {
      pt: {
        name: 'Empresa',
        tagline: 'Para empresas com vários sistemas e exigência de auditoria.',
        price: brl(1990),
        period: 'por mês',
        annual: `ou ${brl(1990 * ANNUAL_PAID_MONTHS)} por ano (2 meses grátis)`,
        features: [
          'Até 25 projetos',
          'Login com a conta da empresa (SSO)',
          'Proteção contra varredura em todos os apps',
          'Evidências prontas para auditoria (LGPD, SOC 2)',
          '1 ano de histórico',
          'Suporte em horário comercial',
        ],
        cta: `Testar ${TRIAL_DAYS.business} dias`,
        note: `${TRIAL_DAYS.business} dias grátis, sem cartão de crédito.`,
      },
      en: {
        name: 'Business',
        tagline: 'For companies with several systems and audit requirements.',
        price: usd(399),
        period: 'per month',
        annual: `or ${usd(399 * ANNUAL_PAID_MONTHS)} per year (2 months free)`,
        features: [
          'Up to 25 projects',
          'Sign in with your company account (SSO)',
          'Anti-scan protection on every app',
          'Audit-ready evidence (LGPD, SOC 2)',
          '1 year of history',
          'Business-hours support',
        ],
        cta: `Try ${TRIAL_DAYS.business} days free`,
        note: `${TRIAL_DAYS.business}-day free trial, no credit card.`,
      },
    },
  },
  {
    id: 'enterprise',
    recommended: false,
    monthlyBrl: null,
    monthlyUsd: null,
    fromBrl: 8000,
    ctaHref: 'contact',
    copy: {
      pt: {
        name: 'Enterprise',
        tagline: 'Para grandes operações com exigências próprias.',
        price: 'Sob contrato',
        period: `a partir de ${brl(8000)} por mês`,
        features: [
          'Instalação na nuvem da sua empresa',
          'Integração com a sua central de monitoramento (SIEM)',
          'Nível de serviço garantido em contrato (SLA)',
          'Suporte dedicado',
        ],
        cta: 'Falar com vendas',
      },
      en: {
        name: 'Enterprise',
        tagline: 'For large operations with their own requirements.',
        price: 'Custom contract',
        period: `from ${brl(8000)} per month`,
        features: [
          'Installed in your own cloud',
          'Integration with your monitoring center (SIEM)',
          'Service level guaranteed by contract (SLA)',
          'Dedicated support',
        ],
        cta: 'Talk to sales',
      },
    },
  },
];

export const PLANS_COPY: Record<
  PlanLang,
  { heading: string; lead: string; launchNote: string; labNote: string; annualNote: string; pageLink: string }
> = {
  pt: {
    heading: 'Planos',
    lead: 'Comece de graça no seu computador. Quando quiser proteger mais projetos e receber avisos da equipe, escolha um plano pago.',
    launchNote: 'Preços de lançamento, sujeitos a ajuste.',
    labNote:
      'Hoje o ScriptKitty roda em modo laboratório, com dados de exemplo. As integrações dos planos pagos estão em preparação, e você aprova toda correção antes de ela valer.',
    annualNote: 'No plano anual, 2 meses saem grátis.',
    pageLink: 'Comparar os planos em detalhe',
  },
  en: {
    heading: 'Plans',
    lead: 'Start for free on your own computer. When you want to protect more projects and alert your team, pick a paid plan.',
    launchNote: 'Launch prices, subject to change.',
    labNote:
      'Today ScriptKitty runs in lab mode, with sample data. Paid-plan integrations are being prepared, and you approve every fix before it takes effect.',
    annualNote: 'Pay yearly and get 2 months free.',
    pageLink: 'Compare plans in detail',
  },
};

const escapeHtml = (value: string) =>
  value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

export function planHref(plan: Plan, lang: PlanLang = 'pt'): string {
  if (plan.ctaHref === 'subscribe') return lang === 'pt' ? `/assinar/?plano=${plan.id}` : '/en/subscribe/';
  return plan.ctaHref === 'repo' ? REPO_URL : CONTACT_URL;
}

/** Cartões dos planos em HTML puro (sem JavaScript), para a página e o pré-render. */
export function renderPlanCards(lang: PlanLang, headingLevel: 'h3' | 'h2' = 'h3'): string {
  const h = headingLevel;
  return `<div class="plans-grid">${PLANS.map((plan) => {
    const c = plan.copy[lang];
    const id = `plan-${plan.id}`;
    return `
      <article class="plan-card${plan.recommended ? ' plan-card-recommended' : ''}" aria-labelledby="${id}">
        ${c.badge ? `<p class="plan-badge">${escapeHtml(c.badge)}</p>` : ''}
        <${h} class="plan-name" id="${id}">${escapeHtml(c.name)}</${h}>
        <p class="plan-tagline">${escapeHtml(c.tagline)}</p>
        <p class="plan-price"><span class="plan-amount">${escapeHtml(c.price)}</span> <span class="plan-period">${escapeHtml(c.period)}</span></p>
        ${c.annual ? `<p class="plan-annual">${escapeHtml(c.annual)}</p>` : ''}
        <ul class="plan-features">${c.features.map((f) => `<li>${escapeHtml(f)}</li>`).join('')}</ul>
        <a class="btn ${plan.recommended ? 'btn-primary' : 'btn-secondary'} plan-cta" href="${planHref(plan, lang)}"${plan.ctaHref === 'subscribe' ? '' : ' rel="noopener noreferrer"'}>${escapeHtml(c.cta)}</a>
        ${c.note ? `<p class="plan-note">${escapeHtml(c.note)}</p>` : ''}
      </article>`;
  }).join('')}
    </div>`;
}

export function renderPlanNotes(lang: PlanLang): string {
  const t = PLANS_COPY[lang];
  return `<p class="plans-fineprint">${escapeHtml(t.annualNote)} ${escapeHtml(t.labNote)}</p>
    <p class="plans-fineprint plans-launch">${escapeHtml(t.launchNote)}</p>`;
}
