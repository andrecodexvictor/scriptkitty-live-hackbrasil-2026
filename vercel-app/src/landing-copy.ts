// Texto da vitrine para leigos (PT e EN) e o HTML das seções principais.
// Usado pela página com JavaScript (main.ts) e pelo pré-render (scripts/prerender.mjs),
// para que a mensagem principal esteja no HTML servido.
// Só importa plans.ts e não usa sintaxe exclusiva do TypeScript (o Node importa este arquivo).

import { CONTACT_URL, REPO_URL, type PlanLang } from './plans.ts';
import { renderPatchCatSvg } from './mascot.ts';
import { SITE_PAGES } from './site-pages.ts';
import verification from './payments-verification.json' with { type: 'json' };

export const ATTACKS_SOURCE_URL =
  'https://www.checkpoint.com/pt/press-releases/check-point-softwares-2026-cyber-security-report-shows-global-attacks-reach-record-levels-as-ai-accelerates-the-threat-landscape/';

/**
 * Objetivo do produto numa frase. É a mesma frase no <main>, na meta description,
 * no JSON-LD e na primeira linha do llms.txt: o que faz, para quem e o benefício.
 */
export const OBJECTIVE: Record<PlanLang, string> = {
  pt: 'O ScriptKitty Live ajuda pequenas empresas e vibe coders a encontrar falhas de segurança sem contratar um pentest: mostra num desenho por onde um invasor chegaria aos dados e sugere a correção, que você aprova antes.',
  en: 'ScriptKitty Live helps small businesses and vibe coders find security gaps without hiring a pentester: it draws the path an attacker would take to their data and suggests the fix, which you approve first.',
};

export interface LandingCopy {
  title: string;
  description: string;
  heroTitle: string;
  heroLead: string;
  heroCta: string;
  heroSecondary: string;
  heroLab: string;
  problemTitle: string;
  problemText: string[];
  problemSource: string;
  whatTitle: string;
  whatItems: string[];
  howTitle: string;
  howLead: string;
  steps: { title: string; text: string }[];
  howTechSummary: string;
  howTech: string;
  whoTitle: string;
  who: { title: string; text: string }[];
  faqTitle: string;
  faq: { q: string; a: string }[];
  finalTitle: string;
  finalText: string;
  finalPrimary: string;
  finalSecondary: string;
}

export const LANDING: Record<PlanLang, LandingCopy> = {
  pt: {
    title: 'ScriptKitty Live | Encontre falhas de segurança sem pagar um pentest',
    description: OBJECTIVE.pt,
    heroTitle: 'Encontre as falhas de segurança do seu app antes de um invasor.',
    heroLead:
      'Para pequenas empresas e vibe coders que não podem pagar um pentest: o PatchCat mostra num desenho por onde um invasor chegaria aos seus dados e sugere a correção, seguindo altos padrões de segurança. Você aprova antes.',
    heroCta: 'Começar grátis',
    heroSecondary: 'Ver como funciona',
    heroLab: 'Hoje em modo laboratório, com dados de exemplo. Você sempre aprova antes de qualquer mudança.',
    problemTitle: 'Pentest é caro. Os ataques não esperam.',
    problemText: [
      'Nem toda empresa tem dinheiro para contratar um pentester. Um teste de invasão feito por especialistas custa caro e costuma acontecer uma vez por ano, enquanto o seu app muda toda semana.',
      'E os ataques só aumentam. Em 2025, cada organização recebeu em média 1.968 tentativas de ataque por semana, 70% a mais do que em 2023.',
      'Quem cria apps com ajuda de IA corre um risco extra: é fácil dar acesso demais a uma peça do sistema sem perceber.',
    ],
    problemSource: 'Fonte: Check Point Research, Cyber Security Report 2026',
    whatTitle: 'O que o ScriptKitty faz',
    whatItems: [
      'Mapeia quem pode acessar o quê no seu sistema: pessoas, robôs, ferramentas e dados.',
      'Mostra num desenho o caminho que um invasor usaria para chegar às informações sensíveis.',
      'Sugere a menor correção que fecha esse caminho.',
      'Confere que o resto continua funcionando e só muda algo depois do seu ok.',
    ],
    howTitle: 'Como funciona',
    howLead: 'Três passos, sem precisar ser especialista em segurança.',
    steps: [
      {
        title: 'Conecte o projeto ou o seu agente',
        text: 'Ligue o PatchCat, o assistente do ScriptKitty, ao seu projeto ou à IA que você já usa, como ChatGPT, Claude ou Cursor.',
      },
      {
        title: 'Veja o caminho do invasor',
        text: 'O PatchCat mostra num desenho por onde alguém mal-intencionado chegaria aos seus dados, e explica o problema em português claro.',
      },
      {
        title: 'Aprove a correção',
        text: 'Ele sugere a correção mínima, confere que nada parou de funcionar e espera você aprovar. Nada muda sozinho.',
      },
    ],
    howTechSummary: 'Detalhes técnicos',
    howTech:
      'O motor ChainBreak monta um grafo de permissões entre identidades, ferramentas MCP, dados e destinos externos e procura caminhos proibidos pela política. No caso de pagamentos do laboratório, a remoção de uma permissão numa cópia em memória levou os caminhos proibidos de 1 para 0 e manteve 3/3 operações legítimas. O resultado prova um caminho no grafo (PATH_VALIDATED), não uma invasão executada, e a publicação depende de aprovação humana.',
    whoTitle: 'Para quem é',
    who: [
      {
        title: 'Pequenas empresas',
        text: 'Sem equipe de segurança e sem verba para pentest todo mês. Você recebe um alerta claro e a correção pronta para revisar.',
      },
      {
        title: 'Vibe coders',
        text: 'Você cria apps com ajuda de IA e quer publicar sem deixar a porta aberta. O PatchCat revisa o que o seu app e o seu agente podem acessar.',
      },
      {
        title: 'Times de produto',
        text: 'Quem publica mudanças toda semana e quer conferir cada nova permissão antes de ir para o ar.',
      },
    ],
    faqTitle: 'Perguntas frequentes',
    faq: [
      {
        q: 'Isso substitui um pentest?',
        a: 'Não. O ScriptKitty ajuda você a encontrar e corrigir problemas antes, a cada mudança e por um custo baixo. Uma auditoria completa feita por especialistas continua importante, principalmente antes de lançamentos grandes ou quando um contrato ou a lei exige.',
      },
      {
        q: 'Preciso entender de segurança?',
        a: 'Não. O PatchCat explica o problema em linguagem simples, mostra o caminho num desenho e sugere a correção. Você só decide se aprova.',
      },
      {
        q: 'Ele muda o meu código sozinho?',
        a: 'Nunca. Toda correção espera a sua aprovação. Nada é publicado automaticamente.',
      },
      {
        q: 'Já posso usar na minha empresa?',
        a: 'Hoje o ScriptKitty roda em modo laboratório, com dados de exemplo, para você ver como funciona sem nenhum risco. A versão gratuita roda no seu computador. As integrações dos planos pagos estão em preparação.',
      },
      {
        q: 'Funciona com o ChatGPT e o Claude?',
        a: 'Sim. O PatchCat fala o protocolo MCP, que esses assistentes usam para conectar ferramentas. A conexão remota com login está em preparação.',
      },
    ],
    finalTitle: 'Comece a proteger o seu app hoje',
    finalText: 'Grátis, de código aberto e no seu computador. Quando precisar de mais, fale com a gente.',
    finalPrimary: 'Começar grátis',
    finalSecondary: 'Falar com vendas',
  },
  en: {
    title: 'ScriptKitty Live | Find security gaps without paying for a pentest',
    description: OBJECTIVE.en,
    heroTitle: 'Find your app’s security gaps before an attacker does.',
    heroLead:
      'For small businesses and vibe coders who can’t afford a pentest: PatchCat draws the path an attacker would take to your data and suggests the fix, following high security standards. You approve first.',
    heroCta: 'Start for free',
    heroSecondary: 'See how it works',
    heroLab: 'Today in lab mode, with sample data. You always approve before anything changes.',
    problemTitle: 'Pentests are expensive. Attacks don’t wait.',
    problemText: [
      'Not every company can afford a pentester. A penetration test by specialists is expensive and usually happens once a year, while your app changes every week.',
      'And attacks keep growing. In 2025, each organization faced an average of 1,968 attack attempts per week, 70% more than in 2023.',
      'People who build apps with AI face extra risk: it is easy to give one part of the system too much access without noticing.',
    ],
    problemSource: 'Source: Check Point Research, Cyber Security Report 2026',
    whatTitle: 'What ScriptKitty does',
    whatItems: [
      'Maps who can access what in your system: people, bots, tools and data.',
      'Draws the path an attacker would use to reach sensitive information.',
      'Suggests the smallest fix that closes that path.',
      'Checks that everything else still works, and changes nothing until you say so.',
    ],
    howTitle: 'How it works',
    howLead: 'Three steps. No security expertise required.',
    steps: [
      {
        title: 'Connect your project or agent',
        text: 'Plug PatchCat, the ScriptKitty assistant, into your project or the AI you already use, such as ChatGPT, Claude or Cursor.',
      },
      {
        title: 'See the attacker’s path',
        text: 'PatchCat draws how someone malicious would reach your data, and explains the problem in plain language.',
      },
      {
        title: 'Approve the fix',
        text: 'It suggests the smallest fix, checks that nothing stopped working and waits for your approval. Nothing changes on its own.',
      },
    ],
    howTechSummary: 'Technical details',
    howTech:
      'The ChainBreak engine builds a permission graph across identities, MCP tools, data and external destinations and looks for paths the policy forbids. In the lab payments case, removing one permission on an in-memory copy took forbidden paths from 1 to 0 and kept 3/3 legitimate operations. The result proves a path in the graph (PATH_VALIDATED), not an executed attack, and release requires human approval.',
    whoTitle: 'Who it is for',
    who: [
      {
        title: 'Small businesses',
        text: 'No security team and no budget for a monthly pentest. You get a clear alert and a fix ready to review.',
      },
      {
        title: 'Vibe coders',
        text: 'You build apps with AI and want to ship without leaving the door open. PatchCat reviews what your app and your agent can access.',
      },
      {
        title: 'Product teams',
        text: 'Teams that ship every week and want to check each new permission before it goes live.',
      },
    ],
    faqTitle: 'Frequently asked questions',
    faq: [
      {
        q: 'Does this replace a pentest?',
        a: 'No. ScriptKitty helps you find and fix problems earlier, on every change and at a low cost. A full audit by specialists is still important, especially before big launches or when a contract or the law requires one.',
      },
      {
        q: 'Do I need to know about security?',
        a: 'No. PatchCat explains the problem in plain language, draws the path and suggests the fix. You only decide whether to approve it.',
      },
      {
        q: 'Does it change my code by itself?',
        a: 'Never. Every fix waits for your approval. Nothing is published automatically.',
      },
      {
        q: 'Can my company use it today?',
        a: 'Today ScriptKitty runs in lab mode, with sample data, so you can see how it works with no risk. The free version runs on your own computer. Paid-plan integrations are being prepared.',
      },
      {
        q: 'Does it work with ChatGPT and Claude?',
        a: 'Yes. PatchCat speaks MCP, the protocol these assistants use to connect tools. Remote connection with sign-in is being prepared.',
      },
    ],
    finalTitle: 'Start protecting your app today',
    finalText: 'Free, open source and on your own computer. When you need more, talk to us.',
    finalPrimary: 'Start for free',
    finalSecondary: 'Talk to sales',
  },
};

/** Para quem a primeira dobra fala: dono de negócio (texto simples) ou dev (produto e comando). */
export type Audience = 'business' | 'dev';

export const DEFAULT_SITE_URL = 'https://scriptkitty.live';

interface ProductCopy {
  audienceLabel: string;
  audience: Record<Audience, string>;
  devTitle: string;
  devLead: string;
  devCta: string;
  devSecondary: string;
  copy: string;
  copied: string;
  worksWith: string;
  whatTitles: string[];
  mapKinds: [string, string, string, string];
  mapValues: [string, string];
  approveKept: string;
  approveLock: string;
  pathLabel: string;
  connectTitle: string;
  connectLead: string;
  connectPoints: string[];
  connectLink: string;
  connectClients: string;
  recorded: string;
  ask: string;
  termKept: string;
}

/** Texto novo da vitrine de produto. Os fatos vêm das páginas /conectar/ e do recibo payments-verification.json. */
export const PRODUCT: Record<PlanLang, ProductCopy> = {
  pt: {
    audienceLabel: 'Quem é você',
    audience: { business: 'Tenho um negócio', dev: 'Sou dev' },
    devTitle: 'Veja a exposição antes do rollout.',
    devLead:
      'Para equipes de engenharia e segurança. Rastreie rotas de exposição nas permissões de agentes e MCP e confira se a correção preserva os fluxos legítimos.',
    devCta: 'Começar grátis',
    devSecondary: 'Conectar outro cliente',
    copy: 'Copiar',
    copied: 'Copiado',
    worksWith: 'Funciona com os assistentes que falam MCP',
    whatTitles: ['Mapa de acessos', 'Caminho do invasor', 'Correção mínima', 'Você aprova'],
    mapKinds: ['Identidade', 'Ferramenta', 'Dados', 'Destino'],
    mapValues: ['Dados restritos', 'Receptor externo'],
    approveKept: 'mantida',
    approveLock: 'aguarda você',
    pathLabel: 'Caminho de risco no laboratório de pagamentos',
    connectTitle: 'Conecte em um comando',
    connectLead:
      'O PatchCat fala MCP. Cole o endereço do laboratório no cliente que você já usa e peça, em português, a revisão das permissões.',
    connectPoints: [
      'Laboratório público com dados sintéticos de pagamentos, sem login',
      '8 ferramentas no catálogo: análise, correção, evidências e auditoria',
      'Conexão com login (OAuth) para os seus projetos: em preparação',
    ],
    connectLink: 'Passo a passo de cada cliente',
    connectClients: 'Cliente MCP',
    recorded: 'Exemplo gravado · dados sintéticos',
    ask: 'Qual acesso devo remover para proteger os pagamentos sem interromper o serviço?',
    termKept: 'preservados',
  },
  en: {
    audienceLabel: 'Who you are',
    audience: { business: 'I run a business', dev: 'I’m a developer' },
    devTitle: 'See where a permission leads.',
    devLead:
      'For engineering and security teams reviewing agent and MCP permissions. Trace exposure through the graph and check whether the fix preserves legitimate workflows.',
    devCta: 'Start for free',
    devSecondary: 'Connect another client',
    copy: 'Copy',
    copied: 'Copied',
    worksWith: 'Works with assistants that speak MCP',
    whatTitles: ['Access map', 'The attacker’s path', 'Smallest fix', 'You approve'],
    mapKinds: ['Identity', 'Tool', 'Data', 'Destination'],
    mapValues: ['Restricted data', 'External recipient'],
    approveKept: 'kept',
    approveLock: 'waits for you',
    pathLabel: 'Risky path in the payments lab',
    connectTitle: 'Connect with one command',
    connectLead:
      'PatchCat speaks MCP. Paste the lab address into the client you already use and ask it, in plain words, to review permissions.',
    connectPoints: [
      'Public lab with synthetic payment data, no sign-in',
      '8 tools in the catalog: analysis, fix, evidence and audit',
      'Connection with sign-in (OAuth) for your own projects: being prepared',
    ],
    connectLink: 'Step by step for each client',
    connectClients: 'MCP client',
    recorded: 'Recorded example · synthetic data',
    ask: 'What access should I remove to protect payments without disrupting the service?',
    termKept: 'preserved',
  },
};

const esc = (value: string) =>
  value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

const ext = 'rel="noopener noreferrer"';
const arrow = '<span aria-hidden="true">→</span>';
const pagePath = (key: string, lang: PlanLang) => SITE_PAGES.find((page) => page.key === key)!.paths[lang];
const mcpUrl = (origin: string) => origin + '/agent/mcp';

export const COPY_ICON =
  '<svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5" stroke="currentColor" stroke-width="1.4" /><path d="M10.5 3.5v-.25A1.25 1.25 0 0 0 9.25 2h-6A1.25 1.25 0 0 0 2 3.25v6A1.25 1.25 0 0 0 3.25 10.5h.25" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" /></svg>';

function copyButton(lang: PlanLang, value: string): string {
  const t = PRODUCT[lang];
  return `<button type="button" class="copy-btn" data-copy="${esc(value)}" data-label="${esc(t.copy)}" data-done="${esc(t.copied)}">${COPY_ICON}<span>${esc(t.copy)}</span></button>`;
}

/** Trechos de conexão por cliente, iguais aos da página /conectar/. */
export function connectSnippets(origin: string): { id: string; label: string; file: string; code: string }[] {
  const url = mcpUrl(origin);
  return [
    { id: 'claude-code', label: 'Claude Code', file: 'terminal', code: `claude mcp add --transport http patchcat ${url}` },
    { id: 'cursor', label: 'Cursor', file: '~/.cursor/mcp.json', code: JSON.stringify({ mcpServers: { patchcat: { url } } }, null, 2) },
    { id: 'vscode', label: 'VS Code', file: '.vscode/mcp.json', code: JSON.stringify({ servers: { patchcat: { type: 'http', url } } }, null, 2) },
  ];
}

/** Botões da primeira dobra (texto para leigos). */
export function renderHeroActions(lang: PlanLang): string {
  const t = LANDING[lang];
  return `<div class="hero-actions">
      <a class="btn btn-primary btn-lg" href="${REPO_URL}" ${ext}>${esc(t.heroCta)}</a>
      <a class="btn btn-secondary btn-lg" href="#como-funciona">${esc(t.heroSecondary)}</a>
    </div>
    <p class="hero-lab-note">${esc(t.heroLab)}</p>`;
}

/** Palco do modo dev: o comando e a resposta gravada do laboratório. */
export function renderDevStage(lang: PlanLang, origin: string): string {
  const t = PRODUCT[lang];
  const v = verification;
  const command = connectSnippets(origin)[0].code;
  const line = (key: string, value: string) => `  <span class="t-dim">${key.padEnd(22)}</span>${value}`;
  const term = [
    `<span class="t-dim">$</span> <span class="t-ink">${esc(command)}</span>`,
    '',
    `<span class="t-dim">&gt;</span> <span class="t-ink">${esc(t.ask)}</span>`,
    '',
    `<span class="t-ink">scriptkitty_chainbreak_analyze</span>  <span class="t-dim">${esc(v.rollout.fixtureId)}</span>`,
    line('finding', `<span class="t-risk">${esc(v.finding)}</span>`),
    line('policy', esc(v.policy)),
    line('routes', String(v.rollout.routes)),
    '',
    '<span class="t-ink">scriptkitty_remediation_spec</span>',
    line('removeEdge', esc(v.counterfactual.removedEdge)),
    line('routes', `${v.rollout.routes} → <span class="t-ok">${v.counterfactual.routes}</span>`),
    line('workflows', `<span class="t-ok">${v.counterfactual.preserved}/${v.counterfactual.operations}</span> ${esc(t.termKept)}`),
    line('requiresHumanApproval', `<span class="t-warn">${String(v.requiresHumanApproval)}</span>`),
  ].join('\n');
  return `<section class="stage" id="dev-stage" aria-label="${esc(t.recorded)}">
    <div class="stage-bar"><span>patchcat · mcp</span>${copyButton(lang, command)}</div>
    <pre class="term" tabindex="0">${term}</pre>
    <div class="stage-foot"><span>${esc(t.recorded)}</span><a class="film-link" href="${pagePath('connect', lang)}">${esc(t.devSecondary)} ${arrow}</a></div>
  </section>`;
}

/** Primeira dobra. `stage` é o palco à direita (o filme do caso ou o terminal); sem ele, só o texto. */
export function renderHero(
  lang: PlanLang,
  options: { audience?: Audience; stage?: string; interactive?: boolean; origin?: string } = {},
): string {
  const t = LANDING[lang];
  const p = PRODUCT[lang];
  const audience = options.audience ?? 'business';
  const dev = audience === 'dev';
  const origin = options.origin ?? DEFAULT_SITE_URL;
  const switcher = options.interactive
    ? `<div class="audience-switch" role="group" aria-label="${esc(p.audienceLabel)}">
        ${(['business', 'dev'] as const)
          .map(
            (id) =>
              `<button type="button" id="audience-${id}" data-audience="${id}" aria-pressed="${id === audience}">${esc(p.audience[id])}</button>`,
          )
          .join('')}
      </div>`
    : '';
  const actions = dev
    ? `<div class="copy-line"><code>${esc(connectSnippets(origin)[0].code)}</code>${copyButton(lang, connectSnippets(origin)[0].code)}</div>
       <div class="hero-actions">
         <a class="btn btn-primary btn-lg" href="${REPO_URL}" ${ext}>${esc(p.devCta)}</a>
         <a class="btn btn-secondary btn-lg" href="${pagePath('connect', lang)}">${esc(p.devSecondary)}</a>
       </div>
       <p class="hero-lab-note">${esc(t.heroLab)}</p>`
    : renderHeroActions(lang);
  return `<div class="hero-band">
      <section class="hero-section" data-audience="${audience}">
        <div class="hero-intro">
          ${switcher}
          <h1 class="hero-display-title">${esc(dev ? p.devTitle : t.heroTitle)}</h1>
          <p class="hero-lead">${esc(dev ? p.devLead : t.heroLead)}</p>
          ${actions}
        </div>
        ${options.stage ?? ''}
      </section>
    </div>`;
}

/** Faixa com os clientes MCP documentados em /conectar/. */
export function renderWorksWith(lang: PlanLang): string {
  const base = pagePath('connect', lang);
  const clients: [string, string][] = [
    ['Claude', 'claude'],
    ['Claude Code', 'claude-code'],
    ['ChatGPT', 'chatgpt'],
    ['Cursor', 'cursor'],
    ['VS Code', 'vscode'],
  ];
  return `<section class="works-with" aria-label="${esc(PRODUCT[lang].worksWith)}">
      <div class="works-with-inner">
        <p>${esc(PRODUCT[lang].worksWith)}</p>
        <ul>${clients.map(([name, id]) => `<li><a href="${base}#${id}">${name}</a></li>`).join('')}</ul>
      </div>
    </section>`;
}

function pathArt(lang: PlanLang): string {
  const p = PRODUCT[lang];
  const kinds = p.mapKinds.map((kind) => kind.toUpperCase());
  return `<svg viewBox="0 0 560 190" role="img" aria-label="${esc(p.pathLabel)}">
      <defs><marker id="proof-arrow" markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto" markerUnits="userSpaceOnUse"><path d="M0 0l6 3-6 3Z" fill="context-stroke" /></marker></defs>
      <path d="M160 40h44" class="film-route" pathLength="1" marker-end="url(#proof-arrow)" />
      <path d="M356 40h44" class="film-route film-risk-route" pathLength="1" marker-end="url(#proof-arrow)" />
      <path d="M280 64v52" class="film-route film-risk-route" pathLength="1" marker-end="url(#proof-arrow)" />
      <g class="film-node film-identity"><rect x="8" y="16" width="152" height="48" rx="6" /><text x="84" y="36" class="film-node-kind">${esc(kinds[0])}</text><text x="84" y="54">support-agent</text></g>
      <g class="film-node"><rect x="204" y="16" width="152" height="48" rx="6" /><text x="280" y="36" class="film-node-kind">${esc(kinds[1])} MCP</text><text x="280" y="54">report-exporter</text></g>
      <g class="film-node"><rect x="400" y="16" width="152" height="48" rx="6" /><text x="476" y="36" class="film-node-kind">${esc(kinds[3])}</text><text x="476" y="54">${esc(p.mapValues[1])}</text></g>
      <g class="film-node film-node-risk"><rect x="204" y="116" width="152" height="48" rx="6" /><text x="280" y="136" class="film-node-kind">${esc(kinds[2])}</text><text x="280" y="154">${esc(p.mapValues[0])}</text></g>
      <text x="8" y="150" class="film-status film-status-risk">PATH_VALIDATED · P1</text>
    </svg>`;
}

function whatArt(lang: PlanLang, index: number): string {
  const p = PRODUCT[lang];
  const v = verification;
  if (index === 0) {
    const rows: [string, string, string][] = [
      [p.mapKinds[0], 'support-agent', ''],
      [p.mapKinds[1], 'report-exporter', ''],
      [p.mapKinds[2], 'customer-payment-pii', 'risk'],
      [p.mapKinds[3], 'external-recipient', 'warn'],
    ];
    return `<ul class="access-map">${rows
      .map(([kind, value, tone]) => `<li${tone ? ` data-tone="${tone}"` : ''}><span>${esc(kind)}</span>${esc(value)}</li>`)
      .join('')}</ul>`;
  }
  if (index === 1) return `<div class="path-art">${pathArt(lang)}</div>`;
  if (index === 2)
    return `<pre class="proof-diff"><span class="d-hdr">policies/payments-lab/report-exporter-rollout.yaml</span><span class="d-hdr">@@ -24,3 +24,0 @@</span><span class="d-del">- edge: ${esc(v.counterfactual.removedEdge)}</span><span class="d-del">-   can_read: customer-payment-pii  # RESTRICTED</span><span class="d-add">+ # ${v.rollout.routes} → ${v.counterfactual.routes} · requiresHumanApproval: ${String(v.requiresHumanApproval)}</span></pre>`;
  return `<ul class="approve-list">${v.workflows
    .map((id) => `<li>${esc(id)}<span>${esc(p.approveKept)}</span></li>`)
    .join('')}<li data-tone="lock">mergeAllowed: false<span>${esc(p.approveLock)}</span></li></ul>`;
}

/** Problema, o que faz, como funciona, conectar e para quem (logo depois da primeira dobra). */
export function renderStorySections(lang: PlanLang, origin: string = DEFAULT_SITE_URL): string {
  const t = LANDING[lang];
  const p = PRODUCT[lang];
  const snippets = connectSnippets(origin);
  return `
    <section id="problema" class="story-band" aria-labelledby="problema-title">
      <div class="story-inner story-split">
        <h2 id="problema-title" class="story-title">${esc(t.problemTitle)}</h2>
        <div class="story-prose">
          ${t.problemText.map((text) => `<p>${esc(text)}</p>`).join('')}
          <p class="story-source"><a href="${ATTACKS_SOURCE_URL}" ${ext}>${esc(t.problemSource)}</a></p>
        </div>
      </div>
    </section>

    <section id="o-que-faz" class="story-band" aria-labelledby="o-que-faz-title">
      <div class="story-inner">
        <div class="story-head">
          <h2 id="o-que-faz-title" class="story-title">${esc(t.whatTitle)}</h2>
        </div>
        <ul class="proof-grid">${t.whatItems
          .map(
            (item, i) => `<li class="proof-cell">
            <div class="proof-art">${whatArt(lang, i)}</div>
            <div class="proof-copy"><h3>${esc(p.whatTitles[i])}</h3><p>${esc(item)}</p></div>
          </li>`,
          )
          .join('')}</ul>
      </div>
    </section>

    <section id="como-funciona" class="story-band" aria-labelledby="como-funciona-title">
      <div class="story-inner">
        <div class="story-head">
          <h2 id="como-funciona-title" class="story-title">${esc(t.howTitle)}</h2>
          <p>${esc(t.howLead)}</p>
        </div>
        <ol class="simple-steps">
          ${t.steps
            .map(
              (step, i) => `<li class="simple-step" style="--i:${i}">
            <span class="simple-step-number" aria-hidden="true">${i + 1}</span>
            <h3>${esc(step.title)}</h3>
            <p>${esc(step.text)}</p>
          </li>`,
            )
            .join('')}
        </ol>
        <details class="tech-receipt">
          <summary>${esc(t.howTechSummary)}</summary>
          <div class="tech-receipt-body"><p>${esc(t.howTech)}</p></div>
        </details>
      </div>
    </section>

    <section id="conectar" class="story-band" aria-labelledby="conectar-title">
      <div class="story-inner connect-split">
        <div class="connect-copy">
          <h2 id="conectar-title" class="story-title">${esc(p.connectTitle)}</h2>
          <p>${esc(p.connectLead)}</p>
          <ul>${p.connectPoints.map((point) => `<li>${esc(point)}</li>`).join('')}</ul>
          <a class="film-link" href="${pagePath('connect', lang)}">${esc(p.connectLink)} ${arrow}</a>
        </div>
        <div class="stage" data-connect>
          <div class="stage-bar">
            <div class="stage-tabs" role="tablist" aria-label="${esc(p.connectClients)}">
              ${snippets
                .map(
                  (s, i) =>
                    `<button type="button" role="tab" id="connect-tab-${s.id}" data-connect-tab="${s.id}" aria-controls="connect-panel-${s.id}" aria-selected="${i === 0}" tabindex="${i === 0 ? 0 : -1}">${s.label}</button>`,
                )
                .join('')}
            </div>
          </div>
          ${snippets
            .map(
              (s, i) => `<div role="tabpanel" id="connect-panel-${s.id}" aria-labelledby="connect-tab-${s.id}" data-connect-panel="${s.id}"${i === 0 ? '' : ' hidden'}>
            <pre class="term" tabindex="0"><span class="t-ink">${esc(s.code)}</span></pre>
            <div class="stage-foot"><span class="mono">${esc(s.file)}</span>${copyButton(lang, s.code)}</div>
          </div>`,
            )
            .join('')}
        </div>
      </div>
    </section>

    <section id="para-quem" class="story-band" aria-labelledby="para-quem-title">
      <div class="story-inner">
        <div class="story-head">
          <h2 id="para-quem-title" class="story-title">${esc(t.whoTitle)}</h2>
        </div>
        <ul class="who-rows">
          ${t.who.map((w) => `<li><h3>${esc(w.title)}</h3><p>${esc(w.text)}</p></li>`).join('')}
        </ul>
      </div>
    </section>`;
}

/** Perguntas frequentes para leigos. */
export function renderFaq(lang: PlanLang): string {
  const t = LANDING[lang];
  return `
    <section id="perguntas" class="story-band" aria-labelledby="perguntas-title">
      <div class="story-inner faq-split">
        <h2 id="perguntas-title" class="story-title">${esc(t.faqTitle)}</h2>
        <div class="faq-list">
          ${t.faq.map((f) => `<details class="faq-item"><summary>${esc(f.q)}</summary><p>${esc(f.a)}</p></details>`).join('')}
        </div>
      </div>
    </section>`;
}

/** Chamada final. */
export function renderFinalCta(lang: PlanLang): string {
  const t = LANDING[lang];
  return `
    <section id="comecar" class="story-band final-cta" aria-labelledby="comecar-title">
      <div class="story-inner final-cta-inner">
        <div class="final-mascot" aria-hidden="true">${renderPatchCatSvg('verified', { size: 72, label: 'PatchCat' })}</div>
        <h2 id="comecar-title" class="story-title">${esc(t.finalTitle)}</h2>
        <p>${esc(t.finalText)}</p>
        <div class="hero-actions">
          <a class="btn btn-primary btn-lg" href="${REPO_URL}" ${ext}>${esc(t.finalPrimary)}</a>
          <a class="btn btn-secondary btn-lg" href="${CONTACT_URL}" ${ext}>${esc(t.finalSecondary)}</a>
        </div>
      </div>
    </section>`;
}
