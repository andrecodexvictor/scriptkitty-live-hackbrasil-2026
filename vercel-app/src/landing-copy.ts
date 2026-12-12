// Texto da vitrine para leigos (PT e EN) e o HTML das seções principais.
// Usado pela página com JavaScript (main.ts) e pelo pré-render (scripts/prerender.mjs),
// para que a mensagem principal esteja no HTML servido.
// Só importa plans.ts e não usa sintaxe exclusiva do TypeScript (o Node importa este arquivo).

import { CONTACT_URL, REPO_URL, type PlanLang } from './plans.ts';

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

const esc = (value: string) =>
  value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

const ext = 'rel="noopener noreferrer"';

/** Botões da primeira dobra. */
export function renderHeroActions(lang: PlanLang): string {
  const t = LANDING[lang];
  return `<div class="hero-actions">
      <a class="btn btn-primary btn-lg" href="${REPO_URL}" ${ext}>${esc(t.heroCta)}</a>
      <a class="btn btn-secondary btn-lg" href="#como-funciona">${esc(t.heroSecondary)}</a>
    </div>
    <p class="hero-lab-note">${esc(t.heroLab)}</p>`;
}

/** Problema, o que faz, como funciona e para quem (logo depois da primeira dobra). */
export function renderStorySections(lang: PlanLang): string {
  const t = LANDING[lang];
  return `
    <section id="problema" class="story-band" aria-labelledby="problema-title">
      <div class="story-inner story-split">
        <h2 id="problema-title" class="story-title">${esc(t.problemTitle)}</h2>
        <div class="story-prose">
          ${t.problemText.map((p) => `<p>${esc(p)}</p>`).join('')}
          <p class="story-source"><a href="${ATTACKS_SOURCE_URL}" ${ext}>${esc(t.problemSource)}</a></p>
        </div>
      </div>
    </section>

    <section id="o-que-faz" class="story-band story-band-alt" aria-labelledby="o-que-faz-title">
      <div class="story-inner">
        <h2 id="o-que-faz-title" class="story-title">${esc(t.whatTitle)}</h2>
        <ul class="what-list">${t.whatItems.map((item) => `<li>${esc(item)}</li>`).join('')}</ul>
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

    <section id="para-quem" class="story-band story-band-alt" aria-labelledby="para-quem-title">
      <div class="story-inner">
        <h2 id="para-quem-title" class="story-title">${esc(t.whoTitle)}</h2>
        <div class="who-grid">
          ${t.who.map((w) => `<article class="who-card"><h3>${esc(w.title)}</h3><p>${esc(w.text)}</p></article>`).join('')}
        </div>
      </div>
    </section>`;
}

/** Perguntas frequentes para leigos. */
export function renderFaq(lang: PlanLang): string {
  const t = LANDING[lang];
  return `
    <section id="perguntas" class="story-band" aria-labelledby="perguntas-title">
      <div class="story-inner">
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
        <h2 id="comecar-title" class="story-title">${esc(t.finalTitle)}</h2>
        <p>${esc(t.finalText)}</p>
        <div class="hero-actions">
          <a class="btn btn-primary btn-lg" href="${REPO_URL}" ${ext}>${esc(t.finalPrimary)}</a>
          <a class="btn btn-secondary btn-lg" href="${CONTACT_URL}" ${ext}>${esc(t.finalSecondary)}</a>
        </div>
      </div>
    </section>`;
}
