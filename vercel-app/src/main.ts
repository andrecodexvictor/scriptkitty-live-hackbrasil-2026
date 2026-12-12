import './style.css';
import { agentDemo } from './agent-demo';
import { hostedLab } from './lab-client';
import { createLiveLab } from './live-lab';
import { renderArchitecture } from './architecture';
import { mountRuntimeDefense, renderRuntimeDefense } from './runtime-defense';
import verification from './payments-verification.json';
import { mountCaseFilm, renderCaseFilm } from './case-film';
import {
  mapMascotStateToPose,
  renderPatchCatSvg,
  type MascotState,
} from './mascot';
import { PLANS_COPY, renderPlanCards, renderPlanNotes } from './plans';
import { LANDING, renderFaq, renderFinalCta, renderHeroActions, renderStorySections } from './landing-copy';
import {
  renderScenarioGraphSvg,
  VERCEL_SCENARIOS,
  type ScenarioId,
} from './scenarios';

type Lang = 'en' | 'pt';
type Theme = 'dark' | 'light';

import { REPO_URL } from './plans';
import { SITE_PAGES } from './site-pages';
const verificationUrl = new URL("./payments-verification.json", import.meta.url).href;

const COPY: Record<
  Lang,
  {
    skip: string;
    navHow: string;
    navFeatures: string;
    navTrust: string;
    navConsole: string;
    themeLight: string;
    themeDark: string;
    heroH1: string;
    heroLead: string;
    ctaExplore: string;
    postureHeading: string;
    postureSub: string;
    scenariosHeading: string;
    mcpToolsNote: string;
    consoleTitle: string;
    consoleDesc: string;
    btnDiff: string;
    btnGate: string;
    graphTitle: string;
    clearBanner: string;
    workflowsTitle: string;
    noWorkflows: string;
    preservedWorkflow: string;
    brokenWorkflow: string;
    fixtureMetadata: string;
    simulationNote: string;
    reviewTitle: string;
    gateTitle: string;
    testSelfCert: string;
    restoreSod: string;
    problemHeading: string;
    problemLead: string;
    howHeading: string;
    howLead: string;
    trustHeading: string;
    trustLead: string;
    statusHeading: string;
    faqHeading: string;
    footerText: string;
  }
> = {
  en: {
    skip: 'Skip to content',
    navHow: 'How It Works',
    navFeatures: 'Capabilities',
    navTrust: 'Boundaries',
    navConsole: 'Scenario Explorer',
    themeLight: 'Light',
    themeDark: 'Dark',
    heroH1: 'See where a permission leads.',
    heroLead:
      'For engineering and security teams reviewing agent and MCP permissions. Trace exposure through the graph and check whether the fix preserves legitimate workflows.',
    ctaExplore: 'Explore the policy graph',
    postureHeading: 'Posture Monitor',
    postureSub: 'Static Scenario Preview',
    scenariosHeading: 'ChainBreak Scenarios',
    mcpToolsNote: 'Loopback-only HTTP server runs locally via npm run demo:live',
    consoleTitle: 'ChainBreak Scenario Explorer',
    consoleDesc:
      'Switch between synthetic payment-lab policy states to inspect reachable exposure chains, counterfactual 1-edge diffs, and 3-party release gates.',
    btnDiff: 'Compare Rollout Fix',
    btnGate: 'View Gate Simulation',
    graphTitle: 'Access Reachability Graph',
    clearBanner: 'This scenario has no unauthorized export routes.',
    workflowsTitle: 'Business Workflows',
    noWorkflows: 'This scenario defines no business workflows.',
    preservedWorkflow: 'Preserved',
    brokenWorkflow: 'Broken',
    fixtureMetadata: 'Fixture Metadata',
    simulationNote: 'This example shows the separation-of-duties check. Release approval is outside the simulation.',
    reviewTitle: 'Human Risk Review',
    gateTitle: 'Separation of Duties Simulation',
    testSelfCert: 'Test Self-Cert Guard',
    restoreSod: 'Restore Independent Review',
    problemHeading: 'Why probabilistic scanners miss chained agent risk',
    problemLead:
      'Point-in-time scanners flag isolated lines without proving whether an identity can actually chain an MCP tool to restricted payment data and an external sink.',
    howHeading: 'How deterministic verification works',
    howLead:
      'Every finding passes through explicit graph proof, minimal-diff synthesis, and independent separation of duties.',
    trustHeading: 'Trust and execution boundaries',
    trustLead:
      'ScriptKitty Live runs strictly in LAB mode with non-mutation locks and fail-closed defaults for all unconfigured external providers.',
    statusHeading: 'Honest prototype maturity status',
    faqHeading: 'Frequently asked questions',
    footerText: 'ScriptKitty Live & PatchCat · MIT License · Synthetic lab data',
  },
  pt: {
    skip: 'Ir para o conteúdo',
    navHow: 'Como Funciona',
    navFeatures: 'Capacidades',
    navTrust: 'Limites',
    navConsole: 'Explorador de Cenários',
    themeLight: 'Claro',
    themeDark: 'Escuro',
    heroH1: 'Veja a exposição antes do rollout.',
    heroLead:
      'Para equipes de engenharia e segurança. Rastreie rotas de exposição nas permissões de agentes e MCP e confira se a correção preserva os fluxos legítimos.',
    ctaExplore: 'Explorar o grafo',
    postureHeading: 'Monitor de Postura',
    postureSub: 'Prévia Estática de Cenário',
    scenariosHeading: 'Cenários ChainBreak',
    mcpToolsNote: 'Servidor HTTP loopback executa localmente via npm run demo:live',
    consoleTitle: 'Explorador de Cenários ChainBreak',
    consoleDesc:
      'Alterne entre estados sintéticos do laboratório de pagamentos para inspecionar cadeias alcançáveis, diffs mínimos de 1 aresta e portões tripartites de release.',
    btnDiff: 'Comparar Correção do Rollout',
    btnGate: 'Ver Simulação do Gate',
    graphTitle: 'Grafo de Alcançabilidade de Acesso',
    clearBanner: 'Este cenário não tem rotas de exportação não autorizadas.',
    workflowsTitle: 'Fluxos de Negócio',
    noWorkflows: 'Este cenário não define fluxos de negócio.',
    preservedWorkflow: 'Preservado',
    brokenWorkflow: 'Interrompido',
    fixtureMetadata: 'Metadados da Fixture',
    simulationNote: 'Este exemplo mostra a checagem de separação de deveres. A aprovação de release fica fora da simulação.',
    reviewTitle: 'Revisão Humana de Risco',
    gateTitle: 'Simulação de Separação de Deveres',
    testSelfCert: 'Testar Bloqueio de Auto-Certificação',
    restoreSod: 'Restaurar Revisão Independente',
    problemHeading: 'Por que scanners probabilísticos perdem riscos encadeados em agentes',
    problemLead:
      'Scanners isolados geram alertas sem provar se uma identidade realmente consegue encadear uma ferramenta MCP até dados restritos e um destino externo.',
    howHeading: 'Como a verificação determinística funciona',
    howLead:
      'Cada achado passa por prova explícita em grafo, síntese de diff mínimo e separação independente de deveres.',
    trustHeading: 'Limites de confiança e execução',
    trustLead:
      'ScriptKitty Live opera estritamente em modo LAB com travas permanentes de não-mutação e falha fechada para provedores externos não configurados.',
    statusHeading: 'Status honesto de maturidade do protótipo',
    faqHeading: 'Perguntas frequentes',
    footerText: 'ScriptKitty Live & PatchCat · Licença MIT · Dados sintéticos de laboratório',
  },
};

const MCP_TOOLS_PREVIEW = [
  'security.status',
  'security.chainbreak.analyze',
  'security.chainbreak.get',
  'security.judge.evaluate',
  'security.remediation.spec',
  'security.audit.start',
  'security.audit.get',
  'security.evidence.get',
  'security.kali.lab_run',
  'security.kali.service_inventory',
  'security.kali.tls_review',
  'security.kali.web_passive_baseline',
  'security.kali.local_code_scan',
  'security.kali.get_run',
];


function readSession(key: string): string | null {
  try {
    return typeof sessionStorage !== 'undefined' ? sessionStorage.getItem(key) : null;
  } catch {
    return null;
  }
}

function writeSession(key: string, val: string): void {
  try {
    if (typeof sessionStorage !== 'undefined') sessionStorage.setItem(key, val);
  } catch {
    // ignore
  }
}

const attachAgents = agentDemo();
let liveLab: ReturnType<typeof createLiveLab> | undefined;
// A URL manda no idioma inicial: /en/ abre em inglês; a raiz respeita a escolha da sessão.
const pathLang: Lang | null = /^\/en(\/|$)/.test(location.pathname) ? 'en' : null;
let currentLang: Lang = pathLang ?? (readSession('scriptkitty.vercel.lang') === 'en' ? 'en' : 'pt');
let stepsShown = false;
let currentTheme: Theme = readSession('scriptkitty.vercel.theme') === 'light' ? 'light' : 'dark';
let activeScenarioId: ScenarioId = 'payments-lab/unsafe-rollout';
let diffPreviewOpen = false;
let simulateSelfCert = false;
let currentScene = 0;
let stopFilm: (() => void) | undefined;

function applyDocumentTheme(theme: Theme): void {
  document.documentElement.setAttribute('data-theme', theme);
  document.documentElement.lang = currentLang === 'pt' ? 'pt-BR' : 'en';
}

function getMascotState(): MascotState {
  const sc = VERCEL_SCENARIOS[activeScenarioId];
  if (simulateSelfCert || sc.pathsCount > 0) return 'alert';
  if (activeScenarioId === 'payments-lab/remediated') return 'success';
  return 'idle';
}

function renderSrTable(sc: (typeof VERCEL_SCENARIOS)[ScenarioId]): string {
  return `
    <div class="sr-only">
      <table class="sr-table">
        <caption>ChainBreak access graph edges for ${sc.id}</caption>
        <thead><tr><th>Edge</th><th>From</th><th>Kind</th><th>To</th><th>Classification</th><th>Source</th></tr></thead>
        <tbody>
          ${sc.edges
            .map(
              (e) =>
                `<tr><td>${e.edgeId}</td><td>${e.from}</td><td>${e.kind}</td><td>${e.to}</td><td>${e.classification}</td><td>${e.sourceRef}</td></tr>`
            )
            .join('')}
        </tbody>
      </table>
    </div>`;
}

function render(focusId = document.activeElement?.id): void {
  applyDocumentTheme(currentTheme);
  const t = COPY[currentLang];
  const sc = VERCEL_SCENARIOS[activeScenarioId];
  const mState = getMascotState();
  const activePose = mapMascotStateToPose(mState, sc.reviewStatus === 'PENDING_REVIEW');
  const sodPass = !simulateSelfCert;
  const workflowCount = `${sc.operations.filter((operation) => operation.preserved).length}/${sc.operations.length}`;
  const isPt = currentLang === 'pt';
  const lang = currentLang;
  const L = LANDING[lang];

  const app = document.getElementById('app');
  if (!app) return;

  const scenariosOrder: ScenarioId[] = [
    'payments-lab/baseline',
    'payments-lab/unsafe-rollout',
    'payments-lab/remediated',
    'payments-lab/negative-control',
  ];

  const tabsHtml = scenariosOrder
    .map((id) => {
      const item = VERCEL_SCENARIOS[id];
      const active = id === activeScenarioId;
      return `
        <button
          type="button"
          role="tab"
          id="${item.domId}"
          data-scenario="${item.id}"
          class="scenario-tab ${active ? 'active' : ''}"
          aria-selected="${active ? 'true' : 'false'}"
          tabindex="${active ? '0' : '-1'}"
        >
          <span class="scenario-tab-left">
            <span class="tab-title">${item.label}</span>
            <span class="tab-sub">${item.id}</span>
          </span>
          <span class="tab-pill ${item.pillTone === 'risk' ? 'tab-pill-risk' : 'tab-pill-ok'}">${item.pill}</span>
        </button>`;
    })
    .join('');

  const violatedEdges = sc.edges.filter((e) => e.violated);

  stopFilm?.();
  const previousVideo = app.querySelector<HTMLVideoElement>('.demo-player video');
  app.innerHTML = `
    <a class="skip-link" href="#main-content">${t.skip}</a>
    <header class="topbar">
      <div class="topbar-left">
        <a class="brand-mark" href="#main-content">
          <img src="/brand/favicon.svg" alt="" width="28" height="28" decoding="async" />
          <span class="brand-name">ScriptKitty Live</span>
          <span class="brand-agent-tag">/ PatchCat</span>
        </a>
      </div>

      <nav class="topbar-nav" aria-label="${isPt ? 'Seções' : 'Sections'}">
        <a class="nav-link" href="#como-funciona">${t.navHow}</a>
        <a class="nav-link" href="#para-quem">${isPt ? 'Para quem' : 'Who it’s for'}</a>
        <a class="nav-link" href="#planos">${isPt ? 'Planos' : 'Plans'}</a>
        <a class="nav-link" href="#perguntas">${isPt ? 'Perguntas' : 'FAQ'}</a>
        <a class="nav-link" href="#video-produto">${isPt ? 'Demonstração' : 'Demo'}</a>
        <a class="nav-link" href="#por-dentro"><span class="nav-full">${isPt ? 'Detalhes técnicos' : 'Technical details'}</span><span class="nav-short">${isPt ? 'Técnico' : 'Tech'}</span></a>
      </nav>

      <div class="topbar-right">
        <button class="icon-btn" id="btn-toggle-theme" type="button">
          ${currentTheme === 'dark' ? t.themeLight : t.themeDark}
        </button>
        <select id="select-lang" class="topbar-select" aria-label="Interface Language">
          <option value="en" ${currentLang === 'en' ? 'selected' : ''}>EN</option>
          <option value="pt" ${currentLang === 'pt' ? 'selected' : ''}>PT</option>
        </select>
      </div>
    </header>

    <main id="main-content">
      <div class="hero-band">
        <section class="hero-section">
          <div class="hero-intro">
            <p class="hero-kicker">ScriptKitty Live</p>
            <h1 class="hero-display-title">${L.heroTitle}</h1>
            <p class="hero-lead">${L.heroLead}</p>
            ${renderHeroActions(lang)}
            <a class="lab-jump" hidden href="#ao-vivo"></a>
          </div>
          ${renderCaseFilm(isPt)}
        </section>
      </div>

      ${renderStorySections(lang)}

      <section id="video-produto" class="product-demo" aria-labelledby="product-demo-title">
        <div class="product-demo-copy">
          <h2 id="product-demo-title">${isPt ? 'Uma permissão muda o risco do rollout' : 'One permission changes the rollout risk'}</h2>
          <p>${isPt
            ? 'A revisão de uma linha mostra que o exportador ganhou acesso a dados restritos. O grafo revela o que a linha isolada esconde: a ferramenta já tinha saída externa.'
            : 'A one-line review shows that the exporter gained access to restricted data. The graph reveals what that line alone obscures: the tool already has an external destination.'}</p>
          <dl class="demo-results" aria-label="${isPt ? 'Resultados calculados pelo ChainBreak' : 'Results computed by ChainBreak'}">
            <div><dt>${isPt ? 'Rotas proibidas' : 'Forbidden paths'}</dt><dd>${verification.rollout.routes} → ${verification.mitigated.routes}</dd></div>
            <div><dt>${isPt ? 'Fluxos preservados' : 'Workflows preserved'}</dt><dd>${verification.mitigated.preserved}/${verification.mitigated.operations}</dd></div>
          </dl>
          <p class="demo-evidence-note">${isPt
            ? 'O ChainBreak removeu a permissão de uma cópia da política em memória e repetiu a análise. A mudança proposta no PR fictício ainda depende de revisão humana.'
            : 'ChainBreak removed the permission from an in-memory copy of the policy and reran the analysis. The proposed change in the fictional pull request still requires human review.'}</p>
          <div class="demo-evidence-links">
            <a class="film-link" data-investigate="risk" href="#console">${isPt ? 'Conferir a rota e a política' : 'Inspect the path and policy'} <span aria-hidden="true">→</span></a>
            <a class="film-link" href="${verificationUrl}" download="payments-verification.json">${isPt ? 'Baixar resultado (JSON)' : 'Download result (JSON)'}</a>
            <a class="film-link" href="#runtime-defense">${isPt ? 'Ver proteção em execução' : 'See runtime protection'}</a>
          </div>
        </div>
        <figure class="demo-player">
          <video controls playsinline preload="none" width="1280" height="720"
            poster="/demo/scriptkitty-runtime.webp" aria-label="${isPt ? 'Vídeo: do PR à proteção em runtime' : 'Video: from pull request to runtime protection'}">
            <source src="/demo/scriptkitty-runtime.mp4" type="video/mp4" />
            <track kind="captions" src="/demo/scriptkitty-runtime.vtt" srclang="pt" label="Português" />
            <a href="/demo/scriptkitty-runtime.mp4">${isPt ? 'Abrir vídeo' : 'Open video'}</a>
          </video>
          <figcaption>
            <div class="demo-chapters" role="group" aria-label="${isPt ? 'Capítulos do vídeo' : 'Video chapters'}">
              <button type="button" data-video-time="10">Web <span>0:10</span></button>
              <button type="button" data-video-time="30">CLI <span>0:30</span></button>
              <button type="button" data-video-time="48">MCP <span>0:48</span></button>
              <button type="button" data-video-time="66">Runtime <span>1:06</span></button>
            </div>
            <p>${isPt ? '1min50s · Legendas em português · Execuções com dados sintéticos' : '1m50s · Portuguese captions · Synthetic data runs'}</p>
          </figcaption>
        </figure>
      </section>

      <section id="planos" class="story-band story-band-alt" aria-labelledby="planos-title">
        <div class="story-inner">
          <div class="story-head">
            <h2 id="planos-title" class="story-title">${PLANS_COPY[lang].heading}</h2>
            <p>${PLANS_COPY[lang].lead}</p>
          </div>
          ${renderPlanCards(lang)}
          ${renderPlanNotes(lang)}
          <p class="plans-page-link"><a href="${lang === 'pt' ? '/precos/' : '/en/pricing/'}">${PLANS_COPY[lang].pageLink} <span aria-hidden="true">→</span></a></p>
        </div>
      </section>

      ${renderFaq(lang)}
      ${renderFinalCta(lang)}

      <div id="por-dentro" class="tech-divider">
        <div class="story-inner">
          <h2 class="story-title">${isPt ? 'Por dentro do PatchCat' : 'Inside PatchCat'}</h2>
          <p>${isPt
            ? 'Daqui para baixo, a parte técnica: o laboratório ao vivo, a conexão com agentes de IA, o explorador de cenários e a arquitetura. Tudo com dados sintéticos.'
            : 'From here on, the technical side: the live lab, the AI agent connection, the scenario explorer and the architecture. All with synthetic data.'}</p>
        </div>
      </div>
      <div hidden id="lab-slot"></div>
      <div id="agent-slot"></div>

      <section id="console" class="console-section" tabindex="-1" aria-label="${t.consoleTitle}">
        <div class="app-shell">
          <aside class="rail">
            <div class="rail-section">
              <div class="rail-heading">${t.scenariosHeading}</div>
              <div class="scenario-list" role="tablist" aria-label="Payments Lab Scenario States">
                ${tabsHtml}
              </div>
            </div>

            <details class="rail-section rail-extras">
              <summary>${isPt ? 'Telemetria e ferramentas MCP' : 'Telemetry and MCP tools'}</summary>
            <div class="rail-extras-body">
              <div class="rail-heading">${t.postureHeading}</div>
              <div class="telemetry-row">
                <div class="telemetry-mascot" aria-hidden="true">${renderPatchCatSvg(activePose, { size: 44 })}</div>
                <div class="telemetry-meta">
                  <span class="telemetry-label">TELEMETRY: ${mState.toUpperCase()}</span>
                  <span class="telemetry-sub">${t.postureSub}</span>
                </div>
              </div>
            </div>

              <p class="muted-note">${t.mcpToolsNote}</p>
              <ul class="mcp-tool-list">
                ${MCP_TOOLS_PREVIEW.map((name) => `<li class="mcp-tool-item"><span>${name}</span><span>LAB</span></li>`).join('')}
              </ul>
            </details>
          </aside>

          <div class="workspace">
            <div class="workspace-header">
              <div class="workspace-title-block">
                <h2>${t.consoleTitle}</h2>
                <p>${t.consoleDesc}</p>
              </div>
              <div class="workspace-actions">
                <button class="btn btn-primary" id="btn-pr-suggest" type="button">${t.btnDiff}</button>
                <a class="btn btn-secondary" id="btn-pr" href="#release-gate-simulation">${t.btnGate}</a>
              </div>
            </div>

            <section class="action-strip ${sc.pathsCount > 0 ? 'strip-alert' : 'strip-clear'}">
              <div class="action-strip-copy">
                <h3>${sc.label}</h3>
                <p>${isPt ? sc.summaryPt : sc.summaryEn}</p>
              </div>
              <span class="status-pill ${sc.pathsCount > 0 ? 'badge-high' : 'badge-low'}">
                ${sc.pathsCount > 0 ? 'PATH_VALIDATED (P1)' : '0 VIOLATIONS'}
              </span>
            </section>

            ${
              diffPreviewOpen
                ? `<section class="panel" id="panel-pr-suggestion">
                    <div class="panel-header">
                      <span class="panel-title">chore(policy): REMOVE_EDGE e-rollout-exporter-read-pii</span>
                      <span class="status-pill badge-medium">Review Required</span>
                    </div>
                    <p class="muted-note">Paths 1 -> 0 · Workflows 3/3 intact · requiresHumanApproval: true · autoApplyAllowed: false · mergeAllowed: false · deployAllowed: false</p>
                    <pre class="diff-pre"><span class="diff-line-hdr">--- a/policies/payments-lab/report-exporter-rollout.yaml#L24</span><span class="diff-line-hdr">+++ b/policies/payments-lab/report-exporter-rollout.yaml#L24</span><span class="diff-line-hdr">@@ -24,3 +24,0 @@</span><span class="diff-line-del">- edge: e-rollout-exporter-read-pii (REMOVE_EDGE: mcp_tool:report-exporter --[can_read; class=RESTRICTED]--&gt; data_asset:customer-payment-pii)</span><span class="diff-line-add">+ # REMOVED by PatchCat counterfactual spec; human sign-off mandatory</span></pre>
                  </section>`
                : ''
            }

            <section class="panel" id="panel-chainbreak">
              <div class="panel-header">
                <span class="panel-title">${t.graphTitle}</span>
                <span class="panel-meta">${sc.pathsCount} path(s) · ${workflowCount} workflows OK</span>
              </div>
              <div class="graph-canvas-wrap">
                ${renderScenarioGraphSvg(sc)}
              </div>
              ${renderSrTable(sc)}

              ${
                violatedEdges.length === 0
                  ? `<div class="empty-clean-banner">${t.clearBanner}</div>`
                  : `<div class="path-detail-block">
                      <div class="path-header-row">
                        <span class="status-pill badge-high">PATH_VALIDATED</span>
                        <span class="status-pill badge-medium">Severity P1</span>
                        <code class="mono-tag">NO_RESTRICTED_DATA_EXTERNAL_TRANSFER</code>
                      </div>
                      <div class="table-responsive">
                        <table class="data-table">
                          <thead><tr><th>Hop</th><th>Edge</th><th>Transition</th><th>Class</th><th>Source</th></tr></thead>
                          <tbody>
                            ${violatedEdges
                              .map(
                                (edge, idx) =>
                                  `<tr><td class="mono">${idx + 1}</td><td><code>${edge.edgeId}</code></td><td><code>${edge.from}</code> -> <code>${edge.to}</code></td><td>${edge.classification}</td><td><code>${edge.sourceRef}</code></td></tr>`
                              )
                              .join('')}
                          </tbody>
                        </table>
                      </div>
                    </div>`
              }

              <div class="sub-section-title">${t.workflowsTitle} (${workflowCount})</div>
              ${
                sc.operations.length === 0
                  ? `<p class="muted-note">${t.noWorkflows}</p>`
                  : `<div class="legit-ops-grid">
                      ${sc.operations.map((operation) => `
                        <div class="legit-op-item">
                          <span class="legit-op-head"><code>${operation.id}</code></span>
                          <span class="op-desc">${operation.preserved ? t.preservedWorkflow : t.brokenWorkflow} ·
                            ${isPt ? operation.descriptionPt : operation.descriptionEn}</span>
                        </div>
                      `).join('')}
                    </div>`
              }

              <details class="tech-receipt">
                <summary>${t.fixtureMetadata}</summary>
                <div class="tech-receipt-body">
                  <div>fixtureId: ${sc.id} · policyVersion: ${sc.policyVersion}</div>
                  <div>inputSha256: <code>${sc.inputSha256}</code></div>
                  <div>scope: PATH_VALIDATED proves deterministic graph reachability (NEVER EXPLOIT_CONFIRMED)</div>
                </div>
              </details>
            </section>

            <div class="dual-panels-grid">
              <section class="panel">
                <div class="panel-header">
                  <span class="panel-title">${t.reviewTitle}</span>
                  <span class="status-pill ${sc.reviewStatus === 'PENDING_REVIEW' ? 'badge-medium' : 'badge-low'}">${sc.reviewStatus}</span>
                </div>
                <div class="kv-list">
                  <div class="kv-row">
                    <span class="kv-label">Graph Verification</span>
                    <span class="kv-value mono">${sc.graphStatus}</span>
                  </div>
                  <div class="kv-row">
                    <span class="kv-label">Advisory Provider</span>
                    <span class="kv-value mono">${sc.advisoryProviderStatus}</span>
                  </div>
                  <div class="kv-row">
                    <span class="kv-label">Authority</span>
                    <span class="kv-value">Human sign-off required</span>
                  </div>
                  <div class="kv-row">
                    <span class="kv-label">Risk Severity</span>
                    <span class="kv-value mono">${sc.risk}</span>
                  </div>
                </div>
                <details class="tech-receipt">
                  <summary>Advisory Protocol Receipt</summary>
                  <div class="tech-receipt-body">
                    <div>mode: LAB_SIMULATION · externalApiConfigured: false · mergeAllowed: false · deployAllowed: false</div>
                  </div>
                </details>
              </section>

              <section class="panel" id="release-gate-simulation" tabindex="-1" aria-labelledby="release-gate-title">
                <div class="panel-header">
                  <h3 class="panel-title" id="release-gate-title">${t.gateTitle}</h3>
                  <span class="status-pill ${sodPass ? 'badge-low' : 'badge-high'}" id="txt-gate-verdict">${sodPass ? 'SoD: PASS' : 'SoD: REJECT'}</span>
                </div>
                <div class="gate-sub-header">
                  <span class="kv-label">Tri-Party Separation of Duties (Discoverer != Verifier != Authorizer)</span>
                  <button type="button" class="btn btn-secondary btn-xs" id="btn-toggle-self-cert">
                    ${simulateSelfCert ? t.restoreSod : t.testSelfCert}
                  </button>
                </div>
                <div class="sod-roles-row">
                  <div class="sod-role-chip">
                    <span class="sod-role-name">Discoverer</span>
                    <span class="sod-role-agent">${simulateSelfCert ? 'agent-omnipotent' : 'agent-discovery-chainbreak'}</span>
                  </div>
                  <div class="sod-role-chip">
                    <span class="sod-role-name">Verifier</span>
                    <span class="sod-role-agent">${simulateSelfCert ? 'agent-omnipotent' : 'agent-verifier-sandbox'}</span>
                  </div>
                  <div class="sod-role-chip">
                    <span class="sod-role-name">Authorizer</span>
                    <span class="sod-role-agent">agent-authorizer-gate</span>
                  </div>
                </div>
                <div class="delivery-readiness-note">
                  <p>${t.simulationNote}</p>
                  ${simulateSelfCert ? '<div class="fallback-note">Violation: <code>E_SOD_SELF_CERTIFICATION</code> (Discoverer cannot verify its own finding)</div>' : ''}
                  <div class="mono">mergeAllowed: false · deployAllowed: false · requiresHumanApproval: true</div>
                </div>
              </section>
            </div>
          </div>
        </div>
      </section>

      <section id="features" class="editorial-band">
        <div class="landing-section">
          <div class="section-header">
            <h2>${t.problemHeading}</h2>
            <p>${t.problemLead}</p>
          </div>
          <div class="outcomes-grid">
            <article class="outcome-block">
              <h3>${isPt ? 'Alcançabilidade Determinística' : 'Deterministic Reachability Proof'}</h3>
              <p>${isPt ? 'Rastreia saltos entre identidades, ferramentas MCP, ativos de dados e destinos externos com referência exata de arquivo e linha.' : 'Traces multi-hop reachability across identities, MCP tools, data assets, and external sinks anchored to exact sourceRef lines and SHA-256 hashes.'}</p>
            </article>
            <article class="outcome-block">
              <h3>${isPt ? 'Correção Contrafactual Mínima' : 'Counterfactual Minimal Fix'}</h3>
              <p>${isPt ? 'Gera a menor remoção de aresta que zera a exposição (1 -> 0) enquanto preserva 3/3 operações de negócio legítimas.' : 'Synthesizes the smallest edge removal that breaks unauthorized exposure (1 -> 0) while proving 3/3 legitimate operations remain intact.'}</p>
            </article>
            <article class="outcome-block">
              <h3>${isPt ? 'Governança Tripartite Fail-Closed' : 'Fail-Closed Tri-Party Governance'}</h3>
              <p>${isPt ? 'Exige descoberta, verificação e autorização independentes, transporte MCP restrito a loopback e trava permanente contra auto-merge.' : 'Enforces independent discovery, verification, and authorization identities alongside loopback-only MCP controls and permanent human approval locks.'}</p>
            </article>
          </div>
        </div>
      </section>

      <section id="detalhes-tecnicos" class="editorial-band-alt">
        <div class="landing-section">
          <div class="section-header">
            <h2>${t.howHeading}</h2>
            <p>${t.howLead}</p>
          </div>
          <div class="steps-grid">
            <div class="step-card">
              <h3>${isPt ? 'Modelar o Grafo' : 'Model Policy Graph'}</h3>
              <p>${isPt ? 'Normaliza identidades, ferramentas MCP, classificações PII e destinos com hash SHA-256 canônico.' : 'Normalize identities, MCP tools, data classifications, and trust zones with canonical SHA-256 integrity.'}</p>
            </div>
            <div class="step-card">
              <h3>${isPt ? 'Provar Alcançabilidade' : 'Prove Reachability'}</h3>
              <p>${isPt ? 'Executa travessia determinística e marca rotas reais como PATH_VALIDATED, nunca EXPLOIT_CONFIRMED.' : 'Run deterministic traversal and label verified exposure routes as PATH_VALIDATED, never EXPLOIT_CONFIRMED.'}</p>
            </div>
            <div class="step-card">
              <h3>${isPt ? 'Sintetizar Correção' : 'Synthesize Minimal Diff'}</h3>
              <p>${isPt ? 'Propõe remoção mínima de permissão e reavalia contrafactualmente os fluxos protegidos.' : 'Generate minimal edge-removal diffs and re-verify protected business workflows stay operational.'}</p>
            </div>
            <div class="step-card">
              <h3>${isPt ? 'Selo e Aprovação Humana' : 'Custody & Human Gate'}</h3>
              <p>${isPt ? 'Valida separação tripartite de deveres, cadeia Merkle RFC 8785 e revisão humana obrigatória.' : 'Validate Tri-Party Separation of Duties, RFC 8785 Merkle custody, and mandatory human sign-off.'}</p>
            </div>
          </div>
        </div>
      </section>

      <section id="trust" class="editorial-band">
        <div class="landing-section">
          <div class="section-header">
            <h2>${t.trustHeading}</h2>
            <p>${t.trustLead}</p>
          </div>
          <div class="trust-grid">
            <div class="panel">
              <div class="panel-header">
                <span class="panel-title">${isPt ? 'Invariantes Não-Negociáveis' : 'Non-Negotiable Safety Locks'}</span>
              </div>
              <div class="table-responsive">
                <table class="data-table">
                  <thead><tr><th>Invariant</th><th>Value</th></tr></thead>
                  <tbody>
                    <tr><td><code>mode</code></td><td class="mono">LAB (productionTested: false)</td></tr>
                    <tr><td><code>mergeAllowed / deployAllowed</code></td><td class="mono">false / false</td></tr>
                    <tr><td><code>autoApplyAllowed</code></td><td class="mono">false (requiresHumanApproval: true)</td></tr>
                    <tr><td><code>externalExecution</code></td><td class="mono">false (loopback 127.0.0.1 only)</td></tr>
                  </tbody>
                </table>
              </div>
            </div>

            <div class="panel">
              <div class="panel-header">
                <span class="panel-title">${t.statusHeading}</span>
              </div>
              <div class="table-responsive">
                <table class="data-table">
                  <thead><tr><th>Capability</th><th>Status</th></tr></thead>
                  <tbody>
                    <tr><td>ChainBreak Policy Reachability &amp; Counterfactual Fix</td><td><span class="status-pill badge-low">IMPLEMENTED</span></td></tr>
                    <tr><td>Loopback MCP Streamable HTTP &amp; Tenant Isolation</td><td><span class="status-pill badge-low">IMPLEMENTED</span></td></tr>
                    <tr><td>Hardened Container Sandbox Daemon</td><td><span class="status-pill badge-medium">PARTIAL (LAB_SIMULATION)</span></td></tr>
                    <tr><td>External Commercial Advisory &amp; Cloud Telemetry</td><td><span class="status-pill badge-high">PLANNED (NOT_CONFIGURED)</span></td></tr>
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      </section>

      ${renderRuntimeDefense(isPt)}
      ${renderArchitecture(isPt)}

      <section class="editorial-band">
        <div class="landing-section">
          <div class="section-header">
            <h2>${isPt ? 'Perguntas técnicas' : 'Technical questions'}</h2>
          </div>
          <div class="faq-list">
            <details class="faq-item">
              <summary>${isPt ? 'Esta prévia na Vercel executa scans contra alvos reais?' : 'Does this Vercel preview scan live production targets?'}</summary>
              <p>${isPt ? 'Não. Esta prévia pública exibe exclusivamente dados sintéticos simulados de laboratório (SIMULATED LAB DATA). O servidor MCP ao vivo roda localmente em 127.0.0.1 via npm run demo:live.' : 'No. This public preview renders exclusively synthetic laboratory fixtures (SIMULATED LAB DATA). The live MCP Streamable HTTP server runs strictly on local loopback 127.0.0.1 via npm run demo:live.'}</p>
            </details>
            <details class="faq-item">
              <summary>${isPt ? 'Por que os achados são marcados como PATH_VALIDATED e não EXPLOIT_CONFIRMED?' : 'Why are paths labeled PATH_VALIDATED instead of EXPLOIT_CONFIRMED?'}</summary>
              <p>${isPt ? 'ChainBreak comprova alcançabilidade determinística em grafos de política modelados e referências de origem. Nunca exageramos alcançabilidade como exploração ativa em produção.' : 'ChainBreak proves deterministic reachability on modeled policy graphs anchored to sourceRef lines and SHA-256 hashes. We never overclaim graph reachability as live production exploitation.'}</p>
            </details>
            <details class="faq-item">
              <summary>${isPt ? 'O PatchCat aplica patches ou faz merge automaticamente?' : 'Can PatchCat auto-apply patches or merge pull requests?'}</summary>
              <p>${isPt ? 'Nunca. Todas as entregas travam autoApplyAllowed=false, mergeAllowed=false e deployAllowed=false, exigindo aprovação humana explícita.' : 'Never. Every remediation spec and release gate locks autoApplyAllowed=false, mergeAllowed=false, and deployAllowed=false, requiring explicit human sign-off.'}</p>
            </details>
          </div>
        </div>
      </section>
    </main>

    <footer class="site-footer">
      <div class="footer-inner">
        <span class="footer-meta">${t.footerText}</span>
        <nav class="footer-links" aria-label="${isPt ? 'Páginas' : 'Pages'}">
          ${SITE_PAGES.filter((page) => page.key !== 'home').map((page) => `<a href="${page.paths[lang]}">${page.nav[lang]}</a>`).join('')}
        </nav>
        <div class="footer-links">
          <a href="/index.md">Markdown</a>
          <a href="/llms.txt">${isPt ? 'Guia para IA' : 'AI guide'}</a>
          <a href="${REPO_URL}" target="_blank" rel="noopener noreferrer">GitHub</a>
          <a href="#console">${t.navConsole}</a>
          <a href="#trust">${t.navTrust}</a>
          <a href="#architecture">${isPt ? 'Arquitetura' : 'Architecture'}</a>
          <a href="#runtime-defense">Runtime</a>
        </div>
      </div>
    </footer>
  `;

  revealSteps(app);
  attachAgents(document.getElementById('agent-slot')!,isPt,Boolean(liveLab));
  attachLab();
  if (previousVideo) {
    const placeholder = app.querySelector<HTMLVideoElement>('.demo-player video');
    if (placeholder) {
      previousVideo.setAttribute('aria-label', placeholder.getAttribute('aria-label') ?? '');
      placeholder.replaceWith(previousVideo);
    }
  }

  const demoVideo = app.querySelector<HTMLVideoElement>('.demo-player video');
  app.querySelectorAll<HTMLButtonElement>('[data-video-time]').forEach((chapter) => {
    chapter.addEventListener('click', () => {
      if (!demoVideo) return;
      demoVideo.currentTime = Number(chapter.dataset.videoTime);
      void demoVideo.play().catch(() => {
        // Native controls remain available if playback requires another gesture.
      });
    });
  });

  const film = document.getElementById('case-film');
  if (film) {
    stopFilm = mountCaseFilm(film, isPt, currentScene, (index) => {
      currentScene = index;
    }, (scene) => openScenario(scene.scenario, scene.diff));
  }
  const runtimeDemo = app.querySelector<HTMLElement>('[data-runtime-demo]');
  if (runtimeDemo) mountRuntimeDefense(runtimeDemo);

  document.getElementById('btn-toggle-theme')?.addEventListener('click', () => {
    currentTheme = currentTheme === 'dark' ? 'light' : 'dark';
    writeSession('scriptkitty.vercel.theme', currentTheme);
    render();
  });

  document.getElementById('select-lang')?.addEventListener('change', (e) => {
    const val = (e.target as HTMLSelectElement).value === 'pt' ? 'pt' : 'en';
    currentLang = val;
    writeSession('scriptkitty.vercel.lang', currentLang);
    render();
  });

  document.querySelectorAll('[data-investigate]').forEach((link) => {
    link.addEventListener('click', (event) => {
      const click = event as MouseEvent;
      if (click.ctrlKey || click.metaKey || click.shiftKey || click.altKey) return;
      event.preventDefault();
      openScenario('payments-lab/unsafe-rollout');
    });
  });

  document.getElementById('btn-pr-suggest')?.addEventListener('click', () => {
    activeScenarioId = 'payments-lab/remediated';
    diffPreviewOpen = true;
    render();
  });

  document.getElementById('btn-toggle-self-cert')?.addEventListener('click', () => {
    simulateSelfCert = !simulateSelfCert;
    render();
  });

  const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>('[data-scenario]'));
  tabs.forEach((btn, index) => {
    btn.addEventListener('click', () => {
      selectScenario(btn);
    });
    btn.addEventListener('keydown', (ev) => {
      let nextIdx = -1;
      if (ev.key === 'ArrowRight' || ev.key === 'ArrowDown') nextIdx = (index + 1) % tabs.length;
      else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowUp') nextIdx = (index - 1 + tabs.length) % tabs.length;
      else if (ev.key === 'Home') nextIdx = 0;
      else if (ev.key === 'End') nextIdx = tabs.length - 1;
      if (nextIdx >= 0) {
        ev.preventDefault();
        selectScenario(tabs[nextIdx]);
      }
    });
  });

  if (focusId) document.getElementById(focusId)?.focus({ preventScroll: true });
}

// Os 3 passos do "Como funciona" entram uma vez, em sequência, quando aparecem na tela.
// É o único movimento de entrada da vitrine: ele explica a ordem dos passos.
function revealSteps(root: HTMLElement): void {
  const list = root.querySelector<HTMLElement>('.simple-steps');
  if (!list) return;
  if (stepsShown || !('IntersectionObserver' in window)) {
    list.dataset.visible = 'true';
    return;
  }
  list.dataset.motion = 'pending';
  const observer = new IntersectionObserver((entries) => {
    if (!entries.some((entry) => entry.isIntersecting)) return;
    observer.disconnect();
    stepsShown = true;
    list.dataset.visible = 'true';
  }, { threshold: 0.25 });
  observer.observe(list);
}

function openScenario(scenario: ScenarioId, showDiff = false): void {
  activeScenarioId = scenario;
  diffPreviewOpen = showDiff;
  render('console');
  if (location.hash !== '#console') history.pushState(null, '', '#console');
  document.getElementById('console')?.scrollIntoView();
}

function selectScenario(tab: HTMLButtonElement): void {
  const nextScenarioId = tab.dataset.scenario as ScenarioId;
  if (nextScenarioId !== activeScenarioId) diffPreviewOpen = false;
  activeScenarioId = nextScenarioId;
  render(tab.id);
}

render();

function attachLab(): void {
  const jump = document.querySelector<HTMLAnchorElement>('.lab-jump');
  const slot = document.getElementById('lab-slot');
  if (!liveLab || !slot || !jump) return;
  jump.hidden = false;
  jump.textContent = currentLang === 'pt' ? 'Acompanhar o MCP ao vivo ↓' : 'Follow the live MCP run ↓';
  liveLab(slot, currentLang === 'pt');
}

void hostedLab().then(available => {
  if (!available) return;
  liveLab = createLiveLab();
  const agents = document.getElementById('agentes');
  if (agents) attachAgents(agents, currentLang === 'pt',true);
  attachLab();
  if (location.hash === '#ao-vivo') document.getElementById('ao-vivo')?.scrollIntoView();
});
