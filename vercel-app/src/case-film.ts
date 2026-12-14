import { VERCEL_SCENARIOS, type ScenarioId } from './scenarios';

type Copy = { label: string; title: string; description: string };
type Scene = { id: 'brief' | 'trace' | 'cut' | 'verify'; scenario: ScenarioId; diff: boolean; pt: Copy; en: Copy };

const CASE_SCENES: readonly Scene[] = [
  {
    id: 'brief', scenario: 'payments-lab/baseline', diff: false,
    pt: { label: 'Modelar', title: 'Mapeie identidades, ferramentas e dados', description: 'Na política de referência, o agente de suporte chama o exportador. A ferramenta lê um resumo público e pode enviá-lo para um destino externo.' },
    en: { label: 'Model', title: 'Map identities, tools and data', description: 'In the baseline policy, the support agent invokes the exporter. The tool reads a public summary and can send it to an external destination.' },
  },
  {
    id: 'trace', scenario: 'payments-lab/unsafe-rollout', diff: false,
    pt: { label: 'Detectar', title: 'Identifique a rota de exposição', description: 'O rollout acrescenta a leitura de dados restritos ao exportador, que já tem saída externa. O ChainBreak mostra a rota e a referência da política que permite a leitura.' },
    en: { label: 'Detect', title: 'Identify the exposure path', description: 'The rollout grants the exporter access to restricted data while its external destination remains reachable. ChainBreak shows the path and the policy reference for the read.' },
  },
  {
    id: 'cut', scenario: 'payments-lab/remediated', diff: true,
    pt: { label: 'Mitigar', title: 'Teste a remoção de uma permissão', description: 'Compare o cenário sem a leitura restrita. A mitigação preserva a exportação de resumos públicos e gera um diff para revisão humana.' },
    en: { label: 'Mitigate', title: 'Test removing one permission', description: 'Compare the scenario without the restricted read. The mitigation preserves public summary exports and produces a diff for human review.' },
  },
  {
    id: 'verify', scenario: 'payments-lab/remediated', diff: false,
    pt: { label: 'Verificar', title: 'Confirme o efeito sobre o negócio', description: 'A comparação simulada elimina a rota proibida e preserva todos os fluxos legítimos do cenário. Abra o explorador para conferir os fluxos e as referências da política.' },
    en: { label: 'Verify', title: 'Check the effect on business workflows', description: 'The simulated comparison closes the forbidden path and preserves every legitimate workflow in the scenario. Open the explorer to inspect the workflows and policy references.' },
  },
];

const rollout = VERCEL_SCENARIOS['payments-lab/unsafe-rollout'];
const mitigated = VERCEL_SCENARIOS['payments-lab/remediated'];
const preserved = mitigated.operations.filter((operation) => operation.preserved).length;

function graphArt(scene: Scene, isPt: boolean): string {
  const cut = scene.id === 'cut';
  const exposed = scene.id === 'trace';
  const baseline = scene.id === 'brief';
  const arrow = 'marker-end="url(#film-arrow)"';
  return `
    <g class="film-graph">
      <path d="M188 78h81" class="film-route" pathLength="1" ${arrow} />
      <path d="M355 102v30q0 12-12 12H117q-12 0-12 12v28" class="film-route ${cut ? 'film-cut' : exposed ? 'film-risk-route' : ''}" pathLength="1" ${cut ? '' : arrow} />
      <path d="M355 102v82" class="film-route ${exposed ? 'film-risk-route' : ''}" pathLength="1" ${arrow} />
      ${cut ? '<g class="film-cut-mark"><circle cx="105" cy="165" r="11" /><path d="m100 160 10 10m-10 0 10-10" /></g>' : ''}
      <g class="film-node film-identity">
        <rect x="20" y="53" width="168" height="49" rx="6" />
        <text x="104" y="74" class="film-node-kind">${isPt ? 'IDENTIDADE' : 'IDENTITY'}</text>
        <text x="104" y="92">support-agent</text>
      </g>
      <g class="film-node">
        <rect x="269" y="53" width="172" height="49" rx="6" />
        <text x="355" y="74" class="film-node-kind">${isPt ? 'FERRAMENTA MCP' : 'MCP TOOL'}</text>
        <text x="355" y="92">report-exporter</text>
      </g>
      <g class="film-node ${exposed ? 'film-node-risk' : ''}">
        <rect x="20" y="184" width="170" height="52" rx="6" />
        <text x="105" y="206" class="film-node-kind">${isPt ? 'ATIVO DE DADOS' : 'DATA ASSET'}</text>
        <text x="105" y="226">${baseline ? (isPt ? 'Resumo público' : 'Public summary') : (isPt ? 'Dados restritos' : 'Restricted data')}</text>
      </g>
      <g class="film-node">
        <rect x="269" y="184" width="172" height="52" rx="6" />
        <text x="355" y="206" class="film-node-kind">${isPt ? 'DESTINO' : 'DESTINATION'}</text>
        <text x="355" y="226">${isPt ? 'Receptor externo' : 'External recipient'}</text>
      </g>
      <text x="20" y="266" class="film-status ${exposed ? 'film-status-risk' : ''}">${exposed ? 'PATH_VALIDATED · P1' : cut ? (isPt ? 'LEITURA RESTRITA REMOVIDA' : 'RESTRICTED READ REMOVED') : (isPt ? 'EXPORTAÇÃO DE RESUMOS PÚBLICOS' : 'PUBLIC SUMMARY EXPORTS')}</text>
    </g>`;
}

function sceneArt(scene: Scene, isPt: boolean): string {
  const caption = scene[isPt ? 'pt' : 'en'];
  const summary = `
    <g class="film-verdict">
      <path d="M230 80v151" class="film-rule" />
      <text class="film-number" x="20" y="140">${rollout.pathsCount} → ${mitigated.pathsCount}</text>
      <text class="film-key" x="20" y="174">${isPt ? 'rotas proibidas' : 'forbidden routes'}</text>
      <text class="film-number" x="253" y="140">${preserved}/${mitigated.operations.length}</text>
      <text class="film-key" x="253" y="174">${isPt ? 'fluxos preservados' : 'workflows preserved'}</text>
      <text class="film-status" x="20" y="266">${isPt ? 'PROPOSTA PARA REVISÃO HUMANA' : 'PROPOSAL FOR HUMAN REVIEW'}</text>
    </g>`;
  return `<svg viewBox="0 0 460 286" role="img" aria-label="${caption.title}" data-scene="${scene.id}">
    <defs>
      <marker id="film-arrow" markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto" markerUnits="userSpaceOnUse">
        <path d="M0 0l6 3-6 3Z" fill="context-stroke" />
      </marker>
      <pattern id="film-grid" width="16" height="16" patternUnits="userSpaceOnUse"><path d="M16 0H0v16" fill="none" class="film-grid-line" /></pattern>
    </defs>
    <path d="M0 0h460v286H0Z" class="film-bg" />
    <path d="M0 0h460v286H0Z" fill="url(#film-grid)" />
    <text x="20" y="28" class="film-key">PAYMENTS LAB</text>
    <path d="M20 36h421" class="film-rule" />
    ${scene.id === 'verify' ? summary : graphArt(scene, isPt)}
  </svg>`;
}

export function renderCaseFilm(isPt: boolean): string {
  return `<section class="stage case-film" id="case-film" aria-label="${isPt ? 'Fluxo do ScriptKitty Live' : 'ScriptKitty Live workflow'}">
    <div class="stage-bar">
      <div class="stage-tabs film-steps" role="group" aria-label="${isPt ? 'Cenas' : 'Scenes'}">
        ${CASE_SCENES.map((scene, index) => `<button type="button" id="film-step-${index}" data-film-step="${index}">${scene[isPt ? 'pt' : 'en'].label}</button>`).join('')}
      </div>
      <span class="film-scope">${isPt ? 'Dados sintéticos' : 'Synthetic data'}</span>
    </div>
    <div id="film-art" class="film-art"></div>
    <div class="film-content">
      <div class="film-caption" aria-live="polite" aria-atomic="true">
        <h2 id="film-title"></h2>
        <p id="film-summary"></p>
      </div>
      <div class="film-actions">
        <button type="button" class="btn btn-secondary btn-xs" id="film-play"></button>
        <a id="film-open" class="film-link" href="#console">${isPt ? 'Abrir no explorador' : 'Open in explorer'} <span aria-hidden="true">→</span></a>
      </div>
    </div>
  </section>`;
}

export function mountCaseFilm(
  root: HTMLElement,
  isPt: boolean,
  startIndex: number,
  onChange: (index: number) => void,
  onOpen: (scene: Scene) => void,
): () => void {
  const art = root.querySelector<HTMLElement>('#film-art')!;
  const title = root.querySelector<HTMLElement>('#film-title')!;
  const summary = root.querySelector<HTMLElement>('#film-summary')!;
  const buttons = root.querySelectorAll<HTMLButtonElement>('[data-film-step]');
  const play = root.querySelector<HTMLButtonElement>('#film-play')!;
  let index = startIndex;
  let timer: number | undefined;
  const last = CASE_SCENES.length - 1;

  function updatePlayLabel(): void {
    play.textContent = timer !== undefined ? (isPt ? 'Pausar' : 'Pause')
      : index === last ? (isPt ? 'Rever fluxo' : 'Replay') : (isPt ? 'Reproduzir fluxo' : 'Play workflow');
  }

  function show(next: number): void {
    index = next;
    const scene = CASE_SCENES[index];
    const text = scene[isPt ? 'pt' : 'en'];
    art.innerHTML = sceneArt(scene, isPt);
    title.textContent = text.title;
    summary.textContent = text.description;
    buttons.forEach((button, current) => button.setAttribute('aria-pressed', String(current === index)));
    updatePlayLabel();
    onChange(index);
  }

  function stop(): void {
    window.clearTimeout(timer);
    timer = undefined;
    updatePlayLabel();
  }

  function advance(): void {
    if (index === last) {
      stop();
      return;
    }
    timer = window.setTimeout(() => {
      show(index + 1);
      advance();
    }, 6700);
  }

  buttons.forEach((button, current) => button.addEventListener('click', () => {
    stop();
    show(current);
  }));
  play.addEventListener('click', () => {
    if (timer !== undefined) stop();
    else {
      if (index === last) show(0);
      advance();
      updatePlayLabel();
    }
  });
  root.querySelector('#film-open')?.addEventListener('click', (event) => {
    const click = event as MouseEvent;
    if (click.ctrlKey || click.metaKey || click.shiftKey || click.altKey) return;
    event.preventDefault();
    onOpen(CASE_SCENES[index]);
  });
  show(index);
  return stop;
}
