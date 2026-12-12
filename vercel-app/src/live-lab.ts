import { renderScenarioGraphSvg, VERCEL_SCENARIOS, type ScenarioId } from './scenarios';
import './live-lab.css';

import { labSteps, type Analysis } from './lab-steps';

export function createLiveLab() {
  const panel = document.createElement('section');
  panel.id = 'ao-vivo';
  panel.setAttribute('aria-labelledby', 'lab-title');
  panel.innerHTML = `<header><div><small>PATCHCAT / MCP · LAB</small><h2 id="lab-title"></h2></div>
    <div class="lab-actions"><button class="btn" type="button"></button><a class="btn btn-primary"></a></div></header>
    <div class="lab-body"><pre tabindex="0"></pre><div class="lab-graph" tabindex="0"></div></div>
    <p role="status"></p>`;
  const log = panel.querySelector('pre')!;
  const graph = panel.querySelector<HTMLElement>('.lab-graph')!;
  const status = panel.querySelector('p')!;
  const button = panel.querySelector('button')!;
  const link = panel.querySelector('a')!;
  let pt = true,
    paused = matchMedia('(prefers-reduced-motion: reduce)').matches,
    visible = false;
  let step = 0,
    busy = false,
    failed = false,
    timer = 0;
  const run = labSteps(print, draw);
  const { steps } = run;
  const copy = (a: string, b: string) => (pt ? a : b);
  const lines = [
    ['Comparando permissões do serviço de pagamentos.', 'Comparing permissions for the payments service.'],
    [
      'Na versão inicial, os dados restritos ficam dentro do serviço.',
      'In the baseline, restricted data stays inside the service.',
    ],
    [
      'Uma nova permissão permite que o exportador leia dados restritos.',
      'A new permission lets the exporter read restricted data.',
    ],
    [
      'A avaliação local envia a mudança para revisão humana.',
      'The offline assessment sends the change for human review.',
    ],
    [
      'O PatchCat testa a remoção dessa permissão em uma cópia na memória.',
      'PatchCat tests removing that permission on an in-memory copy.',
    ],
    [
      'O caminho foi fechado no laboratório. A publicação depende de aprovação humana.',
      'The path is closed in the lab. Release requires human approval.',
    ],
  ] as const;
  function labels() {
    panel.querySelector('h2')!.textContent = copy(
      'O que muda com uma permissão?',
      'What changes with one permission?',
    );
    link.textContent = copy('Abrir console', 'Open console');
    link.href = '/console/?lang=' + (pt ? 'pt' : 'en');
    button.textContent = failed
      ? copy('Tentar de novo', 'Retry')
      : step === 5
        ? copy('Repetir', 'Replay')
        : paused
          ? copy('Continuar', 'Resume')
          : copy('Pausar', 'Pause');
    status.textContent = failed
      ? copy(
          'Execução interrompida. Confira a conexão com o laboratório.',
          'Run interrupted. Check the lab connection.',
        )
      : lines[step][pt ? 0 : 1];
    if (step === 5 && !failed)
      status.textContent += `  ${run.receipt.beforePaths} → ${run.receipt.remainingPaths} · ${run.receipt.preservedOperations}/${run.receipt.operations} ${copy('operações preservadas', 'operations preserved')}`;
  }
  function print(line: string) {
    log.textContent += line + '\n';
    log.scrollTop = log.scrollHeight;
  }
  function draw(id: ScenarioId, analysis: Analysis, removed?: string) {
    const source = VERCEL_SCENARIOS[id];
    const risk = new Set(analysis.paths.flatMap((p) => p.edges.map((e) => e.edgeId)));
    graph.innerHTML = renderScenarioGraphSvg({
      ...source,
      edges: source.edges.map((e) => ({ ...e, violated: !removed && risk.has(e.edgeId) })),
    });
    if (graph.clientWidth < graph.scrollWidth)
      graph.scrollLeft = (graph.scrollWidth - graph.clientWidth) / 2;
    for (const edge of graph.querySelectorAll<SVGGElement>('[data-edge-id]')) {
      if (removed && edge.dataset.edgeId === removed) edge.classList.add('lab-removed');
      else if (!removed && risk.has(edge.dataset.edgeId!)) edge.classList.add('lab-risk');
    }
  }
  function schedule(delay = 0) {
    clearTimeout(timer);
    if (!visible || document.hidden || busy || paused || failed || step === steps.length) return;
    timer = window.setTimeout(async () => {
      busy = true;
      try {
        await steps[step]();
        step++;
      } catch {
        failed = true;
      }
      busy = false;
      labels();
      schedule(2400);
    }, delay);
  }
  button.onclick = () => {
    if (failed || step === steps.length) {
      log.textContent = '';
      graph.replaceChildren();
      step = 0;
      failed = false;
      paused = false;
    } else paused = !paused;
    labels();
    schedule();
  };
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    schedule();
  }).observe(panel);
  document.addEventListener('visibilitychange', () => schedule());
  return (slot: Element, isPt: boolean) => {
    pt = isPt;
    labels();
    slot.replaceWith(panel);
  };
}
