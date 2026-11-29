import runtime from './runtime-verification.json';

const receiptUrl = new URL('./runtime-verification.json', import.meta.url).href;

export function renderRuntimeDefense(isPt: boolean): string {
  const text = (pt: string, en: string) => isPt ? pt : en;
  const steps = [
    {
      title: 'Honeypot', event: 'DECOY_SERVED',
      details: text('Uma sessão toca a isca HTTP isolada. A resposta traz apenas dados fictícios. O serviço segue disponível.', 'A session touches the isolated HTTP decoy. It serves synthetic data only. The service stays available.'),
    },
    {
      title: text('Correlação', 'Correlation'), event: 'VERIFIED_POLICY_DENY',
      details: text('A política do serviço recusa uma ação da mesma sessão. O Guard confirma os dois sinais na mesma janela.', 'The service policy denies an action from the same session. The Guard confirms both signals within the same window.'),
    },
    {
      title: text('Contenção', 'Containment'), event: 'TEMPORARY_BLOCK',
      details: text(`A impressão pseudônima recebe uma restrição de ${runtime.blockSeconds}s neste tenant e serviço.`, `The pseudonymous fingerprint is restricted for ${runtime.blockSeconds}s within this tenant and service.`),
    },
    {
      title: text('Expiração', 'Expiry'), event: 'BLOCK_EXPIRED',
      details: text('A restrição expira automaticamente. Outra sessão e outro tenant mantiveram o acesso durante a contenção.', 'The restriction expires automatically. Another session and tenant kept access throughout containment.'),
    },
  ];

  return `
    <section id="runtime-defense" class="editorial-band" aria-labelledby="runtime-title">
      <div class="landing-section">
        <div class="section-header">
          <h2 id="runtime-title">${text('Proteção depois do deploy', 'Protection after deployment')}</h2>
          <p>${text('O mesmo caso de pagamentos, agora em execução. O Runtime Guardian correlaciona sinais e protege a disponibilidade do serviço.', 'The same payments case at runtime. Runtime Guardian correlates signals and protects service availability.')}</p>
        </div>
        <div class="runtime-demo" data-runtime-demo>
          <div class="runtime-flow" role="group" aria-label="${text('Etapas da defesa em laboratório', 'Lab defense steps')}">
            ${steps.map((step, index) => `
              <button type="button" class="runtime-step" aria-pressed="${index === 0}" data-runtime-step="${step.event}">
                <span>${step.title}</span><code>HTTP ${runtime.trace.find(({ event }) => event === step.event)?.httpStatus}</code>
              </button>`).join('')}
          </div>
          <div class="runtime-readout" aria-live="polite">
            ${steps.map(({ event, details }, index) => `<p data-runtime-detail="${event}" ${index > 0 ? 'hidden' : ''}>${details}</p>`).join('')}
          </div>
          <div class="runtime-uptime">
            <span><strong>HTTP ${runtime.trace.find(({ event }) => event === 'LEGITIMATE_CLIENT_UNAFFECTED')?.httpStatus}</strong> ${text('cliente legítimo', 'legitimate client')}</span>
            <span><strong>HTTP ${runtime.trace.find(({ event }) => event === 'OTHER_TENANT_UNAFFECTED')?.httpStatus}</strong> ${text('outro tenant', 'other tenant')}</span>
          </div>
        </div>
        <p class="muted-note architecture-note">${text('Ensaio HTTP local com dados sintéticos. O bloqueio ativo foi verificado em laboratório.', 'Local HTTP replay with synthetic data. Active blocking was verified in the lab.')}</p>
        <a class="film-link" href="${receiptUrl}" download="runtime-verification.json">${text('Baixar recibo de execução (JSON)', 'Download runtime receipt (JSON)')}</a>
      </div>
    </section>`;
}

export function mountRuntimeDefense(root: HTMLElement): void {
  const buttons = root.querySelectorAll<HTMLButtonElement>('[data-runtime-step]');
  const panels = root.querySelectorAll<HTMLElement>('[data-runtime-detail]');
  for (const button of buttons) {
    button.addEventListener('click', () => {
      for (const item of buttons) item.setAttribute('aria-pressed', String(item === button));
      for (const panel of panels) panel.hidden = panel.dataset.runtimeDetail !== button.dataset.runtimeStep;
    });
  }
}
