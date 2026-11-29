export function renderArchitecture(isPt: boolean): string {
  const text = (pt: string, en: string) => isPt ? pt : en;

  return `
    <section id="architecture" class="editorial-band-alt" aria-labelledby="architecture-title">
      <div class="landing-section">
        <div class="section-header">
          <h2 id="architecture-title">${text('Arquitetura do harness', 'Harness architecture')}</h2>
          <p>${text(
            'PatchCat coordena a revisão de segurança. ChainBreak verifica a política, o registro de evidências sustenta o resultado e a revisão humana decide a liberação.',
            'PatchCat coordinates security review. ChainBreak checks the policy, the evidence record supports the result, and a human reviewer decides on release.',
          )}</p>
        </div>
        <details class="architecture-receipt" open>
          <summary>${text('Como o produto se conecta', 'How the product connects')}</summary>
          <ol class="architecture-flow">
            <li>${text('Equipes de engenharia, segurança e agentes externos', 'Engineering teams, security teams, and external agents')}</li>
            <li><strong>ScriptKitty Live</strong><span>Web · CLI · MCP Gateway / API</span></li>
            <li><strong>PatchCat</strong><span>${text('Agente de segurança', 'Security agent')}</span></li>
            <li class="architecture-branches">
              <ul aria-label="${text('Capacidades', 'Capabilities')}">
                <li>ChainBreak</li>
                <li>${text('Auditoria contínua', 'Continuous Audit')}</li>
                <li>${text('Mitigação verificada', 'Verified Remediation')}</li>
                <li>${text('Segurança de agentes e MCP', 'Agent &amp; MCP Security')}</li>
                <li><a href="#runtime-defense">${text('Defesa em runtime', 'Runtime Defense')}</a></li>
                <li class="architecture-experiment">${text('Otimização', 'Optimization')} <span>${text('Experimental', 'Experimental')}</span></li>
              </ul>
            </li>
            <li class="architecture-branches">
              <ul aria-label="${text('Motores e resultados', 'Engines and results')}">
                <li><strong>${text('Motores de segurança', 'Security Engines')}</strong><span>${text('Análise de políticas, auditoria e verificação', 'Policy analysis, audit, and verification')}</span></li>
                <li><strong>${text('Evidências verificáveis', 'Verifiable Evidence')}</strong><span>${text('Digest da política, resultado do teste e decisão', 'Policy digest, verification result, and decision')}</span></li>
              </ul>
            </li>
          </ol>
        </details>
        <details class="architecture-receipt">
          <summary>${text('Como um achado chega à revisão', 'How a finding reaches review')}</summary>
          <ol class="architecture-flow">
            <li>MCP Gateway <span>Invokta Action Engines · Company Brain · Harness² (${text('experimental', 'experimental')})</span></li>
            <li>PatchCat <span>ChainBreak · ${text('Auditoria contínua · Mitigação verificada', 'Continuous Audit · Verified Remediation')}</span></li>
            <li>Evidence Ledger <span>Mantis · OWASP · Scanners · Cloudflare</span></li>
            <li>JEV-as-a-Judge <span>${text('Triagem consultiva e revisão humana', 'Advisory triage and human review')}</span></li>
            <li>Quality Engine · Factory Trust <span>${text('Verificação de entrega', 'Release verification')}</span></li>
          </ol>
        </details>
        <p class="muted-note architecture-note">${text(
          'A vitrine usa dados sintéticos. O CLI e o MCP local executam a verificação em memória e geram a evidência do caso. As integrações remotas dependem da configuração de cada provedor.',
          'The showcase uses synthetic data. The CLI and local MCP run the in-memory check and produce case evidence. Remote integrations depend on provider configuration.',
        )}</p>
      </div>
    </section>`;
}
