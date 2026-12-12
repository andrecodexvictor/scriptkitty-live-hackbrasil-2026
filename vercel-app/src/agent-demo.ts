import { connectAgents, endpoint, type AgentConnection } from './web-mcp';
import sample from './payments-verification.json';
import './agent-demo.css';

export function agentDemo() {
  const section = document.createElement('section');
  section.id = 'agentes';
  section.setAttribute('aria-labelledby', 'agent-title');
  section.innerHTML = `<div><small>WEBMCP / STREAMABLE HTTP</small><h2 id="agent-title"></h2>
 <p class="agent-intro"></p><p class="agent-channel"></p>
 <div class="agent-link" hidden><input readonly aria-label="MCP URL"><button type="button" class="btn"></button></div>
 <details hidden><summary></summary><ul></ul></details></div>
 <div class="agent-case"><blockquote></blockquote><button class="btn btn-primary" type="button"></button><output aria-live="polite"></output></div>`;
  const get = (selector: string) => section.querySelector<HTMLElement>(selector)!;
  const play = section.querySelector<HTMLButtonElement>('.agent-case button')!;
  const copyButton = section.querySelector<HTMLButtonElement>('.agent-link button')!;
  const input = section.querySelector('input')!;
  let pt = true,
    lab: AgentConnection | undefined,
    connecting = false;
  const say = (a: string, b: string) => (pt ? a : b);
  const text = (selector: string, value: string) => (get(selector).textContent = value);
  function labels() {
    text('h2', say('Leve o PatchCat para o seu agente', 'Bring PatchCat to your agent'));
    text(
      '.agent-intro',
      say(
        'Conecte um cliente MCP, como o ChatGPT com conectores habilitados, ao endereço HTTPS do laboratório. A demonstração usa apenas dados sintéticos de pagamentos.',
        'Connect an MCP client such as ChatGPT with connectors enabled to the HTTPS lab endpoint. This demo uses synthetic payment data only.',
      ),
    );
    text(
      'blockquote',
      say(
        '“Confira a mudança de permissões. Qual acesso devo remover para proteger os pagamentos sem interromper o serviço?”',
        '“Review the permission change. What access should I remove to protect payments without disrupting the service?”',
      ),
    );
    play.textContent = lab
      ? say('Executar via MCP', 'Run via MCP')
      : say('Ver exemplo gravado', 'View recorded example');
    copyButton.textContent = say('Copiar URL', 'Copy URL');
    get('.agent-link').hidden = !lab;
    get('details').hidden = !lab;
    if (lab) {
      input.value = new URL(endpoint, location.origin).href;
      text('summary', say('Ver as 8 ferramentas', 'View all 8 tools'));
      text(
        '.agent-channel',
        [
          lab.registered === lab.tools.length
            ? say('WebMCP ativo neste navegador.', 'WebMCP active in this browser.')
            : say('Conexão via MCP HTTP.', 'Connected via MCP HTTP.'),
          location.protocol === 'https:'
            ? say('Use a URL abaixo sem chave.', 'Use this URL without a key.')
            : say(
                'URL local. O acesso externo exige HTTPS público.',
                'Local URL. Remote access requires public HTTPS.',
              ),
        ].join(' '),
      );
    } else
      text(
        '.agent-channel',
        say(
          'Exemplo estático. A conexão exige a versão com servidor do ScriptKitty Live.',
          'Static example. Connect through the hosted version of ScriptKitty Live.',
        ),
      );
  }
  async function start() {
    connecting = true;
    try {
      lab = await connectAgents();
      for (const tool of lab.tools) {
        const li = document.createElement('li');
        li.textContent = tool.name;
        get('ul').appendChild(li);
      }
      labels();
    } catch {
      connecting = false;
    }
  }
  copyButton.onclick = async () => {
    try {
      await navigator.clipboard.writeText(input.value);
      copyButton.textContent = say('Copiado', 'Copied');
    } catch {
      input.select();
      copyButton.textContent = say('Copie o texto', 'Copy selection');
    }
  };
  play.onclick = async () => {
    const current = lab;
    play.disabled = true;
    text('output', '');
    const show = (edge: string, before: number, after: number, kept: number, total: number) => {
      text(
        'output',
        [
          say('Remover ', 'Remove ') + edge,
          say('Caminhos de risco', 'Risk paths') + '  ' + before + ' → ' + after,
          say('Operações preservadas', 'Operations preserved') + '  ' + kept + '/' + total,
          say('Aprovação humana pendente.', 'Pending human approval.'),
        ].join('\n'),
      );
    };
    try {
      if (!current) {
        const s = sample.counterfactual;
        show(s.removedEdge, sample.rollout.routes, s.routes, s.preserved, s.operations);
        return;
      }
      const execute = async (name: string, args: Record<string, unknown>) => {
        text('output', name + ' …');
        const result = await current.call(name, args);
        if (result.isError || !result.structuredContent) throw new Error();
        return result.structuredContent;
      };
      const { analysis } = await execute('scriptkitty_chainbreak_analyze', {
        fixtureId: sample.rollout.fixtureId,
      });
      if (analysis.inputSha256 !== sample.rollout.inputSha256) throw new Error();
      const proposal = await execute('scriptkitty_remediation_spec', {
        analysisId: analysis.analysisId,
        pathId: analysis.paths[0].pathId,
        verifyInMemory: true,
      });
      const v = proposal.verification;
      if (
        v.status !== 'VERIFIED_IN_LAB' ||
        v.releaseDecision !== 'PENDING_HUMAN_APPROVAL' ||
        v.beforeSha256 !== analysis.inputSha256 ||
        proposal.autoApplyAllowed !== false
      )
        throw new Error();
      show(v.removedEdge, v.beforePaths, v.remainingPaths, v.preservedOperations, v.operations);
    } catch {
      text('output', say('Sem verificação. Tente novamente.', 'Unverified. Please retry.'));
    } finally {
      play.disabled = false;
    }
  };
  return (slot: Element, isPt: boolean, hosted: boolean) => {
    if (pt !== isPt) text('output', '');
    pt = isPt;
    labels();
    if (slot !== section) slot.replaceWith(section);
    if (hosted && !connecting) void start();
  };
}
