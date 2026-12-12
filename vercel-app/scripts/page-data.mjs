// Dados das páginas de evidências, desafio e gate anti-varredura.
// Cada linha aponta para a prova pública no repositório (docs/CLAIMS_MATRIX.md).

import { existsSync, readFileSync } from 'node:fs';
import { REPO_URL } from '../src/plans.ts';

export const BLOB = REPO_URL + '/blob/main/';
const ev = (path) => BLOB + path;

/** Linhas da página /evidencias/: alegação em linguagem simples, estado e prova. */
export const EVIDENCE_ROWS = {
  pt: [
    ['C01', 'Numa configuração correta, não aparece caminho proibido e as 3 tarefas legítimas funcionam.', 'Verificado em laboratório', `[chainbreak-baseline.json](${ev('evidence/chainbreak-baseline.json')})`],
    ['C02', 'Uma mudança arriscada é detectada: o caminho até os dados e a linha da política que o causa.', 'Verificado em laboratório', `[chainbreak-unsafe.json](${ev('evidence/chainbreak-unsafe.json')})`],
    ['C03', 'A correção mínima fecha o caminho (1 para 0) e mantém as 3 tarefas legítimas. Depende de aprovação humana.', 'Verificado em laboratório', `[payments-verification.json](${ev('vercel-app/src/payments-verification.json')})`],
    ['C04', 'Sem alarme falso: combinações que não levam a lugar nenhum dão zero caminhos.', 'Verificado em laboratório', `[negative-control.json](${ev('fixtures/payments-lab/negative-control.json')})`],
    ['C05', 'No app de laboratório, encontra, corrige e testa de novo três tipos de falha comuns (injeção de SQL, de comando e acesso a dados de outro cliente).', 'Verificado em laboratório', `[remediation-engine](${REPO_URL}/tree/main/packages/remediation-engine)`],
    ['C06', 'A conexão com agentes de IA exige credencial, recusa origens estranhas e separa os dados de cada cliente.', 'Verificado localmente', `[mcp-client-transcript-redacted.json](${ev('evidence/mcp-client-transcript-redacted.json')})`],
    ['C07', 'Uma camada de proteção barra ferramentas adulteradas, instruções maliciosas e vazamento de segredos.', 'Verificado em laboratório', `[runtime-guardian](${REPO_URL}/tree/main/packages/runtime-guardian)`],
    ['C08', 'As ferramentas de teste ficam presas a um escopo de laboratório e recusam alvos fora dele.', 'Evidência estática', `[kali-lab-run-redacted.json](${ev('evidence/kali-lab-run-redacted.json')})`],
    ['C09', 'A opinião da IA é só um conselho: não decide gravidade máxima sozinha e sempre pede revisão humana.', 'Simulado (sem provedor externo)', `[judge-evaluation-redacted.json](${ev('evidence/judge-evaluation-redacted.json')})`],
    ['C10', 'Quem encontra, quem confere e quem aprova são papéis diferentes. Ninguém se autoaprova.', 'Verificado em laboratório', `[quality-engine-run-redacted.json](${ev('evidence/quality-engine-run-redacted.json')})`],
    ['Runtime', 'Depois do deploy, uma sessão suspeita recebe um bloqueio de 30 segundos e os outros clientes seguem normais.', 'Verificado em laboratório', `[runtime-verification.json](${ev('vercel-app/src/runtime-verification.json')})`],
    ['C11', 'Repositório público, página no ar e vídeo da equipe.', 'Parcial: vídeo da equipe pendente', `[ESTADO_DA_ENTREGA.md](${ev('docs/ESTADO_DA_ENTREGA.md')})`],
  ],
  en: [
    ['C01', 'With a correct setup, no forbidden path shows up and the 3 legitimate tasks work.', 'Verified in the lab', `[chainbreak-baseline.json](${ev('evidence/chainbreak-baseline.json')})`],
    ['C02', 'A risky change is detected: the path to the data and the policy line that causes it.', 'Verified in the lab', `[chainbreak-unsafe.json](${ev('evidence/chainbreak-unsafe.json')})`],
    ['C03', 'The smallest fix closes the path (1 to 0) and keeps the 3 legitimate tasks. Requires human approval.', 'Verified in the lab', `[payments-verification.json](${ev('vercel-app/src/payments-verification.json')})`],
    ['C04', 'No false alarms: combinations that lead nowhere give zero paths.', 'Verified in the lab', `[negative-control.json](${ev('fixtures/payments-lab/negative-control.json')})`],
    ['C05', 'In the lab app, it finds, fixes and retests three common flaw types (SQL injection, command injection and access to another customer’s data).', 'Verified in the lab', `[remediation-engine](${REPO_URL}/tree/main/packages/remediation-engine)`],
    ['C06', 'The AI agent connection requires a credential, refuses unknown origins and keeps each customer’s data apart.', 'Verified locally', `[mcp-client-transcript-redacted.json](${ev('evidence/mcp-client-transcript-redacted.json')})`],
    ['C07', 'A protection layer blocks tampered tools, malicious instructions and secret leaks.', 'Verified in the lab', `[runtime-guardian](${REPO_URL}/tree/main/packages/runtime-guardian)`],
    ['C08', 'Testing tools stay locked to a lab scope and refuse targets outside it.', 'Static evidence', `[kali-lab-run-redacted.json](${ev('evidence/kali-lab-run-redacted.json')})`],
    ['C09', 'The AI opinion is only advice: it never sets top severity alone and always asks for human review.', 'Simulated (no external provider)', `[judge-evaluation-redacted.json](${ev('evidence/judge-evaluation-redacted.json')})`],
    ['C10', 'Whoever finds, checks and approves are different roles. Nobody approves their own work.', 'Verified in the lab', `[quality-engine-run-redacted.json](${ev('evidence/quality-engine-run-redacted.json')})`],
    ['Runtime', 'After deploy, a suspicious session gets a 30-second block while other customers carry on.', 'Verified in the lab', `[runtime-verification.json](${ev('vercel-app/src/runtime-verification.json')})`],
    ['C11', 'Public repository, live page and team video.', 'Partial: team video pending', `[ESTADO_DA_ENTREGA.md](${ev('docs/ESTADO_DA_ENTREGA.md')})`],
  ],
};

/**
 * Critérios do desafio. Os critérios oficiais (PDF) ainda não chegaram: estas linhas
 * vêm de docs/ESTADO_DA_ENTREGA.md e docs/SUBMISSAO_HACK_BRASIL.md. Quando o PDF chegar,
 * troque o texto da primeira coluna e mantenha o link da evidência.
 */
export const CHALLENGE_CRITERIA = {
  pt: [
    ['Problema e solução claros', 'Página inicial explica o produto para leigos; README descreve o caso.', `[Página inicial](/) · [README](${REPO_URL}#readme)`, 'Pronto'],
    ['Demonstração funcionando', 'Vídeo de 1min50s com web, terminal, MCP e defesa em execução; laboratório ao vivo na versão com servidor.', '[Vídeo](/demo/scriptkitty-runtime.mp4) · [Como funciona](/como-funciona/)', 'Pronto'],
    ['Repositório público', 'Código aberto, licença MIT.', `[GitHub](${REPO_URL})`, 'Pronto'],
    ['Segurança de agentes e MCP', 'Credencial obrigatória, origem verificada, dados separados por cliente.', '[Evidências C06 e C07](/evidencias/)', 'Verificado em laboratório'],
    ['Correção verificada', 'Caminho proibido de 1 para 0, 3/3 tarefas preservadas, aprovação humana.', '[Evidência C03](/evidencias/)', 'Verificado em laboratório'],
    ['Reprodução técnica', 'Comandos de build, testes e verificação a partir de um checkout limpo.', `[ESTADO_DA_ENTREGA.md](${BLOB}docs/ESTADO_DA_ENTREGA.md)`, 'Verificado localmente'],
    ['Honestidade sobre limites', 'Toda alegação pública tem prova e estado declarado.', `[CLAIMS_MATRIX.md](${BLOB}docs/CLAIMS_MATRIX.md) · [Segurança](/seguranca/)`, 'Pronto'],
    ['Vídeo da equipe (até 3 min)', 'Todos os integrantes em câmera.', `[SUBMISSAO_HACK_BRASIL.md](${BLOB}docs/SUBMISSAO_HACK_BRASIL.md)`, 'Pendente'],
  ],
  en: [
    ['Clear problem and solution', 'The home page explains the product in plain language; the README describes the case.', `[Home page](/en/) · [README](${REPO_URL}#readme)`, 'Ready'],
    ['Working demo', '1m50s video with web, terminal, MCP and runtime defense; live lab on the server version.', '[Video](/demo/scriptkitty-runtime.mp4) · [How it works](/en/how-it-works/)', 'Ready'],
    ['Public repository', 'Open source, MIT license.', `[GitHub](${REPO_URL})`, 'Ready'],
    ['Agent and MCP security', 'Credential required, origin checked, data kept apart per customer.', '[Evidence C06 and C07](/en/evidence/)', 'Verified in the lab'],
    ['Verified fix', 'Forbidden path from 1 to 0, 3/3 tasks preserved, human approval.', '[Evidence C03](/en/evidence/)', 'Verified in the lab'],
    ['Technical reproduction', 'Build, test and verification commands from a clean checkout.', `[ESTADO_DA_ENTREGA.md](${BLOB}docs/ESTADO_DA_ENTREGA.md)`, 'Verified locally'],
    ['Honesty about limits', 'Every public claim has proof and a declared status.', `[CLAIMS_MATRIX.md](${BLOB}docs/CLAIMS_MATRIX.md) · [Security](/en/security/)`, 'Ready'],
    ['Team video (up to 3 min)', 'Every member on camera.', `[SUBMISSAO_HACK_BRASIL.md](${BLOB}docs/SUBMISSAO_HACK_BRASIL.md)`, 'Pending'],
  ],
};

/** Recibo do gate, gerado por outro agente. Esta página só lê. */
export const GATE_FILE = new URL('../src/gate-verification.json', import.meta.url);

function readGate() {
  if (!existsSync(GATE_FILE)) return null;
  try {
    const data = JSON.parse(readFileSync(GATE_FILE, 'utf8'));
    if (data?.schema !== 'scriptkitty.scan-gate.receipt.v1' || !Array.isArray(data.receipts)) return null;
    return data;
  } catch {
    return null;
  }
}

const profile = (r, name) => r.profiles?.find((p) => p.profile === name);
const ok200 = (p) => (p?.statuses?.['200'] ?? 0);

/** Blocos da página do gate: com o recibo, mostra o resultado; sem ele, estado "em breve". */
export function gateBlocks(lang) {
  const pt = lang === 'pt';
  const data = readGate();
  if (!data) {
    return [
      { h2: pt ? 'Resultado da verificação: em breve' : 'Verification result: coming soon', id: 'resultado' },
      {
        p: pt
          ? 'O recibo da verificação em laboratório ainda não foi publicado nesta versão. Quando estiver disponível, esta página mostra, para cada app testado, quantas requisições o robô de varredura fez antes de ser contido e se o cliente legítimo continuou sendo atendido.'
          : 'The lab verification receipt has not been published in this version yet. Once available, this page shows, for each tested app, how many requests the scanning bot made before being contained and whether the legitimate customer kept being served.',
      },
    ];
  }
  const rows = data.receipts.map((r) => {
    const scanner = profile(r, 'scanner');
    const legit = profile(r, 'legitimate');
    const app = r.appId + (r.synthetic ? (pt ? ' (sintético)' : ' (synthetic)') : '');
    const contained =
      scanner && scanner.restrictedAtRequest
        ? pt
          ? `desafiado na ${scanner.firstChallengeAtRequest}ª requisição, contido na ${scanner.restrictedAtRequest}ª; ${scanner.successesAfterRestriction} acessos depois disso`
          : `challenged at request ${scanner.firstChallengeAtRequest}, contained at request ${scanner.restrictedAtRequest}; ${scanner.successesAfterRestriction} successes afterwards`
        : pt ? 'sem dado' : 'no data';
    const legitText = legit
      ? pt
        ? `${ok200(legit)} de ${legit.requests} atendidas normalmente`
        : `${ok200(legit)} of ${legit.requests} served normally`
      : pt ? 'sem dado' : 'no data';
    const checks = r.checks ?? [];
    const passed = checks.filter((c) => c.passed).length;
    return [app, contained, legitText, `${passed}/${checks.length}`];
  });
  return [
    { h2: pt ? 'Resultado da verificação em laboratório' : 'Lab verification result', id: 'resultado' },
    {
      p: pt
        ? 'Em todos os apps testados, o robô de varredura foi desafiado e depois contido, enquanto o cliente legítimo continuou sendo atendido. A decisão de ativar em produção continua com uma pessoa.'
        : 'In every tested app, the scanning bot was challenged and then contained, while the legitimate customer kept being served. The decision to turn it on in production stays with a person.',
    },
    {
      table: {
        head: pt ? ['App', 'Robô de varredura', 'Cliente legítimo', 'Checagens'] : ['App', 'Scanning bot', 'Legitimate customer', 'Checks'],
        rows,
      },
    },
    {
      details: {
        summary: pt ? 'Detalhes técnicos do recibo' : 'Receipt technical details',
        blocks: [
          {
            ul: data.receipts.map(
              (r) =>
                `${r.appId}: modo ${r.targetMode}, status ${r.status}, decisão ${r.releaseDecision}, ${r.decoys} iscas, spec \`${String(r.specSha256).slice(0, 16)}…\`, Merkle \`${String(r.merkleRoot).slice(0, 16)}…\``,
            ),
          },
          { p: `Schema \`${data.schema}\`, modo \`${data.mode}\`.` },
        ],
      },
    },
  ];
}
