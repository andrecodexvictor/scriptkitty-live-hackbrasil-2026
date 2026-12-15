// Páginas pré-renderizadas: caminhos, títulos, descrições e conteúdo em blocos.
// Todo conteúdo técnico segue docs/CLAIMS_MATRIX.md (modo LAB, dados sintéticos,
// aprovação humana obrigatória). Linguagem simples primeiro, detalhes técnicos recolhidos.

import { BLOB, CHALLENGE_CRITERIA, EVIDENCE_ROWS, gateBlocks } from './page-data.mjs';
import { connectBlocks } from './connect.mjs';
import { SITE_PAGES } from '../src/site-pages.ts';
import {
  ANNUAL_PAID_MONTHS,
  CONTACT_URL,
  PLANS,
  PLANS_COPY,
  REPO_URL,
  TRIAL_DAYS,
  renderPlanCards,
  renderPlanNotes,
} from '../src/plans.ts';

const planMarkdown = (lang) =>
  PLANS.map((plan) => {
    const c = plan.copy[lang];
    const href = plan.ctaHref === 'repo' ? REPO_URL : CONTACT_URL;
    return [
      `### ${c.name}${plan.recommended ? (lang === 'pt' ? ' (recomendado)' : ' (recommended)') : ''}`,
      `${c.price}, ${c.period}.${c.annual ? ' ' + c.annual.charAt(0).toUpperCase() + c.annual.slice(1) + '.' : ''} ${c.tagline}`,
      c.features.map((f) => '- ' + f).join('\n'),
      `[${c.cta}](${href})${c.note ? ' · ' + c.note : ''}`,
    ].join('\n\n');
  }).join('\n\n');

const plansBlocks = (lang) => [
  {
    html: renderPlanCards(lang, 'h2') + renderPlanNotes(lang),
    md:
      planMarkdown(lang) +
      '\n\n' +
      PLANS_COPY[lang].annualNote +
      ' ' +
      PLANS_COPY[lang].labNote +
      '\n\n' +
      PLANS_COPY[lang].launchNote,
  },
];

const BASE_PAGES = [
  {
    key: 'home',
    paths: { pt: '/', en: '/en/' },
    nav: { pt: 'Início', en: 'Home' },
  },
  {
    key: 'pricing',
    paths: { pt: '/precos/', en: '/en/pricing/' },
    nav: { pt: 'Preços', en: 'Pricing' },
    pt: {
      title: 'Planos e preços | ScriptKitty Live',
      description:
        'Comece grátis com o ScriptKitty Live no seu computador. Planos Time (R$ 490/mês, 14 dias grátis), Empresa (R$ 1.990/mês) e Enterprise sob contrato.',
      h1: 'Planos e preços',
      blocks: [
        { lead: PLANS_COPY.pt.lead },
        ...plansBlocks('pt'),
        { h2: 'Perguntas sobre os planos', id: 'perguntas' },
        {
          faq: [
            {
              q: 'Como funciona o teste grátis?',
              a: `O plano Time tem ${TRIAL_DAYS} dias de teste, sem cartão de crédito. Use o botão "Testar ${TRIAL_DAYS} dias" para falar com a equipe.`,
            },
            {
              q: 'Posso pagar por ano?',
              a: `Sim. No plano anual você paga ${ANNUAL_PAID_MONTHS} meses e leva 12: 2 meses saem grátis.`,
            },
            {
              q: 'Já posso pagar pelo site?',
              a: 'Ainda não. O pagamento online está em preparação. Por enquanto, fale com a equipe pelo botão do plano.',
            },
            {
              q: 'O plano Comunidade é grátis para sempre?',
              a: `Sim. O código é aberto e está no [GitHub](${REPO_URL}). Ele roda no seu computador, em modo laboratório, com 1 projeto.`,
            },
            {
              q: 'Isso substitui um pentest?',
              a: 'Não. O ScriptKitty ajuda você a encontrar e corrigir problemas antes, a cada mudança. Uma auditoria completa feita por especialistas continua importante.',
            },
          ],
        },
        { h2: 'Ainda com dúvida?', id: 'contato' },
        { p: 'Veja [como o PatchCat funciona](/como-funciona/) ou fale com a equipe.' },
        {
          cta: [
            { text: 'Começar grátis', href: REPO_URL, primary: true },
            { text: 'Falar com vendas', href: CONTACT_URL },
          ],
        },
      ],
    },
    en: {
      title: 'Plans and pricing | ScriptKitty Live',
      description:
        'Start free with ScriptKitty Live on your own computer. Team (US$ 99/month, 14-day free trial), Business (US$ 399/month) and Enterprise on contract.',
      h1: 'Plans and pricing',
      blocks: [
        { lead: PLANS_COPY.en.lead },
        ...plansBlocks('en'),
        { h2: 'Questions about plans', id: 'questions' },
        {
          faq: [
            {
              q: 'How does the free trial work?',
              a: `The Team plan has a ${TRIAL_DAYS}-day trial, no credit card. Use the "Try ${TRIAL_DAYS} days free" button to reach the team.`,
            },
            {
              q: 'Can I pay yearly?',
              a: `Yes. On the yearly plan you pay ${ANNUAL_PAID_MONTHS} months and get 12: 2 months are free.`,
            },
            {
              q: 'Can I pay on the website?',
              a: 'Not yet. Online payment is being prepared. For now, reach the team through the plan button.',
            },
            {
              q: 'Is the Community plan free forever?',
              a: `Yes. The code is open source on [GitHub](${REPO_URL}). It runs on your own computer, in lab mode, with 1 project.`,
            },
            {
              q: 'Does this replace a pentest?',
              a: 'No. ScriptKitty helps you find and fix problems earlier, on every change. A full audit by specialists is still important.',
            },
          ],
        },
        { h2: 'Still unsure?', id: 'contact' },
        { p: 'See [how PatchCat works](/en/how-it-works/) or talk to the team.' },
        {
          cta: [
            { text: 'Start for free', href: REPO_URL, primary: true },
            { text: 'Talk to sales', href: CONTACT_URL },
          ],
        },
      ],
    },
  },
];

const HOW = {
  key: 'how',
  paths: { pt: '/como-funciona/', en: '/en/how-it-works/' },
  nav: { pt: 'Como funciona', en: 'How it works' },
  pt: {
    title: 'Como funciona o ScriptKitty Live | Caminho do invasor e correção',
    description:
      'Em 3 passos: conecte o projeto ou o agente, veja num desenho por onde um invasor chegaria aos dados e aprove a correção mínima, conferida antes.',
    h1: 'Como o ScriptKitty funciona',
    blocks: [
      { lead: 'O PatchCat, o assistente do ScriptKitty, olha quem pode acessar o quê no seu sistema e procura caminhos que levem um invasor até os seus dados. Depois sugere a menor correção e confere que nada quebrou.' },
      { h2: 'Os 3 passos', id: 'passos' },
      {
        steps: [
          { title: 'Conecte o projeto ou o seu agente', text: 'Ligue o PatchCat ao seu projeto ou à IA que você já usa, como ChatGPT, Claude ou Cursor. Veja [como conectar](/conectar/).' },
          { title: 'Veja o caminho do invasor', text: 'O PatchCat mostra num desenho por onde alguém mal-intencionado chegaria aos seus dados, e explica o problema em linguagem simples.' },
          { title: 'Aprove a correção', text: 'Ele sugere a correção mínima, testa numa cópia, confere que nada parou de funcionar e espera você aprovar. Nada muda sozinho.' },
        ],
      },
      { h2: 'Um exemplo do laboratório', id: 'exemplo' },
      { p: 'Numa loja fictícia, uma atualização deu à ferramenta de relatórios acesso aos dados de pagamento dos clientes. Sozinha, a mudança parecia inofensiva. Só que a mesma ferramenta já enviava arquivos para fora da empresa. Juntas, as duas permissões abriam um caminho para os dados saírem.' },
      { p: 'O PatchCat desenhou esse caminho, sugeriu remover só a nova permissão e testou a correção numa cópia: o caminho proibido sumiu e as 3 tarefas legítimas da loja continuaram funcionando. A mudança ficou esperando aprovação humana.' },
      {
        table: {
          head: ['Situação (dados sintéticos)', 'Caminhos proibidos', 'Tarefas que continuam funcionando'],
          rows: [
            ['Configuração inicial', '0', '3 de 3'],
            ['Depois da atualização arriscada', '1', '3 de 3'],
            ['Depois da correção sugerida', '0', '3 de 3'],
          ],
        },
      },
      { h2: 'E depois que o app está no ar?', id: 'em-execucao' },
      { p: 'No laboratório, quando uma mesma sessão mexe numa isca e logo depois tenta um acesso que a política nega, ela recebe um bloqueio temporário de 30 segundos. Os outros clientes continuam sendo atendidos normalmente. Para empresas, essa proteção começa só observando, sem bloquear.' },
      { h2: 'Onde você usa', id: 'onde' },
      {
        ul: [
          'No navegador: a página mostra o exemplo e, na versão com servidor, roda o laboratório ao vivo.',
          'No terminal: uma linha de comando faz a mesma análise e guarda as evidências.',
          'No seu assistente de IA: pelo protocolo MCP, com 8 ferramentas do laboratório. Veja [como conectar](/conectar/).',
        ],
      },
      {
        details: {
          summary: 'Detalhes técnicos',
          blocks: [
            { p: 'O motor ChainBreak modela identidades, ferramentas MCP, dados e destinos externos como um grafo de permissões e calcula, de forma determinística, os caminhos que violam a política (no exemplo, `NO_RESTRICTED_DATA_EXTERNAL_TRANSFER`). O resultado é `PATH_VALIDATED`: prova um caminho no grafo, não uma invasão executada.' },
            { p: 'A correção remove a permissão `e-rollout-exporter-read-pii` numa cópia em memória, recalcula os caminhos (1 para 0) e confere as 3 operações legítimas. A proposta tem `requiresHumanApproval: true` e `autoApplyAllowed: false`.' },
            { p: `Prova: [payments-verification.json](${BLOB}vercel-app/src/payments-verification.json) e [runtime-verification.json](${BLOB}vercel-app/src/runtime-verification.json).` },
          ],
        },
      },
      { cta: [{ text: 'Ver os planos', href: '/precos/', primary: true }, { text: 'Ver as evidências', href: '/evidencias/' }] },
    ],
  },
  en: {
    title: 'How ScriptKitty Live works | Attacker path and fix',
    description:
      'In 3 steps: connect your project or agent, see the path an attacker would take to your data and approve the smallest fix, checked beforehand.',
    h1: 'How ScriptKitty works',
    blocks: [
      { lead: 'PatchCat, the ScriptKitty assistant, looks at who can access what in your system and searches for paths that lead an attacker to your data. Then it suggests the smallest fix and checks that nothing broke.' },
      { h2: 'The 3 steps', id: 'steps' },
      {
        steps: [
          { title: 'Connect your project or agent', text: 'Plug PatchCat into your project or the AI you already use, such as ChatGPT, Claude or Cursor. See [how to connect](/en/connect/).' },
          { title: 'See the attacker’s path', text: 'PatchCat draws how someone malicious would reach your data, and explains the problem in plain language.' },
          { title: 'Approve the fix', text: 'It suggests the smallest fix, tests it on a copy, checks that nothing stopped working and waits for your approval. Nothing changes on its own.' },
        ],
      },
      { h2: 'A lab example', id: 'example' },
      { p: 'In a fictional store, an update gave the reporting tool access to customers’ payment data. On its own, the change looked harmless. But the same tool already sent files outside the company. Together, the two permissions opened a path for the data to leave.' },
      { p: 'PatchCat drew that path, suggested removing only the new permission and tested the fix on a copy: the forbidden path disappeared and the store’s 3 legitimate tasks kept working. The change waited for human approval.' },
      {
        table: {
          head: ['Situation (synthetic data)', 'Forbidden paths', 'Tasks still working'],
          rows: [
            ['Initial setup', '0', '3 of 3'],
            ['After the risky update', '1', '3 of 3'],
            ['After the suggested fix', '0', '3 of 3'],
          ],
        },
      },
      { h2: 'And once the app is live?', id: 'runtime' },
      { p: 'In the lab, when the same session touches a decoy and then tries an access the policy denies, it gets a 30-second temporary block. Other customers keep being served normally. For companies, this protection starts in observe-only mode.' },
      { h2: 'Where you use it', id: 'where' },
      {
        ul: [
          'In the browser: the page shows the example and, on the server version, runs the live lab.',
          'In the terminal: a command line runs the same analysis and stores the evidence.',
          'In your AI assistant: through the MCP protocol, with 8 lab tools. See [how to connect](/en/connect/).',
        ],
      },
      {
        details: {
          summary: 'Technical details',
          blocks: [
            { p: 'The ChainBreak engine models identities, MCP tools, data and external destinations as a permission graph and deterministically computes the paths that break the policy (here, `NO_RESTRICTED_DATA_EXTERNAL_TRANSFER`). The result is `PATH_VALIDATED`: it proves a path in the graph, not an executed attack.' },
            { p: 'The fix removes the `e-rollout-exporter-read-pii` permission on an in-memory copy, recomputes the paths (1 to 0) and checks the 3 legitimate operations. The proposal has `requiresHumanApproval: true` and `autoApplyAllowed: false`.' },
            { p: `Proof: [payments-verification.json](${BLOB}vercel-app/src/payments-verification.json) and [runtime-verification.json](${BLOB}vercel-app/src/runtime-verification.json).` },
          ],
        },
      },
      { cta: [{ text: 'See plans', href: '/en/pricing/', primary: true }, { text: 'See the evidence', href: '/en/evidence/' }] },
    ],
  },
};

const SECURITY = {
  key: 'security',
  paths: { pt: '/seguranca/', en: '/en/security/' },
  nav: { pt: 'Segurança', en: 'Security' },
  pt: {
    title: 'Segurança e limites do ScriptKitty Live | Você sempre aprova',
    description:
      'Como o ScriptKitty Live protege você: nada muda sem aprovação, modo laboratório com dados sintéticos, falha fechada e papéis separados. E o que ele não faz.',
    h1: 'Segurança e limites',
    blocks: [
      { lead: 'Uma ferramenta de segurança precisa ser segura ela mesma. Estas são as travas do ScriptKitty e, com a mesma clareza, o que ele não faz.' },
      { h2: 'As travas', id: 'travas' },
      {
        cards: [
          { title: 'Você sempre aprova', text: 'O PatchCat nunca aplica correção, aprova mudança ou publica nada sozinho. Toda proposta espera uma pessoa.' },
          { title: 'Demonstração em laboratório', text: 'A demonstração pública roda só com dados sintéticos. Nada toca contas, clientes ou sistemas reais.' },
          { title: 'Na dúvida, bloqueia', text: 'Se falta credencial, a origem é estranha ou a prova não fecha, a resposta é bloquear ou pedir revisão, nunca liberar.' },
          { title: 'Papéis separados', text: 'Quem encontra o problema, quem confere a correção e quem aprova são papéis diferentes. Ninguém se autoaprova.' },
          { title: 'Fica no seu computador', text: 'A versão gratuita escuta só no seu próprio computador (127.0.0.1), sem abrir porta para a internet.' },
          { title: 'Palavras honestas', text: 'O resultado diz "caminho encontrado no modelo", nunca "invasão confirmada". A IA só dá conselho, e a gravidade máxima nunca é decidida por ela sozinha.' },
        ],
      },
      { h2: 'Uso em empresas', id: 'empresas' },
      { p: 'Além da demonstração pública, o ScriptKitty tem um modo de serviço para empresas. Ele está em piloto: foi testado de ponta a ponta com serviços simulados, e cada integração real é validada com o cliente antes do uso.' },
      {
        ul: [
          'Sem acesso anônimo: toda chamada precisa de uma chave emitida para a sua empresa, só com as permissões escolhidas para ela.',
          'Você envia o mapa de acessos. O ScriptKitty analisa o que recebe e não se conecta aos seus sistemas.',
          'Um conector de linha de comando, que você roda com o seu próprio token de leitura, monta esse mapa a partir de uma organização do GitHub. O token não chega ao nosso servidor.',
          'A avaliação consultiva por IA externa só acontece para chaves com essa permissão e recebe um resumo sem segredos. Se o provedor falha, a resposta é revisão humana.',
          'Tarefas no Linear e avisos no Slack só saem depois que uma pessoa da sua equipe aprova por um link enviado por e-mail. O assistente de IA não vê esse link.',
          'Quem chamou o quê e como terminou fica registrado. Merge e deploy continuam bloqueados.',
        ],
      },
      { h2: 'O que o ScriptKitty não faz', id: 'limites' },
      {
        ul: [
          'Não substitui um pentest nem uma auditoria completa feita por especialistas. Ele ajuda a encontrar e corrigir antes, a cada mudança.',
          'Não ataca sistemas reais: prova caminhos no modelo de permissões e testa correções em cópias.',
          'Não promete segurança total. Nenhuma ferramenta pode prometer.',
          'A proteção em execução foi validada no laboratório. Em empresas, começa só observando e depende de integração e testes de cada cliente.',
        ],
      },
      { h2: 'Encontrou uma falha no ScriptKitty?', id: 'divulgacao' },
      { p: `Siga a [política de divulgação](${BLOB}SECURITY.md) do repositório (arquivo SECURITY.md).` },
      {
        details: {
          summary: 'Detalhes técnicos',
          blocks: [
            { p: 'Travas fixas em `false` nos dois modos (LAB e production): `mergeAllowed`, `deployAllowed`, `autoApplyAllowed`, `policyMutationAllowed`, `gateMutationAllowed` e `externalExecution`. `INCONCLUSIVE` nunca equivale a `PASS`.' },
            { p: 'O MCP HTTP local exige Bearer (401 sem token), lista de origens permitidas (403) e isolamento por tenant derivado do servidor (`FORBIDDEN`). Separação tripartite de deveres: autoaprovação gera `E_SOD_SELF_CERTIFICATION`.' },
            { p: `Matriz de alegações: [CLAIMS_MATRIX.md](${BLOB}docs/CLAIMS_MATRIX.md) · [SECURITY_BOUNDARIES.md](${BLOB}docs/SECURITY_BOUNDARIES.md).` },
          ],
        },
      },
    ],
  },
  en: {
    title: 'ScriptKitty Live security and limits | You always approve',
    description:
      'How ScriptKitty Live protects you: nothing changes without approval, lab mode with synthetic data, fail-closed defaults and separate roles. And what it does not do.',
    h1: 'Security and limits',
    blocks: [
      { lead: 'A security tool has to be safe itself. These are ScriptKitty’s locks and, just as clearly, what it does not do.' },
      { h2: 'The locks', id: 'locks' },
      {
        cards: [
          { title: 'You always approve', text: 'PatchCat never applies a fix, approves a change or publishes anything on its own. Every proposal waits for a person.' },
          { title: 'Demo in a lab', text: 'The public demo runs on synthetic data only. Nothing touches real accounts, customers or systems.' },
          { title: 'When in doubt, block', text: 'If a credential is missing, the origin is unknown or the proof does not hold, the answer is to block or ask for review, never to allow.' },
          { title: 'Separate roles', text: 'Whoever finds the problem, checks the fix and approves it are different roles. Nobody approves their own work.' },
          { title: 'Stays on your computer', text: 'The free version only listens on your own computer (127.0.0.1), with no port open to the internet.' },
          { title: 'Honest words', text: 'The result says "path found in the model", never "attack confirmed". AI only gives advice and never sets top severity alone.' },
        ],
      },
      { h2: 'Use in companies', id: 'companies' },
      { p: 'Besides the public demo, ScriptKitty has a service mode for companies. It is in pilot: it was tested end to end with simulated services, and each real integration is validated with the customer before use.' },
      {
        ul: [
          'No anonymous access: every call needs a key issued for your company, with only the permissions chosen for it.',
          'You send the access map. ScriptKitty analyzes what it receives and does not connect to your systems.',
          'A command-line connector, which you run with your own read-only token, builds that map from a GitHub organization. The token never reaches our server.',
          'Advisory review by an external AI only happens for keys with that permission and receives a summary without secrets. If the provider fails, the answer is human review.',
          'Linear issues and Slack alerts are only sent after a person on your team approves from a link sent by email. The AI assistant never sees that link.',
          'Who called what and how it ended is recorded. Merge and deploy stay locked.',
        ],
      },
      { h2: 'What ScriptKitty does not do', id: 'limits' },
      {
        ul: [
          'It does not replace a pentest or a full audit by specialists. It helps you find and fix earlier, on every change.',
          'It does not attack real systems: it proves paths in the permission model and tests fixes on copies.',
          'It does not promise total security. No tool can.',
          'Runtime protection was validated in the lab. In companies, it starts in observe-only mode and depends on each customer’s integration and testing.',
        ],
      },
      { h2: 'Found a flaw in ScriptKitty?', id: 'disclosure' },
      { p: `Follow the repository [disclosure policy](${BLOB}SECURITY.md).` },
      {
        details: {
          summary: 'Technical details',
          blocks: [
            { p: 'Locked to `false` in both modes (LAB and production): `mergeAllowed`, `deployAllowed`, `autoApplyAllowed`, `policyMutationAllowed`, `gateMutationAllowed` and `externalExecution`. `INCONCLUSIVE` never equals `PASS`.' },
            { p: 'The local MCP HTTP server requires Bearer auth (401 without token), an origin allowlist (403) and server-derived tenant isolation (`FORBIDDEN`). Tri-party separation of duties: self-approval yields `E_SOD_SELF_CERTIFICATION`.' },
            { p: `Claims matrix: [CLAIMS_MATRIX.md](${BLOB}docs/CLAIMS_MATRIX.md) · [SECURITY_BOUNDARIES.md](${BLOB}docs/SECURITY_BOUNDARIES.md).` },
          ],
        },
      },
    ],
  },
};

const GATE = {
  key: 'gate',
  paths: { pt: '/gate-anti-varredura/', en: '/en/anti-scan-gate/' },
  nav: { pt: 'Gate anti-varredura', en: 'Anti-scan gate' },
  pt: {
    title: 'Gate anti-varredura | ScriptKitty Live',
    description:
      'O gate anti-varredura do PatchCat desafia e contém robôs que varrem o seu site atrás de falhas, sem atrapalhar clientes legítimos nem buscadores.',
    h1: 'Gate anti-varredura',
    blocks: () => [
      { lead: 'Robôs varrem a internet o tempo todo procurando sites com falhas conhecidas. O gate anti-varredura percebe esse comportamento, pede uma prova de trabalho ao visitante suspeito e, se ele insistir, o contém, sem atrapalhar quem usa o site de verdade.' },
      { h2: 'Como ele decide', id: 'como-decide' },
      {
        steps: [
          { title: 'Observa', text: 'Cada visita soma pontos de suspeita, como pedir páginas que não existem ou tocar em iscas. Os pontos diminuem com o tempo.' },
          { title: 'Desafia', text: 'Acima de um limite, o navegador precisa resolver um pequeno cálculo antes de continuar. Quem é legítimo quase não percebe.' },
          { title: 'Contém', text: 'Se a suspeita continua subindo, o visitante é restringido por um tempo. Clientes legítimos e buscadores seguem normais.' },
        ],
      },
      ...gateBlocks('pt'),
      { p: 'Veja também a [segurança e os limites](/seguranca/) e as [evidências](/evidencias/).' },
    ],
  },
  en: {
    title: 'Anti-scan gate | ScriptKitty Live',
    description:
      'PatchCat’s anti-scan gate challenges and contains bots that sweep your site for flaws, without disturbing legitimate customers or search engines.',
    h1: 'Anti-scan gate',
    blocks: () => [
      { lead: 'Bots sweep the internet all the time looking for sites with known flaws. The anti-scan gate notices that behavior, asks the suspicious visitor for a proof of work and, if it insists, contains it, without disturbing real users.' },
      { h2: 'How it decides', id: 'how-it-decides' },
      {
        steps: [
          { title: 'Observe', text: 'Each visit adds suspicion points, such as asking for pages that do not exist or touching decoys. Points fade over time.' },
          { title: 'Challenge', text: 'Above a threshold, the browser must solve a small computation before continuing. Legitimate users barely notice.' },
          { title: 'Contain', text: 'If suspicion keeps rising, the visitor is restricted for a while. Legitimate customers and search engines carry on.' },
        ],
      },
      ...gateBlocks('en'),
      { p: 'See also [security and limits](/en/security/) and the [evidence](/en/evidence/).' },
    ],
  },
};

const EVIDENCE = {
  key: 'evidence',
  paths: { pt: '/evidencias/', en: '/en/evidence/' },
  nav: { pt: 'Evidências', en: 'Evidence' },
  pt: {
    title: 'Evidências públicas | ScriptKitty Live',
    description:
      'Cada promessa do ScriptKitty Live com a prova pública no repositório e o estado real: verificado em laboratório, simulado ou pendente.',
    h1: 'Evidências',
    blocks: [
      { lead: 'Aqui está cada coisa que dizemos sobre o ScriptKitty, em linguagem simples, com o link para a prova e o estado real. Tudo foi verificado com dados sintéticos, no modo laboratório.' },
      { h2: 'O que foi provado', id: 'provas' },
      { table: { head: ['Item', 'O que dizemos', 'Estado', 'Prova'], rows: EVIDENCE_ROWS.pt } },
      { note: 'Verificado em laboratório quer dizer: testado automaticamente com dados sintéticos. Não é teste em produção.' },
      { h2: 'Como conferir você mesmo', id: 'reproduzir' },
      { p: 'Com Node.js 24, a partir de um checkout limpo do repositório:' },
      { code: 'npm ci\nnpm run build\nnode scripts/verify-payments-case.mjs\nnpm run demo:runtime' },
      { p: `Lista completa: [CLAIMS_MATRIX.md](${BLOB}docs/CLAIMS_MATRIX.md) e [estado da entrega](${BLOB}docs/ESTADO_DA_ENTREGA.md).` },
    ],
  },
  en: {
    title: 'Public evidence | ScriptKitty Live',
    description:
      'Every ScriptKitty Live promise with its public proof in the repository and its real status: verified in the lab, simulated or pending.',
    h1: 'Evidence',
    blocks: [
      { lead: 'Here is everything we say about ScriptKitty, in plain language, with the link to the proof and the real status. Everything was verified with synthetic data, in lab mode.' },
      { h2: 'What was proven', id: 'proofs' },
      { table: { head: ['Item', 'What we say', 'Status', 'Proof'], rows: EVIDENCE_ROWS.en } },
      { note: 'Verified in the lab means: tested automatically with synthetic data. It is not a production test.' },
      { h2: 'Check it yourself', id: 'reproduce' },
      { p: 'With Node.js 24, from a clean checkout of the repository:' },
      { code: 'npm ci\nnpm run build\nnode scripts/verify-payments-case.mjs\nnpm run demo:runtime' },
      { p: `Full list: [CLAIMS_MATRIX.md](${BLOB}docs/CLAIMS_MATRIX.md) and [delivery status](${BLOB}docs/ESTADO_DA_ENTREGA.md).` },
    ],
  },
};

const CONNECT_PAGE = {
  key: 'connect',
  paths: { pt: '/conectar/', en: '/en/connect/' },
  nav: { pt: 'Conectar', en: 'Connect' },
  pt: {
    title: 'Conectar o PatchCat ao Claude, ChatGPT, Cursor e VS Code | ScriptKitty Live',
    description:
      'Passo a passo para usar o PatchCat no Claude (claude.ai, Desktop e Claude Code), no ChatGPT em modo desenvolvedor, no Cursor e no VS Code via MCP.',
    h1: 'Conectar o PatchCat ao seu assistente',
    blocks: ({ origin }) => connectBlocks('pt', origin),
  },
  en: {
    title: 'Connect PatchCat to Claude, ChatGPT, Cursor and VS Code | ScriptKitty Live',
    description:
      'Step by step to use PatchCat in Claude (claude.ai, Desktop and Claude Code), in ChatGPT developer mode, in Cursor and in VS Code over MCP.',
    h1: 'Connect PatchCat to your assistant',
    blocks: ({ origin }) => connectBlocks('en', origin),
  },
};

const CHALLENGE = {
  key: 'challenge',
  paths: { pt: '/desafio/', en: '/en/challenge/' },
  nav: { pt: 'Desafio', en: 'Challenge' },
  pt: {
    title: 'Hack Brasil 2026: critérios e evidências | ScriptKitty Live',
    description:
      'Como o ScriptKitty Live atende a cada critério da final do Hack Brasil 2026, com o link da evidência pública e o estado de cada item.',
    h1: 'Desafio Hack Brasil 2026',
    blocks: [
      { lead: 'O ScriptKitty Live é o projeto da equipe na final do Hack Brasil 2026. Esta página liga cada critério à evidência pública.' },
      { note: 'Os critérios oficiais da final ainda não foram publicados aqui. A lista abaixo usa os compromissos da submissão e será atualizada com o texto oficial de cada critério.' },
      { h2: 'Critérios e evidências', id: 'criterios' },
      { table: { head: ['Critério', 'Como atendemos', 'Evidência', 'Estado'], rows: CHALLENGE_CRITERIA.pt } },
      { h2: 'Regras que seguimos', id: 'regras' },
      {
        ul: [
          'Toda alegação pública tem prova na matriz de evidências.',
          'Modo laboratório travado: nada é mesclado ou publicado sem aprovação humana.',
          'Testes de varredura só em servidores e domínios da própria equipe.',
        ],
      },
    ],
  },
  en: {
    title: 'Hack Brasil 2026: criteria and evidence | ScriptKitty Live',
    description:
      'How ScriptKitty Live meets each Hack Brasil 2026 final criterion, with the link to the public evidence and the status of each item.',
    h1: 'Hack Brasil 2026 challenge',
    blocks: [
      { lead: 'ScriptKitty Live is the team’s project in the Hack Brasil 2026 final. This page links each criterion to the public evidence.' },
      { note: 'The official final criteria are not published here yet. The list below uses the submission commitments and will be updated with the official wording of each criterion.' },
      { h2: 'Criteria and evidence', id: 'criteria' },
      { table: { head: ['Criterion', 'How we meet it', 'Evidence', 'Status'], rows: CHALLENGE_CRITERIA.en } },
      { h2: 'Rules we follow', id: 'rules' },
      {
        ul: [
          'Every public claim has proof in the evidence matrix.',
          'Locked lab mode: nothing is merged or published without human approval.',
          'Scanning tests only on the team’s own servers and domains.',
        ],
      },
    ],
  },
};

const [HOME, PRICING] = BASE_PAGES;
/** Ordem do menu e do sitemap. */
export const PAGES = [HOME, HOW, PRICING, SECURITY, GATE, EVIDENCE, CONNECT_PAGE, CHALLENGE];

if (JSON.stringify(PAGES.map(({ key, paths, nav }) => ({ key, paths, nav }))) !== JSON.stringify(SITE_PAGES)) {
  throw new Error('pages.mjs and src/site-pages.ts list different pages');
}
