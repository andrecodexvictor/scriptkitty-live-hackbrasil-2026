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
  planHref,
  renderPlanNotes,
} from '../src/plans.ts';

const planMarkdown = (lang) =>
  PLANS.map((plan) => {
    const c = plan.copy[lang];
    const href = planHref(plan, lang);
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
        'Comece grátis com o ScriptKitty Live no seu computador. Planos Time (R$ 490/mês, 7 dias grátis), Empresa (R$ 1.990/mês, 14 dias grátis) e Enterprise sob contrato.',
      h1: 'Planos e preços',
      blocks: [
        { lead: PLANS_COPY.pt.lead },
        ...plansBlocks('pt'),
        { h2: 'Perguntas sobre os planos', id: 'perguntas' },
        {
          faq: [
            {
              q: 'Como funciona o teste grátis?',
              a: `O plano Time tem ${TRIAL_DAYS.team} dias de teste e o plano Empresa tem ${TRIAL_DAYS.business}, sem cartão de crédito. A primeira fatura vence no fim do teste, e você pode cancelar antes sem custo.`,
            },
            {
              q: 'Posso pagar por ano?',
              a: `Sim. No plano anual você paga ${ANNUAL_PAID_MONTHS} meses e leva 12: 2 meses saem grátis.`,
            },
            {
              q: 'Já posso pagar pelo site?',
              a: 'A assinatura pelo site está em piloto. Onde ela está ligada, o botão do plano abre o cadastro, e o pagamento é feito na fatura do Asaas, por Pix, boleto ou cartão. Onde não está, a página de assinatura leva ao contato com a equipe.',
            },
            {
              q: 'O que acontece se eu atrasar o pagamento?',
              a: 'Sem pagamento até 7 dias depois do vencimento, o acesso é suspenso. Ele volta quando a fatura é paga.',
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
        'Start free with ScriptKitty Live on your own computer. Team (US$ 99/month, 7-day free trial), Business (US$ 399/month, 14-day free trial) and Enterprise on contract.',
      h1: 'Plans and pricing',
      blocks: [
        { lead: PLANS_COPY.en.lead },
        ...plansBlocks('en'),
        { h2: 'Questions about plans', id: 'questions' },
        {
          faq: [
            {
              q: 'How does the free trial work?',
              a: `The Team plan has a ${TRIAL_DAYS.team}-day trial and the Business plan a ${TRIAL_DAYS.business}-day trial, no credit card. The first invoice is due when the trial ends, and you can cancel before that at no cost.`,
            },
            {
              q: 'Can I pay yearly?',
              a: `Yes. On the yearly plan you pay ${ANNUAL_PAID_MONTHS} months and get 12: 2 months are free.`,
            },
            {
              q: 'Can I pay on the website?',
              a: 'Online subscription is in pilot. It is billed in Brazilian reais through Asaas (Pix, boleto or card) and needs a Brazilian CPF or CNPJ. Where it is not switched on, the subscription page leads to the team.',
            },
            {
              q: 'What happens if a payment is late?',
              a: 'With no payment up to 7 days after the due date, access is suspended. It comes back when the invoice is paid.',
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

const UPDATED = { pt: 'Versão de 14 de dezembro de 2026.', en: 'Version of 14 December 2026.' };

// Página estática de assinatura. No servidor com a cobrança ligada, a rota /assinar responde com
// o cadastro e esta página não é servida.
const SUBSCRIBE = {
  key: 'subscribe',
  paths: { pt: '/assinar/', en: '/en/subscribe/' },
  nav: { pt: 'Assinar', en: 'Subscribe' },
  pt: {
    title: 'Assinar o ScriptKitty Live',
    description: 'Como contratar os planos Time e Empresa do ScriptKitty Live. A assinatura pelo site está em piloto.',
    h1: 'Assinar o ScriptKitty Live',
    blocks: [
      { lead: 'A assinatura pelo site está em piloto e não está ligada neste endereço.' },
      { p: 'Para contratar o plano Time ou o plano Empresa, fale com a equipe. Os valores e o que cada plano inclui estão na página de [planos e preços](/precos/).' },
      { p: 'Quando a assinatura pelo site está ligada, você confirma o e-mail, a conta é criada e o período de teste começa. O pagamento é feito na fatura do Asaas, por Pix, boleto ou cartão.' },
      { cta: [{ text: 'Falar com a equipe', href: CONTACT_URL, primary: true }, { text: 'Ver os planos', href: '/precos/' }] },
    ],
  },
  en: {
    title: 'Subscribe to ScriptKitty Live',
    description: 'How to subscribe to the Team and Business plans of ScriptKitty Live. Online subscription is in pilot.',
    h1: 'Subscribe to ScriptKitty Live',
    blocks: [
      { lead: 'Online subscription is in pilot. It is billed in Brazilian reais through Asaas and needs a Brazilian CPF or CNPJ.' },
      { p: 'If your company is in Brazil, use the [subscription page in Portuguese](/assinar/). Otherwise, talk to the team. Prices and what each plan includes are on the [plans and pricing](/en/pricing/) page.' },
      { cta: [{ text: 'Talk to the team', href: CONTACT_URL, primary: true }, { text: 'See the plans', href: '/en/pricing/' }] },
    ],
  },
};

const TERMS = {
  key: 'terms',
  paths: { pt: '/termos/', en: '/en/terms/' },
  nav: { pt: 'Termos de uso', en: 'Terms of use' },
  pt: {
    title: 'Termos de uso | ScriptKitty Live',
    description: 'Regras para usar o ScriptKitty Live: conta, planos, pagamento, cancelamento, uso aceitável e limites de responsabilidade.',
    h1: 'Termos de uso',
    blocks: [
      { lead: 'Estas são as regras para usar o ScriptKitty Live. Ao criar uma conta ou assinar um plano, você concorda com elas.' },
      { note: UPDATED.pt },
      { h2: '1. O serviço', id: 'servico' },
      { p: 'O ScriptKitty Live analisa caminhos de risco em sistemas de software e entrega propostas de correção e evidências. Ele não altera os seus sistemas: toda decisão e toda mudança são suas. O serviço não substitui um teste de invasão nem uma auditoria feita por especialistas.' },
      { h2: '2. Conta e acesso', id: 'conta' },
      { p: 'O acesso à área do cliente é feito por um link enviado ao e-mail cadastrado. Você é responsável por manter esse e-mail seguro, por guardar as chaves de acesso em sigilo e pelo uso feito com elas. Avise a equipe se suspeitar de uso indevido.' },
      { h2: '3. Planos, teste e pagamento', id: 'pagamento' },
      { p: 'Os planos, os preços e os dias de teste estão na página de [planos e preços](/precos/). A cobrança é mensal ou anual e é feita pelo Asaas, por Pix, boleto ou cartão. A primeira fatura vence no fim do período de teste. Mudanças de preço são avisadas por e-mail com pelo menos 30 dias de antecedência.' },
      { h2: '4. Atraso', id: 'atraso' },
      { p: 'Sem pagamento até 7 dias depois do vencimento, o acesso é suspenso. Ele volta quando a fatura é paga.' },
      { h2: '5. Cancelamento', id: 'cancelamento' },
      { p: 'Você pode cancelar a qualquer momento na área do cliente. O acesso termina na hora e nenhuma nova fatura é gerada. Valores já pagos não são devolvidos automaticamente. Quando a lei garantir direito de arrependimento ou de reembolso, ele será respeitado: peça pelo contato abaixo.' },
      { h2: '6. Uso aceitável', id: 'uso' },
      {
        ul: [
          'Use o serviço só com sistemas e dados que são seus ou que você tem autorização para analisar.',
          'Não use o serviço para atacar, invadir ou prejudicar sistemas de terceiros.',
          'Não tente burlar os limites do plano nem as proteções do serviço.',
        ],
      },
      { p: 'O descumprimento destas regras pode levar à suspensão da conta.' },
      { h2: '7. Seus dados', id: 'dados' },
      { p: 'O que você envia para análise continua sendo seu. Usamos esses dados só para prestar o serviço. O tratamento de dados pessoais está descrito na [política de privacidade](/privacidade/).' },
      { h2: '8. Limites de responsabilidade', id: 'limites' },
      { p: 'O serviço é oferecido como está. Nenhuma ferramenta encontra todas as falhas, e um resultado sem achados não garante que um sistema é seguro. Na extensão permitida pela lei, a responsabilidade do ScriptKitty Live fica limitada ao valor pago por você nos 12 meses anteriores ao fato.' },
      { h2: '9. Mudanças nestes termos', id: 'mudancas' },
      { p: 'Estes termos podem mudar. Mudanças relevantes são avisadas por e-mail com pelo menos 30 dias de antecedência. Continuar usando o serviço depois desse prazo significa aceitar a nova versão.' },
      { h2: '10. Lei aplicável', id: 'lei' },
      { p: 'Estes termos seguem as leis do Brasil.' },
      { h2: '11. Contato', id: 'contato' },
      { p: `Dúvidas sobre estes termos: [fale com a equipe](${CONTACT_URL}).` },
    ],
  },
  en: {
    title: 'Terms of use | ScriptKitty Live',
    description: 'Rules for using ScriptKitty Live: account, plans, payment, cancellation, acceptable use and limits of liability.',
    h1: 'Terms of use',
    blocks: [
      { lead: 'These are the rules for using ScriptKitty Live. By creating an account or subscribing to a plan, you agree to them.' },
      { note: UPDATED.en + ' The Portuguese version prevails.' },
      { h2: '1. The service', id: 'service' },
      { p: 'ScriptKitty Live analyzes risk paths in software systems and delivers fix proposals and evidence. It does not change your systems: every decision and every change is yours. The service does not replace a penetration test or an audit by specialists.' },
      { h2: '2. Account and access', id: 'account' },
      { p: 'You reach the customer area through a link sent to the registered email. You are responsible for keeping that email secure, for keeping access keys secret and for what is done with them. Tell the team if you suspect misuse.' },
      { h2: '3. Plans, trial and payment', id: 'payment' },
      { p: 'Plans, prices and trial days are on the [plans and pricing](/en/pricing/) page. Billing is monthly or yearly, in Brazilian reais, through Asaas, by Pix, boleto or card. The first invoice is due when the trial ends. Price changes are announced by email at least 30 days ahead.' },
      { h2: '4. Late payment', id: 'late' },
      { p: 'With no payment up to 7 days after the due date, access is suspended. It comes back when the invoice is paid.' },
      { h2: '5. Cancellation', id: 'cancellation' },
      { p: 'You can cancel at any time in the customer area. Access ends at once and no new invoice is issued. Amounts already paid are not refunded automatically. Where the law grants a right of withdrawal or refund, it will be honored: ask through the contact below.' },
      { h2: '6. Acceptable use', id: 'use' },
      {
        ul: [
          'Use the service only with systems and data that are yours or that you are authorized to analyze.',
          'Do not use the service to attack, break into or harm third-party systems.',
          'Do not try to get around plan limits or the protections of the service.',
        ],
      },
      { p: 'Breaking these rules can lead to the account being suspended.' },
      { h2: '7. Your data', id: 'data' },
      { p: 'What you send for analysis remains yours. We use it only to provide the service. Personal data handling is described in the [privacy policy](/en/privacy/).' },
      { h2: '8. Limits of liability', id: 'limits' },
      { p: 'The service is provided as is. No tool finds every flaw, and a result with no findings does not guarantee that a system is secure. To the extent the law allows, the liability of ScriptKitty Live is limited to the amount you paid in the 12 months before the event.' },
      { h2: '9. Changes to these terms', id: 'changes' },
      { p: 'These terms may change. Relevant changes are announced by email at least 30 days ahead. Using the service after that period means accepting the new version.' },
      { h2: '10. Governing law', id: 'law' },
      { p: 'These terms follow the laws of Brazil.' },
      { h2: '11. Contact', id: 'contact' },
      { p: `Questions about these terms: [talk to the team](${CONTACT_URL}).` },
    ],
  },
};

const PRIVACY = {
  key: 'privacy',
  paths: { pt: '/privacidade/', en: '/en/privacy/' },
  nav: { pt: 'Privacidade', en: 'Privacy' },
  pt: {
    title: 'Política de privacidade | ScriptKitty Live',
    description: 'Quais dados o ScriptKitty Live trata, para quê, com quem compartilha, por quanto tempo guarda e quais são os seus direitos.',
    h1: 'Política de privacidade',
    blocks: [
      { lead: 'Esta página explica quais dados o ScriptKitty Live trata e o que faz com eles, conforme a Lei Geral de Proteção de Dados (LGPD).' },
      { note: UPDATED.pt },
      { h2: 'Quais dados tratamos', id: 'dados' },
      {
        ul: [
          'Cadastro: nome da empresa, CNPJ ou CPF e e-mail de quem acessa a conta.',
          'Uso: quais ferramentas foram chamadas, quando, com que resultado e quanto consumiram do plano.',
          'Conteúdo enviado para análise, como o mapa de acessos dos seus sistemas.',
          'Credenciais do Linear e do Slack que você cadastra, guardadas cifradas.',
          'Dados técnicos de acesso, como endereço IP e navegador, usados para proteger o serviço contra abuso.',
        ],
      },
      { h2: 'Para que usamos', id: 'finalidades' },
      { p: 'Usamos esses dados para prestar o serviço contratado, cobrar a assinatura, manter o serviço seguro e cumprir obrigações legais. As bases legais são a execução do contrato, o cumprimento de obrigação legal e o legítimo interesse em proteger o serviço.' },
      { h2: 'Com quem compartilhamos', id: 'compartilhamento' },
      {
        ul: [
          'Asaas, para criar a assinatura e emitir as faturas.',
          'O serviço de envio de e-mail, para os links de acesso e de aprovação.',
          'O provedor de hospedagem do servidor.',
          'Um provedor externo de inteligência artificial, só quando a chave de acesso usada tem essa permissão, e só com um resumo sem segredos.',
          'O Linear e o Slack da sua própria empresa, só depois que a pessoa aprovadora autoriza cada envio.',
        ],
      },
      { p: 'Não vendemos dados pessoais.' },
      { h2: 'Dados de pagamento', id: 'pagamento' },
      { p: 'O pagamento é feito na página do Asaas. O ScriptKitty Live não recebe nem guarda números de cartão.' },
      { h2: 'Por quanto tempo guardamos', id: 'prazo' },
      { p: 'Guardamos os dados enquanto a conta existir e, depois, pelo prazo que a lei exigir. O histórico de uso segue o prazo do plano contratado.' },
      { h2: 'Cookies', id: 'cookies' },
      { p: 'Usamos só os cookies necessários para manter a sessão na área do cliente e proteger o site contra abuso. Não usamos cookies de publicidade nem de rastreamento.' },
      { h2: 'Seus direitos', id: 'direitos' },
      { p: 'Você pode pedir acesso, correção, exclusão ou portabilidade dos seus dados pessoais, e informações sobre o tratamento. Atendemos os pedidos nos prazos da LGPD.' },
      { h2: 'Mudanças nesta política', id: 'mudancas' },
      { p: 'Esta política pode mudar. Mudanças relevantes são avisadas por e-mail.' },
      { h2: 'Contato', id: 'contato' },
      { p: `Pedidos e dúvidas sobre dados pessoais: [fale com a equipe](${CONTACT_URL}). Não escreva dados pessoais em páginas públicas; diga apenas que quer tratar de privacidade e a equipe responde por e-mail.` },
    ],
  },
  en: {
    title: 'Privacy policy | ScriptKitty Live',
    description: 'Which data ScriptKitty Live handles, what for, who it is shared with, how long it is kept and what your rights are.',
    h1: 'Privacy policy',
    blocks: [
      { lead: 'This page explains which data ScriptKitty Live handles and what it does with it, under the Brazilian General Data Protection Law (LGPD).' },
      { note: UPDATED.en + ' The Portuguese version prevails.' },
      { h2: 'Which data we handle', id: 'data' },
      {
        ul: [
          'Sign-up: company name, CNPJ or CPF and the email of whoever accesses the account.',
          'Usage: which tools were called, when, with what result and how much of the plan they used.',
          'Content sent for analysis, such as the access map of your systems.',
          'Linear and Slack credentials you register, stored encrypted.',
          'Technical access data, such as IP address and browser, used to protect the service against abuse.',
        ],
      },
      { h2: 'What we use it for', id: 'purposes' },
      { p: 'We use this data to provide the contracted service, bill the subscription, keep the service secure and meet legal duties. The legal bases are performance of the contract, compliance with legal duties and the legitimate interest in protecting the service.' },
      { h2: 'Who we share it with', id: 'sharing' },
      {
        ul: [
          'Asaas, to create the subscription and issue invoices.',
          'The email delivery service, for sign-in and approval links.',
          'The hosting provider of the server.',
          'An external artificial intelligence provider, only when the access key in use has that permission, and only with a summary without secrets.',
          'Your own company’s Linear and Slack, only after the approver authorizes each delivery.',
        ],
      },
      { p: 'We do not sell personal data.' },
      { h2: 'Payment data', id: 'payment' },
      { p: 'Payment happens on the Asaas page. ScriptKitty Live does not receive or store card numbers.' },
      { h2: 'How long we keep it', id: 'retention' },
      { p: 'We keep data while the account exists and, after that, for as long as the law requires. Usage history follows the period of the contracted plan.' },
      { h2: 'Cookies', id: 'cookies' },
      { p: 'We use only the cookies needed to keep the session in the customer area and protect the site against abuse. We do not use advertising or tracking cookies.' },
      { h2: 'Your rights', id: 'rights' },
      { p: 'You can ask for access to, correction, deletion or portability of your personal data, and for information about its handling. We answer requests within the LGPD deadlines.' },
      { h2: 'Changes to this policy', id: 'changes' },
      { p: 'This policy may change. Relevant changes are announced by email.' },
      { h2: 'Contact', id: 'contact' },
      { p: `Requests and questions about personal data: [talk to the team](${CONTACT_URL}). Do not write personal data on public pages; just say you want to discuss privacy and the team replies by email.` },
    ],
  },
};

const [HOME, PRICING] = BASE_PAGES;
/** Ordem do menu e do sitemap. */
export const PAGES = [HOME, HOW, PRICING, SECURITY, GATE, EVIDENCE, CONNECT_PAGE, CHALLENGE, SUBSCRIBE, TERMS, PRIVACY];

if (JSON.stringify(PAGES.map(({ key, paths, nav }) => ({ key, paths, nav }))) !== JSON.stringify(SITE_PAGES)) {
  throw new Error('pages.mjs and src/site-pages.ts list different pages');
}
