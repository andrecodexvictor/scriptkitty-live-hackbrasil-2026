// Página /conectar/: passo a passo para ligar o PatchCat em clientes MCP.
// O endereço público é o catálogo de laboratório (/agent/mcp, dados sintéticos, sem login).

const TOOLS = [
  ['scriptkitty_status', 'mostra o modo laboratório e os bloqueios de publicação', 'shows lab mode and release locks'],
  ['scriptkitty_chainbreak_analyze', 'procura caminhos de risco no cenário de pagamentos', 'looks for risky paths in the payments scenario'],
  ['scriptkitty_chainbreak_get', 'recupera uma análise feita', 'retrieves a finished analysis'],
  ['scriptkitty_judge_evaluate', 'registra um parecer consultivo e pede revisão humana', 'records an advisory opinion and asks for human review'],
  ['scriptkitty_remediation_spec', 'propõe a correção e testa numa cópia', 'proposes the fix and tests it on a copy'],
  ['scriptkitty_evidence_get', 'consulta as evidências e a verificação', 'reads the evidence and its verification'],
  ['scriptkitty_audit_start', 'inicia a auditoria de um cenário autorizado', 'starts an audit of an authorized scenario'],
  ['scriptkitty_audit_get', 'recupera o relatório da auditoria', 'retrieves the audit report'],
];

export function connectBlocks(lang, origin) {
  const pt = lang === 'pt';
  const url = origin + '/agent/mcp';
  return [
    {
      lead: pt
        ? 'Use o PatchCat dentro do assistente de IA que você já usa. Você copia um endereço, cola no assistente e pede, em português, para ele revisar as permissões.'
        : 'Use PatchCat inside the AI assistant you already use. Copy one address, paste it into the assistant and ask it, in plain words, to review permissions.',
    },
    { h2: pt ? 'Antes de começar' : 'Before you start', id: 'antes' },
    {
      ul: pt
        ? [
            `O endereço do laboratório é \`${url}\` (protocolo MCP, transporte Streamable HTTP). Ele só responde na versão do ScriptKitty com servidor.`,
            'O laboratório público usa apenas dados sintéticos de pagamentos e não pede login. Não envie chaves, senhas nem código da sua empresa.',
            'A conexão remota com login (OAuth), para usar com os seus próprios projetos, está em preparação.',
          ]
        : [
            `The lab address is \`${url}\` (MCP protocol, Streamable HTTP transport). It only answers on the server version of ScriptKitty.`,
            'The public lab uses synthetic payment data only and needs no sign-in. Do not send keys, passwords or company code.',
            'Remote connection with sign-in (OAuth), for your own projects, is being prepared.',
          ],
    },
    { h2: 'Claude (claude.ai)', id: 'claude' },
    {
      ol: pt
        ? [
            'Abra Configurações e depois Conectores.',
            'Clique em Adicionar conector personalizado.',
            `Dê um nome (por exemplo, PatchCat) e cole o endereço \`${url}\`.`,
            'Numa conversa, ative o conector e peça: "Confira a mudança de permissões do laboratório de pagamentos e diga o que remover."',
          ]
        : [
            'Open Settings, then Connectors.',
            'Click Add custom connector.',
            `Name it (for example, PatchCat) and paste the address \`${url}\`.`,
            'In a chat, turn the connector on and ask: "Review the permission change in the payments lab and tell me what to remove."',
          ],
    },
    { h2: 'Claude Desktop', id: 'claude-desktop' },
    {
      p: pt
        ? `No aplicativo, use o mesmo caminho: Configurações, Conectores, Adicionar conector personalizado, com o endereço \`${url}\`.`
        : `In the app, use the same path: Settings, Connectors, Add custom connector, with the address \`${url}\`.`,
    },
    { h2: 'Claude Code', id: 'claude-code' },
    { p: pt ? 'No terminal, rode:' : 'In the terminal, run:' },
    { code: `claude mcp add --transport http patchcat ${url}` },
    { p: pt ? 'Depois, confira com `claude mcp list`.' : 'Then check with `claude mcp list`.' },
    { h2: pt ? 'ChatGPT (modo desenvolvedor)' : 'ChatGPT (developer mode)', id: 'chatgpt' },
    {
      ol: pt
        ? [
            'Em Configurações, abra Apps e conectores e, em Avançado, ligue o Modo desenvolvedor (quando disponível para a sua conta).',
            `Crie um conector, dê um nome e cole o endereço \`${url}\`. O laboratório não usa autenticação.`,
            'Numa conversa, escolha o conector e peça a revisão das permissões.',
          ]
        : [
            'In Settings, open Apps & Connectors and, under Advanced, turn on Developer mode (when available for your account).',
            `Create a connector, name it and paste the address \`${url}\`. The lab uses no authentication.`,
            'In a chat, pick the connector and ask for the permission review.',
          ],
    },
    { h2: 'Cursor', id: 'cursor' },
    { p: pt ? 'Adicione ao arquivo `~/.cursor/mcp.json` (ou `.cursor/mcp.json` no projeto):' : 'Add to `~/.cursor/mcp.json` (or `.cursor/mcp.json` in the project):' },
    { code: JSON.stringify({ mcpServers: { patchcat: { url } } }, null, 2) },
    { h2: 'VS Code', id: 'vscode' },
    { p: pt ? 'Crie o arquivo `.vscode/mcp.json` no projeto e use o modo agente do chat:' : 'Create `.vscode/mcp.json` in the project and use the chat agent mode:' },
    { code: JSON.stringify({ servers: { patchcat: { type: 'http', url } } }, null, 2) },
    { h2: pt ? 'O que pedir' : 'What to ask', id: 'pedidos' },
    {
      ul: pt
        ? [
            '"Compare a política inicial com a mudança do laboratório de pagamentos. Existe caminho de risco?"',
            '"Qual permissão devo remover para proteger os pagamentos sem parar o serviço? Teste numa cópia."',
            '"Quais operações continuam funcionando depois da correção?"',
          ]
        : [
            '"Compare the initial policy with the payments lab change. Is there a risky path?"',
            '"Which permission should I remove to protect payments without stopping the service? Test it on a copy."',
            '"Which operations still work after the fix?"',
          ],
    },
    {
      details: {
        summary: pt ? 'As 8 ferramentas do catálogo' : 'The 8 catalog tools',
        blocks: [{ ul: TOOLS.map(([name, ptText, enText]) => `\`${name}\`: ${pt ? ptText : enText}`) }],
      },
    },
    {
      p: pt
        ? 'Guia completo para agentes: [llms-full.txt](/llms-full.txt).'
        : 'Full agent guide: [llms-full.txt](/llms-full.txt).',
    },
  ];
}
