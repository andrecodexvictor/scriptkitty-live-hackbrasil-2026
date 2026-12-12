# Auditoria local do ScriptKitty Live

## Como reproduzir

Use Node.js 24 com as dependências da raiz e de `vercel-app` instaladas. Execute `npm run audit:local` no checkout confiável do ScriptKitty. O comando informa o SHA e o estado inicial da árvore. Ele cria o build do console para `/console/`, verifica os tipos, executa as suítes selecionadas e compara as evidências de pagamentos e runtime. O relatório Git considera apenas o commit. Os testes de build utilizam a árvore de trabalho.

Para um projeto diferente, use [o conector de metadados](CONECTOR_PRIVADO_E_MODELO_COMERCIAL.md). Para conferir o pacote, execute `npm run audit:skills` após compilar o monorepo. A [matriz de integrações](REVISAO_MCP_E_GUARDRAILS.md) delimita a cobertura de código e guardrails.

## Achados e correções

| Achado | Mudança | Evidência |
| --- | --- | --- |
| Cinco skills instaladas não apareciam em `--all` | Catálogo completo mais uma skill para repositórios e PRs. Seleção por ID, nome e categoria. | 34 diretórios, 24 domínios, 4 integrações, 5 fluxos e um roteador. [Testes de paridade](../scripts/skills.test.mjs). |
| O console usava uma API ausente na versão de Zod resolvida pelo OpenUI | Versão 4 fixada no workspace da UI, com resolução consistente para Vite e TypeScript. | Build e testes do console. |
| O MCP HTTP não conseguia obter evidências do checkout da empresa | Novo leitor privado opcional, vinculado a um diretório e uma revisão Git. | [Testes de papéis e minimização](../scripts/repository-audit.test.mjs). Os quatro papéis sem permissão receberam recusa. |
| Faltava uma referência de revisão no Git | CODEOWNERS usa o dono do repositório como padrão. | O relatório detecta o arquivo. A exigência de aprovação independente depende da configuração do GitHub. |
| A página original entregava um contêiner vazio sem JavaScript | HTML semântico, metadados estruturados, Markdown e guias para IA. | [Teste HTTP](../scripts/reader.test.mjs) compara os nomes de ferramentas com o catálogo executado. |
| O build estático preservava permissões que causavam HTTP 403 nos textos do Nginx | Leitura habilitada na pasta pública da imagem. | Retorno 200 nos dois contêineres e leitura do conteúdo principal com JavaScript desativado. |

## Limites

- Os testes de governança validam comportamento em laboratório. Indicadores de arquivos presentes não demonstram a eficácia dos controles em produção.
- O leitor Git agrega metadados da revisão. A leitura de código pelo MCP local por stdio segue um fluxo distinto. A auditoria desta branch não atesta ausência de vulnerabilidades, cobertura completa de dependências ou revisão integral de cada arquivo.
- A verificação do pacote confere roteamento, metadados e correspondência com o catálogo. Não certifica a atuação de um modelo em cada domínio.
- A leitura foi validada localmente com clientes HTTP e Chromium. O serviço hospedado do Firecrawl, uma conta do ChatGPT e a disponibilidade pública dependem de validação externa.
