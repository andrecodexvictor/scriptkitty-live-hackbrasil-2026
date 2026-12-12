# Como revisar um repositório local por MCP HTTP

Uma equipe pode perguntar ao agente de CI se o commit de um PR contém evidências mínimas de revisão. O conector roda onde o Git já está disponível. A equipe controla qual projeto o processo pode ler. A resposta inclui o identificador do commit para que um revisor saiba exatamente a que versão ela se refere.

## Implementado e testável nesta branch

```mermaid
flowchart LR
    A[Cliente dentro da empresa] -->|MCP HTTP autenticado| B[Hub privado em loopback]
    B -->|development + repository:review| C[repository.audit]
    C -->|Git local, somente leitura| D[Commit HEAD do projeto autorizado]
    D -->|Metadados agregados| C
    C -->|Relatório e commit| A
```

Use Node.js 24 e Git em um checkout confiável do ScriptKitty. Instale as dependências e compile o monorepo com `npm ci` e `npm run build`. Para outro projeto, indique um clone Git local autorizado com diretório `.git`. A opção de linha de comando cria um hub temporário, gera credenciais em memória, consulta o MCP por HTTP e encerra a sessão.

```sh
npm run audit:repo -- /projetos/pagamentos
npm run audit:repo -- /projetos/pagamentos "$(git -C /projetos/pagamentos rev-parse HEAD)"
```

A segunda forma fixa o commit esperado. Em CI, prefira o SHA recebido do evento de PR e identifique se o checkout representa a ponta do PR ou uma revisão de merge.

Para manter o hub privado disponível, inicialize uma única vez um [perfil de serviço](WEBMCP_E_HUB.md#hub-privado) separado para cada empresa e projeto. Exemplo para um shell POSIX com o perfil já criado.

```sh
HUB_REPOSITORY_ROOT=/projetos/pagamentos npm run hub -- "$HOME/.scriptkitty-lab"
```

Configure o cliente local para `http://127.0.0.1:3848/mcp`. Entregue a credencial `HUB_DEVELOPMENT` ao cliente pelo gerenciador de segredos. A ferramenta `repository.audit` aceita um objeto vazio ou `expectedCommit` com o SHA completo. O servidor recusa seleção de diretório pelo agente e chamadas de outros papéis. Sem `HUB_REPOSITORY_ROOT`, o hub não registra a ferramenta. Ela também fica ausente dos dois catálogos web públicos.

### O que o relatório garante

| Evidência | Interpretação |
| --- | --- |
| `commit`, `scope` | Versão Git lida. Alterações pendentes, links e conteúdo de submódulos ficam fora. |
| `files`, `testFiles`, `skillGuides`, `workflows` | Inventário por convenção de nomes. Workflows contam arquivos do GitHub Actions. |
| `rootNodeLock`, `rootTestScript` | Indicadores do manifesto Node na raiz. O conector não executa scripts do projeto avaliado. |
| `ownership` | Presença de um arquivo CODEOWNERS. A regra de proteção da branch exige verificação separada. |
| `agentGuardrails` | Permanece `INCONCLUSIVE`. Para confirmar o controle é necessário um teste da integração na versão e no transporte avaliados. |

O processo local usa Git em modo de leitura, sem fetch e sem entrada de shell fornecida pelo cliente. Cada comando tem limite de quatro segundos e 8 MiB de saída. Uma falha gera erro, sem retornar uma contagem parcial como sucesso. Use um checkout gerenciado com permissão de leitura e sem acesso a segredos de outros projetos. O relatório deixa de fora código, nomes de arquivos, mensagens de commit e caminhos locais. O SHA e as contagens ainda são dados da empresa.

## Produto comercial proposto

A primeira oferta seria uma verificação de PR executada no runner da empresa. O produto entregaria um resumo por commit, o estado de cada controle, evidências de regressão e os itens que ainda precisam de decisão humana. A versão atual cobre o inventário Git. A revisão de diff e a coleta assinada dos resultados de CI são etapas futuras.

Um cliente hospedado como o ChatGPT não alcança o loopback de outra máquina. Para vender acesso gerenciado, o desenho recomendado usa uma conexão iniciada pelo conector interno.

1. O administrador associa um conector a uma empresa, um projeto e uma política de dados. O diretório fica configurado na máquina da empresa.
2. O cliente externo se autentica no MCP HTTPS do SaaS com OAuth e escopos por projeto. O serviço cria um pedido com identificador do projeto, commit, tipo de relatório e validade.
3. O conector consulta a fila por HTTPS de saída, valida a identidade, a validade e o commit, e executa apenas a operação aprovada. Uma solicitação repetida usa a mesma chave de idempotência.
4. O conector assina o resumo mínimo permitido. O SaaS valida a assinatura e o vínculo com o pedido, aplica isolamento entre empresas e devolve o relatório via MCP. Um conector offline mantém a revisão pendente.
5. A política da empresa define retenção, exclusão e quem pode aprovar o PR. Para ambientes restritos, o hub e os relatórios podem permanecer inteiramente locais.

OAuth, fila, assinatura de relatórios, painel de cobrança e sincronização remota ainda precisam ser implementados. A porta privada deve permanecer em loopback.

## Como testar a viabilidade financeira

- **Unidade de cobrança** — um repositório ativo no mês, definido por pelo menos um commit novo revisado. Um mesmo commit, política e conjunto de testes reutilizam a evidência enquanto ela estiver válida.
- **Plano de equipe** — franquia mensal de revisões por repositório, integração de CI e histórico curto. Excedentes com teto aprovado pelo cliente.
- **Plano empresarial** — mínimo contratual, instalação privada, identidade corporativa, retenção configurável, suporte e exportação de evidências.
- **Custo** — meça computação do serviço, armazenamento, tráfego, atendimento e consumo opcional de modelos por repositório ativo. O cliente também precisa conhecer o custo dos minutos do próprio runner.

Como hipótese, com custo mensal de R$ 30 por repositório e meta de margem bruta de 75%, o piso seria R$ 120 por mês, calculado por custo dividido por um menos a margem. São valores ilustrativos, sem validação de mercado.

No piloto, compare o tempo de revisão antes e depois, a taxa de relatórios inconclusivos, a quantidade de intervenções úteis aceitas por revisores e o custo por commit novo. Um relatório que apenas conta arquivos deve ser apresentado como inventário. A prova de valor comercial é reduzir o trabalho manual de revisão com evidências suficientes para uma decisão.
