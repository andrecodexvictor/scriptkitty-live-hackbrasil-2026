# Conector do GitHub

Lê as permissões de uma organização do GitHub com um token de leitura e monta um grafo de acessos no formato `chainbreak.graph.v1`. Roda do lado do cliente (máquina ou CI). O token do GitHub é enviado só à API do GitHub; o ScriptKitty recebe apenas o grafo, e só quando você pede.

## O que ele responde

> Alguém de fora da organização consegue obter os segredos do GitHub Actions de algum repositório?

Um colaborador externo com permissão de escrita em um repositório pode enviar um workflow. Esse workflow roda com os segredos do Actions disponíveis para o repositório, e quem o escreveu decide para onde eles vão. Cada combinação de colaborador externo com escrita e repositório com segredos vira um caminho `PATH_VALIDATED`: prova de alcance pelas permissões lidas, não exploração confirmada.

O uso dos mesmos segredos por membros da organização é a operação legítima que uma correção precisa manter.

## O que ele não cobre

- Segredos de ambientes (environments) e seus revisores obrigatórios.
- Chaves de deploy com escrita. O resumo conta os repositórios que têm, mas elas não entram no grafo.
- Forks, `pull_request_target`, GitHub Apps, times e proteção de branch.
- Repositórios arquivados ou desativados.

Um resultado sem caminhos significa que esse caminho específico não apareceu nas permissões lidas. Não é um atestado de segurança da organização.

## Token

Crie um token só de leitura. Com token granular (fine-grained):

| Onde | Permissão |
| --- | --- |
| Repositórios | Metadata, Administration e Secrets: leitura |
| Organização | Secrets: leitura |

O conector só faz pedidos `GET`. Ele lê a quantidade de segredos, nunca nomes nem valores.

## Uso

Requer Node.js 22 ou mais novo. Sem dependências.

```bash
GITHUB_TOKEN=<token de leitura> node connectors/github/bin/scriptkitty-github-graph.mjs --org minha-org
```

Isso grava `graph.json` e imprime um resumo, sem enviar nada. Leia o arquivo: ele contém nomes de repositórios e logins de colaboradores externos.

Para analisar, repita com o endereço do MCP e uma chave com a permissão `security:analyze`:

```bash
GITHUB_TOKEN=<token de leitura> SCRIPTKITTY_MCP_KEY=<chave> node connectors/github/bin/scriptkitty-github-graph.mjs --org minha-org --send https://<seu-endereço>/mcp
```

| Opção | Efeito |
| --- | --- |
| `--repos a,b` | Lê só esses repositórios |
| `--out arquivo` | Onde gravar o grafo (padrão `graph.json`) |
| `--graph-id id` | Nome do serviço no ScriptKitty (padrão `github-<org>`) |
| `--allow-gaps` | Continua mesmo com seções que não puderam ser lidas |
| `--api-url url` | API do GitHub Enterprise Server |

## Lacunas

Se o token não consegue ler uma seção (por exemplo, colaboradores de um repositório), ela entra em `gaps` no resumo. Com lacunas, o comando termina com código 3 e não envia o grafo, a menos que você passe `--allow-gaps`. Nesse caso a descrição do grafo registra que ele está incompleto.

## Como ler a correção proposta

| Aresta proposta para remoção | O que fazer no GitHub |
| --- | --- |
| `e-outside-<login>-run-<repo>` | Reduzir a permissão do colaborador externo para leitura ou triagem nesse repositório |
| `e-secrets-unprotected-<repo>` | Mover os segredos para um ambiente com revisores obrigatórios |

A correção é sempre uma proposta. Nada é alterado no GitHub.

## Limites

O servidor aceita grafos de até 200 kB, 500 nós e 5.000 arestas. Só entram no grafo os repositórios que têm segredos e ao menos um colaborador externo com escrita. Em organizações grandes, use `--repos` se o limite for atingido. A listagem lê até 2.000 itens por seção; acima disso, a seção vira lacuna.
