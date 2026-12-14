# Análise do grafo de acessos do cliente

Em `SERVICE_MODE=production`, o MCP ganha a ferramenta `security.chainbreak.analyze_graph` (`scriptkitty_chainbreak_analyze_graph` em `/agent/mcp`). Ela roda a mesma análise determinística do LAB sobre um grafo enviado pelo próprio cliente. A demonstração pública (`lab`) não oferece essa ferramenta.

## O que a ferramenta faz e o que não faz

- Recebe `graphId` e `graph`, vincula o grafo ao cliente autenticado, calcula o SHA-256, guarda uma cópia e analisa em memória.
- Devolve `analysisId`, `inputSha256`, os caminhos encontrados e as evidências. O resultado de um caminho é `PATH_VALIDATED`: prova de alcance no grafo declarado, não exploração confirmada.
- Nada é executado nos sistemas do cliente. `externalExecution`, `mergeAllowed` e `deployAllowed` são sempre `false`.
- O campo `mode: "LAB"` dentro de `analysis` continua aparecendo: ele descreve o motor (análise determinística, sem execução), não a origem dos dados. A origem está em `dataSource: "CUSTOMER_GRAPH"`.
- O grafo descreve o que o cliente declarou. Um acesso que não estiver no grafo não é analisado.

## Chamada

Permissão exigida na chave: `security:analyze`. Custo: 10 unidades (uma análise do plano).

```json
{
  "name": "security.chainbreak.analyze_graph",
  "arguments": { "graphId": "pagamentos", "graph": { "...": "chainbreak.graph.v1" } }
}
```

- `graphId`: 1 a 63 caracteres, minúsculas, números, ponto, sublinhado ou hífen. Identifica um serviço protegido; reenviar o mesmo `graphId` cria uma nova versão.
- Reenviar exatamente o mesmo grafo devolve a análise existente (`idempotentReplay: true`), mas a chamada é cobrada.

## Formato `chainbreak.graph.v1`

Os quatro arquivos em `fixtures/payments-lab/` são exemplos completos e válidos.

| Campo | Obrigatório | Conteúdo |
| --- | --- | --- |
| `policyVersion`, `description` | sim | Texto |
| `policies` | sim, ao menos 1 | `policyId`, `description`, `forbiddenTargetClassification`, `forbiddenDestinationTrustZone`, `riskRecommendation`, `policyVersion`, `sourceRef` |
| `nodes` | sim, ao menos 1 | `nodeId`, `kind`, `label`, `scope`; opcionais: `roles`, `allowedScopes`, `dataClassification`, `trustZone`, `isEntryIdentity`, `isRestrictedAsset`, `isUnauthorizedDestination`, `sourceRef` |
| `edges` | sim | `edgeId`, `from`, `to`, `kind`, `scope`, `conditions`, `sourceRef`, `policyVersion`, `dataClassification` |
| `startIdentities` | não | `nodeId` das identidades de entrada |
| `legitimateOperations` | não | Operações que uma correção precisa preservar |

- `kind` de nó: `identity`, `agent`, `mcp_tool`, `api`, `service`, `data_asset`, `destination`.
- `kind` de aresta: `can_invoke`, `can_read`, `can_write`, `transfers_data_to`, `assumes_role`, `delegates_to`.
- Classificação de dados: `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `RESTRICTED`. Zona de confiança: `INTERNAL`, `DMZ`, `EXTERNAL`.
- Aresta sem `sourceRef` ou sem referência de política rebaixa o caminho para `INCONCLUSIVE`; não vira aprovação.

Campos ignorados ou sobrescritos pelo servidor:

- `tenantId` (no grafo, nos nós e nas arestas): sempre substituído pelo cliente da credencial.
- `fixtureId`: sempre `customer/<graphId>`.
- `declaredInputSha256`: descartado; o hash é calculado sobre o grafo já vinculado.

## Limites

| Limite | Valor |
| --- | --- |
| Tamanho do grafo em JSON | 200.000 bytes |
| Nós | 500 |
| Arestas | 5.000 |
| Políticas | 100 |
| Versões guardadas por `graphId` | 20 (as mais antigas saem primeiro) |
| Serviços (`graphId` distintos) | conforme o plano: Comunidade 1, Time 5, Empresa 25, Enterprise por contrato |
| Retenção do grafo guardado | `historyDays` do plano: 7, 90 ou 365 dias |

Grafo fora do formato ou acima de um limite é recusado com `INPUT_INVALID`. A mensagem traz o caminho do campo e o tipo de erro, nunca o valor recebido. Essa recusa acontece depois da cobrança: um grafo inválido ou acima do limite consome as 10 unidades da chamada.

## Guarda e retenção

- A cópia do grafo fica em `graphs.sqlite`, no `SERVICE_DATA_DIR`, e só é lida pelo cliente dono.
- Ela existe para `security.remediation.spec` com `verifyInMemory: true` conferir uma proposta de correção contra o grafo exato que foi analisado. Sem a cópia (expirada), a resposta é `NOT_FOUND` e basta analisar de novo.
- A limpeza por retenção roda a cada nova análise do cliente. Um cliente que para de chamar mantém o que já tinha até a próxima chamada.
- Pendente: as análises gravadas em `analyses.sqlite` ainda não têm limpeza por retenção.
- A auditoria registra a chamada, nunca o grafo.

## Conector do GitHub

Para não escrever o grafo à mão, o [conector do GitHub](../connectors/github/README.md) lê as permissões de uma organização do lado do cliente e monta o grafo. O token do GitHub não chega ao servidor.

## O que continua só com dados sintéticos

`security.audit.start`, `security.audit.get` e `security.chainbreak.analyze` aceitam apenas os cenários do LAB.

O avaliador consultivo (`security.judge.evaluate`) funciona sobre análises de grafos de clientes. Ele é o simulado, a menos que o servidor em `production` tenha um provedor configurado e a chave do cliente tenha a permissão `security:judge`; veja o [guia do Coolify](final/COOLIFY.md).
