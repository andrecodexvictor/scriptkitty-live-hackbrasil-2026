# Arquitetura técnica para implementação

> [!NOTE]
> Documento histórico da submissão de 21/11/2026, mantido como registro. O estado atual está no [README](../../README.md) e no [estado da entrega](../ESTADO_DA_ENTREGA.md).

## Contexto do produto

**ScriptKitty Live** é o produto. **PatchCat** coordena o fluxo do usuário. **ChainBreak** é o diferencial demonstrável. As capacidades adjacentes são auditoria contínua, mitigação verificada e segurança para agentes e MCP. A decisão de interesse é aprovar um rollout de permissões com evidência de que a rota de exposição foi interrompida e o trabalho legítimo continua.

```mermaid
flowchart LR
  Web["Vitrine web: fixtures versionadas"] --> View["Explorador e diff"]
  CLI["CLI"] --> Actions["Fronteira de ações"]
  MCP["MCP stdio ou HTTP loopback"] --> Actions
  Actions --> Scope["Identidade, tenant e escopo"]
  PatchCat["PatchCat"] --> Actions
  Scope --> ChainBreak["ChainBreak: grafo e proposta"]
  Scope --> Intake["Importação defensiva de evidências"]
  ChainBreak --> Evidence["Contexto por tenant e Evidence Ledger"]
  Intake --> Evidence
  Evidence --> Advisory["Triagem consultiva após validação"]
  ChainBreak --> Recheck["Reavaliação em memória"]
  Advisory --> Review["Revisão humana"]
  Recheck --> Gate["Gate determinístico do commit"]
  Gate --> Review
  Evidence -. "fixture e resultado versionados" .-> View
```

## Onde reaproveitar código

| Responsabilidade | Caminho atual | Contrato que deve sobreviver |
| --- | --- | --- |
| Tipos compartilhados, validação e hashing | `packages/contracts` e `packages/chainbreak` | Manter schemas, digest canônico, referências de origem e motivos de rejeição |
| Ingress e execução de ações | `packages/security-actions`, `apps/mcp-server` | Autorizar no mesmo engine, com tenant derivado do principal e limites antes da análise |
| Orquestração do fluxo humano | `packages/patchcat-orchestrator` | Ligar análise, evidência, reavaliação e gate; entregar proposta, sem publicação automática |
| Contexto e custódia | `packages/company-context`, `packages/evidence` | Consultas isoladas por tenant, identificação da revisão e cadeia auditável |
| Triagem JEV | `packages/jev-judge` | Entrada sanitizada, resultado tipado, origem da decisão observável e revisão em caso de incerteza |
| Quality Engine e regras Factory | `packages/quality-gate`, `packages/adapters` e `packages/company-context` | Usar recibo do mesmo SHA e separar descoberta, verificação e autorização |
| Defesa de runtime | `packages/runtime-guardian` | Escopo fail-closed, manifesto fixado e integridade do log |
| Experiência de produto | `vercel-app`, `apps/ui`, `apps/cli` | A vitrine usa fixtures. CLI e MCP executam o motor no laboratório. Documentar modo e evidência de cada superfície. |

A arquitetura histórica cita o Invokta como destino da integração. Antes de substituir a fronteira local, confirme versão, dependência instalada, compatibilidade de schemas e comportamento no mesmo cliente MCP. A presença de nomenclatura compatível no código não comprova que o SDK externo está ativo.

## Contratos de ações do caso

| Ação | Entrada | Resultado e invariantes |
| --- | --- | --- |
| `security.chainbreak.analyze` | Fixture de laboratório permitida e versão de política opcional | Análise com estado, digest, caminhos e fatos. A identidade e o tenant vêm do servidor. |
| `security.chainbreak.get` | ID de análise | Análise persistida do mesmo tenant; retorno de rejeição para escopo incorreto |
| `security.judge.evaluate` | ID de análise com evidência determinística validada | Decisão consultiva, origem e indicação de escalonamento. Sem acesso ao provedor, mostrar `NOT_CONFIGURED`. |
| `security.remediation.spec` | IDs da análise e do caminho, com `verifyInMemory` opcional | Proposta e referência de política. Quando solicitada, a verificação confere o digest original, testa a remoção sobre uma cópia do grafo e retorna as evidências e a decisão humana pendente. |
| `security.status` | Contexto autenticado | Modo e configuração observável; sem declarar disponibilidade com base em instalação |

Manter idempotência por tenant, fixture, versão de política e digest de entrada. Separar **análise concluída** de **correção aprovada**. Todo `PATH_VALIDATED` deve ter referência de origem e digest coerente. Um resultado do grafo estabelece alcançabilidade dentro do modelo avaliado.

## Fluxo do PR fictício

1. **Baseline.** O agente de suporte invoca o exportador com dados públicos e saída externa permitida.
2. **Rollout.** A fixture adiciona uma relação de leitura restrita. O ChainBreak correlaciona essa leitura à saída existente e registra a rota proibida e a referência.
3. **Proposta.** `REMOVE_EDGE` identifica a única permissão a remover. O diff fica disponível para revisão.
4. **Verificação.** A ação de mitigação e `scripts/verify-payments-case.mjs` compartilham a função que confere o digest de origem, aplica a proposta a uma cópia em memória, recalcula o digest e executa o motor novamente. O resultado precisa concordar com a fixture mitigada nos caminhos e nos fluxos.
5. **Persistência e transporte.** O CLI, MCP stdio e MCP Streamable HTTP executam a verificação. O console conectado por HTTP mostra o recibo na proposta de PR. O verificador HTTP reinicia o servidor e consulta o mesmo ID no SQLite. O controle negativo tem zero fluxos definidos, por isso aparece como 0/0.
6. **Decisão de entrega.** O gate usa a revisão candidata. A equipe revisa o PR com a prova, sem aplicar a mudança do cenário a um ambiente real.

## Fronteiras de execução

- Use o transporte stdio isolado para o exemplo de cliente e mantenha o HTTP exclusivo ao loopback. Registre o transporte testado.
- Valide token e origem no ingresso HTTP. Rejeite tenant escolhido pelo corpo da requisição. Os artefatos redigidos não devem transportar credenciais.
- Verifique digest, schema, referência e escopo antes de pedir triagem consultiva. Resposta inválida, indisponibilidade ou incerteza pede revisão. Uma resposta advisory não autoriza release.
- Separe relatórios de terceiros dos fatos do grafo. Guarde produtor, escopo, revisão e indicação de dado simulado. Hardware, mobile e desktop exigem evidência própria para confirmar postura.
- Preserve `mergeAllowed: false`, `deployAllowed: false`, `autoApplyAllowed: false` e `externalExecution: false` no laboratório. Mantenha as verificações Kali restritas à revisão de manifesto, configuração de isolamento e recibos redigidos.
