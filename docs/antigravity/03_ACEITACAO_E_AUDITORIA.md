# Gates e auditoria da entrega

> [!NOTE]
> Documento histórico da submissão de 21/11/2026, mantido como registro. O estado atual está no [README](../../README.md) e no [estado da entrega](../ESTADO_DA_ENTREGA.md).

## Estados e regra de aprovação

| Estado | Uso |
| --- | --- |
| `PASS` | O controle executou até o fim e produziu o resultado esperado para o escopo e SHA avaliados |
| `FAIL` | A validação executou e mostrou divergência ou falha |
| `BLOCKED` | Há uma dependência explícita que impede a execução |
| `INCONCLUSIVE` | O teste ou a evidência não cobre o requisito todo |
| `NOT_CONFIGURED` | Falta configuração do provedor ou ambiente que o contrato requer |

`DRAFT_READY` indica que o fluxo principal local pode ser revisado com limitações divulgadas. `FINAL_READY` requer evidência no mesmo commit para todos os requisitos de finalização e revisão humana. Use `BLOCKED` quando uma falha ou dependência impedir o fluxo mínimo. Defina o que é P0 para a entrega em análise antes de executar os testes. Um P0 sem prova impede `FINAL_READY`.

## Matriz G00–G14

| Gate | Aceitação | Evidência mínima |
| --- | --- | --- |
| **G00 · Proveniência** | Repo público, identidade e histórico conferidos conforme regulamento vigente e política de reaproveitamento | URL, SHA, data e fonte de metadados, licença e justificativa de elegibilidade |
| **G01 · Build** | Instalação com lockfiles e build único a frio. Typecheck e suítes pertinentes concluem com exit code zero. | Comando, diretório, versões, ambiente limpo, exit code e teste executado; zero testes não conta |
| **G02 · Grafo** | Casos base, rollout, mitigação e controle negativo produzem 0, 1, 0, 0 caminhos. Rota sustentada por `sourceRef` e hash de entrada. | Saída de `verify-payments-case.mjs`, testes das fixtures e comparação com o snapshot da landing |
| **G03 · MCP real** | Em HTTP loopback, cliente externo inicializa, lista, analisa e consulta resultado persistido. Stdio recebe avaliação própria. | Transcript redigido com transporte, sessão, ação, IDs e modo, sem tokens |
| **G04 · Isolamento** | Falta de token e origem inválida são recusadas no HTTP. Tenant cruzado é negado. A camada de escopo mantém decisão fail-closed. | Resultados dos testes de autorização, origem, tenant e Runtime Guardian; registre códigos observados |
| **G05 · Adjudicação** | Validação determinística antecede parecer. Resultado inválido ou incerto exige revisão. Provedor ausente aparece como `NOT_CONFIGURED`. | Evidência de fallback e, se autorizado e configurado, recibo tipado e redigido do provedor |
| **G06 · Decisão** | Gate usa a mesma revisão, verifica evidência atual e separa descoberta, verificação e autorização | Run ID, SHA, hashes e veredito; um resultado histórico fica visível como histórico |
| **G07 · Contenção** | Manifesto declara LAB, escopo restrito, usuário sem privilégios, limites e rede controlada | Revisão estática dos manifests, testes de rejeição e recibo atual redigido se fornecido |
| **G08 · Mitigação** | Execute a remoção proposta em memória e reavalie as três operações. A proposta exige aprovação. | Diff, SHA-256 revisado, 1 → 0 e 3/3; confirme ausência da permissão removida |
| **G09 · Landing** | Título e público claros. Navegação em teclado, controle de movimento, grafo, tabela, estados e links responsivos. Publicação em HTTPS quando exigida. | Capturas em desktop e mobile, resultado de QA e URL testada sem login |
| **G10 · Higiene** | Lockfiles, proveniência, permissões e dados sensíveis revisados, com escopo de compartilhamento explícito | Resultado redigido da revisão de dependências e segredos, licença e evidências por revisão |
| **G11 · Operação** | O fluxo escolhido inicia em ambiente limpo, atende ao caso e falha com estado legível | Logs, smoke test factual e processo encerrado; indique dependências ausentes |
| **G12 · Apresentação** | Caminho completo em web, CLI e MCP. Link do vídeo final abre sem login, tem até 180 segundos e mostra todos os integrantes falando. | URLs verificadas e duração. Separe gravação técnica da edição com a equipe |
| **G13 · Registro** | Toda prova tem SHA, comando, origem e modo. Resultados e limitações identificáveis. | Índice redigido, incluindo relatórios, testes, fontes e divergências |
| **G14 · Submissão** | Trilha oficial, aceites da equipe, prazos e visibilidade verificados conforme regulamento vigente | Checklist confirmado pela equipe antes do envio |

## Comandos de checagem já disponíveis

Execute da raiz, depois de instalar com Node 24 e compilar os workspaces requeridos. Registre os comandos que foram de fato executados e os resultados. Para a vitrine basta a instalação da primeira linha.

```sh
npm --prefix vercel-app ci
npm --prefix vercel-app test
npm --prefix vercel-app run build
npm test -w @script-kitty/chainbreak
npm test -w @script-kitty/runtime-guardian
node scripts/verify-payments-case.mjs
node scripts/demo-chainbreak-mcp.mjs
node scripts/verify-chainbreak-http.mjs
node skills/plan.mjs --list
```

O último comando lista a cobertura, enquanto os demais têm resultados próprios. Ao certificar paridade da web, compare o JSON do motor com `vercel-app/src/payments-verification.json`.

## Instruções para o auditor independente

Em sessão de revisão separada, anote a revisão publicada e se há alterações locais. Use somente fontes autorizadas e evidências redigidas. Para cada gate, confira se o comando ocorreu na revisão correta, se testou o controle real e se terminou. Reproduza as verificações defensivas disponíveis e liste o que exigiu acesso externo. Preserve o código durante a auditoria.

Produza um relatório humano e um registro de máquina com os campos `gitSha`, `dirty`, `checkedAt`, `gateId`, `status`, `command`, `exitCode`, `scope`, `evidenceRef` e `blocker` quando aplicável. Enumere os riscos mais importantes, claims sem evidência atual e condições de fechamento. Resultados que pertencem a outro SHA devem manter a data e origem anteriores. Use revisão humana separada para a publicação.
