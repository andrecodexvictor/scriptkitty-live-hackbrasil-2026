# Comparação entre especificação e checkout

> [!NOTE]
> Documento histórico da submissão de 21/11/2026, mantido como registro. O estado atual está no [README](../../README.md) e no [estado da entrega](../ESTADO_DA_ENTREGA.md).

A base Git observada é `99bd2e1`, com alterações locais. As suítes locais de contratos, ChainBreak, Evidence Ledger, quality gate, Company Brain, JEV e Runtime Guardian passaram 331 testes no total. O relatório integral em `evidence/gate-report.json` aponta para `f1c334f` e contém falhas. Consulte o [estado da entrega](../ESTADO_DA_ENTREGA.md) para as verificações da revisão local.

## Lacunas por fluxo

| Prioridade | Compromisso | Situação observada | Próxima evidência |
| --- | --- | --- | --- |
| P0 | Build a frio | O build raiz passou em uma cópia limpa. A ordem compila o engine de ações isolado antes do catálogo completo. A vitrine mantém seu build separado. | Validar os jobs do GitHub Actions no SHA de publicação. |
| P0 | Fluxo ChainBreak | Quatro fixtures e execução do PR fictício comprovam a comparação no laboratório. | Anexar JSON recalculado e validar paridade com a landing no SHA candidato. |
| P0 | MCP por HTTP e por stdio | O cliente SDK verificou a proposta em ambos os transportes. Em HTTP a análise também foi recuperada após reiniciar o servidor. | Registrar o recibo redigido no SHA candidato. |
| P0 | Identidade, escopo e tenant | Runtime Guardian passou 170 testes no Linux. O verificador HTTP observou `401`, `403` e `FORBIDDEN` entre tenants. | Revalidar autorização de ingresso HTTP e isolamento por tenant na revisão final. |
| P0 | JEV e escalonamento | A prova HTTP observou `NOT_CONFIGURED` e `PENDING_REVIEW` no modo offline. | Para validar uso remoto, registrar resposta redigida e verificar escalonamento com o provedor configurado. |
| P0 | Gate e custódia por SHA | Implementação local disponível; relatório integral está desatualizado. | Rodar o gate para o SHA candidato, registrar a função de cada aprovador e revisar independentemente. |
| P0 | Landing pública e vídeo de equipe | Build web e base 720p60 de 2min30s existem no checkout. A versão pública atual não foi validada. | URL HTTPS sem login, novo SHA no GitHub e vídeo de até 3 minutos com todos os integrantes em câmera e falando. |
| P1 | Skills e evidências externas | Pack local com 34 skills e roteamento para 24 domínios. Importação local de SARIF, ASM, Logpush e achados ADK passou. | Publicar o pack com o SHA e registrar o estado de cada integração. Conexões externas necessitam configuração e autorização. |
| P1 | Contenção Kali | Há manifesto e recibo redigido versionado. O pacote cobre revisão estática de contenção. | Conferir a atualidade do manifesto e das evidências usando o mesmo SHA. A disponibilidade do runner não foi confirmada. |
| P1 | Painel completo e estados | A vitrine tem grafo animado, diff, tabela e arquitetura responsiva. O console local exibiu a evidência do MCP autenticado no PR simulado. | Completar a matriz de todos os estados e repetir as verificações para a versão publicada. |
| P2 | Harness² e demais extensões | Documentados como experimentais ou adaptadores. | Evidência por componente antes de promover status ou ampliar escopo. |

## O que foi aproveitado de cada anexo

| Fonte recebida | Requisito incorporado | Como a especificação trata a diferença |
| --- | --- | --- |
| `ANTIGRAVITY_IMPLEMENTATION_PROMPT_11NOV2026.md` | Inventário primeiro, preservar implementações, começar pela prova ChainBreak | A meta de 11/11 aparece como contexto histórico. O novo prompt parte do checkout e da prova atual. |
| `SCRIPTKITTY_LIVE_ARCHITECTURE_11NOV2026.md` | Uma ação de domínio, vários transportes; Evidence Ledger, contexto, triagem consultiva e gate | O mapa usa caminhos reais do repositório. Integração oficial, configuração e validação remota são requisitos separados. |
| `ANTIGRAVITY_ALL_IN_ONE_11NOV2026.md` | Prompt e arquitetura em um documento | O ZIP oferece uma entrada completa e os módulos separados para revisão. |
| `ANTIGRAVITY_NEON_GOAL_MASTER.md` | Prioridade de P0, regras de parada e revisão independente | O prompt atualizado define resultados de entrega e revisão por SHA, sem assumir as ferramentas de uma versão específica do Antigravity. |
| `01_RESEARCH_AND_POSITIONING.md` | Mensagem para equipes de engenharia e segurança e prova por caso | O argumento comercial usa decisão antes do rollout e mitigação mensurável no laboratório. |
| `02_COPY_LANDING_PT_EN.md` | Landing bilíngue, meta, demonstração e apresentação de equipe | A versão atual prioriza PT-BR, mantém EN e usa os três modos. O vídeo técnico não substitui a participação da equipe. |
| `03_DESIGN_MASCOT_SYSTEM.md` | PatchCat identificável, leitura mobile, estados e evidência acessível | A decisão mais recente é marca 2D e fluxo no centro da landing. O mascote segue no CLI e no símbolo, com animação de grafo sob controle do usuário. |
| `05_KALI_OFFENSIVE_MCP_SPEC.md` | LAB, escopo, contenção, limites e recibos | O requisito foi convertido em revisão defensiva de configuração e evidência redigida. |
| `06_QUALITY_GATES_AND_ACCEPTANCE.md` | G00–G14, decisão de aprovação e evidências verificáveis | A matriz de aceitação mantém estados distintos e exige prova na revisão candidata. |
| `QUALITY_GATE_AUDITOR_INDEPENDENT.md` | Revisão separada, resultados por gate, evidência e bloqueadores | O auditor confere o SHA e a origem, reproduz as verificações defensivas e registra pendências sem alterar a implementação durante a verificação. |

A ficha de submissão e o regulamento vigente devem decidir as datas, trilha, aceites e requisitos do portal. Os anexos históricos ajudam a rastrear a intenção e não confirmam as condições atuais do evento.
