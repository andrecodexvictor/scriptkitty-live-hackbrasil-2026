---
name: scriptkitty-review-router
description: Selecione os domínios de uma revisão defensiva e reúna as evidências que cada skill precisa.
---

# Plano de revisão

1. Liste os componentes, o ambiente, as identidades e a revisão que o usuário autorizou revisar. Classifique o trabalho em AppSec, AgentSec e MCP, cadeia de software ou nuvem.
2. Use `node skills/plan.mjs --list` para consultar o catálogo. Passe nomes de skills, IDs conhecidos ou categorias a `node skills/plan.mjs` para obter a lista de skills e seus caminhos. Para um PR de agentes, use `node skills/plan.mjs repository-review security-authorization AGENTSEC_MCP mcp-governance`.
3. Leia os `SKILL.md` selecionados e registre as entradas presentes e ausentes. Marque um domínio como fora de escopo apenas com uma justificativa concreta. A seleção do plano não verifica os controles.
4. Reúna os resultados pela skill de revisão de evidências. Entregue um resumo de cobertura, achados, referências e pendências de aprovação.
