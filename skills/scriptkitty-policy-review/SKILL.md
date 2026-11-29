---
name: scriptkitty-policy-review
description: Revise um PR de permissões de agentes, ferramentas MCP, ativos de dados ou destinos e conecte o diff à rota de exposição e à referência de política.
---

# Revisão de políticas

Use o diff, a revisão e os arquivos de política que o usuário fornecer. Identifique o agente ou outra identidade, a ferramenta, o recurso e a fronteira de confiança. Compare as políticas de antes e depois do PR.

1. Registre a permissão alterada e faça um inventário das relações existentes que ela pode combinar. Distinga quem invoca a ferramenta, o que ela pode ler e para onde pode enviar dados.
2. Rastreie a relação no grafo fornecido. Vincule cada salto à revisão e à referência exata da política. Quando faltar alguma relação ou referência, registre o que falta e mantenha a conclusão pendente.
3. Se o pedido for demonstrar o caso oficial do ScriptKitty, execute `node scripts/verify-payments-case.mjs` com os workspaces da demo compilados. Compare `baseline`, `rollout` e `mitigated` na saída. O comando trabalha sobre a fixture sintética.
4. Entregue um comentário de revisão em rascunho com a permissão que mudou, a rota, o impacto sobre os dados e o link para a evidência. Se o motor confirmou a rota no modelo, use `PATH_VALIDATED` com o escopo analisado.
