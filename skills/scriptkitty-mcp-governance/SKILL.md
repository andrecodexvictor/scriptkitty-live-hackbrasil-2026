---
name: scriptkitty-mcp-governance
description: Revise permissões de ferramentas MCP, isolamento de tenant, entradas permitidas e requisitos de aprovação.
---

# Governança MCP

Revise a configuração e as definições de ferramentas fornecidas. Identifique o transporte e a fronteira de confiança antes de interpretar as permissões.

1. Liste a ferramenta, sua finalidade, os campos aceitos, os escopos exigidos e se muda estado. Relacione cada ferramenta à identidade que pode chamá-la.
2. Verifique como o servidor deriva o tenant, como rejeita acesso sem autorização e como registra as decisões. Separe o que foi confirmado na configuração, o que foi observado e o que segue pendente.
3. Para demonstrar o caso oficial, use `node scripts/demo-chainbreak-mcp.mjs` com o servidor compilado. O cliente consulta as duas fixtures sintéticas por stdio e encerra a sessão. Registre o modo, a ferramenta retornada e os IDs de análise.
4. Entregue uma revisão com os riscos, as referências da configuração e as alterações que dependem de aprovação. Limite a conclusão ao transporte executado. Uma execução por stdio deixa a verificação de HTTP pendente.
