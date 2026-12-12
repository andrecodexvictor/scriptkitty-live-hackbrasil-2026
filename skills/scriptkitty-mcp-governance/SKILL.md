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

## Evidências dos transportes web

Use `npm run test:public` após compilar o console e a landing. Confira separadamente as oito ferramentas de `/mcp` e os aliases de `/agent/mcp`. Exija evidência de que a seleção do catálogo rejeita funções privadas e de que o cliente recebeu apenas dados do laboratório.

O registro nativo em WebMCP depende do navegador. Confira o resultado de `python tests/browser/web_mcp.py` em um ambiente compatível. A demonstração estática, um autoteste local e uma conexão HTTPS de um cliente externo devem ocupar linhas distintas no relatório.
