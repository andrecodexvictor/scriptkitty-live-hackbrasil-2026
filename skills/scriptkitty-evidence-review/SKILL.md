---
name: scriptkitty-evidence-review
description: Confira revisão, escopo, hashes e resultados de análises do ScriptKitty antes de preparar a evidência para uma decisão de release.
---

# Revisão de evidências

Reúna o relatório do motor, a revisão do código ou da política e os resultados de teste. Use fontes observáveis e preserve a origem de cada valor.

1. Confira a revisão, a fixture, o SHA-256 da entrada e as referências da política. Use SHA-256 da entrada para correlacionar análises e o SHA do Git para associar evidências à revisão publicada.
2. Separe a demonstração da interface da execução do motor. Para pagamentos, rode `node scripts/verify-payments-case.mjs` e compare a saída com `vercel-app/src/payments-verification.json`.
3. Confira quais fluxos foram testados, quais ficaram preservados e se a análise exige aprovação humana. Sinalize resultados incompletos ou vinculados a outra revisão.
4. Entregue um resumo com o escopo, o resultado efetivo, a origem das evidências e as pendências antes da decisão. Mantenha resultados de laboratório limitados ao cenário avaliado.
