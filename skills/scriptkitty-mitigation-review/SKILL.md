---
name: scriptkitty-mitigation-review
description: Avalie uma mitigação proposta para uma rota de exposição, reavalie a política em memória e confira a preservação dos fluxos legítimos.
---

# Verificação da mitigação

Parta de uma rota documentada, da permissão proposta para remoção ou restrição e da lista de fluxos de negócio. O resultado é uma proposta para revisão humana.

1. Prepare uma cópia isolada da política e confira a revisão de origem. Aplique à cópia somente a mudança proposta.
2. Reavalie a rota e todos os fluxos legítimos definidos para o mesmo cenário. Registre contagens antes e depois, os identificadores dos fluxos e qualquer efeito colateral.
3. Para o caso de pagamentos, rode `node scripts/verify-payments-case.mjs`. Confira `counterfactual.appliedInMemory`, `removedEdge`, `routes` e `preserved`. A execução aplica a remoção a uma cópia e reavalia o resultado.
4. Entregue o diff e a evidência para a pessoa responsável. Se a rota persistir, algum fluxo regredir ou a entrada estiver incompleta, registre o bloqueio. Deixe a aprovação e a publicação com a equipe.
