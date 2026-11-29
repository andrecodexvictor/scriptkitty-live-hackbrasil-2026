---
name: scriptkitty-ci-cd
description: Faça uma revisão defensiva de ci/cd e fronteiras de build a partir de artefatos autorizados.
---

# CI/CD e fronteiras de build

## Entradas

Workflows, configurações de runner, política de publicação e logs redigidos.

## Revisão

1. Confirme o componente, o ambiente, a revisão e os artefatos disponíveis. Registre lacunas de inventário antes de concluir.
2. Revise execução de contribuições externas, permissões do token, escopo de secrets, pin de ações, cache e promoção de artefatos. Confira se a publicação usa a revisão aprovada.
3. Classifique cada item pela condição observada. Vincule a fonte e o proprietário. Quando faltar evidência, use `INCONCLUSIVE` ou `NOT_CONFIGURED` conforme o caso.

## Entrega

Caminho do commit à publicação, permissões por etapa e bloqueios. Proponha alterações em rascunho para a pessoa responsável.
