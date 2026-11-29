---
name: scriptkitty-abuse-business
description: Faça uma revisão defensiva de lógica de negócio e disponibilidade a partir de artefatos autorizados.
---

# Lógica de negócio e disponibilidade

## Entradas

Invariantes de negócio, estados, política de limites e testes existentes.

## Revisão

1. Confirme o componente, o ambiente, a revisão e os artefatos disponíveis. Registre lacunas de inventário antes de concluir.
2. Revise transições, repetição de ações, idempotência, concorrência, tamanho de filas e cotas. Confira se os estados protegidos resistem a duplicidade legítima, cancelamentos e timeouts.
3. Classifique cada item pela condição observada. Vincule a fonte e o proprietário. Quando faltar evidência, use `INCONCLUSIVE` ou `NOT_CONFIGURED` conforme o caso.

## Entrega

Invariantes e testes não destrutivos para limites e consistência. Proponha alterações em rascunho para a pessoa responsável.
