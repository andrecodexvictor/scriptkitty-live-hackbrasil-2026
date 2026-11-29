---
name: scriptkitty-identity
description: Faça uma revisão defensiva de autenticação, tokens e sessões a partir de artefatos autorizados.
---

# Autenticação, tokens e sessões

## Entradas

Configuração de identidade e ciclo de vida da sessão, com valores sensíveis removidos.

## Revisão

1. Confirme o componente, o ambiente, a revisão e os artefatos disponíveis. Registre lacunas de inventário antes de concluir.
2. Revise emissão, público-alvo, validade, rotação e revogação. Confira se a identidade de serviço possui escopo distinto de usuários e se estado e sessão expiram juntos.
3. Classifique cada item pela condição observada. Vincule a fonte e o proprietário. Quando faltar evidência, use `INCONCLUSIVE` ou `NOT_CONFIGURED` conforme o caso.

## Entrega

Tabela de identidade, garantia de autenticação, escopo e revogação. Proponha alterações em rascunho para a pessoa responsável.
