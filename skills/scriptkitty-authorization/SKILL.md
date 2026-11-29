---
name: scriptkitty-authorization
description: Faça uma revisão defensiva de autorização e isolamento de tenant a partir de artefatos autorizados.
---

# Autorização e isolamento de tenant

## Entradas

Políticas de acesso, papéis, identidades e testes existentes de autorização.

## Revisão

1. Confirme o componente, o ambiente, a revisão e os artefatos disponíveis. Registre lacunas de inventário antes de concluir.
2. Siga a autorização do principal até a consulta e a resposta. Confira vínculo de tenant, permissões por objeto e campo e comportamento quando falta contexto.
3. Classifique cada item pela condição observada. Vincule a fonte e o proprietário. Quando faltar evidência, use `INCONCLUSIVE` ou `NOT_CONFIGURED` conforme o caso.

## Entrega

Matriz principal–ação–recurso, referências de política e testes de negação existentes. Proponha alterações em rascunho para a pessoa responsável.
