---
name: scriptkitty-infrastructure-as-code
description: Faça uma revisão defensiva de infraestrutura como código e estado a partir de artefatos autorizados.
---

# Infraestrutura como código e estado

## Entradas

Diff de IaC, plano já gerado e regras de proteção do estado com dados redigidos.

## Revisão

1. Confirme o componente, o ambiente, a revisão e os artefatos disponíveis. Registre lacunas de inventário antes de concluir.
2. Revise criação ou alteração de acesso público, privilégios, armazenamento e exposição de estado. Identifique divergências entre o plano e as invariantes do ambiente.
3. Classifique cada item pela condição observada. Vincule a fonte e o proprietário. Quando faltar evidência, use `INCONCLUSIVE` ou `NOT_CONFIGURED` conforme o caso.

## Entrega

Resumo de mudanças, recursos e condições de aprovação sem aplicar o plano. Proponha alterações em rascunho para a pessoa responsável.
