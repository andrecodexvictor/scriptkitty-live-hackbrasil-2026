---
name: scriptkitty-cloud-infrastructure
description: Faça uma revisão defensiva de nuvem, iam e serviços gerenciados a partir de artefatos autorizados.
---

# Nuvem, IAM e serviços gerenciados

## Entradas

Exportações de IAM, inventário, configurações de rede e caminhos de administração.

## Revisão

1. Confirme o componente, o ambiente, a revisão e os artefatos disponíveis. Registre lacunas de inventário antes de concluir.
2. Revise privilégios efetivos, fronteiras entre contas e workloads, interfaces públicas, identidade de serviço e logs. Compare o estado declarado com a exportação, se fornecida.
3. Classifique cada item pela condição observada. Vincule a fonte e o proprietário. Quando faltar evidência, use `INCONCLUSIVE` ou `NOT_CONFIGURED` conforme o caso.

## Entrega

Recursos e permissões de risco, escopo e alterações para revisão. Proponha alterações em rascunho para a pessoa responsável.
