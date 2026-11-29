---
name: scriptkitty-containers-kubernetes
description: Faça uma revisão defensiva de contêineres e kubernetes a partir de artefatos autorizados.
---

# Contêineres e Kubernetes

## Entradas

Dockerfiles, manifests, regras de rede e exportação de identidades.

## Revisão

1. Confirme o componente, o ambiente, a revisão e os artefatos disponíveis. Registre lacunas de inventário antes de concluir.
2. Confira usuário, capacidades, montagem de volumes, privilégios, RBAC, política de rede e origem da imagem. Compare o manifesto com a evidência do ambiente quando disponível.
3. Classifique cada item pela condição observada. Vincule a fonte e o proprietário. Quando faltar evidência, use `INCONCLUSIVE` ou `NOT_CONFIGURED` conforme o caso.

## Entrega

Tabela de contenção por workload e diff recomendado para revisão. Proponha alterações em rascunho para a pessoa responsável.
