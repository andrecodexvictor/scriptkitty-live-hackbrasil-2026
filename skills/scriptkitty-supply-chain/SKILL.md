---
name: scriptkitty-supply-chain
description: Faça uma revisão defensiva de dependências e cadeia de software a partir de artefatos autorizados.
---

# Dependências e cadeia de software

## Entradas

Manifestos, lockfiles, SBOM e referências de artefatos.

## Revisão

1. Confirme o componente, o ambiente, a revisão e os artefatos disponíveis. Registre lacunas de inventário antes de concluir.
2. Confira integridade, origem, versões fixadas, tipos de dependência e scripts de instalação. Correlacione o aviso à versão realmente entregue e sinalize dependências sem rastreabilidade.
3. Classifique cada item pela condição observada. Vincule a fonte e o proprietário. Quando faltar evidência, use `INCONCLUSIVE` ou `NOT_CONFIGURED` conforme o caso.

## Entrega

Lista de dependências afetadas, fonte, versão e próxima ação. Proponha alterações em rascunho para a pessoa responsável.
