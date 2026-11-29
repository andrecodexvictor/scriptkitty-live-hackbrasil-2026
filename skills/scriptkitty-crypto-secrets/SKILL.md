---
name: scriptkitty-crypto-secrets
description: Faça uma revisão defensiva de criptografia, segredos e transporte a partir de artefatos autorizados.
---

# Criptografia, segredos e transporte

## Entradas

Política de certificados, metadados de chaves e referências de segredos.

## Revisão

1. Confirme o componente, o ambiente, a revisão e os artefatos disponíveis. Registre lacunas de inventário antes de concluir.
2. Revise armazenamento e rotação, validação de certificados, uso de bibliotecas mantidas e exposição em logs ou artefatos. Registre presença e localização do segredo com redação.
3. Classifique cada item pela condição observada. Vincule a fonte e o proprietário. Quando faltar evidência, use `INCONCLUSIVE` ou `NOT_CONFIGURED` conforme o caso.

## Entrega

Tabela de risco com proprietário, rotação e evidência sem valores sensíveis. Proponha alterações em rascunho para a pessoa responsável.
