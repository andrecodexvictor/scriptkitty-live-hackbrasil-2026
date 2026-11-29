---
name: scriptkitty-desktop
description: Faça uma revisão defensiva de aplicações desktop a partir de artefatos autorizados.
---

# Aplicações desktop

## Entradas

Políticas de IPC, atualizações, isolamento de janelas e configuração de protocolo.

## Revisão

1. Confirme o componente, o ambiente, a revisão e os artefatos disponíveis. Registre lacunas de inventário antes de concluir.
2. Revise vínculo entre ação e origem, pontes nativas, contexto privilegiado e integridade das atualizações. Confira quem pode solicitar acesso a arquivos e como esse escopo é validado.
3. Classifique cada item pela condição observada. Vincule a fonte e o proprietário. Quando faltar evidência, use `INCONCLUSIVE` ou `NOT_CONFIGURED` conforme o caso.

## Entrega

Inventário de pontes e protocolos com riscos e correções recomendadas. Proponha alterações em rascunho para a pessoa responsável.
