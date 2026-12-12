---
name: scriptkitty-ai-agents
description: Faça uma revisão defensiva de agentes, rag, memória e ferramentas a partir de artefatos autorizados.
---

# Agentes, RAG, memória e ferramentas

## Entradas

Configuração de ferramentas, instruções do agente e política de memória ou recuperação.

## Revisão

1. Confirme o componente, o ambiente, a revisão e os artefatos disponíveis. Registre lacunas de inventário antes de concluir.
2. Separe instruções confiáveis, conteúdo recuperado e resultados de ferramentas. Compare esquemas, escopos, confirmação de efeitos externos e isolamento de memória. Use testes de controles já disponíveis.
3. Classifique cada item pela condição observada. Vincule a fonte e o proprietário. Quando faltar evidência, use `INCONCLUSIVE` ou `NOT_CONFIGURED` conforme o caso.

## Evidências de aplicação

- Vincule cada garantia ao ponto em que a aplicação registra a ferramenta e ao caminho que aplica a política. Identifique o transporte testado e a revisão do código.
- Para cada ação com efeitos externos, registre uma chamada autorizada e um teste de recusa. Cubra autorização do principal, escopo de dados e aprovação humana. Use evidências existentes ou testes isolados com dados sintéticos.
- Na resposta de `validate_ai_guardrails`, `guardian_self_test` avalia o motor. Para concluir sobre o agente, confira `guardrail_status` e os controles efetivamente aplicados. Sem evidência de integração, mantenha `INCONCLUSIVE`.

## Entrega

Matriz de capacidade e aprovação, fontes externas e fronteiras de confiança. Proponha alterações em rascunho para a pessoa responsável.
