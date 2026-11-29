---
name: scriptkitty-mantis-findings
description: Normalize evidência defensiva fornecida de Google Mantis e preserve escopo, confiança e proveniência.
---

# Google Mantis

## Entradas

Faça triagem de resumos de diretório e achados ADK já exportados.

## Revisão

1. Anote origem, revisão, janela e limites do artefato. Confira se os campos identificam o escopo esperado.
2. Confira revisão, caminho, localizações e pré-condições. Marque resultados sem evidência como pendentes e cruze a referência com a política ou teste defensivo disponível. Separe apontamentos do modelo de constatações verificadas.
3. No checkout do ScriptKitty, consulte `packages/adapters/src/mantis-adapter.ts` para conferir o formato que o projeto usa. Registre o modo realmente observado. Uma importação local não estabelece acesso ao serviço remoto.

## Entrega

Tabela normalizada de achados com confiança e origem. Evite copiar dados sensíveis para o relatório.
