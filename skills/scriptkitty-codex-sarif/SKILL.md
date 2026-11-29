---
name: scriptkitty-codex-sarif
description: Normalize evidência defensiva fornecida de OpenAI Codex Security e preserve escopo, confiança e proveniência.
---

# OpenAI Codex Security

## Entradas

Importe evidência SARIF 2.1.0 já exportada do Codex Security.

## Revisão

1. Anote origem, revisão, janela e limites do artefato. Confira se os campos identificam o escopo esperado.
2. Confira produtor, revisão e caminhos dentro do escopo. Preserve rule ID, arquivo, linha, severidade e confiança. Consolide ocorrências repetidas e confirme a referência no diff. Registre dados faltantes ou status NOT_CONFIGURED quando o relatório não estiver disponível.
3. No checkout do ScriptKitty, consulte `packages/adapters/src/codex-security-adapter.ts` para conferir o formato que o projeto usa. Registre o modo realmente observado. Uma importação local não estabelece acesso ao serviço remoto.

## Entrega

Triagem vinculada ao commit e às localizações do SARIF. Evite copiar dados sensíveis para o relatório.
