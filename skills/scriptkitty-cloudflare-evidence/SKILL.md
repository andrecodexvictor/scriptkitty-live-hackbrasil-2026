---
name: scriptkitty-cloudflare-evidence
description: Normalize evidência defensiva fornecida de Cloudflare Security Center e preserve escopo, confiança e proveniência.
---

# Cloudflare Security Center

## Entradas

Revise insights ASM e eventos Logpush previamente exportados para a conta e zona autorizadas.

## Revisão

1. Anote origem, revisão, janela e limites do artefato. Confira se os campos identificam o escopo esperado.
2. Valide conta, zona, janela de tempo, regras observadas, presença de evento, política TLS e host afetado. Redija IPs sensíveis e segredos. Preserve o estado no provedor e registe a configuração proposta para revisão.
3. No checkout do ScriptKitty, consulte `packages/adapters/src/cloudflare-adapter.ts` para conferir o formato que o projeto usa. Registre o modo realmente observado. Uma importação local não estabelece acesso ao serviço remoto.

## Entrega

Mapa de postura, evidência de borda, janela da análise e mudanças para revisão. Evite copiar dados sensíveis para o relatório.
