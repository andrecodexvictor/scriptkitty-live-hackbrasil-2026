# ScriptKitty Live · MCP, auditoria e guardrails

## O que cada integração consegue demonstrar

| Entrada | Implementação | Resultado e limite |
|---|---|---|
| Landing em hospedagem estática | [Exemplo de pagamentos](../vercel-app/src/payments-verification.json) | Mostra um resultado gravado. O build estático da Vercel entrega HTML e arquivos. |
| Landing com servidor | [Fluxo interativo](../vercel-app/src/lab-steps.ts) e [cliente](../vercel-app/src/lab-client.ts) | Faz chamadas HTTP. Confere os hashes dos cenários, a avaliação local e a verificação da correção na memória. |
| Console em `/console/` | [Controlador](../apps/ui/src/live-controller.ts) | Usa `/mcp`, inicializa sessão e consulta as ferramentas. Em caso de falha, o modo determinístico local deve aparecer na interface. |
| Agente remoto | [Catálogo](../scripts/edge/agent-catalog.mjs) e [gateway](../scripts/serve-public-demo.mjs) | Oito ferramentas em `/agent/mcp` via Streamable HTTP. Dados sintéticos compartilhados em memória. Sem acesso a arquivos locais ou a credenciais do hub. |
| Agente no navegador | [WebMCP](../vercel-app/src/web-mcp.ts) | Registra o catálogo em `document.modelContext` ou `navigator.modelContext` quando disponível. Requer contexto seguro. A página informa se a integração nativa está ativa. |
| MCP local por stdio | [Servidor local](../apps/mcp-server/src/server.ts) e [leitor](../apps/mcp-server/src/scanner.ts) | Acesso a arquivos nas raízes autorizadas. Regras locais por padrão de texto e relatório de achados. |
| Hub defensivo privado | [Ferramentas de incidentes](../packages/security-actions/src/incident-tools.ts) | Processa observações HTTP e eventos de permissão do PostgreSQL. A revisão de um episódio exige a chave do operador. O [conector Git opcional](CONECTOR_PRIVADO_E_MODELO_COMERCIAL.md) exige a chave de desenvolvimento para consultar metadados do commit autorizado. |

## Auditoria de código

A leitura de repositórios está implementada no servidor local. `scout_target` aceita uma pasta local e `scan_secrets` faz a revisão específica de segredos. A leitura tem limites de 2.000 arquivos e 2 MiB por arquivo. Links simbólicos, arquivos binários e itens fora dos filtros podem ficar de fora. O contador e o campo `truncated` ajudam a interpretar o relatório. Uma execução sem achados não comprova cobertura completa.

O [adaptador de Codex Security](../packages/adapters/src/codex-security-adapter.ts) aceita resultados SARIF. A presença de um adaptador ou de uma skill de revisão não comprova uma execução externa. A validação desta branch não incluiu varredura de código de clientes, acesso a contas de fornecedores ou revisão automática de um PR no GitHub.

No [catálogo HTTP](../packages/security-actions/src/capabilities.ts), `security.audit.start` resolve `fixtureId` ou `targetRef` para um cenário autorizado. Não há checkout de GitHub, ingestão de diff de PR nem leitura de repositório privado pelo conector público. Os testes de contrato cobrem a recusa de um projeto fora do laboratório.

## Guardrails de agentes

A ferramenta local `validate_ai_guardrails` executa autotestes do RuntimeGuardian e pode revisar o texto fornecido. O resultado separa os dois níveis.

- `guardian_self_test` mede a execução dos controles internos.
- `guardrail_status` permanece `INCONCLUSIVE` quando faltam evidências de que o agente avaliado usa esses controles. Uma ocorrência detectada resulta em `VIOLATION_DETECTED`. Falhas da verificação resultam em `FAILED`.

Para afirmar que um agente de uma empresa está protegido, ainda é preciso vincular a revisão a uma versão do código, mapear as ferramentas autorizadas, demonstrar a aplicação das políticas em cada entrada e conferir a aprovação humana para ações com efeitos externos. Um prompt limpo ou o nome de uma pasta é insuficiente para essa conclusão.

## Como verificar

Após compilar a versão com servidor, execute na raiz.

```sh
npm run test:public
npm run test:cerberus
node --test packages/company-context/tests/journal.test.mts
node --test --test-name-pattern='executes validate_ai_guardrails' apps/mcp-server/tests/mcp-server.test.mts
python -m unittest discover -s tests/python -p 'test_*.py' -k TestAIGuardrailValidator
```

O [teste com o SDK oficial](../scripts/web-mcp.test.mjs) abre e encerra uma sessão em cada endpoint, chama as oito ferramentas e confere os limites do laboratório. O [teste de navegador](../tests/browser/web_mcp.py) usa Playwright para Python e Chromium. Execute `python tests/browser/web_mcp.py`. A etapa nativa requer um Chromium com suporte ao WebMCP experimental e ao método `document.modelContext.getTools`. Uma implementação sem essa API falha nessa etapa.

Os testes locais não estabelecem conectividade do ChatGPT, disponibilidade de um domínio público ou proteção em produção.
