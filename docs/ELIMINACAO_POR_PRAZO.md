# Eliminação por prazo

Em `SERVICE_MODE=production`, com `DATA_RETENTION_DAYS` preenchida, o servidor apaga sozinho o conteúdo dos clientes que passou do prazo. Sem a variável, nada muda em relação ao comportamento anterior.

## O que é apagado

A rotina vale para todos os clientes, qualquer que seja o plano.

| Arquivo | O que sai | Critério |
|---|---|---|
| `analyses.sqlite` | Análises e tudo o que deriva delas: evidências, avaliações, propostas de correção, histórico de decisões e avaliações de entrega | Criado há mais de N dias |
| `graphs.sqlite` | Grafos enviados pelo cliente | Gravado há mais de N dias |
| `deliveries.sqlite` | Entregas e o achado que carregam | Criada há mais de N dias. Uma entrega que ainda espera aprovação, com o link válido, fica até ser decidida ou expirar |

Depois de apagar, o servidor limpa as páginas livres e o log de gravação do SQLite, para que o conteúdo removido não continue no arquivo.

## O que não é apagado

- Cadastro, cobrança e chaves de acesso (`accounts.sqlite`, `billing.sqlite`, arquivo de chaves).
- Registro de uso e de auditoria (`service.sqlite`): guarda quem chamou o quê e quando, sem o conteúdo analisado.
- Configuração de integrações do cliente (e-mail do aprovador, destino no Linear e no Slack).
- Versões de política, que não têm conteúdo de cliente.
- Backups da pasta de dados e cópias feitas fora do servidor. O que já foi enviado ao Linear, ao Slack ou por e-mail fica nesses serviços.

## Quando roda

Na subida do servidor e, depois, a cada 6 horas. Um item sai, no máximo, 6 horas depois de completar o prazo. Se o servidor ficar desligado, a rotina roda na próxima subida.

O log registra só as quantidades:

```text
retention_purge {"cutoff":"2026-12-08T00:00:00.000Z","analyses":2,"derived":6,"graphs":3,"deliveries":4}
```

Uma falha aparece como `retention_purge_failed` e não derruba o servidor; a próxima rodada tenta de novo.

## Configuração

| Variável | Valor | Observação |
|---|---|---|
| `DATA_RETENTION_DAYS` | Inteiro de 1 a 3650 | Valor inválido impede a subida. Vazia: rotina desligada |

## Efeito sobre os planos

O prazo vale acima do histórico do plano. Com `DATA_RETENTION_DAYS=10`, um cliente do plano Time deixa de ter 90 dias de histórico: fica com 10. Antes de ligar em um servidor com clientes pagantes, ajuste o texto dos planos ou use um prazo igual ou maior que o maior histórico vendido.

Uma análise apagada não pode ser lida de novo nem recuperada. Enviar o mesmo grafo depois gera uma análise nova.

## Testes

- `packages/security-actions/tests/retention.test.mts`
- `scripts/production-mode.test.mjs`
