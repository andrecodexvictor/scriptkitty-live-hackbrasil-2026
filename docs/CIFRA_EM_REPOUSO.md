# Cifra dos dados do cliente em disco

Em `SERVICE_MODE=production`, o conteúdo que o cliente envia e o que é encontrado nele é cifrado antes de ser gravado. Quem copiar os arquivos da pasta de dados, ou um backup dela, sem o segredo `DATA_ENCRYPTION_SECRET`, não lê esse conteúdo.

O módulo está em `packages/company-context/src/at-rest.ts`. Ele usa AES-256-GCM com uma chave derivada do segredo por HKDF-SHA-256 e um nonce novo a cada gravação.

## O que é cifrado

| Arquivo | Conteúdo cifrado |
| --- | --- |
| `graphs.sqlite` | O grafo de acessos enviado pelo cliente (`graph_json`) |
| `analyses.sqlite` | Análises, evidências, avaliações, propostas de correção, políticas e histórico de decisões (`payload_json` de todas as tabelas) |
| `deliveries.sqlite` | O texto do achado aguardando aprovação e o resultado do envio (`ticket_json`, `results_json`) |

As credenciais do Linear e do Slack do cliente já eram cifradas, com o segredo `INTEGRATIONS_SECRET`, e continuam assim.

## O que continua legível

A cifra é por coluna, não do disco inteiro. Continuam em claro:

- **Colunas usadas para localizar um registro:** identificador do cliente, nome do grafo, identificadores de análise e de caminho, identificador da política violada, hashes, datas, situação e referência de origem.
- **`accounts.sqlite` e `billing.sqlite`:** e-mail, razão social e CPF ou CNPJ, usados para entrar na conta e cobrar.
- **`service.sqlite`:** consumo e trilha de auditoria, que não guarda o conteúdo enviado.
- **Arquivo de chaves de acesso:** guarda só o resumo (hash) de cada chave.

Para cobrir também esses dados é preciso cifrar o volume do servidor, no provedor de hospedagem. As duas camadas se somam: a cifra do volume protege contra a leitura do disco, e a cifra por coluna protege cópias e backups da pasta de dados.

O segredo fica na memória do servidor em execução. A cifra não protege contra quem já controla o processo do servidor.

## Dados gravados antes da cifra

Na primeira inicialização com o segredo, cada banco cifra os registros que ainda estavam em claro. Depois compacta o arquivo (`VACUUM` com `secure_delete`) e esvazia o log de escrita, para não deixar cópia legível em páginas livres. Backups feitos antes dessa inicialização continuam em claro e precisam ser apagados à parte.

## Vínculo com o cliente

Cada valor é autenticado junto com o banco, a tabela e o cliente a que pertence. Um valor cifrado copiado para a linha de outro cliente, ou alterado no arquivo, falha na leitura com erro, nunca devolve texto parcial.

## Troca do segredo

1. Coloque o segredo atual em `DATA_ENCRYPTION_SECRET_PREVIOUS`.
2. Coloque o segredo novo em `DATA_ENCRYPTION_SECRET` e reinicie.
3. Na inicialização, todos os registros são regravados com o segredo novo.
4. Remova `DATA_ENCRYPTION_SECRET_PREVIOUS` e reinicie.

Se o servidor encontrar um valor que nenhum segredo configurado abre, ele não sobe e não altera o banco.

## Perda do segredo

Não há recuperação. Sem o segredo, grafos, análises e entregas gravados ficam ilegíveis. Guarde uma cópia do segredo fora do servidor.

## Verificação

- `packages/company-context/tests/at-rest.test.mts`: cifra, contexto, adulteração, troca de segredo.
- `packages/security-actions/tests/at-rest.test.mts`: um marcador enviado em um grafo não aparece em nenhum arquivo da pasta de dados; dados antigos são cifrados na inicialização.
- `scripts/production-mode.test.mjs`: o servidor recusa subir em `production` sem o segredo.

Esses testes rodam contra arquivos locais. A cifra ainda não foi exercitada no servidor publicado.
