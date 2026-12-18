# ScriptKitty Live no Coolify

O servidor roda em LAB. O contêiner entrega a vitrine, o console e duas rotas MCP. O serviço público usa somente as oito ferramentas sintéticas autorizadas em `scripts/edge/agent-catalog.mjs`. Não configure credenciais do Linear, Slack ou do hub privado nesta imagem.

## 1. Rotas

| Rota | Comportamento |
| --- | --- |
| `/healthz` | Responde 200, sem passar pelo gate de borda |
| `/` e `/console/` | Vitrine e console |
| `/mcp` | Demo pública sem token ou sessão OAuth com Bearer quando configurado |
| `/agent/mcp` | Demo pública com nomes portáveis para agentes |
| `/.well-known/oauth-protected-resource` e `/.well-known/oauth-authorization-server` | Metadados de descoberta ou 503 quando OAuth está desligado |
| `/admin/` | Painel de clientes e chaves MCP. Sem as três variáveis do painel responde 503 |
| `/api/admin/*` | API do painel, só com o token administrativo |

Ambas as rotas MCP aceitam POST e DELETE. O GET opcional de eventos retorna 405. A versão estática da Vercel não inclui o servidor MCP.

## 2. Roteiro do painel Coolify

1. **Build Pack:** selecione **`Dockerfile`**.
2. **Dockerfile Location:** `/Dockerfile.live`.
3. **Ports Exposes:** `8080`.
4. **Domains:** informe **`http://scriptkitty.live,http://www.scriptkitty.live`** (com `http://`).
   - O **Nginx Proxy Manager** termina o TLS na frente do Coolify. Configurar `https://` diretamente no Coolify causa loop infinito de redirecionamento.
5. **Build:** defina a variável de build `SITE_ORIGIN=https://scriptkitty.live` (marque como disponível no build). Ela gera as URLs canônicas e o `sitemap.xml` da vitrine.
6. **Healthcheck:**
   - Method: `GET`, Scheme: `http`, Host: **`127.0.0.1`**, Port: `8080`, Path: `/healthz`.
7. **Segurança do contêiner:** usuário não-root (`node`), `HOME=/tmp` (compatível com rootfs somente leitura + `tmpfs` em `/tmp`) e `HOST=::`.

---

## 3. Variáveis

A imagem usa `CERBERUS_MODE=observe`. O gate em `scripts/edge/` aceita `observe`, `suspect`, `all` e `off`. Configure `CERBERUS_TRUSTED_PROXIES` apenas com os CIDRs dos proxies sob seu controle. O limite geral `PUBLIC_RATE_LIMIT` começa em 180 requisições por minuto. `MCP_TOKEN_RATE_LIMIT` começa em 60 por credencial OAuth. As rotas de transporte e os arquivos do worker também têm limite de 180 por minuto por origem.

### OAuth opcional

| Variável | Exemplo fictício |
| --- | --- |
| `OAUTH_ISSUER` | `https://login.example.org/team/` |
| `OAUTH_AUDIENCE` | `https://demo.example.org/mcp` |
| `OAUTH_JWKS_URL` | `https://login.example.org/team/keys` |
| `OAUTH_TENANT_PLANS` | `{"acme":"team","demo":"community"}` |
| `PUBLIC_BASE_URL` | `https://demo.example.org` (opcional, usa a origem da audiência por padrão) |

Preserve a barra final do emissor conforme a declaração `iss`. Use HTTPS. Ajuste `OAUTH_AUTHORIZATION_ENDPOINT`, `OAUTH_TOKEN_ENDPOINT` e `OAUTH_REGISTRATION_ENDPOINT` conforme o provedor. Os padrões dos dois primeiros usam os caminhos `/authorize` e `/oauth/token` do emissor.

O mapa associa a declaração `tenant_id` ao plano. `team`, `business` e `enterprise` permitem acesso remoto. `community` e tenants ausentes ficam sem acesso remoto. O identificador `payments-lab` é reservado. Configuração incompleta ou sem plano elegível mantém a descoberta desligada. JSON inválido ou plano desconhecido impede a inicialização. Os contadores ficam na memória do processo e reiniciam com ele. Não use esses contadores para faturamento.

### Painel de chaves MCP

O painel em `/admin/` cadastra clientes, emite chaves com validade de 1 hora a 1 ano, revoga chaves e suspende conexões. O servidor guarda só o hash HMAC de cada chave. A chave completa aparece uma única vez, na tela de emissão. O cliente usa `Authorization: Bearer sk_mcp_…` em `/mcp`.

| Variável | Onde | Como gerar |
| --- | --- | --- |
| `MCP_ADMIN_TOKEN` | Segredo no Coolify (marque como secreta) | `openssl rand -base64 48`. Mínimo de 32 caracteres. É a senha do painel |
| `MCP_KEY_HASH_SECRET` | Segredo no Coolify (marque como secreta) | `openssl rand -base64 48`. Mínimo de 32 caracteres |
| `MCP_ACCESS_DB_PATH` | Já vem na imagem como `/data/mcp-access.json` | Mude só se trocar o volume |

1. Em **Persistent Storage**, crie um volume com destino **`/data`**. Sem volume, clientes e chaves somem a cada novo deploy.
2. Cadastre as duas variáveis secretas e faça o deploy.
3. Acesse `https://scriptkitty.live/admin/` e entre com o `MCP_ADMIN_TOKEN`. Ele fica só na memória da aba.

Regras importantes:

- **Não troque `MCP_KEY_HASH_SECRET` depois de emitir chaves.** Todas as chaves existentes deixam de funcionar.
- Para trocar o `MCP_ADMIN_TOKEN`, altere a variável e reinicie. As chaves dos clientes continuam válidas.
- Configuração pela metade impede a inicialização: `MCP_ADMIN_TOKEN` sem `MCP_KEY_HASH_SECRET`, ou o segredo sem caminho do banco.
- Dez tokens administrativos errados em 15 minutos bloqueiam a origem com 429.
- O arquivo do banco é lido só na inicialização. Rode uma única réplica.
- O painel não altera as travas do LAB: merge, deploy e execução externa continuam bloqueados.

### Modo de serviço

| Variável | Valor | Observação |
| --- | --- | --- |
| `SERVICE_MODE` | `lab` (padrão) ou `production` | Veja a diferença abaixo |
| `SERVICE_DATA_DIR` | Já vem na imagem como `/data` | Uso mensal por cliente e auditoria ficam em `service.sqlite` |

- **`lab`** é a demonstração pública: visitantes sem credencial usam o cliente sintético `payments-lab`, sem cobrança, e as análises ficam só em memória.
- **`production`** é para clientes reais:
  - `/mcp` e `/agent/mcp` respondem `401` a qualquer chamada sem chave gerenciada ou token OAuth válido, com ou sem cabeçalho `Origin`. O token interno da demonstração não existe nesse modo.
  - As análises são gravadas em `analyses.sqlite`, no mesmo volume.
  - O servidor não inicia sem `SERVICE_DATA_DIR` e sem chaves gerenciadas ou OAuth configurados.
  - A demonstração ao vivo da vitrine para de funcionar nesse endereço. Use um endereço para a demonstração (`lab`) e outro para clientes (`production`).
- Nos dois modos, com `SERVICE_DATA_DIR` configurado:
  - o uso do plano sobrevive a reinícios e novos deploys;
  - cada chamada de cliente entra na auditoria (quem, qual ferramenta, quando, resultado e custo; nunca entradas, saídas ou credenciais), guardada por 365 dias e lida em `GET /api/admin/audit?tenantId=<cliente>&limit=<1 a 500>` com o token administrativo.
- Cada chave pode ser emitida só com as permissões necessárias (ver status, ler, analisar, juiz, correção). O painel já sugere as três primeiras.
- Em `production` o cliente pode analisar o próprio grafo de acessos com `security.chainbreak.analyze_graph`; formato, limites e retenção estão em [`docs/GRAFO_DO_CLIENTE.md`](../GRAFO_DO_CLIENTE.md). As cópias ficam em `graphs.sqlite`, no mesmo volume.
- Em `production` o cliente também pode pedir o plano do gate anti-varredura para as próprias rotas, com `security.gate.plan_inventory` e `security.gate.verify_inventory`; formato e limites estão em [`docs/GATE_ANTI_VARREDURA.md`](../GATE_ANTI_VARREDURA.md). O inventário não é guardado.
- Em `production` o cliente também pode conferir se alguma rota devolve dados sensíveis, com `security.routes.review_responses`; formato e limites estão em [`docs/DADOS_SENSIVEIS_NAS_ROTAS.md`](../DADOS_SENSIVEIS_NAS_ROTAS.md). Só entram nomes de campos, e nada é guardado.
- As travas não mudam: nada é executado nos sistemas do cliente, e merge, deploy e execução externa continuam bloqueados.

### Avaliador consultivo externo (opcional, só em `production`)

| Variável | Valor | Observação |
| --- | --- | --- |
| `TYPESAFE_API_KEY` | Segredo no Coolify (marque como secreta) | Chave da conta na TypeSafe. Sem ela, o avaliador continua simulado |
| `TYPESAFE_BASE_URL` | Opcional, `https://` | Padrão `https://api.typesafe.ai` |

- Com a chave, `security.judge.evaluate` consulta o provedor externo. Sem a chave, ou em `SERVICE_MODE=lab`, a resposta vem do avaliador simulado e `security.status` informa isso. A demonstração pública nunca chama o provedor.
- **O que sai do servidor:** um resumo da análise sem segredos. Leva identificadores de nós e arestas, referências de origem e hashes; o cliente aparece só como um hash. Em análises de grafos de clientes, esses identificadores podem conter nomes de repositórios e logins.
- **Consentimento:** só chaves emitidas com a permissão "Pedir avaliação consultiva" (`security:judge`) disparam a chamada externa. O painel deixa essa permissão desmarcada por padrão. Sem ela, nem a auditoria (`security.audit.start`) consulta o provedor.
- **Falha segura:** provedor fora do ar ou resposta inválida resulta em `PENDING_REVIEW`. A avaliação é consultiva, nunca define P0 sozinha e nunca libera merge ou deploy.
- **Custo:** cada avaliação consome 15 unidades do plano do cliente e uma chamada na sua conta do provedor.

### Cifra dos dados do cliente em disco (obrigatória em `production`)

| Variável | Valor | Observação |
| --- | --- | --- |
| `DATA_ENCRYPTION_SECRET` | Segredo no Coolify, 32+ caracteres | Sem ela o servidor não sobe em `production`. Perder o valor torna os dados gravados ilegíveis: guarde uma cópia fora do servidor |
| `DATA_ENCRYPTION_SECRET_PREVIOUS` | Segredos antigos, separados por vírgula | Só durante uma troca de segredo |
| `DATA_RETENTION_DAYS` | Dias, inteiro de 1 a 3650 | Apaga análises, grafos e entregas mais antigos que o prazo, de todos os clientes, na subida e a cada 6 horas. Vale acima do histórico do plano. Vazia: desligada. Ver `docs/ELIMINACAO_POR_PRAZO.md` |

O que é cifrado, o que continua legível e como trocar o segredo estão em [`docs/CIFRA_EM_REPOUSO.md`](../CIFRA_EM_REPOUSO.md).

### Entregas no Linear e no Slack com aprovação (opcional, só em `production`)

| Variável | Valor | Observação |
| --- | --- | --- |
| `INTEGRATIONS_SECRET` | Segredo no Coolify, 32+ caracteres | Cifra as credenciais dos clientes. Trocar o valor invalida as credenciais guardadas |
| `PUBLIC_BASE_URL` | `https://` do servidor | Usado nos links de aprovação |
| `RESEND_API_KEY` | Segredo no Coolify | Envia o e-mail de aprovação |
| `RESEND_FROM` | Remetente verificado | Exemplo: `ScriptKitty <aprovacao@seudominio.com>` |

Nada é enviado ao Linear ou ao Slack de um cliente sem que a pessoa aprovadora dele decida pela página do e-mail. Fluxo, regras e limites em [`docs/ENTREGAS_COM_APROVACAO.md`](../ENTREGAS_COM_APROVACAO.md).

### Área do cliente (opcional, só em `production`)

| Variável | Valor | Observação |
| --- | --- | --- |
| `PORTAL_SECRET` | Segredo no Coolify, 32+ caracteres | Liga `/conta`. Usa também `PUBLIC_BASE_URL`, `RESEND_API_KEY` e `RESEND_FROM` |

Em `/conta`, cada cliente vê o consumo do mês, cria e revoga chaves e cadastra o próprio Linear e Slack. A entrada é por link enviado ao e-mail cadastrado no painel admin. Detalhes em [`docs/AREA_DO_CLIENTE.md`](../AREA_DO_CLIENTE.md).

### Assinatura pelo site, cobrada pelo Asaas (opcional, só em `production`)

| Variável | Valor | Observação |
| --- | --- | --- |
| `ASAAS_API_KEY` | Segredo no Coolify | Liga `/assinar` e o webhook. Exige a área do cliente |
| `ASAAS_WEBHOOK_TOKEN` | Segredo no Coolify, 32+ caracteres | O mesmo valor cadastrado no webhook do Asaas |
| `ASAAS_ENV` | `sandbox` ou `production` | Padrão `sandbox`. Só `production` cobra de verdade |

Em piloto: testado só com um Asaas simulado. Fluxo, proteções e o que conferir antes de cobrar de verdade em [`docs/COBRANCA_ASAAS.md`](../COBRANCA_ASAAS.md).

## 4. Verificação local

Execute na raiz com Node 24 e as dependências do monorepo e da vitrine instaladas.

```sh
npm run audit:local
node --test packages/security-actions/tests/oauth-plans.test.mts
node --test scripts/production-mode.test.mjs
npm audit --audit-level=high
npm --prefix vercel-app audit --audit-level=high
docker build -f Dockerfile.live -t scriptkitty-live:lab .
```

Confira também Gitleaks, CodeQL e os testes HTTP no CI. O teste com login real depende da configuração do provedor externo.
