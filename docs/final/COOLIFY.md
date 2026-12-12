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

## 4. Verificação local

Execute na raiz com Node 24 e as dependências do monorepo e da vitrine instaladas.

```sh
npm run audit:local
node --test packages/security-actions/tests/oauth-plans.test.mts
npm audit --audit-level=high
npm --prefix vercel-app audit --audit-level=high
docker build -f Dockerfile.live -t scriptkitty-live:lab .
```

Confira também Gitleaks, CodeQL e os testes HTTP no CI. O teste com login real depende da configuração do provedor externo.
