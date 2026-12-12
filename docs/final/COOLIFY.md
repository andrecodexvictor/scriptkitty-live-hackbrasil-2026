# Publicação no Coolify e Operação Pública (`LAB`)

Este guia documenta a publicação em porta única sobre o servidor do PR #1 ([`scripts/serve-public-demo.mjs`](../../scripts/serve-public-demo.mjs)), a imagem endurecida ([`Dockerfile.live`](../../Dockerfile.live)), o gate anti-varredura, o OAuth para MCP remoto, as variáveis de Linear/Slack e a esteira de segurança em CI.

> [!IMPORTANT]
> O serviço público permanece travado em modo **`LAB`** (`productionTested: false`, `mergeAllowed: false`, `deployAllowed: false`, `autoApplyAllowed: false`, `externalExecution: false`). Integrações sem credenciais configuradas respondem em falha fechada (`NOT_CONFIGURED`). Na demo pública, `security.tasks.sync` e `security.kali.*` permanecem fora do catálogo.

---

## 1. Arquitetura em porta única (`scripts/serve-public-demo.mjs`)

O contêiner expõe uma única porta HTTP (`8080`, `HOST=::` porque o Alpine resolve `localhost` como IPv6):

| Rota | Origem / Comportamento | Proteção |
| --- | --- | --- |
| `GET /healthz` | Liveness probe (`200 text/plain`, `Cache-Control: no-store`) | Isenta do gate anti-varredura |
| `GET /` e arquivos de descoberta | `vercel-app/dist` (`robots.txt`, `sitemap.xml`, `llms.txt`, `llms-full.txt`, `index.md`, páginas pré-renderizadas e vídeo MP4 com `Range`) | `protectWithScanGate` (`OBSERVE` por padrão); arquivos para robôs passam sem pontuar |
| `GET /console/` | `apps/ui/dist` compilado com `UI_BASE=/console/` (`/console` redireciona `301` para `/console/`) | `protectWithScanGate` |
| `GET /api/demo-config` | `{ "publicDemo": true, "mode": "LAB", "mcpUrl": "/mcp", "agentUrl": "/agent/mcp", ... }` | Sem vazamento de token |
| `POST` / `DELETE /mcp` e `/agent/mcp` | Proxy para servidores MCP Streamable HTTP em `127.0.0.1` | Rota de máquina no gate (isenta de desafio PoW, mas pontuada e limitada no teto); corpo até `64 KiB`; lista fechada (sem `security.kali.*` nem `security.tasks.sync`); repasse intacto de `Authorization` + limite por token no modo OAuth remoto |
| `GET /.well-known/oauth-protected-resource` e `/.well-known/oauth-authorization-server` | Metadados RFC 9728 / RFC 8414 apontando para `OAUTH_ISSUER` | Falha fechada `503 NOT_CONFIGURED` quando `OAUTH_ISSUER` não está definido |

### Resolução de sujeito no Gate Anti-Varredura

- O modo inicial padrão é `SCAN_GATE_MODE=OBSERVE`.
- `CF-Connecting-IP` só é aceito quando o IP do salto anterior (`req.socket.remoteAddress`) pertence a `TRUSTED_PROXY_CIDRS` (proxies controlados pela equipe).
- Conexões vindas do Nginx Proxy Manager (`198.51.100.1`, configurável via `NPM_PROXY_CIDRS`) resolvem para `{ kind: "unattributed" }` (falha fechada, sem confiar em cabeçalhos forjáveis).

---

## 2. Roteiro do painel Coolify

1. **Build Pack:** selecione **`Dockerfile`**.
2. **Dockerfile Location:** `/Dockerfile.live`.
3. **Ports Exposes:** `8080`.
4. **Domains:** informe **`http://scriptkitty.live,http://www.scriptkitty.live`** (com `http://`).
   - O **Nginx Proxy Manager** termina o TLS na frente do Coolify. Configurar `https://` diretamente no Coolify causa loop infinito de redirecionamento.
5. **Healthcheck:**
   - Method: `GET`, Scheme: `http`, Host: **`127.0.0.1`**, Port: `8080`, Path: `/healthz`.
6. **Segurança do contêiner:** usuário não-root (`node`), `HOME=/tmp` (compatível com rootfs somente leitura + `tmpfs` em `/tmp`) e `HOST=::`.

---

## 3. Variáveis de ambiente

Nenhum segredo fica versionado no repositório. Configure apenas no painel do Coolify:

### Núcleo e Gate Anti-Varredura

| Variável | Padrão | Descrição |
| --- | --- | --- |
| `HOST` | `::` (no contêiner) | Endereço de bind dual-stack no Alpine |
| `PORT` | `8080` | Porta HTTP única |
| `SCAN_GATE_MODE` | `OBSERVE` | Modo do gate: `OBSERVE`, `SUSPECT` ou `ALL` |
| `SCAN_GATE_KEY_HEX` | *(gerada no boot)* | Chave HMAC em hex (mín. 32 bytes / 64 caracteres hex) |
| `TRUSTED_PROXY_CIDRS` | *(vazio)* | CIDRs separados por vírgula de proxies da equipe autorizados a fornecer `CF-Connecting-IP` |
| `NPM_PROXY_CIDRS` | `198.51.100.1/32` | CIDRs do Nginx Proxy Manager tratados como `unattributed` |
| `PUBLIC_HTTPS` | *(vazio)* | Defina `true` atrás de TLS para marcar cookies de passe como `Secure` |
| `MCP_TOKEN_RATE_LIMIT` | `60` | Limite de requisições por minuto por token OAuth em `/mcp` |

### MCP Remoto com OAuth (Frente 7)

Sem `OAUTH_ISSUER`, `/.well-known/oauth-*` responde `503 NOT_CONFIGURED` e `/mcp` permanece exclusivamente no modo demo pública.

| Variável | Obrigatória para OAuth | Descrição |
| --- | --- | --- |
| `OAUTH_ISSUER` | Sim | URL `https://` do provedor de login escolhido pela equipe |
| `OAUTH_AUDIENCE` | Recomendada | Audience esperada no JWT (padrão: `${PUBLIC_BASE_URL}/mcp`) |
| `OAUTH_JWKS_URL` | Recomendada | URL JWKS do provedor (padrão: `${OAUTH_ISSUER}/.well-known/jwks.json`) |
| `PUBLIC_BASE_URL` | Recomendada | URL pública base (`https://scriptkitty.live`; usa `SITE_ORIGIN` como fallback) |
| `OAUTH_AUTHORIZATION_ENDPOINT` | Opcional | Sobrescreve `${OAUTH_ISSUER}/authorize` |
| `OAUTH_TOKEN_ENDPOINT` | Opcional | Sobrescreve `${OAUTH_ISSUER}/oauth/token` |
| `OAUTH_REGISTRATION_ENDPOINT` | Opcional | Endpoint DCR, quando suportado |

### Integrações Linear e Slack (Frente 6)

Os adapters operam em `NOT_CONFIGURED` sem credenciais. Nunca commite valores reais.

| Variável | Integração | Descrição |
| --- | --- | --- |
| `LINEAR_API_KEY` | Linear | Chave de API com permissão para listar/criar issues no time alvo (o PatchCat nunca fecha issues) |
| `LINEAR_TEAM_ID` | Linear | ID do time no Linear |
| `LINEAR_REVIEW_STATE_ID` | Linear (opcional) | ID do estado de revisão após verificação do fix em LAB |
| `SLACK_BOT_TOKEN` | Slack | Bot User OAuth Token (`xoxb-...`) com escopo `chat:write` |
| `SLACK_CHANNEL_ID` | Slack | ID do canal de alertas no Slack |

---

## 4. Esteira de segurança em CI

- [`.github/workflows/security.yml`](../../.github/workflows/security.yml): `npm audit --audit-level=high` (raiz e `vercel-app`), `gitleaks` (com [`.github/gitleaks.toml`](../../.github/gitleaks.toml) para tokens fictícios de teste) e **CodeQL** (`javascript-typescript`).
- [`.github/dependabot.yml`](../../.github/dependabot.yml): atualizações semanais para npm (`/`, `/vercel-app`) e GitHub Actions.
- **Dependências da raiz (`npm audit fix`):** a vulnerabilidade crítica de `cross-spawn` foi eliminada no `package-lock.json` da raiz. As pendências restantes de `vite`/`esbuild` (`apps/ui`, `vercel-app`) e `zod` (`<4.6.6`, migração major v3 → v4 em `packages/**`) exigem atualização coordenada nos respectivos workspaces.

---

## 5. Verificação local

```sh
UI_BASE=/console/ npm run build
npm --prefix vercel-app run build
npm run typecheck --workspaces --if-present
npm run test:public
```
