# Final do Hack Brasil · divisão de trabalho entre agentes

Três agentes trabalham ao mesmo tempo, cada um na sua branch e nos seus arquivos. Nenhum agente altera arquivo de outro. Se precisar de uma mudança fora da sua lista, peça ao dono pelo Rafael.

Base de todas as branches: `final/gate-anti-varredura`, criada a partir de `main` (`c0fafd7`, a submissão final). Nada do que foi feito depois da submissão e removido em 03/12 entra de volta.

## Regras para todos

- Seguir o [`AGENTS.md`](../../AGENTS.md):
  - modo LAB travado;
  - falha fechada;
  - nada de `EXPLOIT_CONFIRMED`;
  - sem codinomes internos no texto público;
  - identidade visual IBM Plex com paleta grafite.
- Nenhum push nem deploy sem revisão do Rafael. Cada agente entrega um PR para a branch base.
- Só publicar alegações que estejam na [`CLAIMS_MATRIX.md`](../CLAIMS_MATRIX.md), cada uma com link para a evidência.
- Proveniência: o PR lista o que foi feito na final. O Claude consolida tudo no `PROVENANCE.md`, que nenhum outro agente edita.
- Antes de pedir revisão, rodar `npm run build`, `npm run typecheck --workspaces --if-present` e `npm test`.
  - Duas falhas em `packages/runtime-guardian/tests/scope.test.mts` já existem na base, no macOS (prefixo `/private` em caminhos temporários). Não fazem parte do trabalho.
- Varredura de portas e Firecrawl só em servidores e domínios da equipe.

## Quem faz o quê

| Agente | Branch | Entrega | Arquivos que pode alterar | Não tocar |
| --- | --- | --- | --- | --- |
| Claude | `final/gate-anti-varredura` | Gate anti-varredura no produto, ações MCP, aba no console, recibo, adapters do Linear e do Slack, validação do token OAuth no motor, limites do plano por tenant, documentação técnica | `packages/**`, `apps/**`, `fixtures/gate-lab/**`, `scripts/run-quality-gates.mjs`, `scripts/demo-wednesday.mjs`, `scripts/start-live-demo.mjs`, `scripts/generate-gate-receipt.mjs`, `vercel-app/src/gate-verification.json` (só gerado), `docs/GATE_ANTI_VARREDURA.md`, `docs/CLAIMS_MATRIX.md`, `PROVENANCE.md`, `docs/final/DIVISAO_DE_TRABALHO.md` | `vercel-app/**` (exceto o JSON gerado), `README.md`, `Dockerfile*`, `.github/**`, `package.json` e `package-lock.json` da raiz |
| Kimi | `final/seo-firecrawl` | SEO, páginas estáticas, arquivos para robôs, cabeçalhos da vitrine, validação com Firecrawl, páginas `/precos` e `/conectar` | `vercel-app/**` (exceto `vercel-app/src/gate-verification.json`), `docs/final/SEO_FIRECRAWL.md`, `docs/final/firecrawl-report.md` | `packages/**`, `apps/**`, `scripts/**`, `Dockerfile*`, `README.md`, `.github/**`, `package.json`/`package-lock.json` da raiz, `PROVENANCE.md` |
| Antigravity | `final/coolify-publico` | Servidor público e imagem para o Coolify, CI de segurança, dependências da raiz, seção de deploy no README, rotas OAuth públicas, variáveis do Linear e do Slack | `scripts/serve-public.mjs`, `Dockerfile.public`, `.dockerignore`, `README.md`, `.github/**`, `package.json` e `package-lock.json` da raiz, `docs/final/COOLIFY.md` | `packages/**`, `apps/**`, `vercel-app/**`, `PROVENANCE.md` |
| Rafael | — | Servidor e contas: portas, firewall, Cloudflare, Coolify, aprovação de PRs e deploy | Servidor 94.130.12.183, Cloudflare, painel do Coolify | — |

## Claude: gate anti-varredura (Frente 5)

Feito nesta branch:

- `packages/runtime-guardian/src/scan-gate/`: pontuação com meia-vida, escada de prova de trabalho, desafio e passe assinados com HMAC, iscas, modos `OBSERVE`/`SUSPECT`/`ALL`, planejador, verificador em LAB e adaptador HTTP (`protectWithScanGate`).
- `fixtures/gate-lab/`: inventário real do `apps/lab-app` e um portal sintético, marcado como sintético.
- `packages/runtime-guardian/tests/scan-gate.test.mts`.
- `scripts/generate-gate-receipt.mjs` e `vercel-app/src/gate-verification.json` (recibo `VERIFIED_IN_LAB` dos dois inventários).

A fazer, nesta ordem:

1. Ações MCP `security.gate.plan` e `security.gate.verify` em `packages/security-actions`, com escopo próprio e lista fechada de inventários.
2. Atualizar a contagem de ferramentas (agora 18; 25 no servidor stdio, com as 7 legadas) em:
   - `packages/security-actions/tests`;
   - `packages/verification-suite/tests/tier6-patchcat-live.test.mts`;
   - `scripts/run-quality-gates.mjs`, `scripts/demo-wednesday.mjs` e `scripts/start-live-demo.mjs`;
   - `apps/ui` (lista offline e teste).
3. Console servível em `/console/`, que é o contrato com o Antigravity:
   - `apps/ui/vite.config.ts` lê `UI_BASE`;
   - `apps/ui` lê `/api/demo-config` e aceita MCP na mesma origem.
4. Aba do gate no console: escada, tráfego simulado e recibo.
5. `docs/GATE_ANTI_VARREDURA.md`, linhas novas na `CLAIMS_MATRIX.md` e no `PROVENANCE.md`.
6. Linear e Slack (Frente 6):
   - adapters `linear-issues` e `slack-notify` em `packages/adapters`, em `NOT_CONFIGURED` sem token;
   - uma issue por achado, sem duplicar (chave = hash das arestas e da política);
   - textos passam por `sanitizeOutput`;
   - o PatchCat nunca fecha issue.
   - Ações MCP `security.tasks.list` e `security.tasks.sync`.
7. MCP remoto (Frente 7): o motor confere o JWT do provedor de login (`OAUTH_ISSUER`, `OAUTH_AUDIENCE`, JWKS) e lê `tenant_id` e `scope`. Sem essas variáveis, o acesso remoto fica desligado.
8. Assinatura: o plano do tenant define serviços, análises por mês (orçamento em `costUnits`), integrações e MCP remoto. Sem plano ativo, só o LAB.

## Kimi: SEO e Firecrawl (Frente 3)

1. Páginas pré-renderizadas no build, com texto no HTML e um `h1` cada.
   - Páginas: `/como-funciona`, `/chainbreak`, `/seguranca`, `/defesa-runtime`, `/gate-anti-varredura`, `/evidencias`, `/desafio`, `/video` e as versões `/en/...`.
   - Conteúdo tirado de `docs/architecture-v2.md`, `docs/SECURITY_BOUNDARIES.md`, `docs/DEFESA_RUNTIME.md`, `evidence/` e `docs/CLAIMS_MATRIX.md`.
2. `vercel-app/public/`: `robots.txt` com `Sitemap:`, `sitemap.xml` com `lastmod`, `llms.txt`, `llms-full.txt` e `.well-known/security.txt`.
3. `vercel-app/vercel.json`:
   - a reescrita para `index.html` não pode capturar arquivos com extensão;
   - cabeçalhos: CSP, `Permissions-Policy`, `X-Frame-Options` e `Referrer-Policy`.
4. Metadados por página: `title`, `description`, `canonical`, `hreflang` pt-BR/en, Open Graph com imagem 1200×630, Twitter Card, JSON-LD (`SoftwareApplication`, `Organization`, `BreadcrumbList`) e menu com `<a href>` reais.
5. Página `/gate-anti-varredura`, que lê `src/gate-verification.json` (contrato abaixo) sem alterar o arquivo.
6. Página `/desafio`: cada critério do slide do desafio com o link da evidência. O Rafael envia o PDF.
7. Validar com Firecrawl (`map`, `crawl`, `extract`) e Lighthouse (SEO e Acessibilidade ≥ 95). Registrar em `docs/final/firecrawl-report.md`.
8. Página `/conectar`: passo a passo para ligar o PatchCat no Claude (conector no claude.ai, Desktop, `claude mcp add --transport http`), no ChatGPT (modo desenvolvedor), no Cursor e no VS Code.
9. Página `/precos`, com os planos Comunidade, Time, Empresa e Enterprise. Só vai ao ar depois que o Rafael aprovar os valores. Até lá, use "falar com vendas" e lista de espera.

## Antigravity: Coolify e CI (Frentes 2 e publicação)

1. `scripts/serve-public.mjs`, uma porta só:
   - `/` serve `vercel-app/dist`;
   - `/console/` serve `apps/ui/dist`, compilado com `UI_BASE=/console/`;
   - `/mcp` é proxy para o servidor MCP em `127.0.0.1`:
     - token gerado no boot, só do lado do servidor;
     - lista fechada de ferramentas, sem `security.kali.*`;
     - `Origin` igual ao `Host`;
     - corpo até 64 KiB;
   - `/api/demo-config` e `/healthz`;
   - respostas de erro com `Cache-Control: no-store`.
2. Proteger tudo, menos `/healthz`, com `protectWithScanGate` de `@script-kitty/runtime-guardian/scan-gate`:
   - comece em `OBSERVE`;
   - o sujeito vem do `CF-Connecting-IP` só quando o salto anterior é um proxy da equipe. O Nginx Proxy Manager chega como `198.51.100.1`; nesse caso o sujeito é `unattributed`;
   - `robots.txt`, `sitemap.xml` e `llms.txt` passam sem pontuar.
3. `Dockerfile.public`:
   - build da raiz e build da vitrine;
   - imagem final sem root, que roda com sistema de arquivos somente-leitura;
   - `HOST=::` (o Alpine resolve `localhost` como IPv6);
   - healthcheck em `127.0.0.1:8080/healthz`.
4. Seção "Publicar no Coolify" no `README.md`, com o roteiro do painel.
   - Build pack `Dockerfile`, arquivo `/Dockerfile.public`, porta 8080.
   - Domínios `http://scriptkitty.live` e `http://www.scriptkitty.live`. O Nginx Proxy Manager termina o TLS; com `https://` no Coolify, o redirecionamento entra em loop.
   - Healthcheck com host `127.0.0.1`.
5. CI: `.github/workflows/security.yml` com `npm audit --audit-level=high`, gitleaks (exceção para os tokens fictícios dos testes) e CodeQL. Mais `.github/dependabot.yml`.
6. `npm audit fix` na raiz (`cross-spawn`, `zod`, `vite`/`esbuild`), com build e testes completos depois.
7. MCP remoto (Frente 7):
   - publicar `/.well-known/oauth-protected-resource` e `/.well-known/oauth-authorization-server`, apontando para o provedor de login que o Rafael escolher;
   - repassar o cabeçalho `Authorization` de `/mcp` sem alterá-lo;
   - limite por token;
   - `/mcp` entra no gate como rota de máquina: isenta de desafio, mas pontuada.
8. Variáveis do Linear e do Slack (`LINEAR_API_KEY`, `LINEAR_TEAM_ID`, `SLACK_BOT_TOKEN`, `SLACK_CHANNEL_ID`) documentadas em `docs/final/COOLIFY.md`, sem valores no repositório.
9. Depois da final: checkout com Stripe (cartão internacional) e Asaas (Pix e boleto).

## Contratos entre os agentes

- **Recibo do gate:** `vercel-app/src/gate-verification.json`, com esquema `scriptkitty.scan-gate.receipt.v1`.
  - `receipts[]` traz `appId`, `synthetic`, `targetMode`, `status`, `specSha256`, `merkleRoot`, `exemptPaths`, `decoys`, `ladder[]`, `profiles[]`, `checks[]` e `releaseDecision`.
  - Só o Claude regenera, com `node scripts/generate-gate-receipt.mjs`. A Kimi só lê.
- **Gate HTTP:** `import { ScanGate, protectWithScanGate } from '@script-kitty/runtime-guardian/scan-gate'`.
  - `resolveSubject(req)` devolve `{ kind: 'session', identity }`, `{ kind: 'network', address }` ou `{ kind: 'unattributed' }`.
  - Endpoints em `/__gate/`, que nenhuma rota pode usar.
- **Login do MCP remoto:** o proxy repassa o `Authorization` de `/mcp`. O motor confere o JWT com `OAUTH_ISSUER`, `OAUTH_AUDIENCE` e a JWKS do provedor, e lê as claims `tenant_id` e `scope`.
- **Linear e Slack no servidor público:** `import { integrationsFromEnv } from '@script-kitty/security-actions'` e passe `integrations: integrationsFromEnv()` em `createSecurityActionRuntime`. Sem as variáveis, tudo fica em `NOT_CONFIGURED`.
- **Console em `/console/`:** o Claude entrega `UI_BASE` e a leitura de `/api/demo-config`, com o formato `{ "publicDemo": true, "mcpUrl": "/mcp", "mode": "LAB" }`.

## Ordem de integração

1. O PR do Claude (núcleo e ações MCP) entra primeiro na branch base.
2. Kimi e Antigravity atualizam as próprias branches a partir dela e abrem os PRs.
3. O Antigravity faz o teste final da imagem com o console do Claude e a vitrine da Kimi.
4. O Rafael aprova e faz o deploy no Coolify.

## Andamento

Atualize esta lista no seu PR (cada agente só mexe nas próprias linhas).

| Agente | Item | Estado |
| --- | --- | --- |
| Claude | Núcleo do gate, planejador, verificador em LAB, adaptador HTTP, testes (`8f35623`) | Feito |
| Claude | Recibo `vercel-app/src/gate-verification.json` | Feito |
| Claude | Ações MCP `security.gate.plan` e `.verify` (`d025829`) | Feito |
| Claude | Contagem de ferramentas: agora 18 no motor e 25 no servidor stdio | Feito |
| Claude | Console em `/console/` e leitura de `/api/demo-config` (`e7f2ed5`), contrato pronto para o Antigravity | Feito |
| Claude | Adapters do Linear e do Slack e ações `security.tasks.sync`/`.list` (`d098e8e`); `integrationsFromEnv()` exportado para o servidor público | Feito |
| Claude | Validação do token OAuth no motor e limites do plano | Próximo |
| Claude | Aba do gate no console, `docs/GATE_ANTI_VARREDURA.md`, `CLAIMS_MATRIX.md`, `PROVENANCE.md` | A fazer |
| Kimi | Frente 3, páginas `/precos` e `/conectar` | Aguardando a branch base no GitHub |
| Antigravity | Servidor público, imagem, CI, rotas OAuth, variáveis do Linear e do Slack | Aguardando a branch base no GitHub |
| Rafael | Push da branch base, provedor de login, Linear e Slack, validação dos preços | Pendente |
