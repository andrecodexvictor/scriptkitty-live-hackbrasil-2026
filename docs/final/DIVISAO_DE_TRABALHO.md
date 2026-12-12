# Final do Hack Brasil · divisão de trabalho entre agentes

Vários agentes trabalham ao mesmo tempo, cada um na sua branch e nos seus arquivos. Nenhum agente altera arquivo de outro. Se precisar de uma mudança fora da sua lista, peça ao dono pelo Rafael.

## Branches e PRs

- **`dev` é a branch de integração.** Todo PR vai contra `dev`, e ninguém aprova nem faz merge sem o Rafael.
- **PR #1, do André** (`feature/reconstrucao-pos-entrega`). Traz:
  - hub defensivo e revisão local de repositório por MCP;
  - servidor público (`scripts/serve-public-demo.mjs`, `Dockerfile.live`);
  - console em `/console/`;
  - descoberta para robôs na vitrine (`robots.txt`, `llms.txt`, `llms-full.txt`, HTML semântico);
  - documentação do conector privado e do modelo comercial.
- **PR do Claude** (`final/gate-anti-varredura`). Traz:
  - o gate anti-varredura (`packages/runtime-guardian/src/scan-gate/`);
  - as ações MCP `security.gate.plan` e `.verify`;
  - tarefas locais em LAB e adaptadores separados para Linear, Slack e e-mail (Resend);
  - esta divisão.
- **Quem depende do PR #1 parte da branch dele** (`feature/reconstrucao-pos-entrega`) e abre o PR contra `dev` depois que o #1 entrar. Quem não depende parte de `dev`.
- **Nada do que foi removido em 03/12 volta.** A base é a submissão final (`c0fafd7`) mais esses PRs.

## Regras para todos

- Seguir o [`AGENTS.md`](../../AGENTS.md):
  - modo LAB travado;
  - falha fechada;
  - nada de `EXPLOIT_CONFIRMED`;
  - sem codinomes internos no texto público;
  - identidade visual IBM Plex com paleta grafite.
- Só publicar alegações que estejam na [`CLAIMS_MATRIX.md`](../CLAIMS_MATRIX.md), cada uma com link para a evidência.
- Proveniência:
  - o PR lista o que foi feito na final;
  - o Claude consolida tudo no `PROVENANCE.md`, que nenhum outro agente edita.
- Antes de pedir revisão, rodar `npm run build`, `npm run typecheck --workspaces --if-present` e `npm test`.
- No macOS, algumas falhas já existem na base e não fazem parte do trabalho:
  - testes de escopo e `insideScope`: caminhos temporários com prefixo `/private`;
  - suíte Python do tier 7: o teste chama `python`, e o Mac só tem `python3`.
- Varredura de portas e Firecrawl só em servidores e domínios da equipe.

## Quem faz o quê

| Agente | Branch (base) | Entrega | Arquivos que pode alterar | Não tocar |
| --- | --- | --- | --- | --- |
| André (PR #1) | `feature/reconstrucao-pos-entrega` (base `dev`) | O que já está no PR #1 | Os arquivos do PR #1 | — |
| Claude | `final/gate-anti-varredura` (base `dev`), depois `final/oauth-planos` | Gate, ações MCP, Linear e Slack, login OAuth no motor, limites do plano, documentação técnica | `packages/**` (exceto os arquivos novos do PR #1: `hosted.ts`, `ingress.ts`, `incident-tools.ts`, `repository-review.ts`, `incident-journal.ts`), `fixtures/gate-lab/**`, `scripts/generate-gate-receipt.mjs`, `scripts/run-quality-gates.mjs`, `scripts/demo-wednesday.mjs`, `scripts/start-live-demo.mjs`, `vercel-app/src/gate-verification.json` (só gerado), `docs/GATE_ANTI_VARREDURA.md`, `docs/CLAIMS_MATRIX.md`, `PROVENANCE.md`, `docs/final/**` | `vercel-app/**` (exceto o JSON gerado), `README.md`, `Dockerfile*`, `scripts/serve-public-demo.mjs`, `.github/**` |
| Claude (subagente; antes era da Kimi, que foi parada em 12/12) | `final/seo-firecrawl` (base `feature/reconstrucao-pos-entrega`) | Vitrine em linguagem simples para leigos (pequenas empresas e vibe coders), seção de planos, SEO e Firecrawl por cima do que o PR #1 já fez, mais as páginas `/precos` e `/conectar` | `vercel-app/**` (exceto `vercel-app/src/gate-verification.json`), `docs/final/SEO_FIRECRAWL.md`, `docs/final/firecrawl-report.md` | `packages/**`, `apps/**`, `scripts/**` fora de `vercel-app/`, `Dockerfile*`, `README.md`, `.github/**`, `PROVENANCE.md` |
| Antigravity | `final/coolify-publico` (base `feature/reconstrucao-pos-entrega`) | Publicação no Coolify por cima do servidor do PR #1: Linear e Slack, rotas OAuth públicas, CI de segurança (o gate de borda já vem no #1) | `scripts/serve-public-demo.mjs`, `Dockerfile.live`, `.dockerignore`, `README.md`, `.github/**`, `package.json` e `package-lock.json` da raiz, `docs/final/COOLIFY.md` | `packages/**`, `apps/**`, `vercel-app/**`, `PROVENANCE.md` |
| Rafael | — | Servidor, contas e aprovações | Servidor 94.130.12.183, Cloudflare, Coolify, Linear, Slack | — |

O console em `/console/` ficou com o PR #1. Mudanças em `apps/**` esperam o #1 entrar em `dev`; depois disso, o Claude cuida da aba do gate no console.

## Claude

Feito, no PR contra `dev`:

- `packages/runtime-guardian/src/scan-gate/`: pontuação com meia-vida, escada de prova de trabalho, desafio e passe assinados com HMAC, iscas, modos `OBSERVE`/`SUSPECT`/`ALL`, planejador, verificador em LAB e adaptador HTTP (`protectWithScanGate`).
- `fixtures/gate-lab/`: inventário real do `apps/lab-app` e um portal sintético, marcado como sintético.
- Ações MCP `security.gate.plan` e `security.gate.verify`: lista fechada de inventários, especificação recalculada no servidor, escopo `security:analyze`.
- As ações `security.tasks.sync` e `security.tasks.list` mantêm tarefas em memória por tenant. A impressão digital combina tenant autenticado, política e arestas. Marcadores antigos sem tenant não são reutilizados.
- Em LAB, Linear, Slack e e-mail (Resend) retornam `NOT_CONFIGURED` sem credenciais completas e `BLOCKED_IN_LAB` quando configurados. A verificação `security.remediation.spec` apenas devolve a proposta e as evidências. A tarefa permanece aberta para revisão humana.
- Os adaptadores independentes em `packages/adapters` têm testes com transporte simulado. O Linear sanitiza títulos e comentários. O Slack permite nova tentativa após falha e mantém até 4.096 entregas confirmadas por instância. Reiniciar o processo descarta esse histórico.
- Recibo do gate em `vercel-app/src/gate-verification.json`, via `scripts/generate-gate-receipt.mjs`.
- Contagem de ferramentas: 18 no motor e 25 no servidor stdio.

A fazer, numa branch nova (`final/oauth-planos`) para não mexer no PR aberto:

1. Login OAuth no motor (Frente 7).
   - O motor aceita, além dos tokens fixos, um JWT do provedor de login conferido pela JWKS (`OAUTH_ISSUER`, `OAUTH_AUDIENCE`, `OAUTH_JWKS_URL`).
   - As claims `tenant_id` e `scope` viram o principal.
   - Sem as variáveis, o acesso remoto fica desligado.
2. Limites do plano por tenant: Comunidade, Time, Empresa e Enterprise, com os valores da seção "Planos aprovados".
   - O plano define serviços, análises por mês (orçamento em `costUnits`), integrações e MCP remoto.
   - Sem plano ativo, o tenant fica só no LAB.
3. `docs/GATE_ANTI_VARREDURA.md`, linhas novas na `CLAIMS_MATRIX.md` (gate, tarefas, MCP remoto) e `PROVENANCE.md`.
4. Depois que o PR #1 entrar em `dev`, uma de cada vez:
   - registrar o gate no catálogo do modo de demo pública (somente após revisão de `security.gate.*`. As ações `security.tasks.*` permanecem privadas);
   - a aba do gate no console;
   - `npm run gates` com tudo junto.

## Vitrine, SEO e Firecrawl por cima do PR #1 (subagente do Claude, antes Kimi)

Prioridade nova (12/12): reescrever a página principal para que um leigo entenda o que o produto faz, para que serve e como funciona, sem jargão e com texto que venda. A mensagem central: nem toda empresa pode pagar um pentester, os ataques crescem e o ScriptKitty ajuda pequenas empresas e vibe coders a ver as falhas e corrigi-las. Seção de planos com os valores aprovados, num módulo único para ajuste futuro.

Já está no PR #1, não refazer: `robots.txt`, `llms.txt`, `llms-full.txt`, `index.md`, HTML semântico antes do JavaScript, links canônicos de descoberta (`vercel-app/scripts/discovery.mjs`) e o guia de integração com IA.

A fazer:

1. `sitemap.xml` com todas as URLs e `lastmod`, e a linha `Sitemap:` no `robots.txt` do PR #1.
2. Páginas pré-renderizadas por tema, com texto no HTML e um `h1` cada.
   - Páginas: `/como-funciona`, `/chainbreak`, `/seguranca`, `/defesa-runtime`, `/gate-anti-varredura`, `/evidencias`, `/desafio`, `/video` e as versões `/en/...`.
   - Fonte: `docs/` e `evidence/`, usando só o que está na `CLAIMS_MATRIX.md`.
3. Metadados por página: `title`, `description`, `canonical`, `hreflang` pt-BR/en, Open Graph com imagem 1200×630, Twitter Card e JSON-LD (`SoftwareApplication`, `Organization`, `BreadcrumbList`).
4. `vercel-app/vercel.json`:
   - a reescrita para `index.html` não pode capturar arquivos com extensão;
   - cabeçalhos CSP, `Permissions-Policy`, `X-Frame-Options` e `Referrer-Policy`.
5. Página `/gate-anti-varredura`, que lê `src/gate-verification.json` (só leitura).
6. Página `/desafio`: cada critério do slide com o link da evidência. O Rafael envia o PDF.
7. Página `/conectar`: passo a passo para Claude (claude.ai, Desktop, `claude mcp add --transport http`), ChatGPT (modo desenvolvedor), Cursor e VS Code. Pode partir do guia de integração do PR #1.
8. Página `/precos`, com os planos aprovados (tabela abaixo), teste grátis de 14 dias no plano Time e botão "falar com vendas". Checkout de verdade fica para depois da final.
9. Validar com Firecrawl (`map`, `crawl`, `extract`) e Lighthouse (SEO e Acessibilidade ≥ 95). Registrar em `docs/final/firecrawl-report.md`.

## Antigravity: Coolify por cima do servidor do PR #1

Já está no PR #1, não refazer: `scripts/serve-public-demo.mjs`, `Dockerfile.live`, README com opções do Coolify e o console em `/console/`.

A fazer, estendendo esses arquivos (não crie `serve-public.mjs` nem `Dockerfile.public`):

1. ~~Gate na frente do servidor público~~: dispensado. O PR #1 já protege o servidor com o gate de borda dele (`scripts/edge/`, do André). Não mexa nele.
   - O gate do produto (`scan-gate`) continua sendo a ferramenta que o PatchCat monta e verifica para o app do cliente.
   - As ferramentas `security.gate.*` já estão no catálogo de LAB da demo pública. Só ficam chamáveis remotamente se o André as incluir no `scripts/edge/agent-catalog.mjs`, depois de revisão.
2. Manter a demo pública sem credenciais e sem `security.tasks.*`. Uma integração externa futura exige um serviço autorizado fora do LAB e destinos separados por tenant.
3. MCP remoto:
   - publicar `/.well-known/oauth-protected-resource` e `/.well-known/oauth-authorization-server`, apontando para o provedor de login que o Rafael escolher;
   - repassar o `Authorization` de `/mcp` sem alterar;
   - limite por token.
4. CI de segurança: `npm audit --audit-level=high`, gitleaks (exceção para os tokens fictícios dos testes), CodeQL e Dependabot. Estenda o workflow do PR #1 se ele já existir.
5. `npm audit fix` na raiz (`cross-spawn`, `zod`, `vite`/`esbuild`), com build e testes completos depois.
6. Roteiro do Coolify no README:
   - domínios `http://scriptkitty.live` e `http://www.scriptkitty.live` (o Nginx Proxy Manager termina o TLS);
   - healthcheck com host `127.0.0.1`;
   - `HOST=::`.

## Planos aprovados (12/12)

| Plano | Preço | Inclui |
| --- | --- | --- |
| Comunidade | Grátis (MIT) | CLI, console e MCP local em LAB, ChainBreak, 1 serviço, sem integrações |
| Time | R$ 490/mês (US$ 99) | Até 5 serviços, checagem no PR, Linear e Slack, MCP remoto, gate em 3 apps, 2.000 análises/mês, histórico de 90 dias |
| Empresa | R$ 1.990/mês (US$ 399) | Até 25 serviços, SSO (SAML ou OIDC), gate em todos os apps, evidências exportáveis (LGPD, SOC 2), retenção de 1 ano, suporte em horário comercial |
| Enterprise | Contrato anual, a partir de R$ 8.000/mês | Instalação na nuvem do cliente, integração com SIEM, SLA, suporte dedicado |

No plano anual, 2 meses saem grátis. O plano Time tem 14 dias de teste sem cartão. A cobrança será por Stripe (cartão internacional) e Asaas (Pix e boleto).

## Contratos entre os agentes

- **Recibo do gate:** `vercel-app/src/gate-verification.json`, com esquema `scriptkitty.scan-gate.receipt.v1`.
  - `receipts[]` traz `appId`, `synthetic`, `targetMode`, `status`, `specSha256`, `merkleRoot`, `exemptPaths`, `decoys`, `ladder[]`, `profiles[]`, `checks[]` e `releaseDecision`.
  - Só o Claude regenera. A Kimi só lê.
- **Gate HTTP:** `import { ScanGate, protectWithScanGate } from '@script-kitty/runtime-guardian/scan-gate'`.
  - `resolveSubject(req)` devolve `{ kind: 'session', identity }`, `{ kind: 'network', address }` ou `{ kind: 'unattributed' }`.
  - Endpoints em `/__gate/`, que nenhuma rota pode usar.
- **Linear, Slack e e-mail** ficam desativados no servidor LAB, inclusive com `integrationsFromEnv()`.
- **E-mail (Resend):** `ResendEmailAdapter` em `packages/adapters`, com os mesmos eventos do Slack (achado novo e correção verificada). Variáveis: `RESEND_API_KEY`, `RESEND_FROM` (remetente de um domínio verificado no Resend, por exemplo `PatchCat <alertas@scriptkitty.live>`), `RESEND_TO` (destinatários separados por vírgula, até 50) e `RESEND_REPLY_TO` (opcional). Nada disso vai para o repositório.
- **Login do MCP remoto:** o proxy repassa o `Authorization` de `/mcp`.
  - O motor confere o JWT com `OAUTH_ISSUER`, `OAUTH_AUDIENCE` e `OAUTH_JWKS_URL`, e lê as claims `tenant_id` e `scope`.
  - No servidor público, use `import { createOAuthAuthenticator, oauthConfigFromEnv, combineAuthenticators, oauthChallengeHeader, protectedResourceMetadata, PlanLedger } from '@script-kitty/security-actions'`:
    - `authenticateToken: combineAuthenticators(tokensDoLab, createOAuthAuthenticator(cfg, { plans }))`;
    - `wwwAuthenticate: oauthChallengeHeader('<origem>/.well-known/oauth-protected-resource')`;
    - sirva `protectedResourceMetadata(...)` nessa rota;
    - passe `plans` também em `createSecurityActionRuntime`.

## Ordem de integração

1. PR #1 (André) e PR do gate (Claude) são revisados pelo Rafael. Os dois tocam `capabilities.ts` e alguns testes. Quem entrar por último resolve o conflito: o Claude se encarrega disso se o #1 entrar primeiro.
2. Kimi e Antigravity abrem os PRs contra `dev` depois que o #1 entrar.
3. O Claude abre o PR de `final/oauth-planos` contra `dev`.
4. O teste final da imagem acontece com tudo junto. O deploy no Coolify só depois da aprovação do Rafael.

## Andamento

| Agente | Item | Estado |
| --- | --- | --- |
| Claude | Núcleo do gate, ações MCP do gate, Linear e Slack, recibo | Feito, em PR contra `dev` |
| Claude | Login OAuth no motor e limites dos planos aprovados (`8892d26`) | Feito, no PR #3 contra `dev` (depende do #2) |
| Claude | `docs/GATE_ANTI_VARREDURA.md`, claims C12–C14, seção 1.3 do `PROVENANCE.md` | Feito, no PR #3 |
| Claude | Gate no catálogo da demo pública e aba no console | Depois do PR #1 |
| Claude (subagente) | Vitrine para leigos, planos, SEO, páginas, `/precos`, `/conectar`, Firecrawl | Em andamento em `final/seo-firecrawl` (Kimi parada) |
| Claude | Merge com o PR #1 simulado e testado (branch local `scratch/integracao-pr1`): um conflito em `capabilities.ts`, resolvido com o catálogo do André mais o gate (demo pública) e as tarefas (modo completo) | Pronto para aplicar quando o #1 entrar |
| Antigravity | Linear/Slack e OAuth no servidor público, CI, Coolify | Pode começar a partir de `feature/reconstrucao-pos-entrega` |
| Claude | Branch `final/docs-e-deploy` (base PR #4 + e-mail): README, estado da entrega, proveniência, fronteiras de segurança, guia do Coolify (`SITE_ORIGIN`) e documentos da submissão marcados como históricos; preparação do deploy no Coolify | Feito localmente; deploy só com aprovação do Rafael |
| Rafael | Revisar PRs, provedor de login, Linear, Slack e conta no Resend (domínio do remetente verificado), PDF do desafio | Pendente |
