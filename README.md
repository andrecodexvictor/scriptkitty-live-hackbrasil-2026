<p align="center">
  <img src="vercel-app/public/brand/favicon.svg" alt="PatchCat" width="76" />
</p>

<h1 align="center">ScriptKitty Live</h1>

<p align="center">
  <strong>O ScriptKitty Live mostra, num desenho simples, por onde um invasor chegaria aos dados da sua empresa ou do seu app, sugere a menor correção que fecha esse caminho e confere que nada parou de funcionar. Você aprova antes de qualquer mudança.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/Licen%C3%A7a-MIT-64CDB1.svg" alt="Licença MIT" /></a>
  <a href="docs/SECURITY_BOUNDARIES.md"><img src="https://img.shields.io/badge/Modo-LAB_falha_fechada-79B7F3.svg" alt="Modo LAB com falha fechada" /></a>
  <a href="docs/CLAIMS_MATRIX.md"><img src="https://img.shields.io/badge/Evid%C3%AAncias-matriz_de_alega%C3%A7%C3%B5es-64CDB1.svg" alt="Matriz de alegações" /></a>
  <a href="PROVENANCE.md"><img src="https://img.shields.io/badge/Hack_Brasil_2026-proveni%C3%AAncia_declarada-EDBA6C.svg" alt="Proveniência declarada" /></a>
</p>

> [!IMPORTANT]
> **Estado em 12/12/2026, final do Hack Brasil 2026.**
>
> - **Modo LAB:** o produto roda com dados sintéticos. Merge, deploy, aplicação automática e execução externa ficam travados em `false`. Toda correção espera aprovação humana.
> - **Demonstração pública:** [scriptkitty.live](https://scriptkitty.live), num servidor da equipe com Coolify. A versão desta documentação entra no ar com o próximo deploy.
> - **Fonte da verdade:** cada alegação pública precisa estar na [matriz de alegações](docs/CLAIMS_MATRIX.md), com o teste que a prova.

## Para quem é e por quê

Nem toda empresa tem dinheiro para contratar um pentest a cada mudança, e os ataques não param de crescer. O ScriptKitty ajuda pequenas empresas e quem cria apps com ajuda de IA a enxergar falhas de segurança com facilidade e a corrigi-las seguindo boas práticas, sem precisar ser especialista. Ele não substitui uma auditoria completa: ajuda a encontrar e corrigir antes.

## Como funciona, em 3 passos

1. **Conecta:** o PatchCat, o assistente de segurança do ScriptKitty, lê as permissões do seu projeto: quem acessa o quê, quais ferramentas e agentes de IA existem e para onde os dados podem sair.
2. **Mostra o caminho:** o ChainBreak desenha o grafo dessas permissões e aponta a rota exata que um invasor usaria até os dados sensíveis, citando a linha da política que abre essa rota.
3. **Corrige e confere:** o PatchCat propõe a menor mudança que fecha a rota e prova em laboratório que a rota sumiu e que os fluxos legítimos continuam funcionando. No exemplo de pagamentos, são 1 → 0 rotas proibidas e 3 de 3 fluxos preservados. Você aprova.

## O que existe hoje

| Recurso | Onde está | Estado | Prova |
| --- | --- | --- | --- |
| ChainBreak: rotas de ataque no grafo de permissões | `packages/chainbreak`, `fixtures/payments-lab` | Funciona em LAB | 19 testes; `PATH_VALIDATED`, nunca `EXPLOIT_CONFIRMED` |
| Correção verificada: menor mudança, conferida em memória | `packages/security-actions` (`security.remediation.spec`), `packages/remediation-engine` | Funciona em LAB | 1 → 0 rotas, 3/3 fluxos; 33 testes de AppSec (CWE-89, 78, 639) |
| Evidências com hash e raiz Merkle (RFC 8785) | `packages/contracts`, `packages/evidence` | Funciona | 91 + 12 testes |
| Portão de liberação com separação de deveres | `packages/quality-gate`, `packages/patchcat-orchestrator` | Funciona | 29 + 6 testes; um agente nunca aprova o próprio trabalho |
| Gate anti-varredura que o PatchCat monta para o app do cliente | `packages/runtime-guardian/src/scan-gate`, ações `security.gate.plan` e `.verify` | Funciona em LAB | Recibo `VERIFIED_IN_LAB` em `vercel-app/src/gate-verification.json`; [guia](docs/GATE_ANTI_VARREDURA.md) |
| Gate de borda do próprio site (pontuação, prova de trabalho, iscas) | `scripts/edge` | No servidor público, em modo `OBSERVE` | Testes em `scripts/edge/*.test.mjs` |
| Runtime Guardian: proteção de servidores MCP | `packages/runtime-guardian` | Funciona | 181 testes (2 de escopo falham só no macOS) |
| MCP local, demo pública (`/mcp`, `/agent/mcp`) e WebMCP | `packages/security-actions`, `scripts/serve-public-demo.mjs` | Funciona | A demo pública expõe 8 ferramentas sintéticas; o motor completo tem 18 |
| MCP remoto com login OAuth (ChatGPT, Claude e outros) | `packages/security-actions/src/oauth.ts` | Código pronto e testado; desligado até a equipe configurar um provedor de login | `tests/oauth-plans.test.mts` |
| Planos por cliente (Comunidade, Time, Empresa, Enterprise) | `packages/security-actions/src/plans.ts` | Limites aplicados pelo motor; cobrança ainda não existe | Orçamento mensal e acesso remoto testados |
| Tarefas por achado e avisos no Linear, no Slack e por e-mail (Resend) | `packages/security-actions/src/tasks.ts`, `packages/adapters` | Tarefas locais funcionam; os envios externos ficam bloqueados em LAB | Adaptadores testados contra APIs simuladas |
| Hub defensivo privado e revisão local de repositório | `packages/security-actions/src/hosted.ts`, `repository-review.ts` | Funciona em LAB, com credenciais separadas | [Guia do hub](docs/WEBMCP_E_HUB.md) |
| Kali LAB: verificações enumeradas, sem shell | `packages/kali-mcp-assessment` | Modo sintético; contêiner real fica em `KALI_SANDBOX_UNAVAILABLE` | 18 testes |
| Console interativo e vitrine | `apps/ui` (em `/console/`), `vercel-app` (em `/`) | No ar em scriptkitty.live | Testes da UI e da vitrine |

O que ainda não existe ou depende de terceiros:

- provedor de login real para o MCP remoto;
- serviço autorizado de envio para Linear, Slack e e-mail fora do LAB;
- checkout dos planos validado com um provedor real (há um piloto pelo Asaas, testado só com simulação: [`docs/COBRANCA_ASAAS.md`](docs/COBRANCA_ASAAS.md));
- persistência dos contadores de uso, que hoje reiniciam com o processo;
- contêiner real do Kali.

## Planos

Preços de lançamento, sujeitos a ajuste. O checkout ainda não existe.

| Plano | Preço | Inclui |
| --- | --- | --- |
| Comunidade | Grátis (MIT) | Roda no seu computador em LAB, 1 projeto, sem integrações |
| Time | R$ 490/mês (US$ 99) | Até 5 projetos, checagem a cada mudança, Linear, Slack e e-mail, conexão com ChatGPT e Claude, gate em 3 apps, 2.000 análises por mês, 90 dias de histórico |
| Empresa | R$ 1.990/mês (US$ 399) | Até 25 projetos, login corporativo (SSO), gate em todos os apps, evidências para auditoria (LGPD, SOC 2), 1 ano de histórico, suporte em horário comercial |
| Enterprise | A partir de R$ 8.000/mês, contrato anual | Instalação na nuvem da empresa, integração com SIEM, SLA, suporte dedicado |

No plano anual, 2 meses saem grátis. O plano Time tem 14 dias de teste sem cartão. Os limites ficam em [`packages/security-actions/src/plans.ts`](packages/security-actions/src/plans.ts).

## Rodar no seu computador

Use Node.js 22 ou mais novo (a imagem usa 22; a equipe também testa com 24), a partir da raiz do repositório.

```sh
npm ci
npm --prefix vercel-app ci
npm run build
npm test
```

| Para ver | Comando |
| --- | --- |
| Console com MCP local em `127.0.0.1` | `npm run demo:live` |
| Servidor público completo (vitrine, console, MCP e gate de borda) | `UI_BASE=/console/ npm run build`, depois `npm --prefix vercel-app run build` e `npm run demo:public` |
| Demonstração no terminal, em 10 etapas | `npm run demo` |
| Defesa em tempo de execução (isca e 429) | `npm run demo:runtime` |
| Hub defensivo privado | `npm run demo:hub` |
| Recibo do gate anti-varredura | `node scripts/generate-gate-receipt.mjs` |
| Testes do servidor público | `npm run test:public` |
| Portões de qualidade G00 a G14 | `npm run gates` |

## Publicar no Coolify

A imagem [`Dockerfile.live`](Dockerfile.live) entrega a vitrine em `/`, o console em `/console/`, o MCP em `/mcp` e `/agent/mcp`, e `/healthz`, numa porta só (8080). O processo roda sem root.

1. **Recurso:** aponte para este repositório, na branch que for publicada, com Build Pack `Dockerfile` e arquivo `/Dockerfile.live`.
2. **Porta:** exponha `8080`.
3. **Build:** defina o argumento `SITE_ORIGIN=https://scriptkitty.live`, que gera as URLs canônicas e o `sitemap.xml`.
4. **Domínios:** `http://scriptkitty.live,http://www.scriptkitty.live`, com `http://`. O Nginx Proxy Manager termina o TLS na frente do Coolify; `https://` no Coolify causa loop de redirecionamento.
5. **Healthcheck:** `GET http://127.0.0.1:8080/healthz`.
6. **Variáveis opcionais:**
   - OAuth: `OAUTH_ISSUER`, `OAUTH_AUDIENCE`, `OAUTH_JWKS_URL` e `OAUTH_TENANT_PLANS`.
   - Gate de borda: `CERBERUS_MODE`, que começa em `observe`.
   - Não configure credenciais do Linear, do Slack, do Resend nem do hub privado nesta imagem.

O passo a passo completo está em [docs/final/COOLIFY.md](docs/final/COOLIFY.md).

## Segurança e limites

- **Falha fechada:** credencial ausente, origem não permitida, tenant cruzado ou gate fora do ar viram `NOT_CONFIGURED`, `FORBIDDEN` ou `INCONCLUSIVE`, nunca `PASS`.
- **Servidor MCP em loopback:** o servidor MCP ouve só em `127.0.0.1`. O que fica exposto é o proxy público, que injeta o token do LAB, filtra as ferramentas permitidas e confere a origem.
- **Nada muda sozinho:** `mergeAllowed`, `deployAllowed`, `autoApplyAllowed` e `externalExecution` ficam em `false`. O PatchCat abre e comenta tarefas, mas nunca as fecha.
- **Varreduras:** só em alvos autorizados. Ferramentas do Kali ficam fora da demo pública.

Os seis limites de segurança estão em [docs/SECURITY_BOUNDARIES.md](docs/SECURITY_BOUNDARIES.md). Para relatar uma falha, veja [SECURITY.md](SECURITY.md).

## Testes

Resultado na branch integrada da final, em 12/12/2026, no macOS com Node 22: 657 testes TypeScript em 17 workspaces, com 653 aprovados. As 4 falhas são de ambiente e já existiam na base:

- testes de escopo e `insideScope`: o macOS usa o prefixo `/private` nos caminhos temporários;
- tier 7: o teste chama `python`, e o Mac só tem `python3`.

A suíte Python (`npm run test:python`) e os testes do servidor público (`npm run test:public`) rodam à parte.

## Arquitetura

```mermaid
flowchart LR
  USER["Pessoa, console ou agente de IA"] --> EDGE["Servidor público<br/>gate de borda · /mcp · /console"]
  EDGE --> MCP["Motor de ações MCP (127.0.0.1)<br/>@script-kitty/security-actions"]
  MCP --> CB["ChainBreak<br/>rotas no grafo"]
  MCP --> REM["Correção verificada<br/>em memória"]
  MCP --> GATE["Gate anti-varredura<br/>plano e verificação"]
  MCP --> TASKS["Tarefas<br/>Linear · Slack · e-mail (bloqueados em LAB)"]
  CB --> EV["Evidências<br/>hash e raiz Merkle"]
  REM --> EV
  GATE --> EV
  EV --> HUMAN["Revisão humana"]
```

## Documentação

| Documento | Para quê |
| --- | --- |
| [docs/ESTADO_DA_ENTREGA.md](docs/ESTADO_DA_ENTREGA.md) | O que foi verificado nesta versão e o que falta |
| [docs/CLAIMS_MATRIX.md](docs/CLAIMS_MATRIX.md) | Cada alegação pública e o teste que a prova |
| [docs/GATE_ANTI_VARREDURA.md](docs/GATE_ANTI_VARREDURA.md) | Gate anti-varredura do produto |
| [docs/WEBMCP_E_HUB.md](docs/WEBMCP_E_HUB.md) | Demo pública, WebMCP e hub defensivo privado |
| [docs/CONECTOR_PRIVADO_E_MODELO_COMERCIAL.md](docs/CONECTOR_PRIVADO_E_MODELO_COMERCIAL.md) | Revisão local de repositório e modelo comercial |
| [docs/final/COOLIFY.md](docs/final/COOLIFY.md) | Publicação no Coolify |
| [docs/final/DIVISAO_DE_TRABALHO.md](docs/final/DIVISAO_DE_TRABALHO.md) | Quem faz o quê na final |
| [docs/DEFESA_RUNTIME.md](docs/DEFESA_RUNTIME.md) | Defesa em tempo de execução |
| [docs/SECURITY_BOUNDARIES.md](docs/SECURITY_BOUNDARIES.md) | Limites de segurança |
| [PROVENANCE.md](PROVENANCE.md) | O que existia antes do evento, o que foi feito nele e o que veio na final |
| [AGENTS.md](AGENTS.md) | Regras para quem contribui, inclusive agentes de IA |

Os planos e roteiros da submissão de 21/11 continuam em `docs/` como registro histórico. Cada um deles indica no topo que é histórico.

<p align="center">
  Licença <a href="LICENSE">MIT</a> · <a href="https://github.com/andrecodexvictor/scriptkitty-live-hackbrasil-2026"><code>andrecodexvictor/scriptkitty-live-hackbrasil-2026</code></a>
</p>
