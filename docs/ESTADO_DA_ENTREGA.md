# ScriptKitty Live · Estado da entrega

Estado em 12/12/2026, final do Hack Brasil 2026, na branch integrada da final (PRs #1 a #4 mais os alertas por e-mail). Cada linha diz o que foi observado e o que ainda falta. As alegações públicas seguem a [matriz de claims](CLAIMS_MATRIX.md); a origem de cada entrega está no [PROVENANCE.md](../PROVENANCE.md).

## Compromissos da submissão (21/11)

| Compromisso | Evidência disponível | Estado |
| --- | --- | --- |
| **C01–C04 · Analisar e comparar políticas** | A análise de pagamentos passa em baseline, rollout, mitigação e controle negativo. A remoção de uma permissão em memória confirma 1 → 0 rotas proibidas e 3/3 fluxos preservados. | Verificado em laboratório. |
| **C05 · Auditoria e mitigação** | `security.remediation.spec` com `verifyInMemory: true` verifica a remoção na cópia do grafo original, valida o digest de origem e confere os fluxos. | Verificado no caso de pagamentos. Toda proposta segue para revisão humana. |
| **C06 · MCP e identidade** | Stdio e Streamable HTTP verificados por clientes SDK: `401` sem token, `403` para origem inválida, `FORBIDDEN` para outro tenant. O servidor MCP ouve só em `127.0.0.1`. | Verificado localmente e no servidor público por trás do proxy. |
| **C07 · Runtime Guardian** | 181 testes, incluindo os do gate anti-varredura. No macOS, 2 testes de escopo falham pelo prefixo `/private` dos caminhos temporários, como na base. | Verificado. |
| **Defesa HTTP em runtime** | Isca, correlação, `429`, isolamento e expiração validados em loopback. | Validado no laboratório. Em produção, o ingresso começa em observação. |
| **C08 · Kali MCP e contenção** | 18 testes do modo sintético; bloqueios de fora de escopo, IP de metadados e injeção de flags. | Modo sintético verificado. O contêiner real fica em `KALI_SANDBOX_UNAVAILABLE`. |
| **C09 · Revisão consultiva** | 5 testes; a triagem mantém revisão humana e separa parecer de prova. | O provedor remoto não foi revalidado. |
| **C10 · Gate de liberação e custódia** | 29 testes do gate e 12 do ledger; recibos com digest antes e depois e raiz Merkle. | `PENDING_HUMAN_APPROVAL` no laboratório. |

## Entregas da final (12/12)

| Entrega | Evidência disponível | Estado |
| --- | --- | --- |
| **C12 · Gate anti-varredura do produto** | `security.gate.plan` e `.verify`; recibo `VERIFIED_IN_LAB` nos inventários `lab-app` (real) e `payments-portal` (sintético), em `vercel-app/src/gate-verification.json`. | Verificado em LAB. Aplicar no app de um cliente é piloto, com aprovação humana. |
| **C13 · Tarefas e avisos** | Uma tarefa por achado, por tenant. Adaptadores de Linear, Slack e e-mail (Resend) testados contra APIs simuladas. | Tarefas locais funcionam. Envios externos ficam bloqueados em LAB, mesmo em planos pagos. |
| **C14 · MCP remoto e planos** | Servidor de recurso OAuth (JWT conferido pela JWKS) e limites dos planos aplicados pelo motor; descoberta OAuth no servidor público. | Código testado. O acesso remoto fica desligado até a equipe configurar um provedor de login. A cobrança ainda não existe. |
| **Servidor público** | Vitrine em `/`, console em `/console/`, MCP em `/mcp` e `/agent/mcp` (8 ferramentas sintéticas), gate de borda em `OBSERVE`, `Dockerfile.live`. | Testado localmente. A versão da final ainda precisa ser publicada no Coolify. |
| **Hub defensivo e revisão de repositório** | Hub privado com credenciais por papel e diário de incidentes; revisão de metadados Git sem executar o projeto alvo. | Verificado em LAB. |
| **Vitrine para leigos, planos e SEO** | Reescrita em andamento na branch `final/seo-firecrawl`. | Pendente. |

## Testes nesta versão

Na branch integrada, em 12/12, no macOS com Node 22:

- 657 testes TypeScript em 17 workspaces, com 653 aprovados;
- as 4 falhas são de ambiente e já existiam na base:
  - testes de escopo e `insideScope`: prefixo `/private` nos caminhos temporários;
  - tier 7: o teste chama `python`, e o Mac só tem `python3`.
- A suíte Python e os testes do servidor público rodam à parte (`npm run test:python`, `npm run test:public`).

## O que falta

- Publicar a versão da final no Coolify e conferir em https://scriptkitty.live.
- Terminar a vitrine para leigos, a seção de planos e as páginas para robôs.
- Configurar um provedor de login para o MCP remoto.
- Decidir o serviço autorizado de envio para Linear, Slack e e-mail fora do LAB.
- Validar a cobrança pelo Asaas no ambiente de testes dele (hoje testada só com simulação).
- Ter o PDF com os critérios da final e conferir a página `/desafio`.

## Reprodução

Execute da raiz em Node 22 ou mais novo.

```sh
npm ci
npm --prefix vercel-app ci
npm run build
npm run typecheck --workspaces --if-present
npm test
node scripts/verify-payments-case.mjs
node scripts/generate-gate-receipt.mjs
npm run demo:runtime
```

A arquitetura e os comandos de cada demonstração estão no [README](../README.md#arquitetura).
