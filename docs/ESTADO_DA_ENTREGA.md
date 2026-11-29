# ScriptKitty Live · Estado da entrega

Esta conferência usa o [README](../README.md), o [PRD](prd.md), a [matriz de claims](CLAIMS_MATRIX.md), o [inventário de engenharia](IMPLEMENTATION_PLAN.md) e a [ficha de submissão](SUBMISSAO_HACK_BRASIL.md). A coluna de evidência indica o que foi observado nesta revisão. Os dez Markdown recebidos do Antigravity foram comparados na [matriz de lacunas](antigravity/02_MATRIZ_DE_LACUNAS.md).

| Compromisso | Evidência disponível | Estado |
| --- | --- | --- |
| **C01–C04 · Analisar e comparar políticas** | A análise de pagamentos passou em baseline, rollout, mitigação e controle negativo. O motor aplicou a remoção de uma permissão em memória e confirmou 1 → 0 rotas proibidas, 3/3 fluxos preservados. | Verificado em laboratório. |
| **C05 · Auditoria e mitigação** | `security.remediation.spec` verifica a remoção na cópia do grafo original quando `verifyInMemory: true`. Valida o digest de origem e confere se os fluxos seguem operantes. | Verificado no caso de pagamentos. A revisão humana segue pendente em toda proposta. |
| **C06 · MCP e identidade** | Clientes SDK verificaram o caso por stdio e por Streamable HTTP. O servidor HTTP recuperou a análise do SQLite após reiniciar e recusou `401` sem token, `403` para origem inválida e `FORBIDDEN` para outro tenant. | Os dois transportes foram verificados localmente. |
| **C07 · Runtime Guardian** | O guard interpreta os dois separadores antes da verificação de escopo. A suíte passou em Linux com 173/173, incluindo os novos casos de defesa HTTP. | Verificado no ambiente atual. |
| **Defesa HTTP em runtime** | Nove pedidos em loopback confirmaram isca, correlação, `429`, isolamento e expiração. A vitrine reproduz o recibo e o vídeo mostra as duas etapas do produto. | Contenção validada no laboratório. Para produção, o ingresso inicia em observação e requer integração e validação do cliente. |
| **C08 · Kali MCP e contenção** | O repositório inclui manifestos e um recibo redigido em `evidence/kali-lab-run-redacted.json`. A skill faz revisão desses artefatos. | Evidência estática disponível. Prontidão de execução atual pendente. |
| **C09 · Revisão consultiva** | Cinco testes do módulo passaram. A triagem consultiva conserva revisão humana e separa parecer de prova determinística. | A execução com provedor remoto não foi revalidada. |
| **C10 · Gate e custódia** | As suítes locais de quality gate e ledger passaram com 29 e 12 testes. O recibo da mitigação inclui o digest antes e depois e a raiz Merkle das evidências da análise original. | `PENDING_HUMAN_APPROVAL` no laboratório. O relatório integral versionado pertence a um SHA anterior. |
| **C11 · Entrega pública** | GitHub público verificado. Há build estático e [vídeo animado de 1min50s em 720p60](../vercel-app/public/demo/scriptkitty-runtime.mp4) com Web, CLI, MCP e runtime. | Esta revisão ainda precisa ser publicada. Faltam confirmação da URL HTTPS, vídeo com todos os integrantes, trilha oficial e aceites. |
| **Pack de skills** | 33 arquivos `SKILL.md`, roteamento por domínio e correspondência com os 24 domínios do catálogo do adapter. | Pack validado localmente. A pasta `skills` ainda não está disponível na branch pública. |
| **Codex Security, Cloudflare e Mantis** | Passaram testes de importação local de SARIF, achados ADK, insights ASM e eventos Logpush. | Compatibilidade com artefatos verificada. Conexões remotas sem configuração nesta sessão. |
| **Reprodução a partir de checkout limpo** | `npm ci`, `npm run build` e o typecheck passaram em Linux com Node 24 e sem `dist` ou `node_modules` reaproveitados. A CI valida o monorepo e a vitrine em jobs separados. | Verificado localmente. Os resultados do GitHub Actions dependem da publicação desta revisão. |
| **Escopo ampliado do PRD** | O PRD descreve metas futuras e aplicações em ambientes e plataformas adicionais. As skills oferecem roteiros de revisão para esses domínios. | Cobertura documental do pack não equivale à implementação ou validação de cada ambiente. |

O [caso de pagamentos](../vercel-app/src/payments-verification.json) e o [pack de skills](../skills/README.md) têm instruções de reprodução no checkout. A versão desta sessão ainda precisa do mesmo SHA na publicação, nas evidências de release e na revisão humana.

## Reprodução da verificação defensiva

Execute da raiz em Node 24.

```sh
npm ci
npm run build
npm run typecheck --workspaces --if-present
node scripts/verify-payments-case.mjs
node apps/cli/dist/index.js chainbreak payments-lab/unsafe-rollout --db :memory: --remediate
node scripts/demo-chainbreak-mcp.mjs
node scripts/verify-chainbreak-http.mjs
npm run demo:runtime
```

O [verificador HTTP](../scripts/verify-chainbreak-http.mjs) imprime o digest analisado, o resultado da mitigação e os controles de acesso. O [recibo desta execução](../evidence/chainbreak-policy-review-local.json) registra o SHA de base e os hashes dos arquivos relevantes da cópia local. A CI compara o resultado do motor com o [snapshot da vitrine](../vercel-app/src/payments-verification.json). A seção **Arquitetura do harness** aparece na vitrine e no console local. Os dois diagramas de referência estão no [README](../README.md#6-technical-architecture).

Nesta cópia de trabalho sobre `99bd2e1`, a rodada da defesa em runtime passou em 205 testes selecionados após build limpo e typecheck. O Chromium validou a navegação por teclado, a troca PT/EN, o download do recibo e a leitura da vitrine em 320, 390 e 1440 pixels. O player avançou para o capítulo de runtime em 1:06. Na rodada anterior, o console exibiu o recibo no PR simulado após conexão MCP autenticada.

A imagem Docker também executou o CLI em modo somente leitura, com rede desligada. Na instalação em contêiner foi preciso fornecer o certificado do proxy deste ambiente. O build do console conclui com um aviso de compatibilidade do OpenUI com o Zod. A vitrine compila separadamente e o fluxo de revisão do console passou no Chromium.
