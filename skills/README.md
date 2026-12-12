# ScriptKitty Live · Pacote de skills de domínio

O pacote cobre os **24 domínios** registrados no catálogo embutido do ScriptKitty. São **34 skills** ao incluir cinco fluxos do produto, quatro integrações de evidência e o seletor de domínios. As skills guiam revisões defensivas de artefatos, testes de controle e decisões de mitigação com aprovação humana.

## Escolher a cobertura

```sh
node skills/plan.mjs --list
node skills/plan.mjs WORKFLOW ROUTER
node skills/plan.mjs repository-review scriptkitty-ai-agents
node skills/plan.mjs security-authorization AGENTSEC_MCP security-ci-cd
node skills/plan.mjs codex-sarif cloudflare-evidence mantis-findings kali-lab-evidence
```

O [catálogo](coverage.json) associa cada domínio e integração à skill correspondente. Use [o seletor de revisão](scriptkitty-review-router/SKILL.md) para escolher os domínios de um caso e registrar o que ficou fora de escopo.

| Área | Cobertura |
| --- | --- |
| AppSec | Arquitetura, identidade, autorização, web, API, parsers, criptografia, privacidade, frameworks, mobile, operações, lógica e disponibilidade, pagamentos, verificação de controles e desktop |
| AgentSec e MCP | Agentes, ferramentas, RAG, instruções e memória, com a skill adicional de governança MCP |
| Cadeia de software | Dependências, CI/CD e gestão de vulnerabilidades |
| Nuvem e borda | Infraestrutura e IAM, firmware, contêineres, IaC, detecção, resposta e recuperação |

## Fluxos do ScriptKitty

| Skill | Entrega |
| --- | --- |
| [Revisão local de repositórios e PRs](scriptkitty-repository-review/SKILL.md) | Vínculo entre revisão, controles de agentes, testes e pendências |
| [Revisão de políticas](scriptkitty-policy-review/SKILL.md) | Permissão em mudança, rota afetada e referências da política |
| [Verificação da mitigação](scriptkitty-mitigation-review/SKILL.md) | Reavaliação em memória e preservação dos fluxos legítimos |
| [Governança MCP](scriptkitty-mcp-governance/SKILL.md) | Ferramentas, escopos, tenant e requisitos de aprovação |
| [Revisão de evidências](scriptkitty-evidence-review/SKILL.md) | Proveniência, resultados e pendências para uma decisão |

## Integrações de evidência

| Integração | Entrada revisada |
| --- | --- |
| [OpenAI Codex Security](scriptkitty-codex-sarif/SKILL.md) | SARIF 2.1.0 exportado |
| [Cloudflare Security Center](scriptkitty-cloudflare-evidence/SKILL.md) | Insights ASM e eventos Logpush redigidos da conta autorizada |
| [Google Mantis](scriptkitty-mantis-findings/SKILL.md) | Sumários de diretório e achados ADK exportados |
| [Kali MCP](scriptkitty-kali-lab-evidence/SKILL.md) | Manifesto de contenção e recibos redigidos já produzidos no laboratório |

O pack trabalha com as exportações e configurações disponíveis. Mobile, desktop e firmware têm roteiros de revisão de artefatos. A validação depende da evidência recebida para cada domínio.

## Usar no Codex

A partir da raiz do projeto, copie as pastas de skills para o diretório local do Codex.

```sh
mkdir -p .agents/skills
cp -R skills/scriptkitty-* .agents/skills/
```

Em outro cliente compatível com `SKILL.md`, use o mecanismo de importação do cliente. Invoque uma skill pelo nome, por exemplo `$scriptkitty-policy-review`.

## Conferir com ScriptKitty Live

Com Node.js 24 e os workspaces da demo compilados, rode da raiz do checkout:

```sh
npm run audit:skills
node scripts/verify-payments-case.mjs
node scripts/demo-chainbreak-mcp.mjs
```

A auditoria verifica catálogo, roteamento, nomes e referências locais após o build. O segundo comando recalcula a mitigação em memória. O terceiro consulta os dois cenários sintéticos pelo servidor MCP local por stdio. O resultado esperado é **1 → 0 rotas proibidas e 3/3 fluxos preservados**. O plano de revisão também funciona fora do checkout com os arquivos do pack.
