# Prompt para o Google Antigravity

> [!NOTE]
> Documento histórico da submissão de 21/11/2026, mantido como registro. O estado atual está no [README](../../README.md) e no [estado da entrega](../ESTADO_DA_ENTREGA.md).

Trabalhe sobre o checkout existente do ScriptKitty Live. O produto ajuda equipes de engenharia e segurança a revisar permissões de agentes e ferramentas MCP antes de aprovar um rollout. A prova principal é o caso sintético `payments-lab`: uma mudança de política abre uma rota proibida, uma proposta remove a permissão e a reavaliação em memória confirma 1 → 0 rotas e 3/3 fluxos legítimos preservados.

O checkout já contém alterações locais. Comece por `git status --short --branch`, `git rev-parse HEAD` e inventário de arquivos por módulo. Preserve as alterações existentes. A arquitetura de novembro foi uma proposta. Use arquivos, versões, saídas e testes atuais para decidir o que precisa mudar. Registre o resultado em `docs/IMPLEMENTATION_INVENTORY.md` com a revisão, comandos, códigos de saída e lacunas.

Use a [arquitetura técnica](01_ARQUITETURA_TECNICA.md), a [matriz de lacunas](02_MATRIZ_DE_LACUNAS.md) e os [gates de aceitação](03_ACEITACAO_E_AUDITORIA.md). Siga a [especificação de produto e demo](04_PRODUTO_DESIGN_E_DEMO.md) e o [mapa de skills e integrações](05_SKILLS_E_INTEGRACOES.md).

## Ordem de trabalho

1. **Reproduzir a base.** Instale a partir dos lockfiles em um checkout limpo de validação, com Node 24. Teste a vitrine independente. Reproduza o build a frio do monorepo e identifique dependências circulares ou imports de `dist` prematuros. Corrija o menor contrato ou a menor dependência que bloqueia a compilação, mantendo os testes e o lockfile consistentes. Prove que uma única execução do build em diretório limpo funciona.
2. **Congelar a prova do caso.** Valide as quatro fixtures, as referências e o SHA-256 da entrada. Execute a mitigação em memória e compare o resultado com o JSON da landing. Valide a paridade entre web, CLI e cliente MCP. Atualize a evidência quando revisões ou fixtures mudarem.
3. **Fechar MCP e isolamento.** Use a versão do SDK presente no lockfile. Preserve a compatibilidade stdio e revalide o transporte Streamable HTTP no loopback com um cliente independente e chamadas de análise restritas às fixtures. Confira autenticação, origem, escopo, tenant e persistência. Registre resultados por transporte. Mantenha a política de autorização na fronteira comum; não a duplique em cada cliente.
4. **Validar triagem e gate.** Execute as verificações determinísticas antes do parecer advisory. Para o provedor externo, constate configuração e permissões antes de validar disponibilidade. Registre `NOT_CONFIGURED` quando faltar acesso. Refaça o gate, o recibo SHA e a separação de funções em cima do commit candidato.
5. **Validar superfície e apresentação.** Preserve o fluxo de quatro etapas, o vídeo com web, CLI e MCP e a marca centrada no produto. Confirme título, acessibilidade, links e responsividade. Prepare o checklist de revisão humana, publicação em HTTPS e vídeo final com a equipe.
6. **Revisar cobertura e encerrar com evidência.** Compare os 24 domínios do catálogo com o pack. Rode a auditoria de aceitação em uma sessão separada. Liste provas novas, provas históricas, falhas, bloqueios externos e o próximo passo de cada item.

## Limites da implementação

Modele e verifique políticas com dados sintéticos. Preserve `LAB`, autorização por tenant, `requiresHumanApproval` e as travas de execução externa, alteração de políticas, merge e deploy. Revise o Kali MCP por configuração, testes de bloqueio e recibos redigidos. As integrações externas consomem relatórios autorizados e redigidos. Publique e envie o formulário somente após revisão explícita da equipe.

## Entrega esperada

Forneça mudanças localizadas no código, testes que realmente executam, inventário de integração, matriz dos gates com artefatos, comando de reprodução em checkout limpo e lista de pendências. Qualifique cada resultado com o escopo e o SHA. Classifique a saída como `DRAFT_READY`, `FINAL_READY` ou `BLOCKED` com justificativa rastreável.
