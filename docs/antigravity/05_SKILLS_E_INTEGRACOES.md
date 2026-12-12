# Skills, integrações e contenção

> [!NOTE]
> Documento histórico da submissão de 21/11/2026, mantido como registro. O estado atual está no [README](../../README.md) e no [estado da entrega](../ESTADO_DA_ENTREGA.md).

## Pack de domínio

Use `skills/coverage.json` como índice. O pack inclui 34 skills. São 24 domínios do catálogo embutido, cinco fluxos do produto, quatro integrações de evidência e um seletor. Os domínios distribuem-se entre AppSec, AgentSec e MCP, cadeia de software e nuvem. O seletor retorna o plano. Cada skill informa entradas, análise e evidência esperada.

```sh
node skills/plan.mjs --list
node skills/plan.mjs security-authorization AGENTSEC_MCP security-ci-cd
node skills/plan.mjs codex-sarif cloudflare-evidence mantis-findings kali-lab-evidence
```

Na auditoria, confirme arquivo e nome da skill, cobertura de todos os 24 IDs do catálogo embutido e rejeição de categoria desconhecida. Instale em um diretório isolado para validar a estrutura. Revise mais de um domínio se o mesmo dado cruzar fronteiras. Uma skill de um domínio não comprova a implementação ou teste de todos os seus controles.

## Modo de integração

| Integração | Prova aceitável agora | Condição para ampliar a afirmação |
| --- | --- | --- |
| Codex Security | Ingestão passiva de SARIF 2.1.0 com revisão, regra, local e confiança | Confirmar configuração e alcance autorizado. Vincular resultados à revisão. |
| Cloudflare Security Center | Mapeamento local de insights ASM e eventos Logpush redigidos | Validar conta e zona autorizadas com acesso de leitura e recibo redigido |
| Google Mantis | Triagem de sumários e achados ADK exportados, com contexto e nível de confiança | Comprovar a origem do artefato externo e um teste da integração permitida |
| OWASP | Catálogo embutido e avaliação estática de política e artefatos | Conferir licença, versão, regras em uso, limites e associação de domínios |
| Kali MCP | Revisão de manifesto, limites, decisões de bloqueio e recibo redigido | Demonstrar contenção pela evidência aprovada e manter a disponibilidade pendente quando não houver prova atual |
| JEV | Triagem de laboratório com origem declarada, digest sanitizado e escalonamento | Disponibilidade real e resposta tipada verificadas antes de registrar integração remota como ativa |
| Quality Engine / Factory | Decisão local baseada em contrato, revisão e separação de funções | Run ID e evidência do mesmo commit; sessão independente de auditoria |
| Harness² | Extensão experimental | Ambiente e resultados separados da prova da entrega |

O pack não inclui código externo nem substitui os adaptadores. A ausência de credenciais deixa chamadas externas em `NOT_CONFIGURED`. Registre o modo de cada saída, a revisão e a janela de evidência. Proteja credenciais fora de arquivos, exemplos e filmagens.

## Critérios de contenção Kali para revisão

- Use os manifests de laboratório e evidências redigidas já existentes como entrada. Registre arquivo, SHA, perfil e proprietário.
- Confira usuário sem privilégios, filesystem e mounts, rede, limites e separação de segredos do host. Trate divergência de escopo como impedimento e documente o motivo.
- Confira os testes de controle que registram rejeição de ferramenta, alvo ou entrada fora do escopo. Não transforme os testes em receitas de execução.
- Registre o estado disponível do runner com fonte observável. A presença de um manifesto ou de um recibo anterior não confirma prontidão da instância atual.
- Use a skill `scriptkitty-kali-lab-evidence` para produzir a matriz de contenção, sem executar ferramentas do sandbox.
