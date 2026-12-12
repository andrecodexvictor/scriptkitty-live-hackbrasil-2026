# ScriptKitty Live · Ficha de submissão ao Hack Brasil

> [!NOTE]
> Documento histórico da submissão de 21/11/2026, mantido como registro. O estado atual está no [README](../README.md) e no [estado da entrega](ESTADO_DA_ENTREGA.md).

Use esta ficha para preencher o formulário. A página e o roteiro usam o mesmo caso do laboratório de pagamentos.

## Campos do formulário

| Campo | Conteúdo ou status |
| --- | --- |
| Nome do projeto | ScriptKitty Live |
| Resumo | Verifique a política de agentes e MCP no PR e correlacione sinais de abuso com o serviço em execução. |
| Descrição | Use o texto abaixo. |
| Trilha | O foco do projeto é segurança de agentes e ferramentas MCP. A captura não mostra as opções do seletor. Selecione uma única trilha com o nome oficial que corresponda a esse foco, conforme o regulamento. |
| Repositório público | [andrecodexvictor/scriptkitty-live-hackbrasil-2026](https://github.com/andrecodexvictor/scriptkitty-live-hackbrasil-2026). O repositório está público. A branch pública ainda precisa receber a versão do pacote, incluindo a landing, o vídeo e as instruções atualizadas. |
| Demo / página pública | Informe a URL HTTPS da versão publicada. Abra sem login, em desktop e celular. Confirme o título **ScriptKitty Live**, a explicação de quem usa o produto e o fluxo de quatro etapas. URL pública desta versão pendente de confirmação. |
| Vídeo | Informe o link do vídeo de até 3 minutos. Cada integrante aparece na câmera e explica sua parte. Use link público ou não listado que abra sem login. Vídeo final da equipe e URL pendentes de confirmação. |

### Descrição para colar

Uma mudança de permissão em um agente ou ferramenta MCP pode criar uma rota entre dados restritos e um destino externo. O ScriptKitty Live ajuda equipes de engenharia e segurança a identificar essa rota e avaliar uma correção antes de aprovar um rollout.

O ChainBreak modela as permissões como um grafo de identidades, ferramentas, dados e destinos. A demo simula uma atualização que permite a um exportador ler dados restritos. O sistema identifica a rota, indica a referência da política e compara a proposta de remoção dessa permissão. No cenário demonstrado, a comparação reduz as rotas proibidas de 1 para 0 e mantém os 3 fluxos legítimos. A proposta segue para revisão humana.

O Runtime Guardian demonstra a próxima etapa com o serviço em execução. Uma isca HTTP e uma recusa confirmada da política geram uma restrição temporária para a sessão de teste. O cliente legítimo e o outro tenant mantêm acesso. A contenção foi validada em laboratório e o ingresso começa em modo de observação para pilotos.

## Proposta de valor para a banca

**Decisão:** uma equipe de engenharia ou segurança precisa aprovar uma mudança de permissão sem expor dados nem interromper o trabalho legítimo. Uma revisão do diff mostra a nova leitura, mas a configuração de saída pode estar em outra política. O grafo reúne as duas relações e torna visível a rota que a mudança cria. A comparação contrafactual mostra se a remoção proposta fecha a rota e preserva os fluxos esperados.

O caso de pagamentos sustenta essa proposta em laboratório. Na web, a banca explora a rota e o diff com dados sintéticos. No CLI, o motor registra a evidência e exibe as referências de política. No MCP, um cliente recupera a análise depois de o servidor reiniciar. Em execução, a banca acompanha a isca, o bloqueio localizado e a resposta `200` do cliente legítimo. [Gravação animada](../vercel-app/public/demo/scriptkitty-runtime.mp4)

## Base técnica de 1min50s

A base em HD a 60 fps segue a revisão de um PR fictício até a contenção em execução. A mitigação de política é aplicada a uma cópia em memória antes da reavaliação. [Roteiro de falas por integrante](ROTEIRO_APRESENTACAO_HACK_BRASIL.md)

Cada integrante deve aparecer na câmera e falar. Mantenha a tela da demo visível ao lado da câmera ou sobreponha a câmera à captura.

| Tempo | Tela | Fala |
| --- | --- | --- |
| 0:00–0:30 | Landing e Web | Integrante 1 mostra onde a permissão cria a rota de exposição. |
| 0:30–0:48 | CLI | Integrante 2 mostra a verificação em memória, as rotas `1 → 0` e os `3/3` fluxos preservados. |
| 0:48–1:06 | MCP HTTP | Integrante 3 mostra a análise recuperada do SQLite e o isolamento de outro tenant. |
| 1:06–1:42 | Runtime | Integrante 4 compara o `429` temporário da sessão observada com o `200` do cliente legítimo. |
| 1:42–1:50 | Fechamento | A equipe resume a proteção antes e depois do rollout. |

A gravação da aplicação serve de base para a edição. O vídeo do formulário precisa registrar a participação em câmera de todos os integrantes.

## O que ainda falta confirmar

Veja o [estado da entrega por requisito](ESTADO_DA_ENTREGA.md).

- **Skills de domínio:** o [pacote ScriptKitty](../skills/README.md) reúne 34 skills defensivas para os 24 domínios do catálogo. As instruções e os exemplos estão no checkout, com publicação pendente.
- **Publicação:** a revisão do pacote precisa estar no repositório e a landing dessa revisão precisa responder em HTTPS sem login.
- **Vídeo da equipe:** falta validar o link com todos os integrantes em câmera, falas e duração de até 3 minutos.
- **Trilha e aceites:** o nome oficial da trilha precisa ser confirmado no seletor. A equipe também precisa revisar os aceites do formulário.
- **Reprodução técnica:** o build a frio passou nesta cópia de trabalho. O relatório completo de gates ainda aponta para um SHA anterior. O caso atual tem um recibo independente de [defesa HTTP](../vercel-app/src/runtime-verification.json).

## Conferência antes do envio

- Confira o problema, a solução, o exemplo e o procedimento de execução no [README público](https://github.com/andrecodexvictor/scriptkitty-live-hackbrasil-2026#readme).
- Confirme a versão publicada da página em HTTPS e o link de vídeo em uma sessão desconectada.
- A pessoa responsável pelo envio deve ler e aceitar os Termos de Uso e a Política de Privacidade.
- Confirme a concordância da equipe antes de aceitar o Regulamento em nome do time e autorizar o compartilhamento de dados nas condições do formulário. A opção de contato de patrocinadores após o evento é individual e opcional.

O [pacote técnico de submissão](SUBMISSION_PACK.md) detalha o histórico, as evidências e a revisão de publicação.
