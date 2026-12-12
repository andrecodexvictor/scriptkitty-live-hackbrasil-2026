# ScriptKitty Live

Equipes de engenharia e segurança usam o ScriptKitty Live para entender o que uma nova permissão permite fazer antes de publicar uma mudança. PatchCat coordena a revisão. ChainBreak combina as relações entre identidades, ferramentas, dados e destinos em um grafo de permissões.

## Um PR de pagamentos

Um agente de suporte já pode pedir relatórios a uma ferramenta que envia arquivos para fora do serviço. Um PR fictício dá ao exportador acesso de leitura aos dados restritos de pagamentos. A combinação cria um caminho que viola a política de saída de dados.

O PatchCat propõe remover somente essa leitura. O motor aplica a mudança em uma cópia na memória, recalcula os caminhos e verifica operações que precisam continuar funcionando.

| Cenário sintético | Caminhos proibidos | Operações preservadas |
| --- | --- | --- |
| Política inicial | 0 | 3/3 |
| Mudança proposta no PR | 1 | 3/3 |
| Remoção da permissão na cópia | 0 | 3/3 |

Continuam disponíveis a consulta do perfil sintético, a exportação do resumo público e o processamento de pagamentos. O resultado depende de aprovação humana. O modelo comprova uma rota no grafo. A demonstração não acessa contas ou dados reais.

## Durante a execução

No laboratório, a visita a uma isca HTTP e uma recusa de acesso correlacionadas à mesma sessão geram uma restrição temporária. O exemplo mantém o atendimento aos demais clientes. No hub privado, o modo inicial é de observação.

## Interfaces

- **Web** — a versão estática exibe evidências gravadas. A versão com servidor oferece um console e executa chamadas MCP.
- **CLI e MCP privado** — a equipe pode revisar o projeto dentro da própria rede. O resumo do commit inclui indicadores de controles e mantém a verificação de guardrails pendente quando faltam evidências.
- **WebMCP e MCP HTTP** — navegadores compatíveis e agentes externos podem usar as oito ferramentas do cenário público na versão com servidor.

[Ver demonstração](/) · [Guia para agentes](/llms-full.txt) · [Legendas da apresentação](/demo/scriptkitty-runtime.vtt)
