# Produto, design e demonstração

> [!NOTE]
> Documento histórico da submissão de 21/11/2026, mantido como registro. O estado atual está no [README](../../README.md) e no [estado da entrega](../ESTADO_DA_ENTREGA.md).

## Mensagem para a banca

**Título:** Veja a exposição antes do rollout.

**Linha de apoio:** Para equipes de engenharia e segurança. Rastreie rotas de exposição nas permissões de agentes e MCP e confira se a correção preserva os fluxos legítimos.

**Resumo do caso:** Um PR fictício dá ao exportador acesso de leitura a dados restritos. A saída externa já existia. O ChainBreak liga as duas permissões, mostra a referência da política e executa a comparação em memória. A proposta fecha 1 rota proibida e preserva 3 fluxos, com decisão humana antes do merge.

**Inglês:** See where a permission leads. Trace exposure in agent and MCP tools and review the effect of the proposed mitigation before rollout.

## Direção visual aprovada

- Preserve a composição ampla centrada no grafo animado. A logo 2D e a manchete precedem a ação de explorar. O mascote aparece no símbolo e na apresentação do CLI. Use grafite, prata e verde funcional, com contraste consistente nos dois temas.
- A landing deve explicar público, problema, prova e resultado. A duração do vídeo, os capítulos e os rótulos de simulação servem à navegação. Preserve a linguagem de produto no primeiro olhar. Cite vendors nas seções técnicas com estado de integração.
- PT-BR é o padrão da landing atual. EN permanece disponível. Preserve navegação de 44px nos pontos de interação mobile e teste a partir de 320px. Confira também o tablet e o desktop a 1440px.
- Mantenha o grafo como SVG editável com fallback tabular, ordem de teclado e preferência por movimento reduzido. A animação é controlada pelo visitante. Em cada cenário, a legenda e os dados precisam concordar.
- O fundo da landing usa malha técnica e planos diagonais discretos. Preserve legibilidade de código, prova e política. Mantenha o nome do evento na ficha de submissão.

## Fluxo web e estados do console

1. **Modelar** abre a baseline e mostra identidade, MCP, resumo público e destino.
2. **Detectar** mostra a leitura restrita, a saída existente e a rota do grafo, identificada como `PATH_VALIDATED` no modelo.
3. **Mitigar** abre o diff e a proposta que foi reavaliada em memória.
4. **Verificar** mostra o antes e depois e abre a tabela de fluxos preservados e as referências da política.

A vitrine estática sinaliza dados sintéticos. O painel conectado precisa tratar carregamento, vazio, erro de rede, negação, provedor indisponível, evidência de outra revisão, falha de verificação e sucesso. Use a simulação de separação de deveres para ensinar o controle. Um gate de release real precisa de evidência para o SHA candidato.

## Demonstração e materiais

| Janela | Modo | O que mostrar |
| --- | --- | --- |
| 0:00–0:30 | Problema e proposta | PR fictício, quem usa e por que uma linha isolada esconde o efeito em cadeia |
| 0:30–1:07 | Web | Grafo antes e depois do rollout, referência e proposta |
| 1:07–1:49 | CLI | Mascote e relatório, análise real da fixture, remoção em memória e nova execução |
| 1:49–2:30 | MCP | Cliente stdio e duas chamadas reais para o servidor local; resultado e decisão humana |

A [base técnica](../ROTEIRO_APRESENTACAO_HACK_BRASIL.md) segue 2min30s em 1280 × 720 e 60 fps. O vídeo de submissão precisa incluir a fala e a câmera de cada integrante, ficar dentro de 3 minutos e abrir por link acessível à banca. A gravação curta embutida na landing ilustra o produto sem a participação da equipe.

## Revisão final da superfície

Abra a página com navegador novo, tema claro e escuro e largura de 320, 390, 768, 1280 e 1440px. Use teclado para trocar o estado, reproduzir, pausar, avançar ao explorador e abrir o diff. Confira as referências, o JSON, o player e as legendas. Registre console, tamanho de viewport e versão. Para a prova pública, repita a verificação em HTTPS sem sessão autenticada.
