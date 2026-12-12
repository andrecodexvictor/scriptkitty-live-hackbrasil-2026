# ScriptKitty Live · Roteiro de apresentação

> [!NOTE]
> Documento histórico da submissão de 21/11/2026, mantido como registro. O estado atual está no [README](../README.md) e no [estado da entrega](ESTADO_DA_ENTREGA.md).

A [base animada de 1min50s](../vercel-app/public/demo/scriptkitty-runtime.mp4) foi exportada em 1280 × 720, 60 fps, com legendas em português. A captura mostra a web. As cenas de terminal e rede usam os resultados das execuções de CLI, MCP e defesa HTTP em laboratório.

## Corte e falas

Grave cada integrante falando na câmera. Use as janelas abaixo como referência e corte para a tela inteira nos resultados principais. A edição pode começar com breves apresentações em câmera e manter as janelas de fala sobre a gravação técnica.

### 0:00–0:30 · Integrante 1 · Problema e Web

> Uma única permissão neste PR dá ao exportador acesso a dados restritos. A ferramenta já tinha saída externa. Na web, o ChainBreak liga esses dois fatos e mostra a rota proibida antes do rollout. É o ponto de partida do ScriptKitty Live, um harness de cibersegurança que acompanha o serviço da revisão à operação.

### 0:30–0:48 · Integrante 2 · CLI e verificação

> O CLI retira essa permissão de uma cópia da política e roda a análise de novo. A rota proibida cai de uma para zero. Os três fluxos legítimos continuam disponíveis, e a proposta segue para revisão humana.

### 0:48–1:06 · Integrante 3 · MCP e evidência

> Um cliente MCP recupera a mesma análise após o servidor reiniciar. A consulta de outro tenant é recusada. Assim, a equipe pode integrar essa evidência a outros agentes mantendo o isolamento da análise.

### 1:06–1:42 · Integrante 4 · Runtime e disponibilidade

> Com o serviço rodando no laboratório, uma sessão acessa uma isca HTTP. A visita vira um sinal. Quando a aplicação também recusa uma ação da mesma sessão, o guard aplica uma restrição temporária. Veja os dois resultados lado a lado. A sessão observada recebe 429. O cliente legítimo e o outro tenant continuam recebendo 200. Depois de 30 segundos, a restrição expira.

### 1:42–1:50 · Fechamento

> O ScriptKitty Live ajuda a reduzir a exposição antes do deploy e a conter abuso em execução com evidência de que o serviço continua disponível.

## Conferência para o formulário

- Confirme que todos os integrantes aparecem e falam, com o conteúdo da demo legível.
- Exporte em **1280 × 720, 60 fps**, com áudio das pessoas e duração de até **3:00**. A base deixa **1min10s** para as entradas em câmera e a edição.
- Publique a edição como vídeo público ou não listado e teste o link sem login.
- Use o link da edição com a equipe no campo **Vídeo**. A gravação da landing é a demo técnica do produto.

## Renderizar de novo

Com o monorepo compilado, execute `python scripts/render-runtime-presentation.py` em Linux com Pillow, FFmpeg e as fontes DejaVu. O render reaproveita a captura Web e executa os casos de CLI, MCP e HTTP para montar as telas de terminal e rede.
