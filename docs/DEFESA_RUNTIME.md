# Defesa em runtime

O ChainBreak verifica a política no PR. Depois do deploy, o Runtime Guardian pode observar sinais no ingresso HTTP e correlacioná-los com decisões da própria aplicação. A política continua controlando o acesso normal. O mesmo caso de pagamentos demonstra as duas etapas com dados sintéticos.

```mermaid
flowchart LR
  PR["Revisão do PR"] --> CB["ChainBreak verifica o grafo"] --> REV["Revisão humana"]
  HTTP["Ingresso HTTP autenticado"] --> G["Runtime Guardian"]
  G --> APP["Aplicação responde normalmente"]
  G --> DECOY["Honeypot estático"]
  APP --> DENIAL["Recusa confirmada pela política"]
  DECOY --> MATCH["Dois sinais na mesma janela e no mesmo escopo"]
  DENIAL --> MATCH
  MATCH --> TTL["Restrição temporária no LAB"]
  TTL --> LOG["Recibo da decisão e expiração"]
```

O ingresso em memória descrito abaixo também tem uma opção de integração via hub MCP com estado persistente, sensor PostgreSQL, política por empresa e revisão de falsos positivos. [Integração com o hub defensivo](HUB_DEFENSIVO.md)

## Comportamento verificado

| Etapa | Comportamento |
| --- | --- |
| Servir a isca | O handler de uma rota reservada devolve JSON estático para `GET` e `HEAD`. O pedido da isca fica fora do handler do serviço. |
| Correlacionar | O código da aplicação registra uma recusa de política confirmada. A isca e essa recusa precisam ocorrer dentro da mesma janela, em qualquer ordem. |
| Identificar a sessão | HMAC-SHA-256 usa tenant, serviço e ID de sessão fornecidos pela autenticação do servidor. O guard trabalha com o pseudônimo e os tipos de sinal. |
| Conter | Em `LAB_ENFORCE`, a sessão recebe `429` com `Retry-After`. O ensaio usa 30 segundos. O primeiro sinal sozinho deixa o tráfego normal seguir. |
| Retomar | A restrição expira automaticamente. Tentativas repetidas conservam o prazo original. Outro cliente e outro tenant continuam recebendo `200`. |

O guard mantém uma tabela em memória, com limite de entradas e janelas de correlação e bloqueio. Alcançar o limite gera um estado de capacidade e preserva as restrições ativas. Tráfego sem identidade autenticada pode receber a resposta da isca no laboratório. A autenticação normal continua responsável pelo acesso à aplicação. O recibo traz somente um prefixo do pseudônimo sintético.

## Integração piloto

1. Instancie `RuntimeTrafficGuard` no ingresso com uma chave exclusiva do serviço e mantenha o modo padrão `OBSERVE`. Injete a identidade autenticada pelo servidor. Deixe IP, User-Agent e cabeçalhos de identidade recebidos do cliente fora da correlação.
2. Use `protectRuntimeHttp` para registrar decisões e reservar uma rota para a isca. Para um piloto, instale a isca em um componente dedicado com resposta estática, sem saída de rede e sem acesso a dados da aplicação. O exemplo local fornece a rota na mesma instância HTTP com resposta separada.
3. Chame `recordPolicyDenial` no ramo que confirma uma violação relevante de política. Escolha sinais de abuso com a equipe responsável. Metadados de autenticação, expiração de sessão e recusas genéricas têm outras causas.
4. Compare as recomendações com o tráfego legítimo. Meça falsos positivos, pressão na tabela, latência e eventos por tenant. Defina retenção para a telemetria e plano de reversão. Valide isolamento e expiração com as réplicas reais antes de aprovar um piloto que aplique bloqueios.

O protótipo mantém o estado por processo. Sincronização entre réplicas, configuração de WAF, operação de iscas em infraestrutura dedicada e bloqueios em produção dependem de integração e validação com o cliente.

## Reproduzir

```sh
npm run build
npm run demo:runtime
node scripts/demo-runtime-defense.mjs --json
```

O verificador faz nove pedidos reais para um servidor loopback com sessões de teste. O relógio do teste avança os 30 segundos em memória para conferir a expiração. A CI compara a saída com o [recibo usado pela vitrine](../vercel-app/src/runtime-verification.json). A [gravação técnica](../vercel-app/public/demo/scriptkitty-runtime.mp4) usa os recibos das execuções CLI, MCP e runtime.
