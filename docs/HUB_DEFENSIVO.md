# Hub defensivo do ScriptKitty

Uma aplicação pode ter uma rota-isca visitada por um monitor legítimo. Uma recusa no banco pode ser apenas uma permissão mal configurada. O PatchCat correlaciona os dois sinais para a **mesma origem, empresa, serviço e política**. A equipe consegue ver por que uma restrição foi recomendada, quando expira e o que já aprendeu sobre aquela origem.

## Experimentar

Na raiz do repositório, com Node.js 24:

```sh
npm ci
npm run build
npm run demo:hub
```

A demo inicia uma aplicação HTTP, um hub MCP e uma instância descartável de PostgreSQL embarcado (PGlite). Um papel de aplicação tenta uma leitura ordinária de uma tabela para a qual não tem permissão. O banco devolve SQLSTATE `42501`. Uma visita prévia da mesma sessão à isca completa a correlação. A sessão recebe HTTP 429 e outra sessão continua com HTTP 200. A demo reabre o banco de estado e o servidor, consulta os recibos por MCP, libera o falso positivo com a credencial de operador e verifica o caso ChainBreak de pagamentos pelo mesmo endpoint.

## Subir uma instância com chave

Use uma instância por par empresa/serviço, um volume SQLite local persistente e uma conta de sistema dedicada. Escolha um diretório novo fora do repositório. O primeiro comando gera a política e cinco chaves Bearer aleatórias, além de um segredo HMAC independente. O segundo inicia o serviço. A porta padrão é 3848, configurável com `HUB_PORT`.

```sh
npm run hub -- "$HOME/scriptkitty-piloto" --init minha-empresa checkout checkout
npm run hub -- "$HOME/scriptkitty-piloto"
```

O último argumento do comando de inicialização identifica a base PostgreSQL aceita pelo sensor. Se for omitido, esse sensor fica desabilitado. O serviço escuta em `http://127.0.0.1:3848/mcp`. No editor ou agente, selecione o transporte **MCP Streamable HTTP** e configure o cabeçalho `Authorization: Bearer <chave do papel>` pelo cofre de segredos do cliente. Distribua cada chave somente para o processo que precisa dela.

| Chave em `.env` | Quem usa | Operações |
| --- | --- | --- |
| `HUB_REVIEW` | Analista, assistente de consulta | `runtime.report` mostra política, sinais na última hora e episódios com evidências nos últimos sete dias |
| `HUB_DEVELOPMENT` | Agente do editor | Consulta o relatório e chama `security.chainbreak.analyze`, `security.chainbreak.get`, `security.remediation.spec` e `security.evidence.get` para os cenários registrados |
| `HUB_INGRESS` | Backend da aplicação | Consulta a decisão atual e registra visita à isca ou recusa confirmada pela autorização da aplicação |
| `HUB_POSTGRES` | Instrumentação do cliente PostgreSQL | Registra SQLSTATE `42501` da base autorizada e da requisição que originou a consulta |
| `HUB_OPERATOR` | Operador responsável | `runtime.review_episode` registra `CONFIRMED` ou `FALSE_POSITIVE` para o ID de um episódio |

O agente de desenvolvimento pode pedir `security.remediation.spec` com `analysisId`, `pathId` e `verifyInMemory: true`. No cenário de pagamentos, o MCP verifica a remoção de uma permissão em uma cópia do grafo e devolve os fluxos legítimos preservados. Para usar o hub em outra máquina, termine TLS no ingresso privado da empresa, configure o encaminhamento de Host para o loopback e mantenha as chaves no backend. O serviço não é uma função estática da Vercel.

## Instrumentar o tráfego real do backend

A integração usa a identidade de sessão que a autenticação do servidor já validou. O callback da aplicação mantém a autorização e a resposta normal. No ramo de uma recusa de política relevante, `await reportDenial()` registra o sinal. Em `LAB_ENFORCE`, esse ramo pode devolver à origem um cabeçalho `Link` para a isca junto com a resposta 403. A isca só responde a GET ou HEAD em uma rota reservada. O corpo é estático e não consulta a aplicação nem o banco.

```js
import { createServer } from 'node:http';
import { createDefenseSensor, ingressSource, protectHubHttp } from '@script-kitty/security-actions';

const endpoint = 'http://127.0.0.1:3848/mcp';
const ingress = createDefenseSensor(endpoint, process.env.HUB_INGRESS);
const dbSensor = createDefenseSensor(endpoint, process.env.HUB_POSTGRES);

// authenticatedSession, accessPolicy, serveCheckout e pool pertencem à aplicação hospedeira.
const sourceFor = req => ingressSource(req, 'SESSION', authenticatedSession(req)?.id);

const handler = protectHubHttp({
  sensor: ingress,
  decoyPath: '/inventory/archive',
  resolveSource: sourceFor,
  async application(req, res, reportDenial) {
    if (!authenticatedSession(req)) return res.writeHead(401).end();
    if (!accessPolicy.allows(req)) {
      await reportDenial();
      return res.writeHead(403).end();
    }
    return serveCheckout(req, res);
  },
});
createServer(handler).listen(3000, '127.0.0.1');

async function paymentSummary(req) {
  try {
    return await pool.query('SELECT total FROM payment_summary');
  } catch (driverError) {
    const source = sourceFor(req);
    if (source) {
      try { await dbSensor.postgres(source, 'checkout', driverError); }
      catch { console.error('Sensor de auditoria PostgreSQL indisponível'); }
    }
    throw driverError;
  }
}
```

O sensor deve receber o erro do driver no servidor. Só transmite o código de privilégio insuficiente, o nome da base configurada, a identidade de origem e os identificadores da observação. O hub guarda o pseudônimo HMAC, carimbos de tempo e tipo de sinal. Texto da consulta, linhas de resultado e mensagem do banco ficam fora dos recibos. Esse conector cobre consultas instrumentadas pelo backend. Conexões administrativas diretas e outros bancos precisam de coletores próprios.

## Política, memória e disponibilidade

- A política inicial em `policy.json` usa `OBSERVE`. Nesse modo o relatório registra recomendações, a rota reservada devolve 404 e a autorização da aplicação continua decidindo o acesso. O ensaio com `LAB_ENFORCE` serve a isca e aplica 429 com `Retry-After`. Um sinal isolado não restringe a origem. São necessários a isca e pelo menos uma recusa, em qualquer ordem, dentro de `correlationSeconds`.
- `identityMode: "SESSION"` é o padrão. Para um serviço **diretamente** conectado ao cliente, a empresa pode optar por `DIRECT_IP` e usar o mesmo modo em `ingressSource`. O IP vem do socket da aplicação. A contenção vale no ingresso instrumentado. NAT e proxies compartilham IPs entre usuários, então prefira sessões nesses ambientes. Cabeçalhos encaminhados pelo cliente não participam da decisão.
- No modo opcional `SESSION_AND_DIRECT_IP`, os dois sinais precisam vir da mesma combinação de sessão autenticada e IP direto. Depois da correlação, tanto a sessão em outro IP quanto o IP original após logout ficam restritos até o mesmo vencimento. Uma revisão de falso positivo libera as duas restrições daquele episódio. Use esse modo somente quando compartilhar IP for aceitável para a política da empresa.
- Escolha `blockSeconds` entre 1 e 300. Repetições conservam o vencimento. Cada episódio referencia a visita e a recusa que o abriram. Um falso positivo revisado libera o episódio e sinaliza a próxima recorrência para revisão de política. O número de episódios eleva a prioridade após `reviewAfterEpisodes`. Esse aprendizado usa histórico e vereditos locais, com retenção de sete dias.
- O processo lê alterações da política a cada cinco segundos e também responde a SIGHUP. Uma edição inválida preserva a última política válida. Uma mudança válida de configuração inicia uma nova geração de correlação e conserva o histórico. O operador controla o arquivo e a atualização do binário. Reiniciar com o mesmo volume, chaves e política preserva as restrições vigentes.
- O serviço de exemplo para systemd usa o checkout compilado em `/opt/scriptkitty`, Node 24 no PATH da unidade e o usuário/grupo `scriptkitty`. Inicialize o diretório privado `/var/lib/scriptkitty/hub` como esse usuário antes de ativar a unidade. Ela configura reinício após falha. A instância única precisa de disco local, cópia de segurança protegida da memória e das chaves e monitoramento de espaço e disponibilidade. [Unidade systemd](../deploy/scriptkitty-hub.service)
- O middleware aguarda o hub por até dois segundos. Se a decisão de uma origem identificada estiver indisponível, o ingresso responde 503. Antes de colocar o serviço no caminho de tráfego, meça latência, taxa de erros, falsos positivos e o efeito da indisponibilidade sob a carga do cliente. Um relatório sem observações significa ausência de telemetria naquela janela.

## Limites da versão

A contenção, a expiração e o aprendizado por revisão funcionam no ingresso integrado. A versão testada mantém a aplicação em laboratório. Alta disponibilidade entre regiões, aplicação de regras no WAF da empresa, atualização autônoma do executável e operação 24/7 em infraestrutura de cliente ainda exigem implementação ou validação. A oferta da isca usa uma rota HTTP estática. O endpoint do hub publica ferramentas defensivas de desenvolvimento e runtime.
