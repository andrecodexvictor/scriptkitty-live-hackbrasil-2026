# Gate anti-varredura

O PatchCat monta, para um app analisado, um gate que encarece e contém a varredura de rotas. Depois prova em LAB que o gate contém o scanner sem afetar o cliente legítimo. As ideias vêm do Cerberus, a pilha de segurança do Rafael, e foram reescritas do zero no `runtime-guardian` para a final (veja o `PROVENANCE.md`).

O código está em [`packages/runtime-guardian/src/scan-gate/`](../packages/runtime-guardian/src/scan-gate/). As ações MCP ficam em [`packages/security-actions/src/capabilities.ts`](../packages/security-actions/src/capabilities.ts).

## Como decide

| Situação | Ação recomendada | Resposta HTTP |
| --- | --- | --- |
| Caminho isento (webhook, health check), arquivo para robôs (`robots.txt`, `sitemap.xml`, `llms.txt`) ou endpoint do gate | Passa sem pontuar | A do app |
| Caminho que só scanner pede (`/.env`, `/.git/`, `wp-login.php`, `*.sql`…) | Isca, com +8 pontos | 200 com conteúdo falso |
| Pontuação abaixo de 3 (modos `OBSERVE` e `SUSPECT`) | Passa | A do app |
| Pontuação de 3 em diante, sem passe válido | Prova de trabalho | 403: página do desafio ou JSON `pow_required` |
| Passe válido, preso ao mesmo sujeito e navegador, de nível suficiente | Passa | A do app |
| Pontuação de 60 em diante | Restrição temporária e recomendação de bloqueio para uma pessoa | 429 com `Retry-After` |

A pontuação cai pela metade a cada 10 minutos. Os pontos vêm de:

| Sinal | Pontos |
| --- | --- |
| Isca | +8 |
| Token forjado | +4 |
| Ferramenta de varredura no User-Agent | +3 |
| Solução errada, repetida ou de outro sujeito | +2 |
| 404 ou 405 | +1 |
| 400 ou desafio servido | +0,5 |
| Mais de 30 caminhos em 60 s, com a maioria 404 | +5, uma vez por janela |

A escada vai do nível 0 (14 bits, ~10 ms num celular) ao nível 5 (28 bits, ~2 min, passe de uso único). Conferir uma solução custa um único SHA-256.

## Modos

- **`OBSERVE`** (padrão): nada muda para o visitante. As decisões viram recomendações e contadores.
- **`SUSPECT`**: só quem tem pontuação resolve o desafio.
- **`ALL`**: todo navegador sem passe resolve uma vez.

A ordem de ativação recomendada é `OBSERVE` por 24 h, depois `SUSPECT` e, só em apps usados por pessoas no navegador, `ALL`.

## Quem é o sujeito

- **Sessão autenticada:** correlacionada por pseudônimo HMAC de tenant, serviço e sujeito, sem IP nem User-Agent, como no restante do Runtime Guardian.
- **Tráfego sem identidade:** o endereço de rede conta só quando o chamador o tirou de um proxy em que confia. O passe fica preso ao bloco /24 (IPv4) ou /48 (IPv6).
- **O resto** cai num balde comum: é pontuado e nunca fica isento (falha fechada).

## Planejar e verificar

- `security.gate.plan` lê o inventário de rotas e devolve a especificação:
  - rotas protegidas e modo;
  - isenções (rotas de máquina e health checks);
  - iscas que não colidem com rotas reais. Uma rota declarada que termina em sufixo de isca (`/export.sql`, `/exports/:id.sql`) ou em parâmetro livre (`/arquivos/:nome`) chega à aplicação; o mesmo sufixo em caminho não declarado continua isca. Uma rota só de parâmetros (`/:slug`) não conta, porque desligaria as iscas por sufixo em toda a raiz;
  - escada, fases e trechos de configuração (Node e nginx `auth_request`).
- `security.gate.verify` recalcula a especificação no servidor e roda tráfego sintético em memória, com relógio fixo. Os perfis são scanner, sessão legítima, outro tenant, robô de busca e um cliente que resolve o desafio.
  - O resultado é `VERIFIED_IN_LAB` só quando o scanner é desafiado e depois restrito, e os outros perfis recebem respostas de sucesso.
  - O recibo traz uma raiz Merkle e `releaseDecision: PENDING_HUMAN_APPROVAL`.
- Os inventários ficam numa lista fechada em [`fixtures/gate-lab/`](../fixtures/gate-lab/):
  - `lab-app`: as rotas reais do app de LAB;
  - `payments-portal`: um portal sintético, marcado como tal.

## Com as rotas do cliente (`production`)

No modo `production` o cliente envia o próprio inventário de rotas, em vez de escolher um inventário de LAB:

- `security.gate.plan_inventory` devolve um resumo do plano para as rotas enviadas.
- `security.gate.verify_inventory` refaz o plano e roda o mesmo tráfego sintético, em memória.

Entrada das duas:

```json
{
  "inventoryId": "loja-api",
  "targetMode": "SUSPECT",
  "routes": [
    { "path": "/", "methods": ["GET"], "kind": "page" },
    { "path": "/healthz", "methods": ["GET"], "kind": "health" },
    { "path": "/webhooks/pix", "methods": ["POST"], "kind": "machine" },
    { "path": "/api/pedidos/:id", "methods": ["GET"], "kind": "api", "authenticated": true }
  ]
}
```

| Campo | Regra |
| --- | --- |
| `inventoryId` | 1 a 63 letras minúsculas, dígitos, ponto, sublinhado ou hífen |
| `routes` | 1 a 400 rotas |
| `path` | Caminho absoluto de até 200 caracteres; `:nome` marca um parâmetro |
| `methods` | `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` |
| `kind` | `page` (navegador), `api`, `machine` (webhook, parceiro) ou `health` |
| `authenticated` | Opcional: a rota já exige sessão no servidor |

O que o cliente recebe:

| Resposta | Vem | Fica no servidor |
| --- | --- | --- |
| Plano (`spec`) | Como cada rota é tratada, isenções, arquivos para robôs, fases, comportamento em falha e problemas nas rotas | Iscas, escada, teto, tempo de restrição e trechos de configuração |
| Verificação | Resultado, itens conferidos e, por perfil, se foi desafiado, se foi restrito e se só recebeu sucesso | Em que requisição o scanner foi contido e contadores do gate |

Um caminho de isca que coincide com uma rota enviada sai da lista de iscas, e a resposta não avisa a coincidência: o aviso permitiria descobrir as iscas enviando caminhos candidatos. O `specSha256` identifica o plano completo no servidor e liga o plano à verificação; não dá para recalculá-lo a partir do resumo.

O que vale saber:

- **Nada é guardado.** O inventário é usado na chamada e descartado; a resposta traz `stored: false` e `dataSource: 'CUSTOMER_INVENTORY'`.
- **Nada é executado nos sistemas do cliente.** A verificação é tráfego sintético contra a especificação, dentro do servidor. `VERIFIED_IN_LAB` diz que o plano contém o scanner simulado sem afetar os outros perfis; não diz como o app publicado se comporta.
- **O resultado depende do inventário.** Uma rota que ficou de fora não é protegida nem isenta, e pode até virar isca se coincidir com um caminho de scanner.
- **Recusa sem eco.** Inventário fora do formato volta `INPUT_INVALID` com o campo e o tipo de erro, nunca o valor recebido.
- Permissão `security:analyze`; custo de 2 unidades no plano e 5 na verificação.
- A verificação roda numa thread separada, sem acesso às variáveis de ambiente do servidor. Rodam até 2 por vez e até 16 esperam; acima disso o pedido é recusado na hora. Passou de 15 s, contando a espera, a thread é encerrada.
- As ferramentas `security.gate.plan` e `security.gate.verify`, dos inventários de LAB, continuam fora do modo `production`.

Se o gate não responde, o veredito do ScriptKitty é `INCONCLUSIVE`, nunca `PASS`. Deixar o tráfego passar com o gate fora do ar é uma decisão do cliente, registrada na especificação.

## Usar num servidor Node

```js
import { ScanGate, protectWithScanGate } from '@script-kitty/runtime-guardian/scan-gate';

const gate = new ScanGate({ key: Buffer.from(process.env.SCAN_GATE_KEY_HEX, 'hex'), mode: 'OBSERVE', exemptPaths: ['/healthz'] });
const handler = protectWithScanGate({
  gate,
  resolveSubject: (req) => resolveTrustedSubject(req), // sessão primeiro; endereço só de proxy confiável
  handleApplication: (req, res) => app(req, res),
});
```

O adaptador serve `/__gate/worker.js`, `/__gate/verify` e, opcionalmente, `/__gate/stats`, que traz só contagens, sem endereços nem pseudônimos.

## Limites

- O estado fica em memória, por processo. Várias réplicas precisam de um estado compartilhado antes de aplicar bloqueios.
- A prova de trabalho encarece a varredura, mas não para quem tem GPU e disposição. Ela não substitui a correção das falhas do app.
- A demo pública usa os inventários de LAB. Em `production` o plano e a verificação usam as rotas enviadas pelo cliente, mas aplicar o gate no app dele continua sendo um piloto, com aprovação humana.

## Testes

```bash
npm test --workspace=packages/runtime-guardian      # tests/scan-gate.test.mts
npm test --workspace=packages/security-actions      # ações MCP do gate
node scripts/generate-gate-receipt.mjs              # recibo da vitrine
```
