# Executar a demonstração e o hub privado

## Servidor web com MCP

Use Node.js 24 e npm na raiz. Os comandos abaixo usam um shell POSIX. A variável `UI_BASE` faz o Vite gerar os caminhos do console com o prefixo correto.

```sh
npm ci
npm --prefix vercel-app ci
UI_BASE=/console/ npm run build
npm --prefix vercel-app run build
npm run demo:public
```

Abra [a demonstração](http://127.0.0.1:8080/#agentes) ou [o console](http://127.0.0.1:8080/console/?lang=pt). O endereço padrão da aplicação é `127.0.0.1:8080`. O MCP do console escuta internamente em `127.0.0.1:3847` e o catálogo de agentes usa uma segunda porta local dinâmica. Use `PORT` e `MCP_PORT` para resolver conflitos. O processo gera a credencial interna a cada inicialização.

### Conectar um agente

1. Para usar um cliente remoto, publique a imagem com servidor sob HTTPS. Um endereço de loopback só está acessível na própria máquina.
2. Na seção **WebMCP**, copie o endereço que termina em `/agent/mcp`. Em um cliente que aceite servidores MCP remotos, como o ChatGPT quando essa opção estiver disponível para a conta, cadastre a URL como Streamable HTTP. O catálogo de demonstração é público e usa apenas dados sintéticos. Não forneça chaves da empresa.
3. Confira se o cliente lista as oito ferramentas. Peça para comparar as permissões iniciais com o rollout do laboratório, testar a remoção proposta na memória e informar as operações preservadas.

| Ferramenta | Função |
|---|---|
| `scriptkitty_status` | Mostra o modo LAB, os provedores e os bloqueios de publicação. |
| `scriptkitty_chainbreak_analyze` | Calcula caminhos para o cenário de pagamentos. |
| `scriptkitty_chainbreak_get` | Recupera uma análise do laboratório. |
| `scriptkitty_judge_evaluate` | Aplica a avaliação local simulada e indica a revisão humana. |
| `scriptkitty_remediation_spec` | Propõe a remoção de uma permissão e testa em uma cópia com `verifyInMemory`. |
| `scriptkitty_evidence_get` | Consulta evidências e sua verificação. |
| `scriptkitty_audit_start` | Inicia uma auditoria do cenário autorizado. |
| `scriptkitty_audit_get` | Recupera o relatório da auditoria. |

O modo WebMCP nativo registra as ferramentas na página aberta, quando o navegador oferece a API. Um cliente remoto usa o endpoint HTTP independentemente desse recurso. A demonstração da página chama o servidor diretamente. Nenhuma conta de IA externa participa da execução de teste.

### Imagens para Coolify

```sh
docker build -f Dockerfile.live -t scriptkitty-lab .
docker run --rm --read-only --tmpfs /tmp --cap-drop ALL -p 127.0.0.1:8080:8080 scriptkitty-lab
```

Use o contexto da raiz, `Dockerfile.live`, porta 8080 e health check `/healthz` para o servidor. O contêiner roda como usuário `node`. Para servir só a apresentação estática, use o contexto `vercel-app` e o Dockerfile dessa pasta na porta 80. As respostas parciais e os erros de intervalo do vídeo usam `no-store`.

### Cerberus

O modo padrão `CERBERUS_MODE=suspect` aplica verificação do navegador conforme a pontuação. `observe` registra sinais, `off` desliga os desafios e `all` exige prova mesmo de um visitante novo. O limite por origem continua ativo nos quatro modos. Clientes MCP sem navegador não resolvem desafios JavaScript. Considere isso antes de exigir prova em todas as requisições.

Configure `CERBERUS_TRUSTED_PROXIES` apenas com os CIDRs dos proxies controlados. Sem atribuição confiável, visitantes atrás de uma rede privada podem compartilhar uma cota. `CERBERUS_CF_HEADER=auto` considera a procedência da Cloudflare. Use `never` para ignorar esse cabeçalho. `always` exige um proxy confiável que substitua o cabeçalho recebido. As iscas contêm dados fictícios. A reputação e as restrições da camada web são locais ao processo e expiram.

## Leitura por Firecrawl e agentes

A raiz entrega HTML sem depender de JavaScript. Para extrair o conteúdo, leia `/index.md` ou selecione o elemento `main` da página. Os arquivos `/llms.txt` e `/llms-full.txt` fornecem o índice e o guia. A tradução das chamadas em nomes de ferramentas pode ser conferida pelo teste de leitura em `npm run test:public`.

Em um build de publicação defina `SITE_ORIGIN` com a origem HTTPS correta, sem caminho. O build também reconhece `VERCEL_PROJECT_PRODUCTION_URL`. No Docker, use o argumento de build `SITE_ORIGIN`. Com uma origem configurada, o build gera links absolutos, a URL canônica e `/sitemap.xml`. Sem ela, o guia usa links relativos à raiz. As regras de tráfego do Cerberus continuam valendo para extratores. O modo `all` pode exigir JavaScript e impedir a leitura automatizada. O arquivo robots.txt informa preferências de rastreamento e não controla acesso.

## Hub privado

```sh
npm run demo:hub
npm run hub -- "$HOME/.scriptkitty-lab" --init empresa pagamentos pedidos
npm run hub -- "$HOME/.scriptkitty-lab"
```

O perfil começa em `OBSERVE`. Guarde `.env`, `policy.json` e o SQLite em diretório privado fora do repositório. A chave de pseudonimização é distinta das credenciais de ingresso, banco, desenvolvimento, revisão e operação. O endpoint privado padrão é `http://127.0.0.1:3848/mcp`. A unidade [systemd](../deploy/scriptkitty-hub.service) pressupõe um perfil inicializado para o usuário do serviço em `/var/lib/scriptkitty/hub`.

A aplicação precisa integrar os [sensores](../packages/security-actions/src/ingress.ts). O sensor PostgreSQL recebe erros de privilégio insuficiente do banco autorizado. O teste usa PostgreSQL embarcado. A correlação de visita à isca e recusa de acesso pode gerar contenção temporária em `LAB_ENFORCE`. O histórico fica no SQLite por sete dias. Apenas o operador registra o falso positivo que libera o episódio. O histórico orienta revisão de política e não promove regras automaticamente.

A [matriz de auditoria](REVISAO_MCP_E_GUARDRAILS.md) descreve os limites de cobertura. O desenho anterior do Coolify e do Cerberus, com contribuições de Rafael Santos Freire, serviu de referência para esta implementação local.
