# Dados sensíveis na resposta das rotas

Em `SERVICE_MODE=production`, o MCP tem a ferramenta `security.routes.review_responses` (`scriptkitty_routes_review_responses` em `/agent/mcp`). O assistente de IA do cliente lê o código na máquina do cliente, envia os nomes dos campos que cada rota devolve e recebe avisos como "`GET /api/pedidos/:id` devolve um CPF em `cliente.cpf`". A demonstração pública (`lab`) não oferece essa ferramenta.

## Chamada

```json
{
  "name": "security.routes.review_responses",
  "arguments": {
    "inventoryId": "loja-api",
    "routes": [
      {
        "path": "/api/pedidos/:id",
        "methods": ["GET"],
        "authenticated": true,
        "responseFields": ["id", "total", "cliente.cpf", { "name": "cliente.documento", "contains": "cpf" }]
      }
    ]
  }
}
```

| Campo | Regra |
| --- | --- |
| `inventoryId` | 1 a 63 letras minúsculas, dígitos, ponto, sublinhado ou hífen |
| `routes` | 1 a 400 rotas; `path`, `methods` e `kind` (opcional) como no [inventário do gate](GATE_ANTI_VARREDURA.md) |
| `authenticated` | Se a rota exige login. Sem esse campo, ela é avaliada como pública |
| `responseFields` | Até 200 nomes por rota e 5.000 por chamada; objetos com ponto (`cliente.cpf`) e listas com `[]` |
| `contains` | Opcional, quando o nome não diz o que o campo guarda: um dos tipos abaixo ou `not_sensitive` |
| `masked` | Opcional: o valor já sai mascarado |

Tipos: `password`, `secret`, `session_token`, `card_security_code`, `card_number`, `cpf`, `identity_document`, `bank_account`, `health`, `special_category`, `birth_date`, `income`, `email`, `phone`, `address`.

**Envie só nomes, nunca valores.** Um CPF, e-mail ou número no lugar do nome é recusado com `INPUT_INVALID`, sem repetir o que foi recebido. Permissão `security:analyze`; custo de 2 unidades.

## Gravidade

| Gravidade | Quando |
| --- | --- |
| `CRITICAL` | Senha ou hash, segredo, chave, token de acesso ou código de segurança do cartão |
| `HIGH` | Número completo de cartão; qualquer dado pessoal da lista em rota pública ou sem `authenticated` |
| `ATTENTION` | Dado pessoal em rota com login; token em rota de login; chave ou token na rota `POST` que os cria |
| `VERIFY` | O nome não basta (`documento`, `token`), o objeto veio sem os campos (`cliente`) ou o contato parece ser de empresa (`loja.telefone`) |

## Resposta

- `status`: `EXPOSURE_FOUND`, `REVIEW_NEEDED` (só itens a verificar ou rota sem campos) ou `NO_KNOWN_PATTERN`. Não existe "aprovado".
- `findings`: até 500 avisos, dos mais graves para os menos graves, com rota, campo, motivo e o que fazer. `counts` traz o total e `truncated` avisa quando há mais.
- `notAlerted`: campos que pareciam sensíveis e foram silenciados por `masked`, pelo próprio nome (`cpfMasked`) ou por `not_sensitive`, para uma pessoa poder discordar.
- `routesWithoutFields`: rotas que vieram sem campos e não foram avaliadas.

## O que ela não faz

- Não chama a rota nem recebe a resposta real. O resultado vale para o que foi enviado.
- Não encontra um dado sensível com nome sem relação (`campo7`), a menos que `contains` seja informado.
- Não avisa sobre nome de pessoa, endereço IP ou localização.
- Não verifica se um usuário consegue ler o registro de outro trocando o `:id`.
- Não guarda nada (`stored: false`) e não altera nada: as travas de merge, deploy e execução externa continuam valendo.
