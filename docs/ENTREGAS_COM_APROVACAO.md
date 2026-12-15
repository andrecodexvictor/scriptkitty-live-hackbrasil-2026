# Entregas no Linear e no Slack com aprovação humana

Em `SERVICE_MODE=production`, um cliente de IA conectado ao MCP pode pedir que um achado vire uma tarefa no Linear e um aviso no Slack **do próprio cliente**. O pedido não envia nada. Uma pessoa do cliente recebe um e-mail, confere o conteúdo numa página e decide.

A demonstração pública (`lab`) não tem essas ferramentas nem a página de aprovação.

## Fluxo

1. O cliente cadastra, na [área do cliente](AREA_DO_CLIENTE.md), o e-mail de quem aprova e as credenciais do Linear e do Slack. O operador também pode fazer isso pelo painel admin.
2. O cliente de IA chama `security.deliveries.propose` com `analysisId` e `pathId`. A resposta traz o pedido com status `PENDING_HUMAN_APPROVAL`. O link de aprovação não aparece na resposta.
3. A pessoa aprovadora recebe um e-mail com o link. A página mostra o destino (time do Linear, canal do Slack) e o texto exato que será enviado.
4. Ao aprovar, o servidor cria a tarefa e envia o aviso. Ao recusar, nada sai.
5. `security.deliveries.list` mostra o resultado de cada pedido.

## Regras

- **Só o formulário decide.** Abrir o link não aprova nada; leitores de e-mail que abrem links automaticamente não disparam a entrega.
- **Uso único.** Depois de aprovado, recusado ou expirado, o pedido não muda mais.
- **Validade de 72 horas.** Pedido vencido vira `EXPIRED` e nada é enviado.
- **Um e-mail por achado.** Repetir o pedido do mesmo achado enquanto ele está pendente devolve o pedido existente, sem novo e-mail. Cada cliente tem no máximo 20 pedidos pendentes.
- **Falha segura.** Se o e-mail de aprovação não puder ser enviado, o pedido fica `FAILED` e nada é entregue.
- **O que continua bloqueado.** Nenhuma entrega fecha tarefas. Merge, deploy e aplicação automática de correções seguem bloqueados, com ou sem aprovação.
- **Plano.** O plano Comunidade não inclui integrações; o pedido é recusado.
- **Permissão da chave.** Propor exige `security:remediate`; listar exige `security:read`.
- **Registro.** O pedido e a decisão (aprovada ou recusada) entram na auditoria do cliente.

## Credenciais do cliente

- Ficam em `deliveries.sqlite`, dentro de `SERVICE_DATA_DIR`, cifradas com AES-256-GCM a partir de `INTEGRATIONS_SECRET`.
- Nenhuma rota devolve as credenciais. O painel mostra só o e-mail aprovador, o ID do time e o ID do canal.
- Trocar `INTEGRATIONS_SECRET` torna as credenciais guardadas ilegíveis; será preciso cadastrá-las de novo.
- Use credenciais com o menor alcance possível: no Slack, um bot com `chat:write` no canal de destino; no Linear, uma chave de uma conta de serviço com acesso só ao time de destino.

## Configuração do servidor

| Variável | Observação |
| --- | --- |
| `INTEGRATIONS_SECRET` | Pelo menos 32 caracteres. Liga as entregas. Marque como secreta |
| `PUBLIC_BASE_URL` | Endereço público `https://` do servidor, usado nos links de aprovação |
| `RESEND_API_KEY` | Chave da conta que envia os e-mails de aprovação |
| `RESEND_FROM` | Remetente verificado, por exemplo `ScriptKitty <aprovacao@seudominio.com>` |

Com `INTEGRATIONS_SECRET` definido e qualquer uma das outras três faltando, o servidor recusa iniciar. Sem `INTEGRATIONS_SECRET`, as entregas ficam desligadas e as ferramentas não são oferecidas.

## Limites conhecidos

- Se o cadastro for feito pelo operador no painel admin, ele vê as credenciais ao digitá-las. Pela área do cliente, o operador não as vê.
- A aprovação é de quem tem o link. Quem tiver acesso à caixa de e-mail do aprovador pode aprovar.
- Não há reenvio do e-mail: se ele se perder, espere o pedido expirar ou remova e recadastre os destinos.
- Só Linear e Slack. O e-mail é usado apenas para a aprovação, não como destino de alertas.
