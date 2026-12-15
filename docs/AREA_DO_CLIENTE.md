# Área do cliente (`/conta`)

Em `SERVICE_MODE=production`, cada empresa cliente tem uma área própria para acompanhar o consumo e cuidar das próprias configurações, sem depender do operador.

A demonstração pública (`lab`) não tem área do cliente.

## O que a pessoa faz ali

- **Consumo do mês:** unidades usadas e restantes do plano, e as 20 chamadas mais recentes (quando, qual ferramenta, resultado e custo).
- **Chaves de acesso:** cria chaves para ligar assistentes de IA ao servidor, escolhendo validade e permissões, e revoga as que não usa mais. A chave aparece uma única vez, na criação. Cada empresa pode ter até 10 chaves ativas.
- **Linear e Slack:** cadastra o e-mail de quem aprova as entregas, a chave e o ID do time do Linear, e o token e o ID do canal do Slack. As credenciais ficam cifradas e não são exibidas de novo. Veja [entregas com aprovação](ENTREGAS_COM_APROVACAO.md).
- **Assinatura:** quando a empresa assinou pelo site, vê a situação, o próximo vencimento e o link da fatura no Asaas, e pode cancelar. Veja [cobrança pelo Asaas](COBRANCA_ASAAS.md).
- **Pessoas com acesso:** vê quem mais da empresa pode entrar.

## Como a pessoa entra

1. O operador cadastra o e-mail dela no painel admin, na seção "Área do cliente". Quem assina pelo site já entra com o e-mail do cadastro.
2. Em `/conta`, ela informa o e-mail e recebe um link.
3. O link vale 15 minutos e só pode ser usado uma vez. Abrir o link não abre a sessão; só o botão "Entrar" abre. Assim, leitores de e-mail que abrem links sozinhos não gastam o link.
4. A sessão dura 12 horas naquele navegador.

Não há senha. A segurança do acesso é a da caixa de e-mail da pessoa.

## Regras

- **Uma empresa por e-mail.** Um e-mail acessa a área de um só cliente. Cada cliente pode ter até 10 pessoas.
- **Isolamento.** A empresa da sessão vem sempre do cadastro no servidor. Nenhum formulário escolhe de qual cliente são os dados, e uma chave de outra empresa não pode ser revogada dali.
- **A página não revela quem é cliente.** Pedir o link com um e-mail desconhecido mostra a mesma resposta e não envia nada.
- **Limites.** No máximo 3 links por e-mail a cada 15 minutos e 5 pedidos de link por origem a cada 15 minutos.
- **Formulários protegidos.** Cada formulário leva um valor da sessão, e envios vindos de outro site são recusados.
- **Remoção imediata.** Remover uma pessoa no painel admin encerra as sessões e os links pendentes dela.
- **Registro.** Criar ou revogar uma chave e salvar ou remover destinos entram na auditoria do cliente.
- **Conta suspensa.** Com a conexão suspensa, a pessoa ainda entra e vê os dados, mas as chaves não funcionam e não é possível criar novas.

## Configuração do servidor

| Variável | Observação |
| --- | --- |
| `PORTAL_SECRET` | Pelo menos 32 caracteres. Liga a área do cliente. Marque como secreta |
| `PUBLIC_BASE_URL` | Endereço público `https://` do servidor, usado nos links de acesso |
| `RESEND_API_KEY` | Chave da conta que envia os e-mails |
| `RESEND_FROM` | Remetente verificado |

Também exige as chaves gerenciadas (`MCP_KEY_HASH_SECRET` e `MCP_ACCESS_DB_PATH`). Com `PORTAL_SECRET` definido e algo faltando, o servidor recusa iniciar. A seção do Linear e do Slack só aparece se as entregas estiverem ligadas (`INTEGRATIONS_SECRET`).

## Limites conhecidos

- Só o operador inclui e remove pessoas; o cliente não convida colegas sozinho.
- Não há segundo fator de autenticação.
- O histórico mostra as 20 chamadas mais recentes, sem filtro nem exportação.
- A página é só em português.
