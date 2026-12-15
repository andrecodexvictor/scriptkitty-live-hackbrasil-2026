# Assinatura pelo site e cobrança pelo Asaas

Em `SERVICE_MODE=production`, com a [área do cliente](AREA_DO_CLIENTE.md) ligada, uma empresa pode assinar o plano Time ou o plano Empresa pelo site, sem o operador. A cobrança é feita pelo Asaas.

**Estado:** em piloto. O fluxo foi testado só com um Asaas simulado. Nenhuma chamada foi feita à API real do Asaas, nem no ambiente de testes dele.

## Como funciona

1. A pessoa abre `/assinar`, escolhe o plano e o ciclo, informa o nome da empresa, o CNPJ ou CPF e o e-mail, e aceita os termos.
2. O servidor envia um link de confirmação ao e-mail. O link vale 24 horas e funciona uma vez. Até aqui nada foi criado no Asaas nem no servidor.
3. A pessoa abre o link, confere o resumo (plano, valor, dias de teste, vencimento da primeira fatura) e confirma. Abrir o link não cria nada; só o botão cria.
4. O servidor cria o cliente e a assinatura no Asaas, depois a conexão, o plano e o primeiro acesso à área do cliente. Um link de entrada é enviado ao e-mail.
5. A primeira fatura vence no fim do teste. O Asaas avisa o cliente e hospeda a página de pagamento, onde ele escolhe Pix, boleto ou cartão.

| Plano | Mensal | Anual (10 meses) | Teste |
| --- | --- | --- | --- |
| Time | R$ 490 | R$ 4.900 | 7 dias |
| Empresa | R$ 1.990 | R$ 19.900 | 14 dias |

O plano Enterprise continua por contrato, fora do site.

## Pagamento, atraso e cancelamento

- **Dados de cartão não passam pelo servidor.** A assinatura é criada sem forma de pagamento definida, e a escolha acontece na fatura do Asaas.
- **Pagamento confirmado** deixa a assinatura em dia.
- **Fatura vencida** fica em atraso. Passados 7 dias do vencimento sem pagamento, o acesso é suspenso: as chaves param de funcionar. O pagamento reativa o acesso.
- **Estorno ou contestação** suspende o acesso na hora.
- **Cancelamento** é feito pelo cliente na área do cliente. A assinatura é removida no Asaas (as faturas em aberto somem, as pagas ficam), o acesso termina na hora e não há devolução automática.
- **Suspensão feita pelo operador** no painel admin não é desfeita por um pagamento.

O painel admin mostra a situação da assinatura de cada cliente na seção "Área do cliente". A criação da assinatura, a suspensão por atraso e o cancelamento entram na auditoria do cliente.

## Avisos do Asaas (webhook)

O Asaas avisa o servidor em `POST /api/billing/asaas`.

- O cabeçalho `asaas-access-token` precisa ser igual ao token configurado. Sem ele, a resposta é `401`.
- O conteúdo do aviso é só uma pista. O servidor relê o pagamento na API do Asaas antes de mudar qualquer coisa, então um aviso forjado não libera acesso.
- Cada aviso é aplicado uma vez, pelo identificador dele. Se o Asaas não puder ser consultado, o servidor responde `500` e o Asaas reenvia.
- Só valem pagamentos de assinaturas criadas por este servidor.

No painel do Asaas, cadastre o webhook com o endereço `https://SEU_DOMINIO/api/billing/asaas`, o mesmo token de `ASAAS_WEBHOOK_TOKEN` e os eventos de cobrança e de assinatura.

## Configuração do servidor

| Variável | Observação |
| --- | --- |
| `ASAAS_API_KEY` | Liga a assinatura pelo site. Marque como secreta |
| `ASAAS_WEBHOOK_TOKEN` | 32 caracteres ou mais, sem espaços, diferente da chave da API. Marque como secreta |
| `ASAAS_ENV` | `sandbox` (padrão) ou `production`. Só `production` cobra dinheiro de verdade |

Exige a área do cliente (`PORTAL_SECRET`, `PUBLIC_BASE_URL`, `RESEND_API_KEY`, `RESEND_FROM`). Com algo faltando, ou com uma chave de um ambiente e `ASAAS_ENV` de outro, o servidor recusa iniciar. No ambiente de testes, as páginas avisam que nenhuma cobrança real é feita.

Sem `ASAAS_API_KEY`, `/assinar` mostra a página estática da vitrine, que leva ao contato com a equipe, e o webhook não existe.

## Proteções

- A página responde do mesmo jeito para qualquer e-mail ou documento: quem já é cliente recebe um e-mail, e nada é revelado na tela.
- Um CNPJ ou CPF com assinatura ativa não abre outra; isso também limita o teste grátis a uma vez por documento.
- CNPJ e CPF são conferidos pelos dígitos verificadores, incluindo o CNPJ alfanumérico.
- No máximo 3 pedidos por e-mail a cada hora e 10 envios por origem a cada 15 minutos.
- Se o Asaas falhar na confirmação, o link continua valendo e nenhuma conta é criada. Se a criação da conta falhar depois do Asaas, a assinatura é removida no Asaas.
- Só endereços de fatura do próprio Asaas são mostrados ao cliente.

## Antes de cobrar de verdade

1. Rodar o fluxo inteiro no ambiente de testes do Asaas (cadastro, fatura, pagamento, atraso, cancelamento) e registrar o resultado.
2. Conferir se a fatura sem forma de pagamento definida oferece Pix, boleto e cartão como esperado.
3. Revisar os [termos de uso](../vercel-app/scripts/pages.mjs) e a política de privacidade com um advogado e incluir a razão social e o CNPJ de quem presta o serviço.
4. Trocar o contato da vitrine (hoje uma página pública de issues) por um e-mail ou formulário.

## Limites conhecidos

- Não há troca de plano nem de ciclo pelo site; é preciso cancelar e falar com a equipe.
- Quem cancelou não consegue assinar de novo sozinho com o mesmo e-mail.
- Não há nota fiscal emitida pelo servidor.
- Reembolso é manual, pelo painel do Asaas.
- Preços em dólar da vitrine em inglês são só referência: a cobrança é em reais e exige CNPJ ou CPF.
- A página de assinatura é só em português.
