---
name: scriptkitty-web
description: Faça uma revisão defensiva de navegador e fronteiras web a partir de artefatos autorizados.
---

# Navegador e fronteiras web

## Entradas

Código renderizado, cabeçalhos fornecidos e configuração de sessão.

## Revisão

1. Confirme o componente, o ambiente, a revisão e os artefatos disponíveis. Registre lacunas de inventário antes de concluir.
2. Revise escape e inserção de HTML, política de conteúdo, cookie de sessão, CORS, proteção de alterações de estado e separação de cache por usuário. Confirme os atributos em respostas de teste já capturadas.
3. Classifique cada item pela condição observada. Vincule a fonte e o proprietário. Quando faltar evidência, use `INCONCLUSIVE` ou `NOT_CONFIGURED` conforme o caso.

## Entrega

Achados por fronteira do navegador e correções localizadas. Proponha alterações em rascunho para a pessoa responsável.
