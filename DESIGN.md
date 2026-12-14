# DESIGN.md — ScriptKitty Live

Sistema visual do produto (vitrine `vercel-app` e console `apps/ui`). Substitui a seção visual antiga do `AGENTS.md`.

## Princípio

Um produto de segurança para comprar, não um protótipo de hackathon. A tela é quase preta e calma; o verde-menta aparece só onde há ação ou resultado; o produto funcionando (grafo, diff, comando, recibo) é a ilustração. Nada de enfeite que não seja o próprio produto.

## Cor

Tema escuro é o padrão; o claro existe e usa os mesmos nomes de token.

| Token | Escuro | Uso |
| --- | --- | --- |
| `--bg` | `oklch(0.135 0.003 155)` | fundo da página |
| `--surface` | `oklch(0.172 0.004 155)` | painéis, cartões |
| `--surface-subtle` | `oklch(0.205 0.004 155)` | cabeçalho de tabela, campo, chip |
| `--surface-hover` | `oklch(0.240 0.005 155)` | hover |
| `--ink` | `oklch(0.970 0.003 155)` | texto principal |
| `--ink-secondary` | `oklch(0.800 0.006 155)` | texto de apoio |
| `--ink-muted` | `oklch(0.660 0.008 155)` | legendas, metadados |
| `--border` | `oklch(0.270 0.005 155)` | fio de 1px |
| `--border-strong` | `oklch(0.360 0.006 155)` | fio em destaque, borda de campo |
| `--primary` | `#9cf3a7` | ação principal, resultado positivo, link |
| `--primary-hover` | `#b9f7c1` | hover da ação |
| `--primary-tint` | `#16261c` | fundo de item ativo |
| `--on-primary` | `oklch(0.135 0.003 155)` | texto sobre o verde |
| `--status-ok / -warn / -risk` | esmeralda / âmbar / coral (com `-bg` e `-border`) | estados |
| `--accent-violet` | `oklch(0.723 0.144 290)` | só em dados (grafo, mascote) |

Regras: uma única cor de ação (verde-menta). Coral é só risco, âmbar é só "revisão pendente". Sem texto em degradê, sem brilho neon, sem vidro decorativo.

## Tipografia

- **Display:** `Source Serif 4` (opsz 60, peso 400–500, tracking −0.025em). Só em `h1`/`h2` de página e de seção e em números grandes de preço.
- **Texto e interface:** `Geist` (400/500/600).
- **Código e dados:** `Geist Mono` com `tabular-nums`. Mono só para código, identificadores, hashes e medidas.
- Nunca `Inter`. Corpo 15–16px, linha 1.6, medida máxima 68ch.

## Forma

- Raio: 8px em controles, 12px em painéis e cartões (máximo), 999px só em chips de estado.
- Borda de 1px (`--border`) no lugar de sombra. Sombra só em elemento flutuante (menu, toast), com deslocamento e desfoque.
- Botão primário: fundo `--primary` (verde-menta) com texto escuro. Secundário: transparente com fio de 1px.
- Altura de controle: 36px (compacto 30px, grande 44px). Alvo de toque mínimo de 44px no celular.
- Sem pontos de janela do macOS falsos, sem faixa colorida lateral em cartão, sem emoji em botão, aba ou título.

## Movimento

`cubic-bezier(0.23, 1, 0.32, 1)`, 140–320ms. Um momento autoral por tela (o traçado do caminho no grafo). Tudo respeita `prefers-reduced-motion`.

## Voz

Português do Brasil claro e direto; inglês equivalente. Sem codinomes internos no texto de produto. Toda afirmação segue `docs/CLAIMS_MATRIX.md`: modo laboratório, dados sintéticos, aprovação humana obrigatória.
