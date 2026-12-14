// Origem canônica e moldura HTML das páginas pré-renderizadas.
// O endereço público é scriptkitty.live em qualquer hospedagem (inclusive a cópia da Vercel),
// para buscadores e IAs apontarem para um só lugar. SITE_ORIGIN troca o domínio, se preciso.

export const DEFAULT_ORIGIN = 'https://scriptkitty.live';

export function siteOrigin(env = process.env) {
  const configured = env.SITE_ORIGIN || DEFAULT_ORIGIN;
  const url = new URL(configured);
  if (url.protocol !== 'https:' || url.origin + '/' !== url.href) {
    throw new Error('SITE_ORIGIN must be an HTTPS origin with no credentials, path, query or fragment');
  }
  return url.origin;
}

export const esc = (value) =>
  String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

export const OG_IMAGE = '/brand/og-image.png';
export const FONTS_HREF =
  'https://fonts.googleapis.com/css2?family=Geist+Mono:wght@400;500;600&family=Geist:wght@400;500;600;700&family=Source+Serif+4:opsz,wght@8..60,400;8..60,500&display=swap';

const LOCALE = { pt: 'pt_BR', en: 'en_US' };
const HTML_LANG = { pt: 'pt-BR', en: 'en' };

/** JSON-LD seguro dentro de <script>: impede o fechamento prematuro da tag. */
export const jsonLd = (data) =>
  `<script type="application/ld+json">${JSON.stringify(data).replace(/</g, '\\u003c')}</script>`;

/** Metadados de uma página: title, description, canonical, hreflang, Open Graph, Twitter e JSON-LD. */
export function renderHead({ origin, lang, title, description, path, altPaths, schemas }) {
  const url = origin + path;
  const image = origin + OG_IMAGE;
  return [
    `<meta name="description" content="${esc(description)}" />`,
    `<link rel="canonical" href="${url}" />`,
    `<link rel="alternate" hreflang="pt-BR" href="${origin + altPaths.pt}" />`,
    `<link rel="alternate" hreflang="en" href="${origin + altPaths.en}" />`,
    `<link rel="alternate" hreflang="x-default" href="${origin + altPaths.pt}" />`,
    `<meta property="og:type" content="website" />`,
    `<meta property="og:site_name" content="ScriptKitty Live" />`,
    `<meta property="og:title" content="${esc(title)}" />`,
    `<meta property="og:description" content="${esc(description)}" />`,
    `<meta property="og:url" content="${url}" />`,
    `<meta property="og:image" content="${image}" />`,
    `<meta property="og:image:width" content="1200" />`,
    `<meta property="og:image:height" content="630" />`,
    `<meta property="og:image:alt" content="${esc(lang === 'pt' ? 'ScriptKitty Live: veja por onde um invasor entraria e feche a porta antes.' : 'ScriptKitty Live: see how an attacker would get in and close the door first.')}" />`,
    `<meta property="og:locale" content="${LOCALE[lang]}" />`,
    `<meta property="og:locale:alternate" content="${LOCALE[lang === 'pt' ? 'en' : 'pt']}" />`,
    `<meta name="twitter:card" content="summary_large_image" />`,
    `<meta name="twitter:title" content="${esc(title)}" />`,
    `<meta name="twitter:description" content="${esc(description)}" />`,
    `<meta name="twitter:image" content="${image}" />`,
    ...schemas.map(jsonLd),
    `<title>${esc(title)}</title>`,
  ].join('\n    ');
}

/** Documento completo de uma página estática (sem JavaScript). */
export function renderDocument({ lang, head, cssHref, body }) {
  return `<!DOCTYPE html>
<html lang="${HTML_LANG[lang]}" data-theme="dark">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="theme-color" content="#0b0c0b" />
    <link rel="icon" type="image/svg+xml" href="/brand/favicon.svg" />
    <link rel="alternate" type="text/markdown" href="/index.md" title="ScriptKitty Live em Markdown" />
    <link rel="alternate" type="text/plain" href="/llms.txt" title="Índice para agentes de IA" />
    ${head}
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <link href="${FONTS_HREF}" rel="stylesheet" />
    <link rel="stylesheet" href="${cssHref}" />
  </head>
  <body class="static-page">
${body}
  </body>
</html>
`;
}
