import { readFileSync, writeFileSync } from 'node:fs';
import { PAGES } from './pages.mjs';
import { siteOrigin } from './site.mjs';

// Origem canônica: SITE_ORIGIN, depois o domínio de produção da Vercel,
// depois o domínio da equipe (scripts/site.mjs). Sempre HTTPS, sem caminho.
const origin = siteOrigin();
const file = name => new URL('../dist/' + name, import.meta.url);
const read = name => readFileSync(file(name), 'utf8');
const write = (name, content) => writeFileSync(file(name), content);
const html = read('index.html');
if (!html.includes('rel="canonical"')) {
  write('index.html', html.replace('</head>', `<link rel="canonical" href="${origin}/" />\n  </head>`));
}
for (const name of ['llms.txt', 'llms-full.txt', 'index.md', 'en/index.md']) {
  write(name, read(name).replace(/\]\(\/(?!\/)/g, '](' + origin + '/'));
}
for (const page of PAGES.filter(p => p.key !== 'home')) {
  for (const path of Object.values(page.paths)) {
    const name = path.slice(1) + 'index.md';
    write(name, read(name).replace(/\]\(\/(?!\/)/g, '](' + origin + '/'));
  }
}

// lastmod: data do build (UTC). Pode ser fixada com SITE_LASTMOD=AAAA-MM-DD.
const lastmod = process.env.SITE_LASTMOD || new Date().toISOString().slice(0, 10);
const urls = PAGES.flatMap(page => Object.entries(page.paths).map(([, path]) => `  <url>
    <loc>${origin}${path}</loc>
    <lastmod>${lastmod}</lastmod>
    <xhtml:link rel="alternate" hreflang="pt-BR" href="${origin}${page.paths.pt}" />
    <xhtml:link rel="alternate" hreflang="en" href="${origin}${page.paths.en}" />
    <xhtml:link rel="alternate" hreflang="x-default" href="${origin}${page.paths.pt}" />
  </url>`));
write('sitemap.xml', `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">
${urls.join('\n')}
</urlset>
`);
write('robots.txt', read('robots.txt').replace(/^Sitemap:.*\n?/gm, '').trimEnd()
  + '\nSitemap: ' + origin + '/sitemap.xml\n');
