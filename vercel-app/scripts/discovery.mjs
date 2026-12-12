import { readFileSync, writeFileSync } from 'node:fs';

// Canonical public address. Any other host (preview or mirror) points search engines and AI
// crawlers back here; set SITE_ORIGIN only to publish under a different domain.
const PUBLIC_ORIGIN = 'https://scriptkitty.live';
const configured = process.env.SITE_ORIGIN || PUBLIC_ORIGIN;
if (configured) {
  const url = new URL(configured);
  if (url.protocol !== 'https:' || url.origin + '/' !== url.href) {
    throw new Error('SITE_ORIGIN must be an HTTPS origin with no credentials, path, query or fragment');
  }
  const { origin } = url;
  const file = name => new URL('../dist/' + name, import.meta.url);
  const read = name => readFileSync(file(name), 'utf8');
  const write = (name, content) => writeFileSync(file(name), content);
  const html = read('index.html');
  if (!html.includes('rel="canonical"')) {
    write('index.html', html.replace('</head>', `<link rel="canonical" href="${origin}/" />\n  </head>`));
  }
  for (const name of ['llms.txt', 'llms-full.txt', 'index.md']) {
    write(name, read(name).replace(/\]\(\/(?!\/)/g, '](' + origin + '/'));
  }
  write('sitemap.xml', `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>${origin}/</loc></url>
</urlset>
`);
  write('robots.txt', read('robots.txt').replace(/^Sitemap:.*\n?/gm, '').trimEnd()
    + '\nSitemap: ' + origin + '/sitemap.xml\n');
}
