// Rastreador simples, sem JavaScript, para conferir o que robôs e IAs encontram.
// Parte de /, segue <a href> do mesmo site e as URLs do sitemap.xml, e confere:
// status 200, tipo de conteúdo, um <h1>, title, description, canonical, links internos
// e o "teste da IA leiga" (os primeiros ~500 caracteres de texto de /).
//
// Uso: node scripts/crawl.mjs http://127.0.0.1:4173   (com o dist/ servido)
//      node scripts/crawl.mjs https://scriptkitty.live --json

const base = new URL(process.argv[2] || 'http://127.0.0.1:4173');
const asJson = process.argv.includes('--json');

// '&amp;' por último: assim '&amp;lt;' vira '&lt;' e não '<' (CodeQL js/double-escaping).
const decode = (s) =>
  s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
// Fechamentos como '</script >' ou '</script foo>' também contam (CodeQL js/bad-tag-filter).
const text = (html) =>
  decode(
    html
      .replace(/<script\b[\s\S]*?<\/script\b[^>]*>/gi, ' ')
      .replace(/<style\b[\s\S]*?<\/style\b[^>]*>/gi, ' ')
      .replace(/<[^>]+>/g, ' '),
  )
    .replace(/\s+/g, ' ')
    .trim();

const pages = new Map();
const problems = [];
const queue = ['/'];
const seen = new Set(queue);
let sitemapOrigin = null;
const sitemapPaths = [];

function enqueue(path, from) {
  if (seen.has(path)) return;
  seen.add(path);
  queue.push(path);
  pages.set(path, { from });
}

async function fetchText(path) {
  const res = await fetch(new URL(path, base), { redirect: 'manual' });
  return { status: res.status, type: res.headers.get('content-type') || '', body: await res.text() };
}

// 1. Arquivos de descoberta: tipo certo, nunca HTML.
const discovery = {};
for (const [path, type] of [
  ['/robots.txt', /^text\/plain/],
  ['/sitemap.xml', /xml/],
  ['/llms.txt', /^text\/plain/],
  ['/llms-full.txt', /^text\/plain/],
  ['/index.md', /^text\/markdown/],
]) {
  const r = await fetchText(path);
  const ok = r.status === 200 && type.test(r.type) && !/^\s*<!doctype html/i.test(r.body);
  discovery[path] = { status: r.status, type: r.type, ok };
  if (!ok) problems.push(`${path}: ${r.status} ${r.type}`);
  if (path === '/sitemap.xml' && r.status === 200) {
    for (const [, loc] of r.body.matchAll(/<loc>([^<]+)<\/loc>/g)) {
      const url = new URL(loc);
      sitemapOrigin = url.origin;
      sitemapPaths.push(url.pathname);
    }
  }
  if (path === '/robots.txt' && !/^Sitemap: https:\/\/.+\/sitemap\.xml$/m.test(r.body)) problems.push('robots.txt sem linha Sitemap');
}

// 2. Páginas HTML a partir de /, seguindo só links; depois o que o sitemap acrescentar.
const internalLinks = new Set();
let linksPhase = true;
for (;;) {
  if (!queue.length && linksPhase) {
    linksPhase = false;
    for (const path of sitemapPaths) enqueue(path, 'sitemap');
  }
  if (!queue.length) break;
  const path = queue.shift();
  const r = await fetchText(path);
  const info = pages.get(path) ?? { from: 'start' };
  info.status = r.status;
  pages.set(path, info);
  if (r.status !== 200 || !/text\/html/.test(r.type)) {
    problems.push(`${path}: ${r.status} ${r.type}`);
    continue;
  }
  const html = r.body;
  info.h1 = [...html.matchAll(/<h1\b[^>]*>([\s\S]*?)<\/h1>/g)].map((m) => text(m[1]));
  info.title = text(html.match(/<title>([\s\S]*?)<\/title>/)?.[1] ?? '');
  info.description = decode(html.match(/<meta name="description" content="([^"]*)"/)?.[1] ?? '');
  info.canonical = html.match(/<link rel="canonical" href="([^"]+)"/)?.[1] ?? '';
  info.markdown = html.match(/<link rel="alternate" type="text\/markdown" href="([^"]+)"/)?.[1] ?? '';
  info.h2 = [...html.matchAll(/<h2\b[^>]*>([\s\S]*?)<\/h2>/g)].map((m) => text(m[1]));
  info.jsonLd = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => JSON.parse(m[1])['@type']);
  if (info.h1.length !== 1) problems.push(`${path}: ${info.h1.length} h1`);
  if (!info.title || !info.description || !info.canonical) problems.push(`${path}: falta title, description ou canonical`);
  if (sitemapOrigin && info.canonical !== sitemapOrigin + path) problems.push(`${path}: canonical ${info.canonical}`);
  for (const [, href] of html.matchAll(/<a\b[^>]*\shref="([^"#][^"]*)"/g)) {
    const url = new URL(decode(href), new URL(path, base));
    if (url.origin !== base.origin && url.origin !== sitemapOrigin) continue;
    if (/\.[a-z0-9]+$/i.test(url.pathname)) internalLinks.add(url.pathname);
    else enqueue(url.pathname, path);
  }
  if (info.markdown) internalLinks.add(info.markdown);
}

// 3. Links internos para arquivos (Markdown, vídeo, txt): todos precisam responder.
for (const path of internalLinks) {
  const res = await fetch(new URL(path, base), { method: 'HEAD' });
  if (res.status !== 200) problems.push(`link ${path}: ${res.status}`);
}

// 4. Teste da IA leiga: o que se entende nos primeiros ~500 caracteres de /, sem JS.
const home = await fetchText('/');
const main = home.body.match(/<main\b[^>]*>([\s\S]*?)<\/main>/)?.[1] ?? '';
const first500 = text(home.body.slice(home.body.indexOf('<body'))).slice(0, 500);
const mainFirst = text(main).slice(0, 500);
const lay = {
  first500,
  mainFirst,
  what: /falhas de segurança|security gaps/i.test(first500),
  who: /pequenas empresas|vibe coders/i.test(first500),
  benefit: /pentest|corre[çc][ãa]o|fix/i.test(first500),
};
if (!lay.what || !lay.who || !lay.benefit) problems.push('teste da IA leiga: objetivo incompleto nos primeiros 500 caracteres');

const htmlPages = [...pages].filter(([, p]) => p.status === 200);
const notInSitemap = htmlPages.map(([path]) => path).filter((path) => !sitemapPaths.includes(path));
if (notInSitemap.length) problems.push('páginas fora do sitemap: ' + notInSitemap.join(', '));
const report = {
  base: base.href,
  sitemapOrigin,
  pagesFound: htmlPages.length,
  sitemapUrls: sitemapPaths.length,
  fromSitemapOnly: htmlPages.filter(([, p]) => p.from === 'sitemap').map(([path]) => path),
  fileLinksChecked: internalLinks.size,
  discovery,
  pages: Object.fromEntries(htmlPages.map(([path, p]) => [path, { h1: p.h1[0], title: p.title, h2: p.h2.length, jsonLd: p.jsonLd, markdown: p.markdown }])),
  lay,
  problems,
};

if (asJson) console.log(JSON.stringify(report, null, 2));
else {
  console.log(`Páginas HTML encontradas: ${report.pagesFound} · seguindo links a partir de /: ${report.pagesFound - report.fromSitemapOnly.length} · só pelo sitemap: ${report.fromSitemapOnly.length} · URLs no sitemap: ${report.sitemapUrls}`);
  console.log(`Links para arquivos conferidos: ${report.fileLinksChecked}`);
  for (const [path, p] of Object.entries(report.pages)) console.log(`  ${path}  h1="${p.h1}"  h2=${p.h2}  ld=${p.jsonLd.join('+')}`);
  console.log('\nIA leiga, primeiros 500 caracteres de / sem JS:\n' + first500);
  console.log(`\nProblemas: ${problems.length ? '\n- ' + problems.join('\n- ') : 'nenhum'}`);
}
process.exit(problems.length ? 1 : 0);
