// Pré-renderiza, depois do `vite build`, o HTML que robôs, leitores sem JavaScript
// e extratores (Firecrawl) recebem:
// - a página inicial em PT (/) e EN (/en/), com o texto completo da vitrine no HTML;
// - as páginas de PAGES (scripts/pages.mjs), cada uma com um h1, menu de links reais,
//   metadados, JSON-LD e uma versão Markdown ao lado (index.md).
// Rodar: `npm run build` (postbuild). Não precisa de rede.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { toHtml, toMarkdown } from './blocks.mjs';
import { PAGES } from './pages.mjs';
import { esc, renderDocument, renderHead, siteOrigin, OG_IMAGE } from './site.mjs';
import { PLANS, PLANS_COPY, REPO_URL, renderPlanCards, renderPlanNotes } from '../src/plans.ts';
import {
  ATTACKS_SOURCE_URL,
  LANDING,
  OBJECTIVE,
  renderFaq,
  renderFinalCta,
  renderHeroActions,
  renderStorySections,
} from '../src/landing-copy.ts';

const dist = (name) => fileURLToPath(new URL('../dist/' + name, import.meta.url));
const write = (name, content) => {
  mkdirSync(dirname(dist(name)), { recursive: true });
  writeFileSync(dist(name), content);
};

const origin = siteOrigin();
const indexHtml = readFileSync(dist('index.html'), 'utf8');
const cssHref = indexHtml.match(/<link rel="stylesheet"[^>]*href="(\/assets\/[^"]+\.css)"/)?.[1];
if (!cssHref) throw new Error('prerender: built stylesheet not found in dist/index.html');

const T = {
  pt: { skip: 'Ir para o conteúdo', menu: 'Páginas', other: 'EN', otherLabel: 'Read in English', home: 'Início', footer: 'ScriptKitty Live e PatchCat · Licença MIT · Modo laboratório com dados sintéticos' },
  en: { skip: 'Skip to content', menu: 'Pages', other: 'PT', otherLabel: 'Ler em português', home: 'Home', footer: 'ScriptKitty Live and PatchCat · MIT License · Lab mode with synthetic data' },
};

const pathOf = (key, lang) => PAGES.find((p) => p.key === key).paths[lang];

function header(lang, currentKey, otherPath) {
  const links = PAGES.map((p) => {
    const current = p.key === currentKey ? ' aria-current="page"' : '';
    return `<a class="nav-link" href="${p.paths[lang]}"${current}>${esc(p.nav[lang])}</a>`;
  }).join('\n          ');
  return `    <a class="skip-link" href="#main-content">${T[lang].skip}</a>
    <header class="topbar">
      <div class="topbar-left">
        <a class="brand-mark" href="${pathOf('home', lang)}">
          <img src="/brand/favicon.svg" alt="" width="28" height="28" decoding="async" />
          <span class="brand-name">ScriptKitty Live</span>
          <span class="brand-agent-tag">/ PatchCat</span>
        </a>
      </div>
      <nav class="topbar-nav" aria-label="${T[lang].menu}">
          ${links}
      </nav>
      <div class="topbar-right">
        <a class="icon-btn" href="${otherPath}" hreflang="${lang === 'pt' ? 'en' : 'pt-BR'}" lang="${lang === 'pt' ? 'en' : 'pt-BR'}" aria-label="${T[lang].otherLabel}">${T[lang].other}</a>
      </div>
    </header>`;
}

function footer(lang) {
  const links = PAGES.map((p) => `<a href="${p.paths[lang]}">${esc(p.nav[lang])}</a>`).join('\n          ');
  return `    <footer class="site-footer">
      <div class="footer-inner">
        <span class="footer-meta">${T[lang].footer}</span>
        <nav class="footer-links" aria-label="${lang === 'pt' ? 'Mais páginas' : 'More pages'}">
          ${links}
          <a href="/llms.txt">llms.txt</a>
          <a href="/sitemap.xml">Sitemap</a>
          <a href="${REPO_URL}" rel="noopener noreferrer">GitHub</a>
        </nav>
      </div>
    </footer>`;
}

// ---------- JSON-LD ----------
const organization = {
  '@context': 'https://schema.org',
  '@type': 'Organization',
  '@id': origin + '/#organization',
  name: 'ScriptKitty Live',
  url: origin + '/',
  logo: origin + '/brand/patchcat-avatar.png',
  sameAs: [REPO_URL],
};

function softwareApplication(lang) {
  return {
    '@context': 'https://schema.org',
    '@type': 'SoftwareApplication',
    name: 'ScriptKitty Live',
    alternateName: 'PatchCat',
    url: origin + pathOf('home', lang),
    description: OBJECTIVE[lang],
    applicationCategory: 'SecurityApplication',
    operatingSystem: 'Web, Node.js',
    inLanguage: ['pt-BR', 'en'],
    image: origin + OG_IMAGE,
    license: 'https://opensource.org/licenses/MIT',
    audience: {
      '@type': 'Audience',
      audienceType: lang === 'pt' ? 'Pequenas empresas e vibe coders' : 'Small businesses and vibe coders',
    },
    featureList: LANDING[lang].whatItems,
    publisher: { '@id': origin + '/#organization' },
    offers: PLANS.map((plan) => {
      const c = plan.copy[lang];
      const offer = {
        '@type': 'Offer',
        name: c.name,
        description: c.features.join('; '),
        url: origin + pathOf('pricing', lang),
        availability: 'https://schema.org/PreOrder',
      };
      if (plan.monthlyBrl === 0) return { ...offer, price: '0', priceCurrency: 'BRL', availability: 'https://schema.org/InStock' };
      if (plan.monthlyBrl !== null) {
        return {
          ...offer,
          price: String(plan.monthlyBrl),
          priceCurrency: 'BRL',
          priceSpecification: {
            '@type': 'UnitPriceSpecification',
            price: plan.monthlyBrl,
            priceCurrency: 'BRL',
            unitCode: 'MON',
          },
        };
      }
      return {
        ...offer,
        priceSpecification: {
          '@type': 'UnitPriceSpecification',
          minPrice: plan.fromBrl,
          priceCurrency: 'BRL',
          unitCode: 'MON',
        },
      };
    }),
  };
}

function breadcrumb(lang, page) {
  return {
    '@context': 'https://schema.org',
    '@type': 'BreadcrumbList',
    itemListElement: [
      { '@type': 'ListItem', position: 1, name: T[lang].home, item: origin + pathOf('home', lang) },
      { '@type': 'ListItem', position: 2, name: page[lang].h1, item: origin + page.paths[lang] },
    ],
  };
}

// ---------- Página inicial ----------
function homeMain(lang) {
  const t = LANDING[lang];
  const p = PLANS_COPY[lang];
  const discovery =
    lang === 'pt'
      ? `<p><a href="/index.md">Resumo em Markdown</a> · <a href="/llms.txt">Índice para IA</a> · <a href="/llms-full.txt">Guia completo para agentes</a> · <a href="/demo/scriptkitty-runtime.mp4">Vídeo da demonstração</a> (<a href="/demo/scriptkitty-runtime.vtt">legendas</a>)</p>`
      : `<p><a href="/en/index.md">Markdown summary</a> · <a href="/llms.txt">AI index</a> · <a href="/llms-full.txt">Full agent guide</a> · <a href="/demo/scriptkitty-runtime.mp4">Demo video</a> (<a href="/demo/scriptkitty-runtime.vtt">Portuguese captions</a>)</p>`;
  const pages = PAGES.filter((pg) => pg.key !== 'home')
    .map((pg) => `<li><a href="${pg.paths[lang]}">${esc(pg[lang].h1)}</a>: ${esc(pg[lang].description)}</li>`)
    .join('');
  return `<main class="reading-view" id="main-content">
      <div class="hero-band">
        <section class="hero-section">
          <div class="hero-intro">
            <p class="hero-kicker">ScriptKitty Live</p>
            <h1 class="hero-display-title">${esc(t.heroTitle)}</h1>
            <p class="hero-lead">${esc(t.heroLead)}</p>
            ${renderHeroActions(lang)}
          </div>
        </section>
      </div>
      ${renderStorySections(lang)}
      <section id="planos" class="story-band story-band-alt" aria-labelledby="planos-title">
        <div class="story-inner">
          <div class="story-head">
            <h2 id="planos-title" class="story-title">${esc(p.heading)}</h2>
            <p>${esc(p.lead)}</p>
          </div>
          ${renderPlanCards(lang)}
          ${renderPlanNotes(lang)}
          <p class="plans-page-link"><a href="${pathOf('pricing', lang)}">${esc(p.pageLink)}</a></p>
        </div>
      </section>
      ${renderFaq(lang)}
      ${renderFinalCta(lang)}
      <section class="story-band" aria-labelledby="mais-title">
        <div class="story-inner">
          <h2 id="mais-title" class="story-title">${lang === 'pt' ? 'Mais páginas' : 'More pages'}</h2>
          <ul class="page-list">${pages}</ul>
          ${discovery}
        </div>
      </section>
    </main>`;
}

function homeMarkdown(lang) {
  const t = LANDING[lang];
  const pages = PAGES.filter((pg) => pg.key !== 'home').map((pg) => `- [${pg[lang].h1}](${pg.paths[lang]}): ${pg[lang].description}`);
  return [
    '# ScriptKitty Live',
    '> ' + OBJECTIVE[lang],
    '## ' + t.heroTitle,
    t.heroLead,
    '## ' + t.problemTitle,
    ...t.problemText,
    // Autolink em vez de [texto](url): links externos ficam fora do teste de links locais do PR #1.
    `${t.problemSource}: <${ATTACKS_SOURCE_URL}>`,
    '## ' + t.whatTitle,
    t.whatItems.map((i) => '- ' + i).join('\n'),
    '## ' + t.howTitle,
    t.steps.map((s, i) => `${i + 1}. **${s.title}.** ${s.text}`).join('\n'),
    t.howTech,
    '## ' + t.whoTitle,
    t.who.map((w) => `- **${w.title}.** ${w.text}`).join('\n'),
    '## ' + PLANS_COPY[lang].heading,
    PLANS.map((pl) => `- **${pl.copy[lang].name}:** ${pl.copy[lang].price}, ${pl.copy[lang].period}. ${pl.copy[lang].features.join('; ')}.`).join('\n'),
    PLANS_COPY[lang].launchNote,
    '## ' + t.faqTitle,
    t.faq.map((f) => `**${f.q}**\n${f.a}`).join('\n\n'),
    '## ' + (lang === 'pt' ? 'Páginas' : 'Pages'),
    pages.join('\n'),
  ].join('\n\n') + '\n';
}

const homeSchemas = (lang) => [softwareApplication(lang), organization];

function homeHead(lang) {
  return renderHead({
    origin,
    lang,
    title: LANDING[lang].title,
    description: OBJECTIVE[lang],
    path: pathOf('home', lang),
    altPaths: { pt: pathOf('home', 'pt'), en: pathOf('home', 'en') },
    schemas: homeSchemas(lang),
  });
}

function buildHome(lang) {
  let html = indexHtml
    .replace(/<!-- seo:start[\s\S]*?<!-- seo:end -->/, homeHead(lang))
    .replace(
      /<!-- static:start[\s\S]*?<!-- static:end -->/,
      header(lang, 'home', pathOf('home', lang === 'pt' ? 'en' : 'pt')) + '\n    ' + homeMain(lang) + '\n' + footer(lang),
    );
  if (html.includes('seo:start') || html.includes('static:start')) throw new Error('prerender: markers not replaced');
  if (lang === 'en') {
    html = html
      .replace('<html lang="pt-BR"', '<html lang="en"')
      .replace('href="/index.md" title="ScriptKitty Live em Markdown"', 'href="/en/index.md" title="ScriptKitty Live in Markdown"');
  }
  return html;
}

write('index.html', buildHome('pt'));
// A versão Markdown em PT junta o texto para leigos com o resumo técnico do PR #1 (public/index.md).
const technical = readFileSync(dist('index.md'), 'utf8').replace(/^# .*\n+/, '');
write('index.md', homeMarkdown('pt') + '\n## Resumo técnico\n\n' + technical.replace(/^## /gm, '### '));
write('en/index.html', buildHome('en'));
write('en/index.md', homeMarkdown('en'));

// ---------- Demais páginas ----------
for (const page of PAGES.filter((p) => p.key !== 'home')) {
  for (const lang of ['pt', 'en']) {
    const c = page[lang];
    const other = lang === 'pt' ? 'en' : 'pt';
    const blocks = typeof c.blocks === 'function' ? c.blocks({ origin }) : c.blocks;
    const head = renderHead({
      origin,
      lang,
      title: c.title,
      description: c.description,
      path: page.paths[lang],
      altPaths: page.paths,
      schemas: [
        ...(page.key === 'pricing' ? [softwareApplication(lang)] : []),
        organization,
        breadcrumb(lang, page),
      ],
    });
    const body = `${header(lang, page.key, page.paths[other])}
    <main id="main-content" class="page-main">
      <nav class="breadcrumbs" aria-label="${lang === 'pt' ? 'Você está em' : 'You are here'}"><a href="${pathOf('home', lang)}">${T[lang].home}</a> <span aria-hidden="true">/</span> <span aria-current="page">${esc(c.h1)}</span></nav>
      <article class="page-article">
        <h1 class="page-title">${esc(c.h1)}</h1>
        ${toHtml(blocks)}
      </article>
    </main>
${footer(lang)}`;
    const md = page.paths[lang] + 'index.md';
    const doc = renderDocument({ lang, head, cssHref, body }).replace(
      'href="/index.md" title="ScriptKitty Live em Markdown"',
      `href="${md}" title="${esc(c.h1)} (Markdown)"`,
    );
    write(page.paths[lang].slice(1) + 'index.html', doc);
    write(
      page.paths[lang].slice(1) + 'index.md',
      `# ${c.h1}\n\n> ${c.description}\n\n${toMarkdown(blocks)}\n\n---\n\n[ScriptKitty Live](${pathOf('home', lang)}) · ${PAGES.filter((p) => p.key !== 'home')
        .map((p) => `[${p[lang].h1}](${p.paths[lang]})`)
        .join(' · ')}\n`,
    );
  }
}

// ---------- llms.txt e llms-full.txt ----------
// O índice e o guia completo saem dos mesmos dados das páginas. O guia técnico do PR #1
// (public/llms-full.txt) entra no fim do llms-full.txt, sem alteração.
const prGuide = readFileSync(dist('llms-full.txt'), 'utf8').replace(/^# .*\n+(> .*\n+)?/, '');
const otherPages = PAGES.filter((p) => p.key !== 'home');
const steps = LANDING.pt.steps.map((s, i) => `${i + 1}. **${s.title}.** ${s.text}`).join('\n');
const plans = PLANS.map((pl) => `- **${pl.copy.pt.name}:** ${pl.copy.pt.price}, ${pl.copy.pt.period}. ${pl.copy.pt.features.join('; ')}.`).join('\n');
const llms = `# ScriptKitty Live

> ${OBJECTIVE.pt}

${OBJECTIVE.en}

## Para quem é

${LANDING.pt.who.map((w) => `- **${w.title}.** ${w.text}`).join('\n')}

## Como funciona

${steps}

Hoje o produto roda em modo laboratório (LAB), com dados sintéticos, e toda correção exige aprovação humana. O resultado prova um caminho no modelo de permissões, não uma invasão executada. Não substitui um pentest completo.

## Planos

${plans}

${PLANS_COPY.pt.annualNote} ${PLANS_COPY.pt.launchNote}

## Páginas

- [Página inicial](/): o que é, para quem, como funciona, planos e perguntas frequentes.
${otherPages.map((p) => `- [${p.pt[`h1`]}](${p.paths.pt}): ${p.pt.description}`).join('\n')}
- [English home](/en/): ${OBJECTIVE.en}

## Leitura

- [Visão do produto em Markdown](/index.md): versão em texto da página inicial e resumo técnico.
- [Guia completo para agentes](/llms-full.txt): conteúdo de todas as páginas, ferramentas MCP, escopos e evidências.
- [Mapa do site](/sitemap.xml): todas as páginas em PT e EN.
- [Legendas em português](/demo/scriptkitty-runtime.vtt): texto do vídeo de demonstração.

## Optional

- [Código público](${REPO_URL}): confira a revisão disponível antes de atribuir funcionalidades a um deploy.
- [Vídeo de laboratório](/demo/scriptkitty-runtime.mp4): fluxo web, CLI, MCP e contenção temporária.
`;
write('llms.txt', llms);

const pageMarkdown = (page, lang) => readFileSync(dist(page.paths[lang].slice(1) + 'index.md'), 'utf8').split('\n---\n')[0].trim();
const full = `# ScriptKitty Live

> ${OBJECTIVE.pt}

Este arquivo reúne, em Markdown, o conteúdo de todas as páginas públicas (em português) e o guia técnico para agentes de IA. Versões em inglês: [/en/](/en/) e as páginas em /en/.

${homeMarkdown('pt').replace(/^# .*\n+> .*\n+/, '')}
${otherPages.map((p) => pageMarkdown(p, 'pt').replace(/^# /, '## ').replace(/\n## /g, '\n### ')).join('\n\n')}

# Guia técnico para agentes

${prGuide}`;
write('llms-full.txt', full);

if (!existsSync(dist('brand/og-image.png'))) throw new Error('prerender: og-image.png missing from public/brand');
console.log(`prerender: ${PAGES.length * 2} pages for ${origin}`);
