// Cabeçalho e rodapé do site, iguais na página com JavaScript (main.ts) e nas páginas
// pré-renderizadas (scripts/prerender.mjs). Sem sintaxe exclusiva do TypeScript: o Node importa este arquivo.

import { REPO_URL, type PlanLang } from './plans.ts';
import { SITE_PAGES } from './site-pages.ts';

const T = {
  pt: {
    skip: 'Ir para o conteúdo',
    menu: 'Páginas',
    openMenu: 'Abrir menu',
    other: 'EN',
    otherLong: 'English',
    otherLabel: 'Read in English',
    cta: 'Começar grátis',
    tagline: 'Veja por onde um invasor chegaria aos seus dados e aprove a correção antes.',
    lab: 'Modo laboratório · dados sintéticos',
    product: 'Produto',
    trust: 'Confiança',
    resources: 'Recursos',
    aiGuide: 'Guia para IA',
    markdown: 'Resumo em Markdown',
    sitemap: 'Mapa do site',
    legal: 'ScriptKitty Live e PatchCat · Licença MIT',
    themeLight: 'Tema claro',
    themeDark: 'Tema escuro',
  },
  en: {
    skip: 'Skip to content',
    menu: 'Pages',
    openMenu: 'Open menu',
    other: 'PT',
    otherLong: 'Português',
    otherLabel: 'Ler em português',
    cta: 'Start for free',
    tagline: 'See how an attacker would reach your data and approve the fix first.',
    lab: 'Lab mode · synthetic data',
    product: 'Product',
    trust: 'Trust',
    resources: 'Resources',
    aiGuide: 'AI guide',
    markdown: 'Markdown summary',
    sitemap: 'Sitemap',
    legal: 'ScriptKitty Live and PatchCat · MIT License',
    themeLight: 'Light theme',
    themeDark: 'Dark theme',
  },
};

const NAV_KEYS = ['how', 'connect', 'security', 'gate', 'evidence', 'pricing'];
const FOOTER_PRODUCT = ['how', 'connect', 'gate', 'pricing'];
const FOOTER_TRUST = ['security', 'evidence', 'challenge', 'terms', 'privacy'];

const page = (key: string) => SITE_PAGES.find((p) => p.key === key)!;
const ext = 'rel="noopener noreferrer"';

const GITHUB_ICON =
  '<svg width="18" height="18" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M8 .2a8 8 0 0 0-2.53 15.59c.4.07.55-.17.55-.38v-1.33c-2.23.48-2.7-1.07-2.7-1.07-.36-.92-.89-1.17-.89-1.17-.73-.5.05-.49.05-.49.8.06 1.23.83 1.23.83.72 1.22 1.88.87 2.33.66.07-.52.28-.87.5-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.83-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82a7.6 7.6 0 0 1 4 0c1.53-1.03 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.52.56.83 1.28.83 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48v2.2c0 .21.15.46.55.38A8 8 0 0 0 8 .2Z" /></svg>';
const MENU_ICON =
  '<svg width="20" height="20" viewBox="0 0 20 20" fill="none" aria-hidden="true"><path d="M3.5 6.5h13M3.5 10h13M3.5 13.5h13" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" /></svg>';

/** `otherPath` é o endereço desta mesma página no outro idioma. */
export function renderHeader(lang: PlanLang, currentKey: string, otherPath: string): string {
  const t = T[lang];
  const otherLang = lang === 'pt' ? 'en' : 'pt-BR';
  const link = (key: string, cls: string) => {
    const p = page(key);
    return `<a${cls ? ` class="${cls}"` : ''} href="${p.paths[lang]}"${key === currentKey ? ' aria-current="page"' : ''}>${p.nav[lang]}</a>`;
  };
  return `<a class="skip-link" href="#main-content">${t.skip}</a>
    <header class="topbar">
      <div class="topbar-inner">
        <a class="brand-mark" href="${page('home').paths[lang]}">
          <img src="/brand/favicon.svg" alt="" width="26" height="26" decoding="async" />
          <span class="brand-name">ScriptKitty Live</span>
        </a>
        <nav class="topbar-nav" aria-label="${t.menu}">
          ${NAV_KEYS.map((key) => link(key, 'nav-link')).join('\n          ')}
        </nav>
        <div class="topbar-right">
          <a class="icon-btn hide-narrow" href="${otherPath}" hreflang="${otherLang}" lang="${otherLang}" aria-label="${t.otherLabel}">${t.other}</a>
          <a class="icon-btn hide-narrow" href="${REPO_URL}" ${ext} aria-label="GitHub">${GITHUB_ICON}</a>
          <a class="btn btn-primary" href="${REPO_URL}" ${ext}>${t.cta}</a>
          <details class="topbar-menu">
            <summary aria-label="${t.openMenu}">${MENU_ICON}</summary>
            <div class="topbar-menu-panel">
              ${NAV_KEYS.map((key) => link(key, '')).join('\n              ')}
              <hr />
              <a href="${otherPath}" hreflang="${otherLang}" lang="${otherLang}">${t.otherLong}</a>
              <a href="${REPO_URL}" ${ext}>GitHub</a>
            </div>
          </details>
        </div>
      </div>
    </header>`;
}

/** `theme` liga o botão de tema (só na página com JavaScript). */
export function renderFooter(lang: PlanLang, options: { theme?: 'dark' | 'light' } = {}): string {
  const t = T[lang];
  const links = (keys: string[]) => keys.map((key) => `<a href="${page(key).paths[lang]}">${page(key).nav[lang]}</a>`).join('\n          ');
  const themeButton = options.theme
    ? `<button class="icon-btn" id="btn-toggle-theme" type="button">${options.theme === 'dark' ? t.themeLight : t.themeDark}</button>`
    : '';
  return `<footer class="site-footer">
      <div class="footer-inner">
        <div class="footer-brand">
          <a class="brand-mark" href="${page('home').paths[lang]}">
            <img src="/brand/favicon.svg" alt="" width="26" height="26" decoding="async" loading="lazy" />
            <span class="brand-name">ScriptKitty Live</span>
          </a>
          <p>${t.tagline}</p>
          <span class="lab-chip">${t.lab}</span>
        </div>
        <nav class="footer-col" aria-label="${t.product}">
          <h2>${t.product}</h2>
          ${links(FOOTER_PRODUCT)}
        </nav>
        <nav class="footer-col" aria-label="${t.trust}">
          <h2>${t.trust}</h2>
          ${links(FOOTER_TRUST)}
        </nav>
        <nav class="footer-col" aria-label="${t.resources}">
          <h2>${t.resources}</h2>
          <a href="${REPO_URL}" ${ext}>GitHub</a>
          <a href="/llms.txt">${t.aiGuide}</a>
          <a href="${lang === 'pt' ? '/index.md' : '/en/index.md'}">${t.markdown}</a>
          <a href="/sitemap.xml">${t.sitemap}</a>
        </nav>
        <div class="footer-base">
          <span>${t.legal}</span>
          <div class="footer-base-actions">${themeButton}</div>
        </div>
      </div>
    </footer>`;
}
