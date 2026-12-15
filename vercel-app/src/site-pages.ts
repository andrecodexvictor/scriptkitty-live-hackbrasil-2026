// Páginas reais do site (pré-renderizadas no build). A página com JavaScript usa esta lista
// para manter links <a href> reais no rodapé; o pré-render confere que ela bate com
// scripts/pages.mjs e falha o build se divergir.

export const SITE_PAGES: { key: string; paths: { pt: string; en: string }; nav: { pt: string; en: string } }[] = [
  { key: 'home', paths: { pt: '/', en: '/en/' }, nav: { pt: 'Início', en: 'Home' } },
  { key: 'how', paths: { pt: '/como-funciona/', en: '/en/how-it-works/' }, nav: { pt: 'Como funciona', en: 'How it works' } },
  { key: 'pricing', paths: { pt: '/precos/', en: '/en/pricing/' }, nav: { pt: 'Preços', en: 'Pricing' } },
  { key: 'security', paths: { pt: '/seguranca/', en: '/en/security/' }, nav: { pt: 'Segurança', en: 'Security' } },
  { key: 'gate', paths: { pt: '/gate-anti-varredura/', en: '/en/anti-scan-gate/' }, nav: { pt: 'Gate anti-varredura', en: 'Anti-scan gate' } },
  { key: 'evidence', paths: { pt: '/evidencias/', en: '/en/evidence/' }, nav: { pt: 'Evidências', en: 'Evidence' } },
  { key: 'connect', paths: { pt: '/conectar/', en: '/en/connect/' }, nav: { pt: 'Conectar', en: 'Connect' } },
  { key: 'challenge', paths: { pt: '/desafio/', en: '/en/challenge/' }, nav: { pt: 'Desafio', en: 'Challenge' } },
  { key: 'subscribe', paths: { pt: '/assinar/', en: '/en/subscribe/' }, nav: { pt: 'Assinar', en: 'Subscribe' } },
  { key: 'terms', paths: { pt: '/termos/', en: '/en/terms/' }, nav: { pt: 'Termos de uso', en: 'Terms of use' } },
  { key: 'privacy', paths: { pt: '/privacidade/', en: '/en/privacy/' }, nav: { pt: 'Privacidade', en: 'Privacy' } },
];
