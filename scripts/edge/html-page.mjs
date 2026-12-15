// Páginas renderizadas no servidor, sem JavaScript: aprovação de entregas e área do cliente.
// A política de segurança só aceita a folha de estilo abaixo, pelo hash dela.
import { createHash } from 'node:crypto';

export const STYLE = `
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#0C121A;color:#E6EDF3;font:16px/1.55 "IBM Plex Sans",system-ui,sans-serif}
main{max-width:640px;margin:0 auto;padding:48px 24px}
main.wide{max-width:960px}
h1{font-size:24px;line-height:1.25;margin:0 0 8px;text-wrap:balance}
h2{font-size:14px;margin:32px 0 8px;color:#9FB0C0;font-weight:600}
section>h2{font-size:18px;color:#E6EDF3;margin:48px 0 4px}
h3{font-size:14px;margin:24px 0 8px;color:#9FB0C0;font-weight:600}
p{margin:0 0 12px}
a{color:#79B7F3}
.muted{color:#9FB0C0}
.note{margin-top:24px}
.mono{font:13px/1.5 "IBM Plex Mono",ui-monospace,monospace}
dl{margin:0;display:grid;grid-template-columns:max-content 1fr;gap:6px 16px}
dt{color:#9FB0C0}
dd{margin:0;overflow-wrap:anywhere}
pre{margin:0;padding:16px;background:#111A24;border:1px solid #223041;border-radius:8px;white-space:pre-wrap;overflow-wrap:anywhere;font:13px/1.5 "IBM Plex Mono",ui-monospace,monospace}
form.actions{display:flex;gap:12px;flex-wrap:wrap;margin-top:32px}
form.stack{display:grid;gap:14px;max-width:480px;margin-top:16px}
form.inline{display:inline}
label{display:grid;gap:6px;font-size:14px;color:#9FB0C0}
label.check{display:flex;gap:8px;align-items:flex-start;color:#E6EDF3}
fieldset{border:1px solid #223041;border-radius:8px;padding:12px 16px;margin:0;display:grid;gap:8px}
legend{font-size:14px;color:#9FB0C0;padding:0 6px}
input[type=text],input[type=email],input[type=password],select{font:inherit;color:#E6EDF3;background:#111A24;border:1px solid #223041;border-radius:8px;padding:9px 12px;width:100%}
input:focus-visible,select:focus-visible,button:focus-visible,a:focus-visible{outline:2px solid #79B7F3;outline-offset:2px}
button{font:inherit;font-weight:600;padding:10px 18px;border-radius:8px;border:1px solid #223041;background:#111A24;color:#E6EDF3;cursor:pointer}
button.primary{background:#79B7F3;border-color:#79B7F3;color:#0C121A}
button.small{padding:5px 10px;font-size:13px;font-weight:500}
.status{padding:12px 16px;border:1px solid #223041;border-radius:8px;background:#111A24}
.status.ok{border-color:#2E6B4A}
.status.error{border-color:#8A3B3B}
.topbar{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap}
.table-wrap{overflow-x:auto;border:1px solid #223041;border-radius:8px;margin-top:12px}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid #223041;white-space:nowrap}
th{color:#9FB0C0;font-weight:500}
tr:last-child td{border-bottom:0}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
progress{width:100%;height:10px;border-radius:5px;overflow:hidden;border:0;background:#223041;margin:8px 0}
progress::-webkit-progress-bar{background:#223041}
progress::-webkit-progress-value{background:#79B7F3}
progress::-moz-progress-bar{background:#79B7F3}
.figure{font-size:28px;font-weight:600;font-variant-numeric:tabular-nums}
`;
const STYLE_HASH = createHash('sha256').update(STYLE).digest('base64');

export const escapeHtml = (value) => String(value ?? '')
  .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

export function page(title, body, { wide = false } = {}) {
  return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">`
    + `<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">`
    + `<title>${escapeHtml(title)}</title><style>${STYLE}</style></head><body><main${wide ? ' class="wide"' : ''}>${body}</main></body></html>`;
}

/** Cabeçalhos de toda página privada: nada em cache, nada indexado, nada embutido em outro site. */
export function privatePageHeaders(_req, res, next) {
  res.set({
    'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer',
    'X-Robots-Tag': 'noindex, nofollow',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': `default-src 'none'; style-src 'sha256-${STYLE_HASH}'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
  });
  next();
}
