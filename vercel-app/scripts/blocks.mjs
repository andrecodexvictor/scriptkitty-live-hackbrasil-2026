// Blocos de conteúdo das páginas estáticas. Cada bloco vira HTML (para a página)
// e Markdown (para a versão legível por IA), a partir do mesmo texto.
// Texto aceita [rótulo](url) e `código`.

import { esc } from './site.mjs';

const EXTERNAL = /^https?:\/\//;

export function inline(text) {
  return esc(text)
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, label, href) => {
      const attrs = EXTERNAL.test(href) ? ' rel="noopener noreferrer"' : '';
      return `<a href="${href}"${attrs}>${label}</a>`;
    });
}

export const slug = (text) =>
  text
    .normalize('NFD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');

export function toHtml(blocks) {
  return blocks
    .map((b) => {
      if (b.h2) return `<h2 id="${b.id ?? slug(b.h2)}">${inline(b.h2)}</h2>`;
      if (b.h3) return `<h3>${inline(b.h3)}</h3>`;
      if (b.p) return `<p>${inline(b.p)}</p>`;
      if (b.lead) return `<p class="page-lead">${inline(b.lead)}</p>`;
      if (b.note) return `<p class="page-note">${inline(b.note)}</p>`;
      if (b.ul) return `<ul class="page-list">${b.ul.map((i) => `<li>${inline(i)}</li>`).join('')}</ul>`;
      if (b.ol) return `<ol class="page-list">${b.ol.map((i) => `<li>${inline(i)}</li>`).join('')}</ol>`;
      if (b.code) return `<pre class="page-code"><code>${esc(b.code)}</code></pre>`;
      if (b.steps)
        return `<ol class="simple-steps">${b.steps
          .map(
            (s, i) =>
              `<li class="simple-step"><span class="simple-step-number" aria-hidden="true">${i + 1}</span><h3>${inline(s.title)}</h3><p>${inline(s.text)}</p></li>`,
          )
          .join('')}</ol>`;
      if (b.cards)
        return `<div class="who-grid">${b.cards
          .map((c) => `<article class="who-card"><h3>${inline(c.title)}</h3><p>${inline(c.text)}</p></article>`)
          .join('')}</div>`;
      if (b.faq)
        return `<div class="faq-list">${b.faq
          .map((f) => `<details class="faq-item"><summary>${inline(f.q)}</summary><p>${inline(f.a)}</p></details>`)
          .join('')}</div>`;
      if (b.table)
        return `<div class="table-responsive"><table class="data-table"><thead><tr>${b.table.head
          .map((h) => `<th scope="col">${inline(h)}</th>`)
          .join('')}</tr></thead><tbody>${b.table.rows
          .map((r) => `<tr>${r.map((c) => `<td>${inline(c)}</td>`).join('')}</tr>`)
          .join('')}</tbody></table></div>`;
      if (b.details)
        return `<details class="tech-receipt"><summary>${inline(b.details.summary)}</summary><div class="tech-receipt-body">${toHtml(b.details.blocks)}</div></details>`;
      if (b.cta)
        return `<div class="hero-actions page-actions">${b.cta
          .map(
            (c) =>
              `<a class="btn ${c.primary ? 'btn-primary' : 'btn-secondary'} btn-lg" href="${c.href}"${EXTERNAL.test(c.href) ? ' rel="noopener noreferrer"' : ''}>${esc(c.text)}</a>`,
          )
          .join('')}</div>`;
      if (b.html !== undefined) return b.html;
      throw new Error('Unknown block ' + JSON.stringify(b));
    })
    .join('\n');
}

export function toMarkdown(blocks, level = 2) {
  const h = (n) => '#'.repeat(n) + ' ';
  return blocks
    .map((b) => {
      if (b.h2) return h(level) + b.h2;
      if (b.h3) return h(level + 1) + b.h3;
      if (b.p || b.lead || b.note) return b.p || b.lead || b.note;
      if (b.ul) return b.ul.map((i) => '- ' + i).join('\n');
      if (b.ol) return b.ol.map((i, n) => `${n + 1}. ${i}`).join('\n');
      if (b.code) return '```\n' + b.code + '\n```';
      if (b.steps) return b.steps.map((s, n) => `${n + 1}. **${s.title}.** ${s.text}`).join('\n');
      if (b.cards) return b.cards.map((c) => `- **${c.title}.** ${c.text}`).join('\n');
      if (b.faq) return b.faq.map((f) => `**${f.q}**\n${f.a}`).join('\n\n');
      if (b.table)
        return [
          '| ' + b.table.head.join(' | ') + ' |',
          '| ' + b.table.head.map(() => '---').join(' | ') + ' |',
          ...b.table.rows.map((r) => '| ' + r.join(' | ') + ' |'),
        ].join('\n');
      if (b.details) return `**${b.details.summary}**\n\n` + toMarkdown(b.details.blocks, level + 1);
      if (b.cta) return b.cta.map((c) => `[${c.text}](${c.href})`).join(' · ');
      if (b.html !== undefined) return b.md ?? '';
      return '';
    })
    .filter(Boolean)
    .join('\n\n');
}
