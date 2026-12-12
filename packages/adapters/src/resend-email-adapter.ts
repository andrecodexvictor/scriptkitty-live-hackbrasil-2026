/**
 * @file packages/adapters/src/resend-email-adapter.ts
 * @description Emails PatchCat alerts through Resend (POST /emails with an API key), the same events
 * as Slack: a new finding and a fix verified in the LAB. Subject and body are redacted before they
 * leave; each send carries an Idempotency-Key so a retry never emails twice. Without an API key,
 * a sender and at least one recipient the adapter reports NOT_CONFIGURED and sends nothing.
 */

import { createHash } from 'node:crypto';
import { sanitizeOutput, withTimeout } from './execution-boundary.js';
import { assertHttpsEndpoint, type FindingTicket, type NotifyState } from './finding-ticket.js';

export interface ResendEmailConfig {
  apiKey?: string;
  /** Verified sender, e.g. "PatchCat <alertas@scriptkitty.live>". */
  from?: string;
  to?: string[];
  replyTo?: string;
  endpoint?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export interface ResendEmailResult {
  state: NotifyState;
  id?: string;
  error?: string;
}

/** Resend accepts at most 50 recipients per email. */
export const RESEND_MAX_RECIPIENTS = 50;

// Linear-time checks only: no regular expression with overlapping repetitions (CodeQL js/polynomial-redos).
const LOCAL_PART = /^[A-Za-z0-9._%+'-]{1,64}$/;
const DOMAIN_LABEL = /^[A-Za-z0-9-]{1,63}$/;
const DISPLAY_NAME_FORBIDDEN = /[<>"\r\n]/;

function isBareAddress(value: string): boolean {
  if (value.length > 254) return false;
  const at = value.lastIndexOf('@');
  if (at <= 0 || at !== value.indexOf('@')) return false;
  const local = value.slice(0, at);
  const labels = value.slice(at + 1).split('.');
  return LOCAL_PART.test(local)
    && labels.length >= 2
    && labels.every((label) => DOMAIN_LABEL.test(label) && !label.startsWith('-') && !label.endsWith('-'));
}

/** "a@b.co" or "Name <a@b.co>". Example: isEmailAddress('PatchCat <alertas@x.dev>') === true */
export function isEmailAddress(value: string | undefined): boolean {
  if (typeof value !== 'string' || value.length > 340) return false;
  const trimmed = value.trim();
  if (!trimmed.endsWith('>')) return isBareAddress(trimmed);
  const open = trimmed.lastIndexOf(' <');
  if (open <= 0) return false;
  const name = trimmed.slice(0, open).trim();
  return name.length > 0 && name.length <= 80 && !DISPLAY_NAME_FORBIDDEN.test(name)
    && isBareAddress(trimmed.slice(open + 2, -1));
}

const SEVERITY_LABEL: Record<FindingTicket['severity'], string> = {
  P0: 'P0 crítico',
  P1: 'P1 alto',
  P2: 'P2 médio',
  P3: 'P3 baixo',
};

function escapeHtml(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

/** Subject on one line, redacted and bounded (no header injection through CR/LF). */
function subjectLine(value: string): string {
  return sanitizeOutput(value).replace(/[\r\n]+/g, ' ').slice(0, 200);
}

function htmlBody(heading: string, lines: string[], link?: string): string {
  const paragraphs = lines.map((line) => `<p style="margin:0 0 12px">${escapeHtml(line)}</p>`).join('');
  const button = link
    ? `<p style="margin:16px 0"><a href="${escapeHtml(link)}" style="color:#79B7F3">Abrir a tarefa</a></p>`
    : '';
  return `<div style="font-family:'IBM Plex Sans',Arial,sans-serif;color:#0C121A;max-width:560px">`
    + `<h2 style="font-size:18px;margin:0 0 12px">${escapeHtml(heading)}</h2>${paragraphs}${button}`
    + `<p style="margin:16px 0 0;color:#5b6b7a;font-size:12px">ScriptKitty Live · LAB · merge e deploy bloqueados · revisão humana obrigatória</p></div>`;
}

export class ResendEmailAdapter {
  // Bounded, per-recipient-set delivery history for this adapter's lifetime.
  private readonly delivered = new Set<string>();
  private readonly pending = new Map<string, Promise<ResendEmailResult>>();
  private readonly endpoint: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(private readonly config: ResendEmailConfig = {}) {
    this.endpoint = assertHttpsEndpoint(config.endpoint ?? 'https://api.resend.com/emails', 'Resend');
    this.timeoutMs = config.timeoutMs ?? 8_000;
    this.fetchImpl = config.fetchImpl ?? fetch;
  }

  get state(): 'CONFIGURED' | 'NOT_CONFIGURED' {
    const to = this.config.to ?? [];
    const valid = Boolean(this.config.apiKey) && isEmailAddress(this.config.from)
      && to.length > 0 && to.length <= RESEND_MAX_RECIPIENTS && to.every(isEmailAddress)
      && (this.config.replyTo === undefined || isEmailAddress(this.config.replyTo));
    return valid ? 'CONFIGURED' : 'NOT_CONFIGURED';
  }

  /** Email for a new finding, linking the issue when there is one; sent once per fingerprint. */
  async notifyFinding(ticket: FindingTicket, issueUrl?: string): Promise<ResendEmailResult | { state: 'SKIPPED' }> {
    const key = ticket.fingerprint;
    if (this.delivered.has(key)) return { state: 'SKIPPED' };
    const active = this.pending.get(key);
    if (active) return active;
    const heading = `PatchCat · ${SEVERITY_LABEL[ticket.severity]} · ${ticket.title}`;
    const lines = [ticket.summary, ...ticket.details];
    const request = this.send(`finding-${key}`, heading, lines, issueUrl);
    this.pending.set(key, request);
    try {
      const result = await request;
      if (result.state === 'SENT') {
        if (this.delivered.size >= 4096) {
          const oldest = this.delivered.values().next().value;
          if (oldest !== undefined) this.delivered.delete(oldest);
        }
        this.delivered.add(key);
      }
      return result;
    } finally {
      this.pending.delete(key);
    }
  }

  /** Email that a fix was verified in the LAB and waits for human review. */
  async notifyVerified(title: string, detail: string, issueUrl?: string): Promise<ResendEmailResult> {
    const id = createHash('sha256').update(`${title}\n${detail}`).digest('hex').slice(0, 32);
    return this.send(`verified-${id}`, `PatchCat · correção verificada em LAB · ${title}`, [detail], issueUrl);
  }

  private async send(idempotencyKey: string, heading: string, lines: string[], link?: string): Promise<ResendEmailResult> {
    if (this.state !== 'CONFIGURED') return { state: 'NOT_CONFIGURED' };
    const clean = lines.map((line) => sanitizeOutput(line));
    const subject = subjectLine(heading);
    const text = [subject, '', ...clean, ...(link ? ['', `Tarefa: ${link}`] : []), '', 'ScriptKitty Live · LAB · revisão humana obrigatória'].join('\n');
    try {
      const response = await withTimeout(
        this.fetchImpl(this.endpoint, {
          method: 'POST',
          redirect: 'error',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${this.config.apiKey}`,
            'Idempotency-Key': idempotencyKey,
          },
          body: JSON.stringify({
            from: this.config.from,
            to: this.config.to,
            subject,
            text,
            html: htmlBody(subject, clean, link),
            ...(this.config.replyTo ? { reply_to: this.config.replyTo } : {}),
          }),
        }),
        this.timeoutMs,
        'Resend request'
      );
      const payload = (await response.json().catch(() => ({}))) as { id?: string; message?: string; name?: string };
      if (!response.ok || typeof payload.id !== 'string') {
        throw new Error(`Resend API ${response.status}: ${payload.name ?? payload.message ?? 'no id'}`);
      }
      return { state: 'SENT', id: payload.id };
    } catch (err) {
      return { state: 'ERROR', error: sanitizeOutput(err instanceof Error ? err.message : String(err)) };
    }
  }
}
