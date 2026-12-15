/**
 * @file packages/adapters/src/slack-notify-adapter.ts
 * @description Posts PatchCat alerts to one Slack channel (chat.postMessage with a bot token).
 * Text is redacted before it leaves; without a token and channel the adapter reports
 * NOT_CONFIGURED and sends nothing.
 */

import { sanitizeOutput, withTimeout } from './execution-boundary.js';
import { assertHttpsEndpoint, type FindingTicket, type NotifyState } from './finding-ticket.js';

export interface SlackNotifyConfig {
  botToken?: string;
  channelId?: string;
  endpoint?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export interface SlackNotifyResult {
  state: NotifyState;
  error?: string;
}

const SEVERITY_LABEL: Record<FindingTicket['severity'], string> = {
  P0: 'P0 crítico',
  P1: 'P1 alto',
  P2: 'P2 médio',
  P3: 'P3 baixo',
};

export class SlackNotifyAdapter {
  // Bounded, per-channel delivery history for this adapter's lifetime.
  private readonly delivered = new Set<string>();
  private readonly pending = new Map<string, Promise<SlackNotifyResult>>();
  private readonly endpoint: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(private readonly config: SlackNotifyConfig = {}) {
    this.endpoint = assertHttpsEndpoint(config.endpoint ?? 'https://slack.com/api/chat.postMessage', 'Slack');
    this.timeoutMs = config.timeoutMs ?? 8_000;
    this.fetchImpl = config.fetchImpl ?? fetch;
  }

  get state(): 'CONFIGURED' | 'NOT_CONFIGURED' {
    return this.config.botToken && this.config.channelId ? 'CONFIGURED' : 'NOT_CONFIGURED';
  }

  /** Alert for a new finding, linking the issue when there is one. */
  async notifyFinding(ticket: FindingTicket, issueUrl?: string): Promise<SlackNotifyResult | { state: 'SKIPPED' }> {
    const key = ticket.fingerprint;
    if (this.delivered.has(key)) return { state: 'SKIPPED' };
    const active = this.pending.get(key);
    if (active) return active;
    const lines = [
      `*PatchCat · ${SEVERITY_LABEL[ticket.severity]}* · ${ticket.title}`,
      ticket.summary,
      ...(issueUrl ? [`Issue: ${issueUrl}`] : []),
      ticket.footer ?? 'LAB · merge e deploy bloqueados · revisão humana obrigatória',
    ];
    const request = this.post(lines.join('\n'));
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

  /** Alert that a fix was verified in the LAB and waits for human review. */
  async notifyVerified(title: string, detail: string, issueUrl?: string): Promise<SlackNotifyResult> {
    return this.post([`*PatchCat · correção verificada em LAB* · ${title}`, detail, ...(issueUrl ? [`Issue: ${issueUrl}`] : [])].join('\n'));
  }

  private async post(text: string): Promise<SlackNotifyResult> {
    if (this.state !== 'CONFIGURED') return { state: 'NOT_CONFIGURED' };
    try {
      const response = await withTimeout(
        this.fetchImpl(this.endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json; charset=utf-8', Authorization: `Bearer ${this.config.botToken}` },
          body: JSON.stringify({ channel: this.config.channelId, text: sanitizeOutput(text), unfurl_links: false }),
        }),
        this.timeoutMs,
        'Slack request'
      );
      const payload = (await response.json()) as { ok?: boolean; error?: string };
      if (!response.ok || payload.ok !== true) throw new Error(`Slack API ${response.status}: ${payload.error ?? 'not ok'}`);
      return { state: 'SENT' };
    } catch (err) {
      return { state: 'ERROR', error: err instanceof Error ? err.message : String(err) };
    }
  }
}
