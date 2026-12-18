/**
 * @file packages/security-actions/src/deliveries.ts
 * @description External deliveries (a Linear issue, a Slack alert) that happen only after a person
 * at the customer approves them. An AI client can propose a delivery; it never receives the
 * approval link, which goes by email to the approver registered for that customer.
 * Customer credentials are encrypted at rest (AES-256-GCM) and never returned by any API.
 */

import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { type AtRestCipher, type AtRestDatabase, openWith, scrubFreePages, sealStoredColumns, sealWith } from '../../company-context/dist/index.js';
import { sanitizeOutput } from '../../adapters/dist/execution-boundary.js';
import type { FindingTicket } from '../../adapters/dist/finding-ticket.js';
import { LinearIssuesAdapter } from '../../adapters/dist/linear-issues-adapter.js';
import { isEmailAddress } from '../../adapters/dist/resend-email-adapter.js';
import { SlackNotifyAdapter } from '../../adapters/dist/slack-notify-adapter.js';

export const DELIVERY_TARGETS = ['linear', 'slack'] as const;
export type DeliveryTarget = (typeof DELIVERY_TARGETS)[number];
/** SENDING: approved and being delivered. It stays SENDING only if the server stopped mid-delivery. */
export type DeliveryStatus = 'PENDING_HUMAN_APPROVAL' | 'SENDING' | 'REJECTED' | 'EXPIRED' | 'SENT' | 'FAILED';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SLACK_CHANNEL = /^[CGD][A-Z0-9]{8,20}$/;
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{43}$/;
const MAX_PENDING_PER_TENANT = 20;
export const DELIVERY_FOOTER = 'Caminho provado no grafo declarado, não exploração confirmada · correção exige revisão humana';

export class DeliveryError extends Error {
  constructor(
    readonly code: 'INVALID_INPUT' | 'NOT_CONFIGURED' | 'NOT_FOUND' | 'LIMIT_EXCEEDED' | 'EMAIL_FAILED',
    message: string,
  ) {
    super(message);
    this.name = 'DeliveryError';
  }
}

export interface IntegrationsInput {
  approverEmail: string;
  linear?: { apiKey: string; teamId: string } | null;
  slack?: { botToken: string; channelId: string } | null;
}

export interface IntegrationsView {
  approverEmail: string;
  linear: { configured: boolean; teamId: string | null };
  slack: { configured: boolean; channelId: string | null };
  updatedAt: string;
}

export interface DeliveryView {
  deliveryId: string;
  status: DeliveryStatus;
  targets: DeliveryTarget[];
  severity: string;
  title: string;
  analysisId: string;
  pathId: string;
  requestedBy: string;
  createdAt: string;
  expiresAt: string;
  decidedAt: string | null;
  results: Partial<Record<DeliveryTarget, { state: string; reference?: string; url?: string; error?: string }>>;
}

export interface DeliveryServiceOptions {
  dbPath: string;
  /** At least 32 characters. Changing it makes stored credentials unreadable. */
  secret: string;
  /** Public https origin used in approval links. */
  publicBaseUrl: string;
  email: { apiKey: string; from: string };
  fetchImpl?: typeof fetch;
  now?: () => Date;
  approvalTtlMs?: number;
  /** When set, the finding text of each delivery is encrypted before it reaches the disk. */
  cipher?: AtRestCipher;
}

const deliveryContext = (tenantId: string) => `deliveries/deliveries/${tenantId}`;

interface Row {
  id: string; tenant_id: string; analysis_id: string; path_id: string; fingerprint: string;
  ticket_json: string; targets_json: string; status: string; approval_digest: string;
  requested_by: string; created_at: string; expires_at: string; decided_at: string | null; results_json: string;
}

function secretText(value: unknown, label: string, max = 300): string {
  if (typeof value !== 'string' || value.length < 20 || value.length > max || /\s/.test(value)) {
    throw new DeliveryError('INVALID_INPUT', `${label} inválido.`);
  }
  return value;
}

function escapeHtml(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

export class DeliveryService {
  private readonly db: DatabaseSync;
  private readonly encryptionKey: Buffer;
  private readonly tokenKey: Buffer;
  private readonly now: () => Date;
  private readonly ttlMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly publicBaseUrl: string;
  private readonly cipher: AtRestCipher | undefined;
  private closed = false;

  constructor(private readonly options: DeliveryServiceOptions) {
    this.cipher = options.cipher;
    if (options.secret.length < 32) throw new Error('INTEGRATIONS_SECRET must contain at least 32 characters.');
    if (!options.dbPath.trim()) throw new Error('The delivery store needs a database path.');
    const base = new URL(options.publicBaseUrl);
    const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname);
    if (base.protocol !== 'https:' && !(base.protocol === 'http:' && loopback)) throw new Error('PUBLIC_BASE_URL must use https://');
    this.publicBaseUrl = base.origin;
    if (!options.email.apiKey || !isEmailAddress(options.email.from)) throw new Error('Approval email needs RESEND_API_KEY and a valid RESEND_FROM.');
    const derive = (info: string) => Buffer.from(hkdfSync('sha256', options.secret, 'scriptkitty-deliveries-v1', info, 32));
    this.encryptionKey = derive('credentials');
    this.tokenKey = derive('approval-tokens');
    this.now = options.now ?? (() => new Date());
    this.ttlMs = options.approvalTtlMs ?? 72 * 3_600_000;
    this.fetchImpl = options.fetchImpl ?? fetch;
    if (options.dbPath === ':memory:') {
      this.db = new DatabaseSync(':memory:');
    } else {
      const resolved = path.resolve(options.dbPath);
      fs.mkdirSync(path.dirname(resolved), { recursive: true, mode: 0o700 });
      this.db = new DatabaseSync(resolved);
      fs.chmodSync(resolved, 0o600);
    }
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS tenant_integrations (
        tenant_id TEXT PRIMARY KEY,
        approver_email TEXT NOT NULL,
        linear_team_id TEXT, linear_secret TEXT,
        slack_channel_id TEXT, slack_secret TEXT,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS deliveries (
        id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        analysis_id TEXT NOT NULL,
        path_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        ticket_json TEXT NOT NULL,
        targets_json TEXT NOT NULL,
        status TEXT NOT NULL,
        approval_digest TEXT NOT NULL,
        requested_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        decided_at TEXT,
        results_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS deliveries_tenant ON deliveries (tenant_id, created_at);
    `);
    this.sealStoredDeliveries();
  }

  private packed(tenantId: string, value: unknown): string {
    return sealWith(this.cipher, JSON.stringify(value), deliveryContext(tenantId));
  }

  private unpacked<T>(tenantId: string, stored: string): T {
    return JSON.parse(openWith(this.cipher, stored, deliveryContext(tenantId))) as T;
  }

  /** Encrypts deliveries stored before encryption was turned on. Returns how many values were rewritten. */
  sealStoredDeliveries(): number {
    const cipher = this.cipher;
    if (!cipher) return 0;
    return sealStoredColumns(this.db as unknown as AtRestDatabase, cipher, ['ticket_json', 'results_json'].map((column) => (
      { table: 'deliveries', column, tenantColumn: 'tenant_id', context: deliveryContext }
    )));
  }

  // ---- customer credentials -------------------------------------------------------------

  private seal(plain: string, context: string): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.encryptionKey, iv);
    cipher.setAAD(Buffer.from(context, 'utf8'));
    const body = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64');
  }

  private open(sealed: string, context: string): string {
    const raw = Buffer.from(sealed, 'base64');
    const decipher = createDecipheriv('aes-256-gcm', this.encryptionKey, raw.subarray(0, 12));
    decipher.setAAD(Buffer.from(context, 'utf8'));
    decipher.setAuthTag(raw.subarray(12, 28));
    return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8');
  }

  setIntegrations(tenantId: string, input: IntegrationsInput): IntegrationsView {
    const approverEmail = typeof input?.approverEmail === 'string' ? input.approverEmail.trim() : '';
    if (!isEmailAddress(approverEmail) || approverEmail.includes('<')) {
      throw new DeliveryError('INVALID_INPUT', 'Informe um e-mail aprovador válido.');
    }
    let linearTeam: string | null = null, linearSecret: string | null = null;
    if (input.linear) {
      if (typeof input.linear.teamId !== 'string' || !UUID.test(input.linear.teamId)) {
        throw new DeliveryError('INVALID_INPUT', 'O ID do time do Linear precisa ser um UUID.');
      }
      linearTeam = input.linear.teamId.toLowerCase();
      linearSecret = this.seal(secretText(input.linear.apiKey, 'Chave do Linear'), `${tenantId}:linear`);
    }
    let slackChannel: string | null = null, slackSecret: string | null = null;
    if (input.slack) {
      if (typeof input.slack.channelId !== 'string' || !SLACK_CHANNEL.test(input.slack.channelId)) {
        throw new DeliveryError('INVALID_INPUT', 'O ID do canal do Slack é inválido (exemplo: C0123ABCDEF).');
      }
      const token = secretText(input.slack.botToken, 'Token do Slack');
      if (!token.startsWith('xoxb-')) throw new DeliveryError('INVALID_INPUT', 'O token do Slack precisa ser de bot (xoxb-).');
      slackChannel = input.slack.channelId;
      slackSecret = this.seal(token, `${tenantId}:slack`);
    }
    if (!linearSecret && !slackSecret) throw new DeliveryError('INVALID_INPUT', 'Configure o Linear, o Slack ou os dois.');
    this.db.prepare(`INSERT INTO tenant_integrations (tenant_id, approver_email, linear_team_id, linear_secret, slack_channel_id, slack_secret, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (tenant_id) DO UPDATE SET approver_email = excluded.approver_email,
      linear_team_id = excluded.linear_team_id, linear_secret = excluded.linear_secret,
      slack_channel_id = excluded.slack_channel_id, slack_secret = excluded.slack_secret, updated_at = excluded.updated_at`)
      .run(tenantId, approverEmail, linearTeam, linearSecret, slackChannel, slackSecret, this.now().toISOString());
    return this.integrationsView(tenantId)!;
  }

  removeIntegrations(tenantId: string): void {
    this.db.prepare('DELETE FROM tenant_integrations WHERE tenant_id = ?').run(tenantId);
  }

  private integrationsRow(tenantId: string) {
    return this.db.prepare('SELECT * FROM tenant_integrations WHERE tenant_id = ?').get(tenantId) as
      | { approver_email: string; linear_team_id: string | null; linear_secret: string | null; slack_channel_id: string | null; slack_secret: string | null; updated_at: string }
      | undefined;
  }

  integrationsView(tenantId: string): IntegrationsView | null {
    const row = this.integrationsRow(tenantId);
    if (!row) return null;
    return {
      approverEmail: row.approver_email,
      linear: { configured: Boolean(row.linear_secret), teamId: row.linear_team_id },
      slack: { configured: Boolean(row.slack_secret), channelId: row.slack_channel_id },
      updatedAt: row.updated_at,
    };
  }

  // ---- deliveries -----------------------------------------------------------------------

  private digest(token: string): string {
    return createHmac('sha256', this.tokenKey).update(token, 'utf8').digest('hex');
  }

  private view(row: Row): DeliveryView {
    const ticket = this.unpacked<FindingTicket>(row.tenant_id, row.ticket_json);
    const status = row.status === 'PENDING' ? 'PENDING_HUMAN_APPROVAL' : row.status === 'APPROVED' ? 'SENDING' : row.status;
    return {
      deliveryId: row.id, status: status as DeliveryStatus, targets: JSON.parse(row.targets_json),
      severity: ticket.severity, title: ticket.title, analysisId: row.analysis_id, pathId: row.path_id,
      requestedBy: row.requested_by, createdAt: row.created_at, expiresAt: row.expires_at,
      decidedAt: row.decided_at, results: this.unpacked<DeliveryView['results']>(row.tenant_id, row.results_json),
    };
  }

  /** Loads a delivery, turning an overdue pending one into EXPIRED. */
  private load(id: string): Row | undefined {
    if (!UUID.test(id)) return undefined;
    const nowIso = this.now().toISOString();
    this.db.prepare("UPDATE deliveries SET status = 'EXPIRED', decided_at = ? WHERE id = ? AND status = 'PENDING' AND expires_at <= ?")
      .run(nowIso, id, nowIso);
    return this.db.prepare('SELECT * FROM deliveries WHERE id = ?').get(id) as Row | undefined;
  }

  /**
   * Retention: removes every tenant's deliveries created before `cutoffIso`, with the finding they
   * carry. One still waiting for a valid approval link is kept until it is decided or expires.
   */
  purgeBefore(cutoffIso: string): number {
    const removed = Number(this.db
      .prepare("DELETE FROM deliveries WHERE created_at < ? AND NOT (status = 'PENDING' AND expires_at > ?)")
      .run(cutoffIso, this.now().toISOString()).changes);
    if (removed > 0) scrubFreePages(this.db as unknown as AtRestDatabase);
    return removed;
  }

  get(tenantId: string, id: string): DeliveryView | null {
    const row = this.load(id);
    return row && row.tenant_id === tenantId ? this.view(row) : null;
  }

  list(tenantId: string, limit = 50): DeliveryView[] {
    const rows = this.db.prepare('SELECT id FROM deliveries WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?')
      .all(tenantId, Math.min(Math.max(1, Math.trunc(limit)), 200)) as Array<{ id: string }>;
    return rows.map((row) => this.view(this.load(row.id)!));
  }

  async propose(input: {
    tenantId: string; principalId: string; analysisId: string; pathId: string;
    ticket: FindingTicket; targets?: DeliveryTarget[];
  }): Promise<{ delivery: DeliveryView; alreadyPending: boolean }> {
    const config = this.integrationsRow(input.tenantId);
    if (!config) throw new DeliveryError('NOT_CONFIGURED', 'No approver or integration is registered for this customer.');
    const available = DELIVERY_TARGETS.filter((target) => target === 'linear' ? config.linear_secret : config.slack_secret);
    const requested = input.targets?.length ? [...new Set(input.targets)] : available;
    if (requested.some((target) => !DELIVERY_TARGETS.includes(target))) throw new DeliveryError('INVALID_INPUT', 'Unknown delivery target.');
    const missing = requested.filter((target) => !available.includes(target));
    if (missing.length > 0) throw new DeliveryError('NOT_CONFIGURED', `Not configured for this customer: ${missing.join(', ')}.`);
    const targets = DELIVERY_TARGETS.filter((target) => requested.includes(target));
    const targetsJson = JSON.stringify(targets);
    const now = this.now();
    const nowIso = now.toISOString();

    this.db.prepare("UPDATE deliveries SET status = 'EXPIRED', decided_at = ? WHERE tenant_id = ? AND status = 'PENDING' AND expires_at <= ?")
      .run(nowIso, input.tenantId, nowIso);
    const pending = this.db.prepare("SELECT * FROM deliveries WHERE tenant_id = ? AND status = 'PENDING'").all(input.tenantId) as unknown as Row[];
    // One approval request per finding: repeating the proposal must not flood the approver.
    const same = pending.find((row) => row.fingerprint === input.ticket.fingerprint && row.targets_json === targetsJson);
    if (same) return { delivery: this.view(same), alreadyPending: true };
    if (pending.length >= MAX_PENDING_PER_TENANT) {
      throw new DeliveryError('LIMIT_EXCEEDED', `There are already ${MAX_PENDING_PER_TENANT} deliveries waiting for approval.`);
    }

    const id = randomUUID();
    const token = randomBytes(32).toString('base64url');
    const ticket: FindingTicket = { ...input.ticket, footer: DELIVERY_FOOTER };
    const expiresAt = new Date(now.getTime() + this.ttlMs).toISOString();
    this.db.prepare(`INSERT INTO deliveries (id, tenant_id, analysis_id, path_id, fingerprint, ticket_json, targets_json, status,
      approval_digest, requested_by, created_at, expires_at, decided_at, results_json) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, ?, NULL, ?)`)
      .run(id, input.tenantId, input.analysisId, input.pathId, ticket.fingerprint, this.packed(input.tenantId, ticket), targetsJson,
        this.digest(token), input.principalId, nowIso, expiresAt, this.packed(input.tenantId, {}));

    const sent = await this.sendApprovalEmail(config.approver_email, id, token, ticket, targets, expiresAt);
    if (!sent.ok) {
      this.db.prepare("UPDATE deliveries SET status = 'FAILED', decided_at = ?, results_json = ? WHERE id = ?")
        .run(nowIso, this.packed(input.tenantId, { approvalEmail: { state: 'ERROR', error: sent.error } }), id);
      throw new DeliveryError('EMAIL_FAILED', 'The approval email could not be sent; nothing was delivered.');
    }
    return { delivery: this.view(this.load(id)!), alreadyPending: false };
  }

  private async sendApprovalEmail(to: string, id: string, token: string, ticket: FindingTicket, targets: DeliveryTarget[], expiresAt: string) {
    const link = `${this.publicBaseUrl}/aprovar/${id}/${token}`;
    const where = targets.map((target) => target === 'linear' ? 'criar uma tarefa no Linear' : 'enviar um aviso no Slack').join(' e ');
    const title = sanitizeOutput(ticket.title).replace(/[\r\n]+/g, ' ').slice(0, 160);
    const lines = [
      `Um cliente de IA conectado ao ScriptKitty Live pediu para ${where}.`,
      `Achado: [${ticket.severity}] ${title}`,
      'Nada foi enviado ainda. Abra o link, confira o conteúdo e aprove ou recuse.',
      `O link vale até ${expiresAt} e só pode ser usado uma vez. Se você não esperava este pedido, recuse ou ignore.`,
    ];
    try {
      const response = await this.fetchImpl('https://api.resend.com/emails', {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(8_000),
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${this.options.email.apiKey}`, 'Idempotency-Key': `approval-${id}` },
        body: JSON.stringify({
          from: this.options.email.from,
          to: [to],
          subject: `Aprovação pendente: [${ticket.severity}] ${title}`.slice(0, 200),
          text: [...lines, '', link].join('\n'),
          html: `<div style="font-family:Arial,sans-serif;color:#111;max-width:560px">${lines.map((line) => `<p>${escapeHtml(line)}</p>`).join('')}`
            + `<p><a href="${escapeHtml(link)}">Revisar e decidir</a></p></div>`,
        }),
      });
      const payload = (await response.json().catch(() => ({}))) as { id?: string };
      if (!response.ok || typeof payload.id !== 'string') return { ok: false as const, error: `Resend API ${response.status}` };
      return { ok: true as const };
    } catch (error) {
      return { ok: false as const, error: sanitizeOutput(error instanceof Error ? error.message : String(error)).slice(0, 200) };
    }
  }

  private authorized(id: string, token: string): Row | null {
    if (typeof token !== 'string' || !TOKEN_SHAPE.test(token)) return null;
    const row = this.load(id);
    if (!row) return null;
    const expected = Buffer.from(row.approval_digest, 'hex');
    const presented = Buffer.from(this.digest(token), 'hex');
    return expected.length === presented.length && timingSafeEqual(expected, presented) ? row : null;
  }

  /** What the approver sees. Reading it changes nothing: mail scanners may open the link. */
  preview(id: string, token: string): { tenantId: string; delivery: DeliveryView; ticket: FindingTicket; destinations: Partial<Record<DeliveryTarget, string>> } | null {
    const row = this.authorized(id, token);
    if (!row) return null;
    const config = this.integrationsRow(row.tenant_id);
    return {
      tenantId: row.tenant_id,
      delivery: this.view(row),
      ticket: this.unpacked<FindingTicket>(row.tenant_id, row.ticket_json),
      destinations: { linear: config?.linear_team_id ?? undefined, slack: config?.slack_channel_id ?? undefined },
    };
  }

  /** Single use: only a pending, unexpired delivery can be decided, and only once. */
  async decide(id: string, token: string, decision: 'approve' | 'reject'): Promise<DeliveryView | null> {
    const row = this.authorized(id, token);
    if (!row) return null;
    const nowIso = this.now().toISOString();
    const claimed = this.db.prepare("UPDATE deliveries SET status = ?, decided_at = ? WHERE id = ? AND status = 'PENDING' AND expires_at > ?")
      .run(decision === 'approve' ? 'APPROVED' : 'REJECTED', nowIso, id, nowIso);
    if (Number(claimed.changes) !== 1) return this.view(this.load(id)!);
    if (decision === 'reject') return this.view(this.load(id)!);

    const ticket = this.unpacked<FindingTicket>(row.tenant_id, row.ticket_json);
    const targets = JSON.parse(row.targets_json) as DeliveryTarget[];
    const config = this.integrationsRow(row.tenant_id);
    const results: DeliveryView['results'] = {};
    let issueUrl: string | undefined;
    const clean = (error: unknown) => sanitizeOutput(String(error ?? 'error')).slice(0, 200);
    if (targets.includes('linear')) {
      if (!config?.linear_secret || !config.linear_team_id) results.linear = { state: 'NOT_CONFIGURED' };
      else {
        const outcome = await new LinearIssuesAdapter({
          apiKey: this.open(config.linear_secret, `${row.tenant_id}:linear`), teamId: config.linear_team_id, fetchImpl: this.fetchImpl,
        }).upsert(ticket);
        if (outcome.state === 'SENT') {
          issueUrl = outcome.issue.url;
          results.linear = { state: 'SENT', reference: outcome.issue.identifier, url: outcome.issue.url };
        } else results.linear = { state: outcome.state, ...(outcome.state === 'ERROR' ? { error: clean(outcome.error) } : {}) };
      }
    }
    if (targets.includes('slack')) {
      if (!config?.slack_secret || !config.slack_channel_id) results.slack = { state: 'NOT_CONFIGURED' };
      else {
        const outcome = await new SlackNotifyAdapter({
          botToken: this.open(config.slack_secret, `${row.tenant_id}:slack`), channelId: config.slack_channel_id, fetchImpl: this.fetchImpl,
        }).notifyFinding(ticket, issueUrl);
        results.slack = { state: outcome.state, ...('error' in outcome && outcome.error ? { error: clean(outcome.error) } : {}) };
      }
    }
    const allSent = targets.every((target) => results[target]?.state === 'SENT');
    this.db.prepare('UPDATE deliveries SET status = ?, results_json = ? WHERE id = ?')
      .run(allSent ? 'SENT' : 'FAILED', this.packed(row.tenant_id, results), id);
    return this.view(this.load(id)!);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }
}
