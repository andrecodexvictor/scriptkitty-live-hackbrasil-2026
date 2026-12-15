/**
 * @file packages/security-actions/src/billing.ts
 * @description Self-service subscriptions billed through Asaas. A visitor asks for a plan, confirms
 * the email by a single-use link, and only then are the Asaas customer and subscription created,
 * together with the customer's connection and first member. The payer chooses Pix, boleto or card
 * on the invoice page hosted by Asaas: this server never sees card data.
 * Payment status comes from webhooks, and each one is checked against the Asaas API before it
 * changes anything. An invoice overdue past the grace period suspends access; payment restores it.
 */

import { createHmac, hkdfSync, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { sanitizeOutput } from '../../adapters/dist/execution-boundary.js';
import { isEmailAddress } from '../../adapters/dist/resend-email-adapter.js';
import type { AccountService } from './accounts.js';
import type { McpAccessStore } from './mcp-access.js';
import { PLAN_CATALOG, type PlanLedger } from './plans.js';

export type BillingPlanId = 'team' | 'business';
export type BillingCycle = 'MONTHLY' | 'YEARLY';
export type BillingStatus = 'TRIAL' | 'ACTIVE' | 'OVERDUE' | 'SUSPENDED' | 'CANCELLED';

/** Free days before the first invoice is due, per plan. */
export const TRIAL_DAYS: Readonly<Record<BillingPlanId, number>> = Object.freeze({ team: 7, business: 14 });
/** A yearly subscription pays for ten months. */
export const YEARLY_PAID_MONTHS = 10;
export const BILLING_LIMITS = Object.freeze({ graceDays: 7, signupLinkHours: 24, signupsPerEmailPerHour: 3 });

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{43}$/;
const PAID = new Set(['RECEIVED', 'CONFIRMED', 'RECEIVED_IN_CASH']);
const REVERSED = new Set(['REFUNDED', 'REFUND_REQUESTED', 'REFUND_IN_PROGRESS', 'CHARGEBACK_REQUESTED', 'CHARGEBACK_DISPUTE', 'AWAITING_CHARGEBACK_REVERSAL']);

export class BillingError extends Error {
  constructor(readonly code: 'INVALID_INPUT' | 'NOT_FOUND' | 'PROVIDER_FAILED' | 'CONFLICT', message: string) {
    super(message);
    this.name = 'BillingError';
  }
}

// ---- CPF and CNPJ ---------------------------------------------------------------------

function cpfValid(digits: string): boolean {
  if (!/^\d{11}$/.test(digits) || /^(\d)\1{10}$/.test(digits)) return false;
  const check = (length: number) => {
    let sum = 0;
    for (let i = 0; i < length; i += 1) sum += Number(digits[i]) * (length + 1 - i);
    const rest = (sum * 10) % 11;
    return rest === 10 ? 0 : rest;
  };
  return check(9) === Number(digits[9]) && check(10) === Number(digits[10]);
}

/** Numeric and alphanumeric CNPJ: each character is worth its ASCII code minus 48. */
function cnpjValid(value: string): boolean {
  if (!/^[0-9A-Z]{12}\d{2}$/.test(value) || /^(.)\1{13}$/.test(value)) return false;
  const check = (length: number) => {
    let sum = 0;
    for (let i = 0; i < length; i += 1) sum += (value.charCodeAt(i) - 48) * (((length - 1 - i) % 8) + 2);
    const rest = sum % 11;
    return rest < 2 ? 0 : 11 - rest;
  };
  return check(12) === Number(value[12]) && check(13) === Number(value[13]);
}

/** Returns the document without punctuation, or null when its check digits are wrong. */
export function normalizeCpfCnpj(raw: unknown): string | null {
  if (typeof raw !== 'string' || raw.length > 24) return null;
  const value = raw.toUpperCase().replace(/[.\-/\s]/g, '');
  return (value.length === 11 && cpfValid(value)) || (value.length === 14 && cnpjValid(value)) ? value : null;
}

// ---- Asaas ----------------------------------------------------------------------------

export interface AsaasPayment {
  id: string;
  subscription?: string | null;
  status: string;
  value?: number;
  dueDate?: string;
  invoiceUrl?: string | null;
}

export interface AsaasClientOptions {
  apiKey: string;
  /** Defaults to the sandbox: charging real money takes an explicit choice. */
  environment?: 'sandbox' | 'production';
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

const ASAAS_BASE = { sandbox: 'https://api-sandbox.asaas.com/v3', production: 'https://api.asaas.com/v3' } as const;
const ASAAS_KEY_PREFIX = { sandbox: '$aact_hmlg_', production: '$aact_prod_' } as const;

export class AsaasClient {
  readonly environment: 'sandbox' | 'production';
  private readonly base: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;

  constructor(private readonly options: AsaasClientOptions) {
    this.environment = options.environment ?? 'sandbox';
    if (!options.apiKey?.startsWith(ASAAS_KEY_PREFIX[this.environment])) {
      throw new Error(`ASAAS_API_KEY does not belong to the ${this.environment} environment.`);
    }
    this.base = ASAAS_BASE[this.environment];
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.timeoutMs = options.timeoutMs ?? 10_000;
  }

  private async request<T>(method: string, route: string, body?: unknown): Promise<T> {
    let response: Response;
    try {
      response = await this.fetchImpl(this.base + route, {
        method,
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'ScriptKittyLive/1.0',
          access_token: this.options.apiKey,
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
    } catch (error) {
      throw new BillingError('PROVIDER_FAILED', sanitizeOutput(`Asaas request failed: ${error instanceof Error ? error.message : String(error)}`).slice(0, 200));
    }
    const payload = (await response.json().catch(() => ({}))) as T & { errors?: Array<{ code?: string }> };
    if (!response.ok) {
      throw new BillingError('PROVIDER_FAILED', `Asaas API ${response.status}${payload.errors?.[0]?.code ? ` (${String(payload.errors[0].code).slice(0, 60)})` : ''}`);
    }
    return payload;
  }

  async createCustomer(input: { name: string; cpfCnpj: string; email: string; externalReference: string }): Promise<string> {
    const created = await this.request<{ id?: string }>('POST', '/customers', input);
    if (typeof created.id !== 'string' || !created.id.startsWith('cus_')) throw new BillingError('PROVIDER_FAILED', 'Asaas returned no customer id');
    return created.id;
  }

  async createSubscription(input: {
    customer: string; value: number; cycle: BillingCycle; nextDueDate: string; description: string; externalReference: string;
  }): Promise<string> {
    // UNDEFINED: the payer picks Pix, boleto or card on the invoice page hosted by Asaas.
    const created = await this.request<{ id?: string }>('POST', '/subscriptions', { ...input, billingType: 'UNDEFINED' });
    if (typeof created.id !== 'string' || !created.id.startsWith('sub_')) throw new BillingError('PROVIDER_FAILED', 'Asaas returned no subscription id');
    return created.id;
  }

  getPayment(id: string): Promise<AsaasPayment> {
    if (!/^pay_[A-Za-z0-9]{4,40}$/.test(id)) throw new BillingError('INVALID_INPUT', 'Invalid payment id');
    return this.request<AsaasPayment>('GET', `/payments/${id}`);
  }

  async deleteSubscription(id: string): Promise<void> {
    if (!/^sub_[A-Za-z0-9]{4,40}$/.test(id)) throw new BillingError('INVALID_INPUT', 'Invalid subscription id');
    await this.request('DELETE', `/subscriptions/${id}`);
  }
}

// ---- Service --------------------------------------------------------------------------

export interface BillingView {
  tenantId: string;
  planId: BillingPlanId;
  cycle: BillingCycle;
  valueBrl: number;
  status: BillingStatus;
  trialEndsAt: string;
  nextDueDate: string | null;
  overdueSince: string | null;
  invoiceUrl: string | null;
  environment: 'sandbox' | 'production';
}

export interface SignupInput {
  company: unknown; cpfCnpj: unknown; email: unknown; planId: unknown; cycle: unknown; acceptedTerms: unknown;
}

export interface BillingServiceOptions {
  dbPath: string;
  /** At least 32 characters. */
  secret: string;
  publicBaseUrl: string;
  email: { apiKey: string; from: string };
  asaas: AsaasClient;
  accounts: AccountService;
  store: McpAccessStore;
  plans: PlanLedger;
  fetchImpl?: typeof fetch;
  now?: () => Date;
}

interface SubscriptionRow {
  tenant_id: string; email: string; cpf_cnpj: string; plan_id: BillingPlanId; cycle: BillingCycle; value_brl: number;
  asaas_customer: string; asaas_subscription: string; status: BillingStatus; trial_ends_at: string;
  next_due_date: string | null; overdue_since: string | null; suspended_by_billing: number; invoice_url: string | null;
}

export function priceBrl(planId: BillingPlanId, cycle: BillingCycle): number {
  const monthly = PLAN_CATALOG[planId].priceBrlMonthly as number;
  return cycle === 'YEARLY' ? monthly * YEARLY_PAID_MONTHS : monthly;
}

/** Only invoice pages on Asaas hosts are ever shown to the customer. */
function asaasInvoiceUrl(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > 300) return null;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && (url.hostname === 'asaas.com' || url.hostname.endsWith('.asaas.com')) ? url.toString() : null;
  } catch {
    return null;
  }
}

export class BillingService {
  private readonly db: DatabaseSync;
  private readonly key: Buffer;
  private readonly now: () => Date;
  private readonly fetchImpl: typeof fetch;
  private readonly publicBaseUrl: string;
  private closed = false;

  constructor(private readonly options: BillingServiceOptions) {
    if (options.secret.length < 32) throw new Error('The billing secret must contain at least 32 characters.');
    this.publicBaseUrl = new URL(options.publicBaseUrl).origin;
    this.key = Buffer.from(hkdfSync('sha256', options.secret, 'scriptkitty-billing-v1', 'signup-tokens', 32));
    this.now = options.now ?? (() => new Date());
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
      CREATE TABLE IF NOT EXISTS signups (
        id TEXT PRIMARY KEY, email TEXT NOT NULL, company TEXT NOT NULL, cpf_cnpj TEXT NOT NULL,
        plan_id TEXT NOT NULL, cycle TEXT NOT NULL, digest TEXT NOT NULL,
        created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT
      );
      CREATE TABLE IF NOT EXISTS subscriptions (
        tenant_id TEXT PRIMARY KEY, email TEXT NOT NULL, cpf_cnpj TEXT NOT NULL UNIQUE,
        plan_id TEXT NOT NULL, cycle TEXT NOT NULL, value_brl REAL NOT NULL,
        asaas_customer TEXT NOT NULL, asaas_subscription TEXT NOT NULL UNIQUE,
        status TEXT NOT NULL, trial_ends_at TEXT NOT NULL, next_due_date TEXT, overdue_since TEXT,
        suspended_by_billing INTEGER NOT NULL DEFAULT 0, invoice_url TEXT,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS webhook_events (id TEXT PRIMARY KEY, received_at TEXT NOT NULL);
    `);
    this.db.prepare('DELETE FROM signups WHERE expires_at <= ?').run(this.now().toISOString());
  }

  private digest(value: string): string {
    return createHmac('sha256', this.key).update(value, 'utf8').digest('hex');
  }

  private async sendEmail(to: string, idempotencyKey: string, subject: string, lines: string[], link?: { href: string; text: string }): Promise<boolean> {
    try {
      const response = await this.fetchImpl('https://api.resend.com/emails', {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(8_000),
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${this.options.email.apiKey}`, 'Idempotency-Key': idempotencyKey },
        body: JSON.stringify({
          from: this.options.email.from, to: [to], subject,
          text: [...lines, ...(link ? ['', link.href] : [])].join('\n'),
          html: `<div style="font-family:Arial,sans-serif;color:#111;max-width:560px">${lines.map((line) => `<p>${line}</p>`).join('')}`
            + (link ? `<p><a href="${link.href}">${link.text}</a></p>` : '') + '</div>',
        }),
      });
      return response.ok;
    } catch {
      return false;
    }
  }

  // ---- signup -------------------------------------------------------------------------

  /**
   * Validates the form and emails a confirmation link. Throws only for a malformed form; an
   * address or document that already has an account gets an email instead, so the page answers
   * the same way to everyone.
   */
  async startSignup(input: SignupInput): Promise<void> {
    const company = typeof input.company === 'string' ? input.company.trim().replace(/\s+/g, ' ') : '';
    if (company.length < 2 || company.length > 80 || /[<>\r\n]/.test(company)) throw new BillingError('INVALID_INPUT', 'Informe o nome da empresa (2 a 80 caracteres).');
    const cpfCnpj = normalizeCpfCnpj(input.cpfCnpj);
    if (!cpfCnpj) throw new BillingError('INVALID_INPUT', 'CPF ou CNPJ inválido.');
    const email = typeof input.email === 'string' ? input.email.trim().toLowerCase() : '';
    if (!isEmailAddress(email) || email.includes('<')) throw new BillingError('INVALID_INPUT', 'Informe um e-mail válido.');
    if (input.planId !== 'team' && input.planId !== 'business') throw new BillingError('INVALID_INPUT', 'Plano inválido.');
    if (input.cycle !== 'MONTHLY' && input.cycle !== 'YEARLY') throw new BillingError('INVALID_INPUT', 'Ciclo de cobrança inválido.');
    if (input.acceptedTerms !== true) throw new BillingError('INVALID_INPUT', 'É preciso aceitar os termos de uso e a política de privacidade.');

    const now = this.now();
    const hourAgo = new Date(now.getTime() - 3_600_000).toISOString();
    const recent = this.db.prepare('SELECT COUNT(*) AS n FROM signups WHERE email = ? AND created_at > ?').get(email, hourAgo) as { n: number };
    if (Number(recent.n) >= BILLING_LIMITS.signupsPerEmailPerHour) return;

    if (this.options.accounts.tenantOf(email)) {
      await this.options.accounts.requestLogin(email);
      return;
    }
    if (this.db.prepare("SELECT 1 FROM subscriptions WHERE cpf_cnpj = ? AND status <> 'CANCELLED'").get(cpfCnpj)) {
      await this.sendEmail(email, `signup-taken-${randomUUID()}`, 'Sobre o seu cadastro no ScriptKitty Live',
        ['Não foi possível concluir o cadastro com os dados informados.', 'Se a sua empresa já é cliente, peça acesso a quem administra a conta ou fale com o suporte.']);
      return;
    }

    const id = randomUUID();
    const token = randomBytes(32).toString('base64url');
    this.db.prepare(`INSERT INTO signups (id, email, company, cpf_cnpj, plan_id, cycle, digest, created_at, expires_at, used_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`)
      .run(id, email, company, cpfCnpj, input.planId, input.cycle, this.digest(token), now.toISOString(),
        new Date(now.getTime() + BILLING_LIMITS.signupLinkHours * 3_600_000).toISOString());
    const sent = await this.sendEmail(email, `signup-${id}`, 'Confirme seu cadastro no ScriptKitty Live', [
      `Recebemos um pedido de assinatura do plano ${PLAN_CATALOG[input.planId].name} para este e-mail.`,
      `Confirme pelo link abaixo. Ele vale por ${BILLING_LIMITS.signupLinkHours} horas e só pode ser usado uma vez.`,
      'Nada é cobrado e nenhuma conta é criada antes da confirmação. Se você não fez este pedido, ignore este e-mail.',
    ], { href: `${this.publicBaseUrl}/assinar/confirmar/${id}/${token}`, text: 'Confirmar cadastro' });
    if (!sent) this.db.prepare('DELETE FROM signups WHERE id = ?').run(id);
  }

  private signup(id: string, token: string) {
    if (!UUID.test(id) || typeof token !== 'string' || !TOKEN_SHAPE.test(token)) return null;
    const row = this.db.prepare('SELECT * FROM signups WHERE id = ?').get(id) as
      | { id: string; email: string; company: string; cpf_cnpj: string; plan_id: BillingPlanId; cycle: BillingCycle; digest: string; expires_at: string; used_at: string | null }
      | undefined;
    if (!row) return null;
    const expected = Buffer.from(row.digest, 'hex');
    const presented = Buffer.from(this.digest(token), 'hex');
    if (expected.length !== presented.length || !timingSafeEqual(expected, presented)) return null;
    return row.used_at === null && row.expires_at > this.now().toISOString() ? row : null;
  }

  /** What the confirmation page shows. Reading it changes nothing. */
  signupPreview(id: string, token: string) {
    const row = this.signup(id, token);
    if (!row) return null;
    return {
      company: row.company, email: row.email, planId: row.plan_id, planName: PLAN_CATALOG[row.plan_id].name, cycle: row.cycle,
      valueBrl: priceBrl(row.plan_id, row.cycle), trialDays: TRIAL_DAYS[row.plan_id], firstDueDate: this.firstDueDate(row.plan_id),
    };
  }

  private firstDueDate(planId: BillingPlanId): string {
    return new Date(this.now().getTime() + TRIAL_DAYS[planId] * 86_400_000).toISOString().slice(0, 10);
  }

  /**
   * Consumes the link, creates the Asaas customer and subscription, then the connection and its
   * first member. If Asaas fails the link stays usable; if the local step fails the Asaas
   * subscription is removed, so nobody is billed for an account that does not exist.
   */
  async confirmSignup(id: string, token: string): Promise<BillingView | null> {
    const row = this.signup(id, token);
    if (!row) return null;
    const nowIso = this.now().toISOString();
    const claimed = this.db.prepare('UPDATE signups SET used_at = ? WHERE id = ? AND used_at IS NULL').run(nowIso, id);
    if (Number(claimed.changes) !== 1) return null;
    const release = () => this.db.prepare('UPDATE signups SET used_at = NULL WHERE id = ?').run(id);

    if (this.options.accounts.tenantOf(row.email) || this.db.prepare("SELECT 1 FROM subscriptions WHERE cpf_cnpj = ? AND status <> 'CANCELLED'").get(row.cpf_cnpj)) {
      throw new BillingError('CONFLICT', 'Já existe uma conta para estes dados. Entre pela área do cliente.');
    }
    const slug = row.company.normalize('NFD').replace(/[^A-Za-z0-9]+/g, '-').replace(/^-+|-+$/g, '').toLowerCase().slice(0, 40) || 'cliente';
    const tenantId = `${slug}-${randomBytes(3).toString('hex')}`;
    const valueBrl = priceBrl(row.plan_id, row.cycle);
    const firstDue = this.firstDueDate(row.plan_id);

    let customer: string, subscription: string;
    try {
      customer = await this.options.asaas.createCustomer({ name: row.company, cpfCnpj: row.cpf_cnpj, email: row.email, externalReference: tenantId });
      subscription = await this.options.asaas.createSubscription({
        customer, value: valueBrl, cycle: row.cycle, nextDueDate: firstDue,
        description: `ScriptKitty Live · plano ${PLAN_CATALOG[row.plan_id].name} (${row.cycle === 'YEARLY' ? 'anual' : 'mensal'})`,
        externalReference: tenantId,
      });
    } catch (error) {
      release();
      throw error;
    }
    try {
      this.options.store.createConnection({ name: row.company, tenantId, planId: row.plan_id }, this.options.plans);
      this.options.accounts.addMember(tenantId, row.email);
      this.db.prepare(`DELETE FROM subscriptions WHERE cpf_cnpj = ? AND status = 'CANCELLED'`).run(row.cpf_cnpj);
      this.db.prepare(`INSERT INTO subscriptions (tenant_id, email, cpf_cnpj, plan_id, cycle, value_brl, asaas_customer, asaas_subscription,
        status, trial_ends_at, next_due_date, overdue_since, suspended_by_billing, invoice_url, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'TRIAL', ?, ?, NULL, 0, NULL, ?, ?)`)
        .run(tenantId, row.email, row.cpf_cnpj, row.plan_id, row.cycle, valueBrl, customer, subscription, firstDue, firstDue, nowIso, nowIso);
    } catch (error) {
      await this.options.asaas.deleteSubscription(subscription).catch(() => undefined);
      console.error('signup_local_step_failed', sanitizeOutput(error instanceof Error ? error.message : String(error)).slice(0, 160));
      throw new BillingError('PROVIDER_FAILED', 'Não foi possível criar a conta. Nada foi cobrado; tente de novo mais tarde.');
    }
    await this.options.accounts.requestLogin(row.email);
    return this.view(tenantId);
  }

  // ---- state --------------------------------------------------------------------------

  private row(tenantId: string): SubscriptionRow | undefined {
    return this.db.prepare('SELECT * FROM subscriptions WHERE tenant_id = ?').get(tenantId) as SubscriptionRow | undefined;
  }

  view(tenantId: string): BillingView | null {
    const row = this.row(tenantId);
    if (!row) return null;
    return {
      tenantId: row.tenant_id, planId: row.plan_id, cycle: row.cycle, valueBrl: row.value_brl, status: row.status,
      trialEndsAt: row.trial_ends_at, nextDueDate: row.next_due_date, overdueSince: row.overdue_since,
      invoiceUrl: row.invoice_url, environment: this.options.asaas.environment,
    };
  }

  private setConnection(tenantId: string, status: 'active' | 'suspended'): void {
    const connection = this.options.store.listConnections().find((item) => item.tenantId === tenantId);
    if (connection && connection.status !== status) this.options.store.setConnectionStatus(connection.id, status);
  }

  private update(tenantId: string, fields: Partial<Pick<SubscriptionRow, 'status' | 'next_due_date' | 'overdue_since' | 'suspended_by_billing' | 'invoice_url'>>): void {
    const names = Object.keys(fields) as Array<keyof typeof fields>;
    this.db.prepare(`UPDATE subscriptions SET ${names.map((name) => `${name} = ?`).join(', ')}, updated_at = ? WHERE tenant_id = ?`)
      .run(...names.map((name) => fields[name] ?? null), this.now().toISOString(), tenantId);
  }

  private suspend(row: SubscriptionRow, status: 'SUSPENDED' | 'CANCELLED'): void {
    this.setConnection(row.tenant_id, 'suspended');
    this.update(row.tenant_id, { status, suspended_by_billing: 1 });
  }

  /**
   * Applies one Asaas webhook event. Returns what happened. The payment in the body is only a
   * hint: its current state is read back from the Asaas API before anything changes.
   */
  async handleWebhook(event: unknown): Promise<'ignored' | 'duplicate' | 'applied'> {
    const body = event as { id?: unknown; event?: unknown; payment?: { id?: unknown }; subscription?: { id?: unknown } };
    if (typeof body?.id !== 'string' || !/^[A-Za-z0-9_&-]{4,120}$/.test(body.id) || typeof body.event !== 'string') {
      throw new BillingError('INVALID_INPUT', 'Malformed webhook event');
    }
    if (this.db.prepare('SELECT 1 FROM webhook_events WHERE id = ?').get(body.id)) return 'duplicate';
    let outcome: 'ignored' | 'applied' = 'ignored';

    if (body.event.startsWith('PAYMENT_') && typeof body.payment?.id === 'string') {
      const payment = await this.options.asaas.getPayment(body.payment.id);
      const row = typeof payment.subscription === 'string'
        ? this.db.prepare('SELECT * FROM subscriptions WHERE asaas_subscription = ?').get(payment.subscription) as SubscriptionRow | undefined
        : undefined;
      if (row && row.status !== 'CANCELLED') {
        outcome = 'applied';
        const invoice = asaasInvoiceUrl(payment.invoiceUrl);
        const dueDate = typeof payment.dueDate === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(payment.dueDate) ? payment.dueDate : null;
        if (PAID.has(payment.status)) {
          if (row.suspended_by_billing === 1) this.setConnection(row.tenant_id, 'active');
          this.update(row.tenant_id, { status: 'ACTIVE', overdue_since: null, suspended_by_billing: 0, invoice_url: null });
        } else if (payment.status === 'OVERDUE') {
          if (row.status !== 'SUSPENDED') {
            this.update(row.tenant_id, { status: 'OVERDUE', overdue_since: row.overdue_since ?? dueDate ?? this.now().toISOString().slice(0, 10), invoice_url: invoice });
          }
        } else if (REVERSED.has(payment.status)) {
          this.suspend(row, 'SUSPENDED');
        } else if (payment.status === 'PENDING') {
          this.update(row.tenant_id, { next_due_date: dueDate ?? row.next_due_date, invoice_url: invoice });
        }
      }
    } else if ((body.event === 'SUBSCRIPTION_DELETED' || body.event === 'SUBSCRIPTION_INACTIVATED') && typeof body.subscription?.id === 'string') {
      const row = this.db.prepare('SELECT * FROM subscriptions WHERE asaas_subscription = ?').get(body.subscription.id) as SubscriptionRow | undefined;
      if (row && row.status !== 'CANCELLED') {
        outcome = 'applied';
        this.suspend(row, 'CANCELLED');
      }
    }
    this.db.prepare('INSERT OR IGNORE INTO webhook_events (id, received_at) VALUES (?, ?)').run(body.id, this.now().toISOString());
    return outcome;
  }

  /** Suspends access for invoices overdue past the grace period. Returns the tenants suspended. */
  sweep(): string[] {
    const limit = new Date(this.now().getTime() - BILLING_LIMITS.graceDays * 86_400_000).toISOString().slice(0, 10);
    const late = this.db.prepare("SELECT * FROM subscriptions WHERE status = 'OVERDUE' AND overdue_since <= ?").all(limit) as unknown as SubscriptionRow[];
    for (const row of late) this.suspend(row, 'SUSPENDED');
    return late.map((row) => row.tenant_id);
  }

  /** Cancels at the customer's request: no more invoices, access ends now. */
  async cancel(tenantId: string): Promise<BillingView> {
    const row = this.row(tenantId);
    if (!row) throw new BillingError('NOT_FOUND', 'Esta conta não tem assinatura.');
    if (row.status !== 'CANCELLED') {
      await this.options.asaas.deleteSubscription(row.asaas_subscription);
      this.suspend(row, 'CANCELLED');
    }
    return this.view(tenantId)!;
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }
}
