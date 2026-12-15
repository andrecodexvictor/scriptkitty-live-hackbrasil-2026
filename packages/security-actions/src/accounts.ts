/**
 * @file packages/security-actions/src/accounts.ts
 * @description Who at a customer may open the customer area, and their sessions.
 * There are no passwords: a member asks for a sign-in link by email. The link is single use,
 * short lived, and only its submitted form signs in (mail scanners that open links do not).
 * Tokens and sessions are stored as HMAC digests only.
 */

import { createHmac, hkdfSync, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { sanitizeOutput } from '../../adapters/dist/execution-boundary.js';
import { isEmailAddress } from '../../adapters/dist/resend-email-adapter.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TOKEN_SHAPE = /^[A-Za-z0-9_-]{43}$/;
const TENANT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const ACCOUNT_LIMITS = Object.freeze({
  membersPerTenant: 10,
  loginLinkMinutes: 15,
  loginLinksPerWindow: 3,
  sessionHours: 12,
});

export class AccountError extends Error {
  constructor(readonly code: 'INVALID_INPUT' | 'CONFLICT' | 'LIMIT_EXCEEDED', message: string) {
    super(message);
    this.name = 'AccountError';
  }
}

export interface AccountSession {
  email: string;
  tenantId: string;
  /** Value every form of the customer area must send back. */
  csrf: string;
  expiresAt: string;
}

export interface AccountServiceOptions {
  dbPath: string;
  /** At least 32 characters. */
  secret: string;
  /** Public https origin used in sign-in links. */
  publicBaseUrl: string;
  email: { apiKey: string; from: string };
  fetchImpl?: typeof fetch;
  now?: () => Date;
}

function normalizeEmail(value: unknown): string {
  const email = typeof value === 'string' ? value.trim().toLowerCase() : '';
  if (!isEmailAddress(email) || email.includes('<')) throw new AccountError('INVALID_INPUT', 'Informe um e-mail válido.');
  return email;
}

export class AccountService {
  private readonly db: DatabaseSync;
  private readonly key: Buffer;
  private readonly now: () => Date;
  private readonly fetchImpl: typeof fetch;
  readonly publicBaseUrl: string;
  private closed = false;

  constructor(private readonly options: AccountServiceOptions) {
    if (options.secret.length < 32) throw new Error('PORTAL_SECRET must contain at least 32 characters.');
    const base = new URL(options.publicBaseUrl);
    const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname);
    if (base.protocol !== 'https:' && !(base.protocol === 'http:' && loopback)) throw new Error('PUBLIC_BASE_URL must use https://');
    this.publicBaseUrl = base.origin;
    if (!options.email.apiKey || !isEmailAddress(options.email.from)) throw new Error('Sign-in email needs RESEND_API_KEY and a valid RESEND_FROM.');
    this.key = Buffer.from(hkdfSync('sha256', options.secret, 'scriptkitty-accounts-v1', 'tokens', 32));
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
      CREATE TABLE IF NOT EXISTS members (
        email TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS members_tenant ON members (tenant_id);
      CREATE TABLE IF NOT EXISTS login_links (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL,
        digest TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used_at TEXT
      );
      CREATE TABLE IF NOT EXISTS sessions (
        digest TEXT PRIMARY KEY,
        email TEXT NOT NULL,
        csrf TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );
    `);
    const nowIso = this.now().toISOString();
    this.db.prepare('DELETE FROM login_links WHERE expires_at <= ?').run(nowIso);
    this.db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(nowIso);
  }

  private digest(value: string): string {
    return createHmac('sha256', this.key).update(value, 'utf8').digest('hex');
  }

  // ---- members --------------------------------------------------------------------------

  /** One email opens one customer's area. */
  addMember(tenantId: string, rawEmail: unknown): { email: string; tenantId: string } {
    if (!TENANT.test(tenantId)) throw new AccountError('INVALID_INPUT', 'Cliente inválido.');
    const email = normalizeEmail(rawEmail);
    const existing = this.db.prepare('SELECT tenant_id FROM members WHERE email = ?').get(email) as { tenant_id: string } | undefined;
    if (existing) {
      if (existing.tenant_id === tenantId) return { email, tenantId };
      throw new AccountError('CONFLICT', 'Este e-mail já tem acesso à área de outro cliente.');
    }
    const count = this.db.prepare('SELECT COUNT(*) AS n FROM members WHERE tenant_id = ?').get(tenantId) as { n: number };
    if (Number(count.n) >= ACCOUNT_LIMITS.membersPerTenant) {
      throw new AccountError('LIMIT_EXCEEDED', `Cada cliente pode ter até ${ACCOUNT_LIMITS.membersPerTenant} pessoas com acesso.`);
    }
    this.db.prepare('INSERT INTO members (email, tenant_id, created_at) VALUES (?, ?, ?)').run(email, tenantId, this.now().toISOString());
    return { email, tenantId };
  }

  /** Removes the member and ends their sessions and pending links. */
  removeMember(tenantId: string, rawEmail: unknown): boolean {
    const email = normalizeEmail(rawEmail);
    const removed = this.db.prepare('DELETE FROM members WHERE email = ? AND tenant_id = ?').run(email, tenantId);
    if (Number(removed.changes) !== 1) return false;
    this.db.prepare('DELETE FROM sessions WHERE email = ?').run(email);
    this.db.prepare('DELETE FROM login_links WHERE email = ?').run(email);
    return true;
  }

  /** The customer an email belongs to, if any. */
  tenantOf(rawEmail: unknown): string | null {
    const email = typeof rawEmail === 'string' ? rawEmail.trim().toLowerCase() : '';
    const row = this.db.prepare('SELECT tenant_id FROM members WHERE email = ?').get(email) as { tenant_id: string } | undefined;
    return row?.tenant_id ?? null;
  }

  listMembers(tenantId: string): string[] {
    return (this.db.prepare('SELECT email FROM members WHERE tenant_id = ? ORDER BY created_at').all(tenantId) as Array<{ email: string }>)
      .map((row) => row.email);
  }

  // ---- sign in --------------------------------------------------------------------------

  /**
   * Emails a sign-in link when the address belongs to a member. The caller learns nothing either
   * way: an unknown address, a rate-limited one and a failed email all return normally.
   */
  async requestLogin(rawEmail: unknown): Promise<void> {
    let email: string;
    try {
      email = normalizeEmail(rawEmail);
    } catch {
      return;
    }
    if (!this.db.prepare('SELECT 1 FROM members WHERE email = ?').get(email)) return;
    const now = this.now();
    const windowStart = new Date(now.getTime() - ACCOUNT_LIMITS.loginLinkMinutes * 60_000).toISOString();
    const recent = this.db.prepare('SELECT COUNT(*) AS n FROM login_links WHERE email = ? AND created_at > ?').get(email, windowStart) as { n: number };
    if (Number(recent.n) >= ACCOUNT_LIMITS.loginLinksPerWindow) return;

    const id = randomUUID();
    const token = randomBytes(32).toString('base64url');
    const expiresAt = new Date(now.getTime() + ACCOUNT_LIMITS.loginLinkMinutes * 60_000).toISOString();
    this.db.prepare('INSERT INTO login_links (id, email, digest, created_at, expires_at, used_at) VALUES (?, ?, ?, ?, ?, NULL)')
      .run(id, email, this.digest(token), now.toISOString(), expiresAt);
    const link = `${this.publicBaseUrl}/conta/entrar/${id}/${token}`;
    const lines = [
      'Use o link abaixo para entrar na área do cliente do ScriptKitty Live.',
      `Ele vale por ${ACCOUNT_LIMITS.loginLinkMinutes} minutos e só pode ser usado uma vez.`,
      'Se você não pediu este acesso, ignore este e-mail.',
    ];
    try {
      const response = await this.fetchImpl('https://api.resend.com/emails', {
        method: 'POST',
        redirect: 'error',
        signal: AbortSignal.timeout(8_000),
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${this.options.email.apiKey}`, 'Idempotency-Key': `login-${id}` },
        body: JSON.stringify({
          from: this.options.email.from,
          to: [email],
          subject: 'Seu link de acesso ao ScriptKitty Live',
          text: [...lines, '', link].join('\n'),
          html: `<div style="font-family:Arial,sans-serif;color:#111;max-width:560px">${lines.map((line) => `<p>${line}</p>`).join('')}`
            + `<p><a href="${link}">Entrar na área do cliente</a></p></div>`,
        }),
      });
      if (!response.ok) throw new Error(`Resend API ${response.status}`);
    } catch (error) {
      this.db.prepare('DELETE FROM login_links WHERE id = ?').run(id);
      console.error('login_email_failed', sanitizeOutput(error instanceof Error ? error.message : String(error)).slice(0, 120));
    }
  }

  private link(id: string, token: string) {
    if (!UUID.test(id) || typeof token !== 'string' || !TOKEN_SHAPE.test(token)) return null;
    const row = this.db.prepare('SELECT * FROM login_links WHERE id = ?').get(id) as
      | { id: string; email: string; digest: string; expires_at: string; used_at: string | null } | undefined;
    if (!row) return null;
    const expected = Buffer.from(row.digest, 'hex');
    const presented = Buffer.from(this.digest(token), 'hex');
    if (expected.length !== presented.length || !timingSafeEqual(expected, presented)) return null;
    return row.used_at === null && row.expires_at > this.now().toISOString() ? row : null;
  }

  /** True while the link can still sign in. Reading it changes nothing. */
  loginLinkValid(id: string, token: string): boolean {
    return this.link(id, token) !== null;
  }

  /** Consumes the link and opens a session. Returns the session token for the cookie. */
  redeemLogin(id: string, token: string): { sessionToken: string; maxAgeSeconds: number } | null {
    const row = this.link(id, token);
    if (!row) return null;
    const now = this.now();
    const claimed = this.db.prepare('UPDATE login_links SET used_at = ? WHERE id = ? AND used_at IS NULL').run(now.toISOString(), id);
    if (Number(claimed.changes) !== 1) return null;
    if (!this.db.prepare('SELECT 1 FROM members WHERE email = ?').get(row.email)) return null;
    const sessionToken = randomBytes(32).toString('base64url');
    const maxAgeSeconds = ACCOUNT_LIMITS.sessionHours * 3_600;
    this.db.prepare('INSERT INTO sessions (digest, email, csrf, expires_at) VALUES (?, ?, ?, ?)')
      .run(this.digest(sessionToken), row.email, randomBytes(24).toString('base64url'), new Date(now.getTime() + maxAgeSeconds * 1_000).toISOString());
    return { sessionToken, maxAgeSeconds };
  }

  /** The tenant comes from the membership at the time of the request, never from the cookie. */
  session(sessionToken: unknown): AccountSession | null {
    if (typeof sessionToken !== 'string' || !TOKEN_SHAPE.test(sessionToken)) return null;
    const row = this.db.prepare(`SELECT s.email, s.csrf, s.expires_at, m.tenant_id FROM sessions s
      JOIN members m ON m.email = s.email WHERE s.digest = ?`).get(this.digest(sessionToken)) as
      | { email: string; csrf: string; expires_at: string; tenant_id: string } | undefined;
    if (!row || row.expires_at <= this.now().toISOString()) return null;
    return { email: row.email, tenantId: row.tenant_id, csrf: row.csrf, expiresAt: row.expires_at };
  }

  endSession(sessionToken: unknown): void {
    if (typeof sessionToken !== 'string' || !TOKEN_SHAPE.test(sessionToken)) return;
    this.db.prepare('DELETE FROM sessions WHERE digest = ?').run(this.digest(sessionToken));
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }
}
