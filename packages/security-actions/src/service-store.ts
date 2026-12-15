/**
 * @file packages/security-actions/src/service-store.ts
 * @description Durable service records for a hosted deployment: monthly plan usage per tenant and
 * an append-only audit log of engine calls. Built on Node 22 `node:sqlite`. Holds no credentials
 * and no capability inputs or outputs: only who called what, when, and how it ended.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { AuditLogEntry } from './engine.js';
import type { PlanUsageStore } from './plans.js';

const MAX_AUDIT_PAGE = 500;

export interface ServiceStoreOptions {
  dbPath: string;
  /** Audit entries older than this are removed at start-up. Default: 365 days. */
  auditRetentionDays?: number;
  now?: () => Date;
}

export interface AuditQuery {
  tenantId?: string;
  limit?: number;
}

export class ServiceStore implements PlanUsageStore {
  private readonly db: DatabaseSync;
  private closed = false;

  constructor(options: ServiceStoreOptions) {
    if (!options.dbPath.trim() || options.dbPath === ':memory:') {
      throw new Error('The service store must name a persistent SQLite file.');
    }
    const retentionDays = options.auditRetentionDays ?? 365;
    if (!Number.isSafeInteger(retentionDays) || retentionDays < 1) {
      throw new Error('auditRetentionDays must be a positive integer.');
    }
    const resolved = path.resolve(options.dbPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(resolved);
    fs.chmodSync(resolved, 0o600);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS plan_usage (
        tenant_id TEXT NOT NULL,
        month TEXT NOT NULL,
        used_cost_units INTEGER NOT NULL CHECK (used_cost_units >= 0),
        PRIMARY KEY (tenant_id, month)
      );
      CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        correlation_id TEXT NOT NULL,
        capability_id TEXT NOT NULL,
        principal_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        source TEXT NOT NULL,
        status TEXT NOT NULL,
        error_code TEXT,
        duration_ms INTEGER NOT NULL,
        cost_units INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS audit_log_tenant ON audit_log (tenant_id, id);
    `);
    const now = options.now ?? (() => new Date());
    const cutoff = new Date(now().getTime() - retentionDays * 86_400_000).toISOString();
    this.db.prepare('DELETE FROM audit_log WHERE timestamp < ?').run(cutoff);
  }

  usedCostUnits(tenantId: string, month: string): number {
    const row = this.db
      .prepare('SELECT used_cost_units AS used FROM plan_usage WHERE tenant_id = ? AND month = ?')
      .get(tenantId, month) as { used: number } | undefined;
    return row?.used ?? 0;
  }

  addCostUnits(tenantId: string, month: string, costUnits: number): void {
    if (!Number.isSafeInteger(costUnits) || costUnits < 0) throw new Error('Invalid cost units');
    this.db
      .prepare(`INSERT INTO plan_usage (tenant_id, month, used_cost_units) VALUES (?, ?, ?)
        ON CONFLICT (tenant_id, month) DO UPDATE SET used_cost_units = used_cost_units + excluded.used_cost_units`)
      .run(tenantId, month, costUnits);
  }

  appendAudit(entry: AuditLogEntry): void {
    this.db
      .prepare(`INSERT INTO audit_log (timestamp, correlation_id, capability_id, principal_id, tenant_id,
        source, status, error_code, duration_ms, cost_units) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(entry.timestamp, entry.correlationId, entry.capabilityId, entry.principalId, entry.tenantId,
        entry.source, entry.status, entry.errorCode ?? null, Math.round(entry.durationMs), entry.costUnits);
  }

  /** Newest first. */
  listAudit(query: AuditQuery = {}): AuditLogEntry[] {
    const limit = Math.min(Math.max(1, Math.trunc(query.limit ?? 100)), MAX_AUDIT_PAGE);
    const rows = (query.tenantId
      ? this.db.prepare('SELECT * FROM audit_log WHERE tenant_id = ? ORDER BY id DESC LIMIT ?').all(query.tenantId, limit)
      : this.db.prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT ?').all(limit)) as Array<Record<string, unknown>>;
    return rows.map((row) => ({
      timestamp: String(row.timestamp),
      correlationId: String(row.correlation_id),
      capabilityId: String(row.capability_id),
      principalId: String(row.principal_id),
      tenantId: String(row.tenant_id),
      source: String(row.source),
      status: row.status === 'SUCCESS' ? 'SUCCESS' : 'ERROR',
      ...(row.error_code ? { errorCode: row.error_code as AuditLogEntry['errorCode'] } : {}),
      durationMs: Number(row.duration_ms),
      costUnits: Number(row.cost_units),
    }));
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }
}
