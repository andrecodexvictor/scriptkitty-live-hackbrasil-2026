/**
 * @file packages/security-actions/src/customer-graphs.ts
 * @description Access graphs submitted by a customer for analysis. Every graph is bound to the
 * authenticated tenant before it is hashed, analyzed or stored; a tenantId inside the payload is
 * never trusted. The stored copy exists so a proposed correction can be re-checked later against
 * the exact graph that was analyzed.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { type AtRestCipher, type AtRestDatabase, openWith, scrubFreePages, sealStoredColumns, sealWith } from '../../company-context/dist/index.js';

export const CUSTOMER_GRAPH_PREFIX = 'customer/';
export const CUSTOMER_GRAPH_ID_PATTERN = /^[a-z0-9][a-z0-9._-]{0,62}$/;
export const CUSTOMER_GRAPH_LIMITS = Object.freeze({
  maxBytes: 200_000,
  maxNodes: 500,
  maxEdges: 5_000,
  maxPolicies: 100,
  /** Versions kept per graph; older ones are dropped first. */
  maxVersionsPerGraph: 20,
});

export class CustomerGraphError extends Error {
  constructor(readonly code: 'INPUT_INVALID' | 'LIMIT_EXCEEDED', message: string) {
    super(message);
    this.name = 'CustomerGraphError';
  }
}

export function isCustomerFixtureId(fixtureId: string): boolean {
  return fixtureId.startsWith(CUSTOMER_GRAPH_PREFIX);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function boundList(value: unknown, label: string, max: number, tenantId: string | null): Record<string, unknown>[] {
  if (!Array.isArray(value)) throw new CustomerGraphError('INPUT_INVALID', `graph.${label} must be an array`);
  if (value.length > max) {
    throw new CustomerGraphError('LIMIT_EXCEEDED', `graph.${label} has ${value.length} items; the limit is ${max}`);
  }
  return value.map((item, index) => {
    if (!isRecord(item)) throw new CustomerGraphError('INPUT_INVALID', `graph.${label}[${index}] must be an object`);
    return tenantId === null ? item : { ...item, tenantId };
  });
}

/**
 * Returns the graph as it will be analyzed: owned by `tenantId`, identified as
 * `customer/<graphId>`, with any declared hash dropped (the hash is computed from this result).
 */
export function bindCustomerGraph(rawGraph: unknown, graphId: string, tenantId: string): Record<string, unknown> {
  if (!CUSTOMER_GRAPH_ID_PATTERN.test(graphId)) {
    throw new CustomerGraphError('INPUT_INVALID', 'graphId must be 1 to 63 lowercase letters, digits, dots, underscores or hyphens');
  }
  if (!isRecord(rawGraph)) throw new CustomerGraphError('INPUT_INVALID', 'graph must be a JSON object');
  let bytes: number;
  try {
    bytes = Buffer.byteLength(JSON.stringify(rawGraph), 'utf8');
  } catch {
    throw new CustomerGraphError('INPUT_INVALID', 'graph must be plain JSON');
  }
  if (bytes > CUSTOMER_GRAPH_LIMITS.maxBytes) {
    throw new CustomerGraphError('LIMIT_EXCEEDED', `graph has ${bytes} bytes; the limit is ${CUSTOMER_GRAPH_LIMITS.maxBytes}`);
  }
  const bound: Record<string, unknown> = {
    ...rawGraph,
    fixtureId: CUSTOMER_GRAPH_PREFIX + graphId,
    tenantId,
    policies: boundList(rawGraph.policies, 'policies', CUSTOMER_GRAPH_LIMITS.maxPolicies, null),
    nodes: boundList(rawGraph.nodes, 'nodes', CUSTOMER_GRAPH_LIMITS.maxNodes, tenantId),
    edges: boundList(rawGraph.edges, 'edges', CUSTOMER_GRAPH_LIMITS.maxEdges, tenantId),
  };
  delete bound.declaredInputSha256;
  return bound;
}

export interface CustomerGraphStoreOptions {
  /** A file path, or ':memory:' for tests. */
  dbPath: string;
  /** When set, stored graphs are encrypted before they reach the disk. */
  cipher?: AtRestCipher;
}

const graphContext = (tenantId: string) => `graphs/customer_graphs/${tenantId}`;

export class CustomerGraphStore {
  private readonly db: DatabaseSync;
  private readonly cipher: AtRestCipher | undefined;
  private closed = false;

  constructor(options: CustomerGraphStoreOptions) {
    if (!options.dbPath.trim()) throw new Error('The customer graph store needs a database path.');
    this.cipher = options.cipher;
    if (options.dbPath !== ':memory:') {
      const resolved = path.resolve(options.dbPath);
      fs.mkdirSync(path.dirname(resolved), { recursive: true, mode: 0o700 });
      this.db = new DatabaseSync(resolved);
      fs.chmodSync(resolved, 0o600);
    } else {
      this.db = new DatabaseSync(':memory:');
    }
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS customer_graphs (
        tenant_id TEXT NOT NULL,
        graph_id TEXT NOT NULL,
        input_sha256 TEXT NOT NULL,
        graph_json TEXT NOT NULL,
        stored_at TEXT NOT NULL,
        PRIMARY KEY (tenant_id, graph_id, input_sha256)
      );
    `);
    this.sealStoredGraphs();
  }

  /** Distinct graphs (protected services) a tenant has stored. */
  countGraphs(tenantId: string): number {
    const row = this.db
      .prepare('SELECT COUNT(DISTINCT graph_id) AS total FROM customer_graphs WHERE tenant_id = ?')
      .get(tenantId) as { total: number };
    return Number(row.total);
  }

  hasGraph(tenantId: string, graphId: string): boolean {
    return this.db
      .prepare('SELECT 1 AS found FROM customer_graphs WHERE tenant_id = ? AND graph_id = ? LIMIT 1')
      .get(tenantId, graphId) !== undefined;
  }

  put(tenantId: string, graphId: string, inputSha256: string, graph: Record<string, unknown>, storedAt: string): void {
    this.db
      .prepare(`INSERT INTO customer_graphs (tenant_id, graph_id, input_sha256, graph_json, stored_at) VALUES (?, ?, ?, ?, ?)
        ON CONFLICT (tenant_id, graph_id, input_sha256) DO UPDATE SET stored_at = excluded.stored_at`)
      .run(tenantId, graphId, inputSha256, sealWith(this.cipher, JSON.stringify(graph), graphContext(tenantId)), storedAt);
    this.db
      .prepare(`DELETE FROM customer_graphs WHERE tenant_id = ? AND graph_id = ? AND input_sha256 NOT IN (
        SELECT input_sha256 FROM customer_graphs WHERE tenant_id = ? AND graph_id = ? ORDER BY stored_at DESC, rowid DESC LIMIT ?)`)
      .run(tenantId, graphId, tenantId, graphId, CUSTOMER_GRAPH_LIMITS.maxVersionsPerGraph);
  }

  /** The exact graph behind an analysis, or null when it was never stored or already expired. */
  get(tenantId: string, graphId: string, inputSha256: string): Record<string, unknown> | null {
    const row = this.db
      .prepare('SELECT graph_json AS json FROM customer_graphs WHERE tenant_id = ? AND graph_id = ? AND input_sha256 = ?')
      .get(tenantId, graphId, inputSha256) as { json: string } | undefined;
    return row ? (JSON.parse(openWith(this.cipher, row.json, graphContext(tenantId))) as Record<string, unknown>) : null;
  }

  /** Removes a tenant's graphs stored before `cutoffIso`. Returns how many versions were removed. */
  purgeBefore(tenantId: string, cutoffIso: string): number {
    const result = this.db
      .prepare('DELETE FROM customer_graphs WHERE tenant_id = ? AND stored_at < ?')
      .run(tenantId, cutoffIso);
    return Number(result.changes);
  }

  /** Retention: removes every tenant's graphs stored before `cutoffIso`. Returns how many were removed. */
  purgeAllBefore(cutoffIso: string): number {
    const removed = Number(this.db.prepare('DELETE FROM customer_graphs WHERE stored_at < ?').run(cutoffIso).changes);
    if (removed > 0) scrubFreePages(this.db as unknown as AtRestDatabase);
    return removed;
  }

  /** Encrypts graphs stored before encryption was turned on. Returns how many were rewritten. */
  sealStoredGraphs(): number {
    const cipher = this.cipher;
    if (!cipher) return 0;
    return sealStoredColumns(this.db as unknown as AtRestDatabase, cipher, [
      { table: 'customer_graphs', column: 'graph_json', tenantColumn: 'tenant_id', context: graphContext },
    ]);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }
}
