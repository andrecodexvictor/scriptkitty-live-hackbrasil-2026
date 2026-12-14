import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';
import { McpAccessError, McpAccessStore, PlanLedger, ServiceStore } from '../dist/index.js';

function tempDir(t) {
  const directory = mkdtempSync(path.join(tmpdir(), 'scriptkitty-service-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
}

const remote = (tenantId) => ({ principalId: 'p', tenantId, roles: ['oauth-client'], scopes: ['security:analyze'] });
const entry = (tenantId, timestamp) => ({
  timestamp, correlationId: 'c-' + tenantId, capabilityId: 'security.status', principalId: 'p', tenantId,
  source: 'mcp-http', status: 'SUCCESS', durationMs: 3, costUnits: 1,
});

test('monthly usage survives a restart and still enforces the plan budget', (t) => {
  const dbPath = path.join(tempDir(t), 'service.sqlite');
  const now = () => new Date('2026-12-14T12:00:00Z');
  let store = new ServiceStore({ dbPath, now });
  let ledger = new PlanLedger({ assignments: { acme: 'team' }, usageStore: store, now });
  assert.equal(ledger.admit({ capabilityId: 'x', costUnits: 19_990, principal: remote('acme') }).allowed, true);
  store.close();

  store = new ServiceStore({ dbPath, now });
  t.after(() => store.close());
  ledger = new PlanLedger({ assignments: { acme: 'team', other: 'team' }, usageStore: store, now });
  assert.equal(ledger.usage('acme').usedCostUnits, 19_990);
  assert.equal(ledger.usage('other').usedCostUnits, 0);
  assert.equal(ledger.admit({ capabilityId: 'x', costUnits: 10, principal: remote('acme') }).allowed, true);
  const refused = ledger.admit({ capabilityId: 'x', costUnits: 10, principal: remote('acme') });
  assert.equal(refused.allowed, false);
  assert.equal(refused.code, 'BUDGET_EXCEEDED');
  assert.equal(statSync(dbPath).mode & 0o077, 0);
});

test('usage that cannot be recorded is refused', () => {
  const ledger = new PlanLedger({
    assignments: { acme: 'team' },
    usageStore: { usedCostUnits: () => 0, addCostUnits: () => { throw new Error('disk full'); } },
  });
  assert.equal(ledger.admit({ capabilityId: 'x', costUnits: 10, principal: remote('acme') }).allowed, false);
});

test('audit entries are durable, filtered by tenant and pruned after the retention window', (t) => {
  const dbPath = path.join(tempDir(t), 'service.sqlite');
  let store = new ServiceStore({ dbPath, now: () => new Date('2026-12-14T12:00:00Z') });
  store.appendAudit(entry('acme', '2025-01-01T00:00:00.000Z'));
  store.appendAudit(entry('acme', '2026-12-14T11:00:00.000Z'));
  store.appendAudit({ ...entry('other', '2026-12-14T11:30:00.000Z'), status: 'ERROR', errorCode: 'FORBIDDEN' });
  store.close();

  store = new ServiceStore({ dbPath, now: () => new Date('2026-12-14T12:00:00Z') });
  t.after(() => store.close());
  const all = store.listAudit();
  assert.deepEqual(all.map((item) => item.tenantId), ['other', 'acme']);
  assert.equal(all[0].errorCode, 'FORBIDDEN');
  assert.deepEqual(store.listAudit({ tenantId: 'acme' }).map((item) => item.timestamp), ['2026-12-14T11:00:00.000Z']);
  assert.throws(() => new ServiceStore({ dbPath: ':memory:' }));
});

test('a managed key carries only the scopes it was issued with', (t) => {
  const store = new McpAccessStore({
    dbPath: path.join(tempDir(t), 'mcp-access.json'),
    hashSecret: 'test-only-mcp-hash-secret-with-32+characters',
  });
  const connection = store.createConnection({ name: 'Acme', tenantId: 'acme', planId: 'team' });
  const limited = store.createKey({ connectionId: connection.id, name: 'Leitura', durationMinutes: 60, scopes: ['security:read', 'security:status', 'security:read'] });
  assert.deepEqual(limited.key.scopes, ['security:status', 'security:read']);
  assert.deepEqual(store.authenticateToken(limited.token).scopes, ['security:status', 'security:read']);
  for (const scopes of [[], ['security:*'], ['*'], 'security:read', [42]]) {
    assert.throws(() => store.createKey({ connectionId: connection.id, name: 'Ruim', durationMinutes: 60, scopes }), McpAccessError);
  }
  assert.equal(store.createKey({ connectionId: connection.id, name: 'Completa', durationMinutes: 60 }).key.scopes.length, 5);
});
