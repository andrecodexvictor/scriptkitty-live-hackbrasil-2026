import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';
import {
  McpAccessError,
  McpAccessStore,
  PlanLedger,
} from '../dist/index.js';

const HASH_SECRET = 'test-only-mcp-hash-secret-with-32+characters';
const NOW = Date.UTC(2026, 11, 13, 12, 0, 0);

function fixture(t, initial = NOW) {
  const directory = mkdtempSync(path.join(tmpdir(), 'scriptkitty-mcp-access-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  let now = initial;
  const dbPath = path.join(directory, 'mcp-access.json');
  const store = new McpAccessStore({ dbPath, hashSecret: HASH_SECRET, now: () => new Date(now) });
  return { store, dbPath, setNow: (value) => { now = value; } };
}

test('managed MCP keys are returned once, stored only as HMAC digests and scoped to their tenant', (t) => {
  const { store, dbPath } = fixture(t);
  const plans = new PlanLedger({ now: () => new Date(NOW) });
  const connection = store.createConnection({ name: 'Acme Pagamentos', tenantId: 'acme-payments', planId: 'team' }, plans);
  const created = store.createKey({ connectionId: connection.id, name: 'Claude de produção', durationMinutes: 60 });
  assert.match(created.token, /^sk_mcp_[0-9a-f-]{36}_[A-Za-z0-9_-]{43}$/);
  assert.equal(created.key.status, 'active');
  assert.deepEqual(created.key.scopes, ['security:status', 'security:analyze', 'security:read', 'security:judge', 'security:remediate']);
  assert.equal('digest' in created.key, false);
  assert.equal('token' in store.listKeys()[0], false);
  assert.equal('digest' in store.listKeys()[0], false);
  const persisted = readFileSync(dbPath, 'utf8');
  assert.equal(persisted.includes(created.token), false);
  assert.equal(persisted.includes(created.token.split('_').at(-1)), false);

  const principal = store.authenticateToken(created.token);
  assert.equal(principal?.tenantId, 'acme-payments');
  assert.equal(principal?.tokenId, created.key.id);
  assert.deepEqual(principal?.roles, ['oauth-client']);
  assert.equal(plans.planFor(principal!.tenantId).remoteMcp, true);
  assert.equal(store.authenticateToken(created.token.slice(0, -1) + 'x'), null);
});

test('expiry, revocation and connection suspension all fail closed and reactivation does not revive revoked keys', (t) => {
  const { store, setNow } = fixture(t);
  const connection = store.createConnection({ name: 'Beta Labs', tenantId: 'beta-labs', planId: 'business' });
  const expiring = store.createKey({ connectionId: connection.id, name: 'Curta duração', durationMinutes: 1 });
  assert.ok(store.authenticateToken(expiring.token));
  setNow(NOW + 60_001);
  assert.equal(store.authenticateToken(expiring.token), null);
  assert.equal(store.listKeys()[0].status, 'expired');

  const revoked = store.createKey({ connectionId: connection.id, name: 'Revogável', durationMinutes: 60 });
  store.revokeKey(revoked.key.id);
  assert.equal(store.authenticateToken(revoked.token), null);
  assert.throws(() => store.revokeKey(revoked.key.id), (error) => error instanceof McpAccessError && error.code === 'CONFLICT');

  const surviving = store.createKey({ connectionId: connection.id, name: 'Suspensão', durationMinutes: 60 });
  store.setConnectionStatus(connection.id, 'suspended');
  assert.equal(store.authenticateToken(surviving.token), null);
  assert.throws(() => store.createKey({ connectionId: connection.id, name: 'Bloqueada', durationMinutes: 60 }), /Reative/);
  store.setConnectionStatus(connection.id, 'active');
  assert.ok(store.authenticateToken(surviving.token));
  assert.equal(store.authenticateToken(revoked.token), null);
});

test('access store survives restart, rejects wrong pepper and refuses corrupted or orphan state', (t) => {
  const { store, dbPath } = fixture(t);
  const connection = store.createConnection({ name: 'Persistente', tenantId: 'persistent-tenant', planId: 'enterprise' });
  const created = store.createKey({ connectionId: connection.id, name: 'Reinício', durationMinutes: 90 });
  const reloaded = new McpAccessStore({ dbPath, hashSecret: HASH_SECRET, now: () => new Date(NOW) });
  assert.equal(reloaded.listConnections().length, 1);
  assert.equal(reloaded.authenticateToken(created.token)?.tenantId, 'persistent-tenant');
  const wrongPepper = new McpAccessStore({ dbPath, hashSecret: HASH_SECRET + '-different', now: () => new Date(NOW) });
  assert.equal(wrongPepper.authenticateToken(created.token), null);

  writeFileSync(dbPath, '{not-json');
  assert.throws(() => new McpAccessStore({ dbPath, hashSecret: HASH_SECRET }), /unreadable|invalid JSON/);
  writeFileSync(dbPath, JSON.stringify({ schemaVersion: 1, connections: [], keys: [reloaded.listKeys()[0]] }));
  assert.throws(() => new McpAccessStore({ dbPath, hashSecret: HASH_SECRET }), /schema|orphan/);
});

test('connection and key input validation never turns missing configuration into access', (t) => {
  const { store } = fixture(t);
  for (const tenantId of ['payments-lab', '../tenant', '', 'tenant with spaces']) {
    assert.throws(() => store.createConnection({ name: 'Cliente', tenantId, planId: 'team' }), McpAccessError);
  }
  assert.throws(() => store.createConnection({ name: 'Comunidade', tenantId: 'community-client', planId: 'community' }), (error) => error instanceof McpAccessError && error.code === 'REMOTE_ACCESS_NOT_INCLUDED');
  const connection = store.createConnection({ name: 'Cliente Válido', tenantId: 'valid-client', planId: 'team' });
  assert.throws(() => store.createConnection({ name: 'Duplicado', tenantId: 'valid-client', planId: 'team' }), /Já existe/);
  for (const durationMinutes of [0, -1, 1.5, 525_601, Number.NaN]) {
    assert.throws(() => store.createKey({ connectionId: connection.id, name: 'Inválida', durationMinutes }), McpAccessError);
  }
  assert.throws(() => new McpAccessStore({ dbPath: ':memory:', hashSecret: HASH_SECRET }), /persistent/);
  assert.throws(() => new McpAccessStore({ dbPath: '/tmp/unused', hashSecret: 'short' }), /32/);
});
