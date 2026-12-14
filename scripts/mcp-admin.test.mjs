import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';
import { startPublicDemo } from './serve-public-demo.mjs';

const ADMIN_TOKEN = 'admin-test-token-with-at-least-32-characters';
const HASH_SECRET = 'mcp-hash-test-secret-with-at-least-32-characters';

async function configuredLab(t) {
  const directory = mkdtempSync(path.join(tmpdir(), 'scriptkitty-mcp-admin-'));
  const dbPath = path.join(directory, 'mcp-access.json');
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const demo = await startPublicDemo({
    PORT: 0,
    MCP_PORT: 0,
    CERBERUS_MODE: 'observe',
    MCP_ADMIN_TOKEN: ADMIN_TOKEN,
    MCP_KEY_HASH_SECRET: HASH_SECRET,
    MCP_ACCESS_DB_PATH: dbPath,
  });
  t.after(demo.close);
  const origin = `http://127.0.0.1:${demo.port}`;
  const request = (route, { method = 'GET', body, token = ADMIN_TOKEN, headers = {} } = {}) => fetch(origin + route, {
    method,
    headers: {
      Accept: 'application/json',
      Origin: origin,
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...headers,
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  return { origin, dbPath, request };
}

test('admin API creates a tenant connection and an expiring key that authenticates remote MCP', async (t) => {
  const { origin, dbPath, request } = await configuredLab(t);
  const denied = await request('/api/admin/overview', { token: 'wrong-admin-token-that-does-not-work' });
  assert.equal(denied.status, 401);
  const crossOrigin = await request('/api/admin/overview', { headers: { Origin: 'https://attacker.invalid' } });
  assert.equal(crossOrigin.status, 403);

  const createdConnection = await request('/api/admin/connections', {
    method: 'POST',
    body: { name: 'Cliente Exemplo', tenantId: 'cliente-exemplo', planId: 'team' },
  });
  assert.equal(createdConnection.status, 201);
  const { connection } = await createdConnection.json();
  assert.equal(connection.tenantId, 'cliente-exemplo');

  const createdKey = await request(`/api/admin/connections/${connection.id}/keys`, {
    method: 'POST',
    body: { name: 'ChatGPT do cliente', durationMinutes: 60 },
  });
  assert.equal(createdKey.status, 201);
  const created = await createdKey.json();
  assert.match(created.token, /^sk_mcp_/);
  assert.equal(created.mcpPath, '/mcp');
  assert.equal(created.key.expiresAt > created.key.createdAt, true);

  const mcpResponse = await fetch(origin + '/mcp', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${created.token}`,
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'security.status', arguments: {} } }),
  });
  assert.equal(mcpResponse.status, 200);
  const mcpPayload = await mcpResponse.json();
  assert.equal(mcpPayload.result.structuredContent.components.plan.planId, 'team');
  assert.equal(mcpPayload.result.structuredContent.components.plan.tenantId, 'cliente-exemplo');
  assert.equal(mcpPayload.result.structuredContent.mode, 'LAB');
  assert.equal(mcpPayload.result.structuredContent.externalExecution, undefined);
  assert.equal(mcpPayload.result.structuredContent.adapters.externalExecution, false);

  const overview = await (await request('/api/admin/overview')).json();
  assert.equal(overview.connections.length, 1);
  assert.equal(overview.keys.length, 1);
  assert.equal(overview.keys[0].status, 'active');
  assert.equal(JSON.stringify(overview).includes(created.token), false);
  assert.equal('digest' in overview.keys[0], false);
  assert.equal(readFileSync(dbPath, 'utf8').includes(created.token), false);

  const revoked = await request(`/api/admin/keys/${created.key.id}/revoke`, { method: 'POST', body: {} });
  assert.equal(revoked.status, 200);
  const afterRevocation = await fetch(origin + '/mcp', {
    method: 'POST',
    headers: { Authorization: `Bearer ${created.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
  });
  assert.equal(afterRevocation.status, 401);
});

test('admin API stays NOT_CONFIGURED without independent credentials and persistence', async (t) => {
  const demo = await startPublicDemo({ PORT: 0, MCP_PORT: 0, CERBERUS_MODE: 'observe' });
  t.after(demo.close);
  const response = await fetch(`http://127.0.0.1:${demo.port}/api/admin/overview`);
  assert.equal(response.status, 503);
  const body = await response.json();
  assert.equal(body.status, 'NOT_CONFIGURED');
  assert.equal(body.error, 'mcp_admin_not_configured');
});

test('suspending a connection immediately blocks its keys and reactivation restores only non-expired, non-revoked access', async (t) => {
  const { origin, request } = await configuredLab(t);
  const connection = (await (await request('/api/admin/connections', {
    method: 'POST', body: { name: 'Cliente Suspenso', tenantId: 'cliente-suspenso', planId: 'business' },
  })).json()).connection;
  const created = (await (await request(`/api/admin/connections/${connection.id}/keys`, {
    method: 'POST', body: { name: 'Chave temporária', durationMinutes: 60 },
  })).json()).token;
  const call = () => fetch(origin + '/mcp', {
    method: 'POST',
    headers: { Authorization: `Bearer ${created}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
  });
  assert.equal((await call()).status, 200);
  const suspended = await request(`/api/admin/connections/${connection.id}`, { method: 'PATCH', body: { status: 'suspended' } });
  assert.equal(suspended.status, 200);
  assert.equal((await call()).status, 401);
  await request(`/api/admin/connections/${connection.id}`, { method: 'PATCH', body: { status: 'active' } });
  assert.equal((await call()).status, 200);
});

test('tokens administrativos errados são bloqueados após 10 tentativas, sem contar erros de quem já está autenticado', async (t) => {
  const { request } = await configuredLab(t);
  for (let i = 0; i < 3; i += 1) {
    const duplicate = await request('/api/admin/connections', {
      method: 'POST', body: { name: 'Repetido', tenantId: 'cliente-repetido', planId: 'team' },
    });
    assert.equal(duplicate.status, i === 0 ? 201 : 409);
  }
  for (let i = 0; i < 10; i += 1) {
    assert.equal((await request('/api/admin/overview', { token: 'token-errado-com-mais-de-32-caracteres-aqui' })).status, 401);
  }
  const blocked = await request('/api/admin/overview', { token: 'token-errado-com-mais-de-32-caracteres-aqui' });
  assert.equal(blocked.status, 429);
  assert.equal((await blocked.json()).error, 'too_many_attempts');
});

test('configuração pela metade impede a inicialização em vez de desligar o painel em silêncio', async () => {
  await assert.rejects(
    startPublicDemo({ PORT: 0, MCP_PORT: 0, CERBERUS_MODE: 'observe', MCP_ADMIN_TOKEN: ADMIN_TOKEN, MCP_ACCESS_DB_PATH: '/tmp/x.json' }),
    /MCP_ADMIN_TOKEN exige/,
  );
  await assert.rejects(
    startPublicDemo({ PORT: 0, MCP_PORT: 0, CERBERUS_MODE: 'observe', MCP_KEY_HASH_SECRET: HASH_SECRET }),
    /MCP_KEY_HASH_SECRET exige/,
  );
});
