import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';
import { startPublicDemo } from '../../../scripts/serve-public-demo.mjs';
import { collectOrganization } from '../src/collect.mjs';
import { createGitHubClient } from '../src/github-api.mjs';
import { buildAccessGraph } from '../src/graph.mjs';
import { sendForAnalysis } from '../src/send.mjs';
import { fakeGitHub, TOKEN } from './fake-github.mjs';

const ADMIN_TOKEN = 'admin-test-token-with-at-least-32-characters';

test('the graph of a GitHub organization is analyzed by a production server, and the GitHub token never reaches it', async (t) => {
  const directory = mkdtempSync(path.join(tmpdir(), 'scriptkitty-connector-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const server = await startPublicDemo({
    PORT: 0, MCP_PORT: 0, CERBERUS_MODE: 'observe', SERVICE_MODE: 'production', SERVICE_DATA_DIR: directory,
    DATA_ENCRYPTION_SECRET: 'data-encryption-test-secret-with-32-characters',
    MCP_ADMIN_TOKEN: ADMIN_TOKEN, MCP_KEY_HASH_SECRET: 'mcp-hash-test-secret-with-at-least-32-characters',
    MCP_ACCESS_DB_PATH: path.join(directory, 'mcp-access.json'),
  });
  t.after(server.close);
  const origin = `http://127.0.0.1:${server.port}`;
  const admin = async (route, body) => (await fetch(origin + '/api/admin' + route, {
    method: 'POST',
    headers: { Authorization: `Bearer ${ADMIN_TOKEN}`, Origin: origin, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })).json();
  const { connection } = await admin('/connections', { name: 'Acme', tenantId: 'acme', planId: 'team' });
  const { token: key } = await admin(`/connections/${connection.id}/keys`, { name: 'CI', durationMinutes: 60, scopes: ['security:analyze'] });

  const github = fakeGitHub();
  const snapshot = await collectOrganization(createGitHubClient({ token: TOKEN, fetchImpl: github.fetchImpl }), 'acme');
  const sent = [];
  const result = await sendForAnalysis({
    url: origin + '/mcp', key, graphId: 'github-acme', graph: buildAccessGraph(snapshot),
    fetchImpl: (url, init) => { sent.push(init); return fetch(url, init); },
  });
  assert.match(result.analysisId, /.+/);
  assert.match(result.inputSha256, /^[a-f0-9]{64}$/);
  assert.deepEqual(result.paths.map((item) => item.status), ['PATH_VALIDATED']);
  assert.equal(result.paths[0].edges[0], 'e-outside-contractor-x-run-payments-api');
  assert.equal(result.humanApprovalRequired, true);
  assert.doesNotMatch(JSON.stringify(sent), new RegExp(TOKEN));

  await assert.rejects(sendForAnalysis({ url: origin + '/mcp', key: 'sk_mcp_not-a-valid-key-at-all', graphId: 'x', graph: {} }), /answered 401/);
  await assert.rejects(sendForAnalysis({ url: 'http://example.com/mcp', key, graphId: 'x', graph: {} }), /https/);
  await assert.rejects(sendForAnalysis({ url: origin + '/mcp', key: '', graphId: 'x', graph: {} }), /SCRIPTKITTY_MCP_KEY/);
});
