import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';
import { startPublicDemo } from './serve-public-demo.mjs';

const ADMIN_TOKEN = 'admin-test-token-with-at-least-32-characters';
const HASH_SECRET = 'mcp-hash-test-secret-with-at-least-32-characters';

function environment(t) {
  const directory = mkdtempSync(path.join(tmpdir(), 'scriptkitty-production-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return {
    directory,
    env: {
      PORT: 0, MCP_PORT: 0, CERBERUS_MODE: 'observe', SERVICE_MODE: 'production', SERVICE_DATA_DIR: directory,
      MCP_ADMIN_TOKEN: ADMIN_TOKEN, MCP_KEY_HASH_SECRET: HASH_SECRET,
      MCP_ACCESS_DB_PATH: path.join(directory, 'mcp-access.json'),
    },
  };
}

function client(port) {
  const origin = `http://127.0.0.1:${port}`;
  const admin = (route, { method = 'GET', body } = {}) => fetch(origin + '/api/admin' + route, {
    method,
    headers: { Authorization: `Bearer ${ADMIN_TOKEN}`, Origin: origin, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  const rpc = (route, method, params, headers = {}) => fetch(origin + route, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', ...headers },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  return { origin, admin, rpc };
}

test('production mode refuses to start without persistence or customer credentials', async (t) => {
  await assert.rejects(startPublicDemo({ PORT: 0, MCP_PORT: 0, SERVICE_MODE: 'production' }), /SERVICE_DATA_DIR/);
  await assert.rejects(startPublicDemo({ PORT: 0, MCP_PORT: 0, SERVICE_MODE: 'prod' }), /SERVICE_MODE/);
  const { directory } = environment(t);
  await assert.rejects(
    startPublicDemo({ PORT: 0, MCP_PORT: 0, CERBERUS_MODE: 'observe', SERVICE_MODE: 'production', SERVICE_DATA_DIR: directory }),
    /chaves gerenciadas/,
  );
});

test('production mode has no anonymous MCP path, with or without an Origin header', async (t) => {
  const { env } = environment(t);
  const demo = await startPublicDemo(env);
  t.after(demo.close);
  const { origin, rpc } = client(demo.port);

  const config = await (await fetch(origin + '/api/demo-config')).json();
  assert.equal(config.serviceMode, 'PRODUCTION');
  assert.equal(config.anonymousAccess, false);

  for (const route of ['/mcp', '/agent/mcp']) {
    for (const headers of [{}, { Origin: origin }, { Authorization: 'Bearer not-a-real-credential' }]) {
      for (const method of ['tools/list', 'initialize']) {
        const response = await rpc(route, method, {}, headers);
        assert.equal(response.status, 401, `${route} ${method} ${JSON.stringify(headers)}`);
        assert.match(response.headers.get('www-authenticate') ?? '', /^Bearer /);
      }
    }
  }
});

test('production mode enforces key scopes, keeps usage across restarts and records a durable audit trail', async (t) => {
  const { env, directory } = environment(t);
  let demo = await startPublicDemo(env);
  let closed = false;
  t.after(() => closed || demo.close());
  let api = client(demo.port);

  const connection = (await (await api.admin('/connections', {
    method: 'POST', body: { name: 'Acme', tenantId: 'acme', planId: 'team' },
  })).json()).connection;
  const badScopes = await api.admin(`/connections/${connection.id}/keys`, {
    method: 'POST', body: { name: 'Ruim', durationMinutes: 60, scopes: ['security:*'] },
  });
  assert.equal(badScopes.status, 400);
  const mintKey = async (name, scopes) => (await (await api.admin(`/connections/${connection.id}/keys`, {
    method: 'POST', body: { name, durationMinutes: 60, scopes },
  })).json()).token;
  const reader = await mintKey('Leitura', ['security:status', 'security:read']);
  const analyst = await mintKey('Analista', ['security:status', 'security:analyze']);

  const analyzeArgs = { name: 'security.chainbreak.analyze', arguments: { fixtureId: 'payments-lab/baseline' } };
  const refused = await (await api.rpc('/mcp', 'tools/call', analyzeArgs, { Authorization: `Bearer ${reader}` })).json();
  assert.equal(refused.result?.isError ?? Boolean(refused.error), true);
  assert.match(JSON.stringify(refused), /FORBIDDEN|scope/i);

  const allowed = await (await api.rpc('/mcp', 'tools/call', analyzeArgs, { Authorization: `Bearer ${analyst}` })).json();
  assert.notEqual(allowed.result?.isError, true, JSON.stringify(allowed).slice(0, 400));

  const agentList = await api.rpc('/agent/mcp', 'tools/list', {}, { Authorization: `Bearer ${reader}` });
  assert.equal(agentList.status, 200);

  const usageBefore = (await (await api.admin('/overview')).json()).connections[0].usage;
  assert.equal(usageBefore.usedCostUnits, 10);
  assert.ok(existsSync(path.join(directory, 'analyses.sqlite')));

  await demo.close();
  closed = true;
  demo = await startPublicDemo(env);
  closed = false;
  api = client(demo.port);

  const overview = await (await api.admin('/overview')).json();
  assert.equal(overview.serviceMode, 'PRODUCTION');
  assert.equal(overview.auditDurable, true);
  assert.equal(overview.connections[0].usage.usedCostUnits, 10);

  const audit = await (await api.admin('/audit?tenantId=acme')).json();
  const analyzeCalls = audit.entries.filter((item) => item.capabilityId === 'security.chainbreak.analyze');
  assert.deepEqual(analyzeCalls.map((item) => item.status).sort(), ['ERROR', 'SUCCESS']);
  assert.equal(audit.entries.every((item) => item.tenantId === 'acme'), true);
  assert.doesNotMatch(JSON.stringify(audit), /sk_mcp_/);
  assert.equal((await api.admin('/audit?tenantId=../x')).status, 400);
  assert.equal((await api.admin('/audit?limit=9999')).status, 400);
});

test('production mode analyzes a customer graph over MCP, isolated per tenant; the LAB demo does not offer it', async (t) => {
  const { readFileSync } = await import('node:fs');
  const graph = JSON.parse(readFileSync(new URL('../fixtures/payments-lab/unsafe-rollout.json', import.meta.url), 'utf8'));
  const { env, directory } = environment(t);
  const demo = await startPublicDemo(env);
  t.after(demo.close);
  const api = client(demo.port);

  const keyFor = async (tenantId) => {
    const connection = (await (await api.admin('/connections', {
      method: 'POST', body: { name: 'Cliente ' + tenantId, tenantId, planId: 'team' },
    })).json()).connection;
    return (await (await api.admin(`/connections/${connection.id}/keys`, {
      method: 'POST', body: { name: 'Chave', durationMinutes: 60, scopes: ['security:analyze', 'security:read'] },
    })).json()).token;
  };
  const acme = await keyFor('acme');
  const globex = await keyFor('globex');
  const call = async (token, route, name, args) =>
    (await api.rpc(route, 'tools/call', { name, arguments: args }, { Authorization: `Bearer ${token}` })).json();

  const tools = await (await api.rpc('/agent/mcp', 'tools/list', {}, { Authorization: `Bearer ${acme}` })).json();
  assert.equal(tools.result.tools.some((tool) => tool.name === 'scriptkitty_chainbreak_analyze_graph'), true);

  // Larger than the 64 kB LAB body limit, within the 200 kB graph limit.
  const big = { ...graph, description: graph.description + ' ' + 'x'.repeat(90_000) };
  const analyzed = await call(acme, '/mcp', 'security.chainbreak.analyze_graph', { graphId: 'pagamentos', graph: big });
  assert.notEqual(analyzed.result?.isError, true, JSON.stringify(analyzed).slice(0, 400));
  const result = analyzed.result.structuredContent;
  assert.equal(result.dataSource, 'CUSTOMER_GRAPH');
  assert.equal(result.analysis.tenantId, 'acme');
  assert.ok(result.analysis.paths.length > 0);
  assert.ok(existsSync(path.join(directory, 'graphs.sqlite')));

  const own = await call(acme, '/mcp', 'security.chainbreak.get', { analysisId: result.analysisId });
  assert.notEqual(own.result?.isError, true);
  const foreign = await call(globex, '/mcp', 'security.chainbreak.get', { analysisId: result.analysisId });
  assert.equal(foreign.result?.isError ?? Boolean(foreign.error), true);
  assert.doesNotMatch(JSON.stringify(foreign), /pagamentos/);

  const lab = await startPublicDemo({ PORT: 0, MCP_PORT: 0, CERBERUS_MODE: 'observe' });
  t.after(lab.close);
  const labApi = client(lab.port);
  const labTools = await (await labApi.rpc('/agent/mcp', 'tools/list', {})).json();
  assert.equal(labTools.result.tools.some((tool) => tool.name.includes('analyze_graph')), false);
  const labCall = await labApi.rpc('/mcp', 'tools/call', { name: 'security.chainbreak.analyze_graph', arguments: { graphId: 'x', graph } });
  assert.equal(labCall.status, 403);
});

test('the external advisory judge runs only in production, only with the judge permission, and fails to human review', async (t) => {
  const http = await import('node:http');
  const PROVIDER_KEY = 'provider-test-key-used-only-in-tests';
  const received = [];
  let providerStatus = 200;
  const provider = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      received.push({ url: req.url, authorization: req.headers.authorization, body: raw });
      res.writeHead(providerStatus, { 'Content-Type': 'application/json' });
      res.end(providerStatus === 200 ? JSON.stringify({
        model: 'jev-test',
        answers: {
          evidence_sufficient: { type: 'noul', noul: 0.97 },
          needs_manual_review: { type: 'noul', noul: 0.1 },
          triage: { type: 'choice', choice: 'likely_actionable', confidence: 0.95, probabilities: { likely_actionable: 0.95 } },
        },
      }) : '{"error":"down"}');
    });
  });
  await new Promise((resolve) => provider.listen(0, '127.0.0.1', resolve));
  t.after(() => provider.close());
  const judgeEnv = {
    TYPESAFE_API_KEY: PROVIDER_KEY,
    TYPESAFE_BASE_URL: `http://127.0.0.1:${provider.address().port}`,
    TYPESAFE_ALLOW_LOOPBACK_HTTP: 'true',
  };

  const { env } = environment(t);
  await assert.rejects(startPublicDemo({ ...env, ...judgeEnv, TYPESAFE_BASE_URL: 'http://provider.example.com' }), /https/);
  await assert.rejects(startPublicDemo({ ...env, TYPESAFE_API_KEY: 'short' }), /TYPESAFE_API_KEY/);

  const demo = await startPublicDemo({ ...env, ...judgeEnv });
  t.after(demo.close);
  const api = client(demo.port);
  const connection = (await (await api.admin('/connections', {
    method: 'POST', body: { name: 'Acme', tenantId: 'acme', planId: 'team' },
  })).json()).connection;
  const keyWith = async (scopes) => (await (await api.admin(`/connections/${connection.id}/keys`, {
    method: 'POST', body: { name: 'Chave', durationMinutes: 60, scopes },
  })).json()).token;
  const call = async (token, name, args) =>
    (await (await api.rpc('/mcp', 'tools/call', { name, arguments: args }, { Authorization: `Bearer ${token}` })).json()).result;

  // Without the judge permission nothing leaves the server, even through the audit tool.
  const analyst = await keyWith(['security:analyze', 'security:read', 'security:status']);
  const audit = await call(analyst, 'security.audit.start', { fixtureId: 'payments-lab/unsafe-rollout' });
  assert.notEqual(audit.isError, true, JSON.stringify(audit).slice(0, 300));
  const refused = await call(analyst, 'security.judge.evaluate', { analysisId: audit.structuredContent.analysisId });
  assert.equal(refused.isError, true);
  assert.equal(received.length, 0);

  const status = await call(analyst, 'security.status', {});
  assert.match(JSON.stringify(status.structuredContent), /"LIVE"/);

  const reviewer = await keyWith(['security:analyze', 'security:read', 'security:judge']);
  const analyzed = (await call(reviewer, 'security.chainbreak.analyze', { fixtureId: 'payments-lab/unsafe-rollout' })).structuredContent;
  const judged = await call(reviewer, 'security.judge.evaluate', { analysisId: analyzed.analysisId });
  assert.notEqual(judged.isError, true, JSON.stringify(judged).slice(0, 300));
  const adjudication = judged.structuredContent.adjudication;
  assert.equal(received.length, 1);
  assert.equal(received[0].url, '/v1/systemone');
  assert.equal(received[0].authorization, `Bearer ${PROVIDER_KEY}`);
  // The provider gets a digest of the tenant and no customer credential.
  assert.doesNotMatch(received[0].body, /sk_mcp_|"tenantId"|acme/);
  assert.equal(adjudication.decisionSource, 'LIVE');
  assert.equal(adjudication.mergeAllowed, false);
  assert.equal(adjudication.deployAllowed, false);
  assert.equal(adjudication.exploitConfirmed, false);
  assert.equal(adjudication.requiresHumanReview, true);
  assert.equal(adjudication.p0DefinedByJevAlone, false);
  assert.doesNotMatch(JSON.stringify(judged), new RegExp(PROVIDER_KEY));

  // Provider down: the answer is human review, never an approval.
  providerStatus = 503;
  const analyzedAgain = (await call(reviewer, 'security.chainbreak.analyze', { fixtureId: 'payments-lab/baseline' })).structuredContent;
  const degraded = await call(reviewer, 'security.judge.evaluate', { analysisId: analyzedAgain.analysisId });
  assert.notEqual(degraded.isError, true, JSON.stringify(degraded).slice(0, 300));
  assert.equal(degraded.structuredContent.adjudication.status, 'PENDING_REVIEW');
  assert.equal(received.length, 2);

  // The anonymous LAB demo keeps the simulated judge even when a provider key is present.
  providerStatus = 200;
  const lab = await startPublicDemo({ PORT: 0, MCP_PORT: 0, CERBERUS_MODE: 'observe', ...judgeEnv });
  t.after(lab.close);
  const labApi = client(lab.port);
  const labRpc = async (name, args) => (await (await labApi.rpc('/mcp', 'tools/call', { name, arguments: args })).json()).result;
  const labAnalysis = (await labRpc('security.chainbreak.analyze', { fixtureId: 'payments-lab/unsafe-rollout' })).structuredContent;
  const labJudged = await labRpc('security.judge.evaluate', { analysisId: labAnalysis.analysisId });
  assert.notEqual(labJudged.isError, true);
  assert.notEqual(labJudged.structuredContent.adjudication.decisionSource, 'LIVE');
  assert.equal(received.length, 2);
});
