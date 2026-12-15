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

test('a delivery to the customer\'s Linear and Slack happens only after the approver decides on the emailed page', async (t) => {
  const LINEAR_KEY = 'lin_api_test_key_used_only_in_tests_000000';
  const SLACK_TOKEN = 'xoxb-test-token-used-only-in-tests-000000';
  const calls = [];
  const deliveryFetch = async (url, init) => {
    const host = new URL(url).hostname;
    const body = JSON.parse(init.body);
    calls.push({ host, body, authorization: init.headers.Authorization });
    const json = (payload) => new Response(JSON.stringify(payload), { status: 200, headers: { 'Content-Type': 'application/json' } });
    if (host === 'api.resend.com') return json({ id: 'email_1' });
    if (host === 'slack.com') return json({ ok: true });
    return json(body.query.includes('issueCreate')
      ? { data: { issueCreate: { success: true, issue: { id: 'i1', identifier: 'SEC-7', url: 'https://linear.app/acme/issue/SEC-7' } } } }
      : { data: { issues: { nodes: [] } } });
  };
  const external = () => calls.filter((call) => call.host !== 'api.resend.com');
  const deliveryEnv = {
    INTEGRATIONS_SECRET: 'integrations-test-secret-with-at-least-32-characters',
    PUBLIC_BASE_URL: 'https://kitty.example.com',
    RESEND_API_KEY: 're_test_key_used_only_in_tests',
    RESEND_FROM: 'ScriptKitty <aprovacao@example.com>',
  };

  const { env } = environment(t);
  await assert.rejects(startPublicDemo({ ...env, INTEGRATIONS_SECRET: deliveryEnv.INTEGRATIONS_SECRET }), /PUBLIC_BASE_URL, RESEND_API_KEY, RESEND_FROM/);
  await assert.rejects(startPublicDemo({ ...env, ...deliveryEnv, INTEGRATIONS_SECRET: 'short' }), /INTEGRATIONS_SECRET/);
  await assert.rejects(startPublicDemo({ ...env, ...deliveryEnv, PUBLIC_BASE_URL: 'http://kitty.example.com' }), /https/);

  const demo = await startPublicDemo({ ...env, ...deliveryEnv }, { deliveryFetch });
  t.after(demo.close);
  const api = client(demo.port);
  const connection = (await (await api.admin('/connections', {
    method: 'POST', body: { name: 'Acme', tenantId: 'acme', planId: 'team' },
  })).json()).connection;

  const rejected = await api.admin(`/connections/${connection.id}/integrations`, {
    method: 'PUT', body: { approverEmail: 'not-an-email', slack: { botToken: SLACK_TOKEN, channelId: 'C0123ABCDEF' } },
  });
  assert.equal(rejected.status, 400);
  const saved = await api.admin(`/connections/${connection.id}/integrations`, {
    method: 'PUT',
    body: {
      approverEmail: 'seguranca@acme.example',
      linear: { apiKey: LINEAR_KEY, teamId: '11111111-2222-4333-8444-555555555555' },
      slack: { botToken: SLACK_TOKEN, channelId: 'C0123ABCDEF' },
    },
  });
  assert.equal(saved.status, 200);
  const overview = await (await api.admin('/overview')).text();
  assert.match(overview, /"deliveriesEnabled":true/);
  assert.match(overview, /seguranca@acme\.example/);
  assert.doesNotMatch(overview + await saved.text(), /lin_api|xoxb/);

  const token = (await (await api.admin(`/connections/${connection.id}/keys`, {
    method: 'POST', body: { name: 'Agente', durationMinutes: 60, scopes: ['security:analyze', 'security:read', 'security:remediate'] },
  })).json()).token;
  const call = async (name, args) =>
    (await (await api.rpc('/mcp', 'tools/call', { name, arguments: args }, { Authorization: `Bearer ${token}` })).json()).result;
  const analyzed = (await call('security.chainbreak.analyze', { fixtureId: 'payments-lab/unsafe-rollout' })).structuredContent;
  const proposed = await call('security.deliveries.propose', { analysisId: analyzed.analysisId, pathId: analyzed.analysis.paths[0].pathId });
  assert.notEqual(proposed.isError, true, JSON.stringify(proposed).slice(0, 300));
  assert.equal(proposed.structuredContent.delivery.status, 'PENDING_HUMAN_APPROVAL');

  const email = calls.find((call) => call.host === 'api.resend.com');
  assert.deepEqual(email.body.to, ['seguranca@acme.example']);
  const link = /https:\/\/kitty\.example\.com(\/aprovar\/[0-9a-f-]{36}\/[A-Za-z0-9_-]{43})/.exec(email.body.text)[1];
  // The AI client never sees the link, and nothing has left for Linear or Slack.
  assert.equal(JSON.stringify(proposed).includes(link.split('/').at(-1)), false);
  assert.equal(external().length, 0);

  const wrong = await fetch(api.origin + link.slice(0, -43) + 'A'.repeat(43));
  assert.equal(wrong.status, 404);
  const page = await fetch(api.origin + link);
  assert.equal(page.status, 200);
  assert.equal(page.headers.get('cache-control'), 'no-store');
  assert.equal(page.headers.get('referrer-policy'), 'no-referrer');
  assert.match(page.headers.get('content-security-policy'), /default-src 'none'/);
  const html = await page.text();
  assert.match(html, /Aprovar e enviar/);
  assert.match(html, /C0123ABCDEF/);
  assert.doesNotMatch(html, /lin_api|xoxb|<script/);
  // Opening the page decides nothing.
  assert.equal(external().length, 0);

  const form = (decision, headers = {}) => fetch(api.origin + link, {
    method: 'POST', redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...headers },
    body: `decision=${decision}`,
  });
  assert.equal((await form('approve', { 'Sec-Fetch-Site': 'cross-site' })).status, 403);
  assert.equal((await form('maybe')).status, 400);
  assert.equal(external().length, 0);

  assert.equal((await form('approve')).status, 303);
  assert.equal(external().filter((call) => call.host === 'api.linear.app').every((call) => call.authorization === LINEAR_KEY), true);
  assert.equal(external().filter((call) => call.host === 'slack.com').length, 1);
  const sentCount = external().length;
  assert.equal((await form('approve')).status, 303);
  assert.equal(external().length, sentCount);
  assert.match(await (await fetch(api.origin + link)).text(), /Aprovado e entregue/);

  const listed = (await call('security.deliveries.list', {})).structuredContent;
  assert.equal(listed.deliveries[0].status, 'SENT');
  assert.equal(listed.deliveries[0].results.linear.reference, 'SEC-7');
  const audit = (await (await api.admin('/audit?tenantId=acme')).json()).entries;
  assert.equal(audit.filter((entry) => entry.capabilityId === 'delivery.approved' && entry.principalId === 'approver-email-link').length, 1);
  assert.equal(audit.some((entry) => entry.capabilityId === 'security.deliveries.propose'), true);

  // The LAB demo has no delivery tools and no approval page, even with the variables present.
  const lab = await startPublicDemo({ PORT: 0, MCP_PORT: 0, CERBERUS_MODE: 'observe', ...deliveryEnv }, { deliveryFetch });
  t.after(lab.close);
  const labApi = client(lab.port);
  const tools = (await (await labApi.rpc('/mcp', 'tools/list', {})).json()).result.tools;
  assert.equal(tools.some((tool) => tool.name.includes('deliveries')), false);
  assert.notEqual((await fetch(labApi.origin + link)).status, 200);
});

test('the customer area shows usage and lets a signed-in member manage keys and Linear/Slack for their own company only', async (t) => {
  const LINEAR_KEY = 'lin_api_test_key_used_only_in_tests_000000';
  const emails = [];
  const deliveryFetch = async (url, init) => {
    if (new URL(url).hostname === 'api.resend.com') emails.push(JSON.parse(init.body));
    return new Response(JSON.stringify({ id: 'email_1', ok: true }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  const portalEnv = {
    PORTAL_SECRET: 'portal-test-secret-with-at-least-32-characters',
    INTEGRATIONS_SECRET: 'integrations-test-secret-with-at-least-32-characters',
    PUBLIC_BASE_URL: 'https://kitty.example.com',
    RESEND_API_KEY: 're_test_key_used_only_in_tests',
    RESEND_FROM: 'ScriptKitty <conta@example.com>',
  };
  const { env } = environment(t);
  await assert.rejects(startPublicDemo({ ...env, PORTAL_SECRET: portalEnv.PORTAL_SECRET }), /PUBLIC_BASE_URL, RESEND_API_KEY, RESEND_FROM/);
  await assert.rejects(startPublicDemo({ ...env, ...portalEnv, PORTAL_SECRET: 'short' }), /PORTAL_SECRET/);

  const demo = await startPublicDemo({ ...env, ...portalEnv }, { deliveryFetch });
  t.after(demo.close);
  const api = client(demo.port);
  const connect = async (name, tenantId, email) => {
    const { connection } = await (await api.admin('/connections', { method: 'POST', body: { name, tenantId, planId: 'team' } })).json();
    assert.equal((await api.admin(`/connections/${connection.id}/members`, { method: 'POST', body: { email } })).status, 201);
    return connection;
  };
  const acme = await connect('Acme Pagamentos', 'acme', 'ana@acme.example');
  const globex = await connect('Globex', 'globex', 'gil@globex.example');
  assert.equal((await api.admin(`/connections/${globex.id}/members`, { method: 'POST', body: { email: 'ana@acme.example' } })).status, 409);
  const globexKey = (await (await api.admin(`/connections/${globex.id}/keys`, {
    method: 'POST', body: { name: 'Globex', durationMinutes: 60 },
  })).json()).key;
  assert.match(await (await api.admin('/overview')).text(), /"customerAreaEnabled":true.*|ana@acme\.example/);

  const form = (route, fields, cookie, headers = {}) => fetch(api.origin + route, {
    method: 'POST', redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...(cookie ? { Cookie: cookie } : {}), ...headers },
    body: new URLSearchParams(fields).toString(),
  });
  const signIn = async (email) => {
    await form('/conta/entrar', { email });
    const route = /https:\/\/kitty\.example\.com(\/conta\/entrar\/[0-9a-f-]{36}\/[A-Za-z0-9_-]{43})/.exec(emails.at(-1).text)[1];
    // Opening the link signs nobody in; only the form does, once.
    const opened = await fetch(api.origin + route);
    assert.equal(opened.status, 200);
    assert.equal(opened.headers.get('set-cookie'), null);
    const entered = await form(route, {});
    assert.equal(entered.status, 303);
    const setCookie = entered.headers.get('set-cookie');
    assert.match(setCookie, /HttpOnly/);
    assert.match(setCookie, /Secure/);
    assert.match(setCookie, /SameSite=Lax/);
    assert.equal((await form(route, {})).status, 404);
    return setCookie.split(';')[0];
  };
  const page = async (cookie) => (await fetch(api.origin + '/conta', { headers: cookie ? { Cookie: cookie } : {} })).text();
  const csrfOf = (html) => /name="csrf" value="([^"]+)"/.exec(html)[1];

  // No session: a sign-in form, and the same answer for a stranger's email.
  const anonymous = await fetch(api.origin + '/conta');
  assert.equal(anonymous.headers.get('cache-control'), 'no-store');
  assert.match(await anonymous.text(), /Enviar link de acesso/);
  const stranger = await form('/conta/entrar', { email: 'stranger@elsewhere.example' });
  assert.equal(stranger.status, 200);
  assert.equal(emails.length, 0);
  assert.equal((await form('/conta/chaves', { name: 'x', durationMinutes: '1440' })).status, 401);

  const cookie = await signIn('ana@acme.example');
  let html = await page(cookie);
  assert.match(html, /Acme Pagamentos/);
  assert.match(html, /Plano Time/);
  assert.match(html, /de 20\.000 unidades/);
  assert.doesNotMatch(html, /Globex|gil@globex|<script/);
  const csrf = csrfOf(html);

  // Forms need the session's own value and cannot come from another site.
  assert.equal((await form('/conta/chaves', { name: 'Agente', durationMinutes: '1440', scopes: 'security:analyze' }, cookie)).status, 403);
  assert.equal((await form('/conta/chaves', { csrf, name: 'Agente', durationMinutes: '1440' }, cookie, { 'Sec-Fetch-Site': 'cross-site' })).status, 403);
  assert.equal((await form('/conta/chaves', { csrf, name: 'Agente', durationMinutes: '7' }, cookie)).status, 400);

  const body = new URLSearchParams({ csrf, name: 'Agente', durationMinutes: '1440' });
  for (const scope of ['security:analyze', 'security:read']) body.append('scopes', scope);
  const created = await fetch(api.origin + '/conta/chaves', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: cookie }, body: body.toString(),
  });
  assert.equal(created.status, 200);
  const token = /<pre>([^<]+)<\/pre>/.exec(await created.text())[1];
  const analyzed = await (await api.rpc('/mcp', 'tools/call',
    { name: 'security.chainbreak.analyze', arguments: { fixtureId: 'payments-lab/unsafe-rollout' } }, { Authorization: `Bearer ${token}` })).json();
  assert.notEqual(analyzed.result.isError, true);

  html = await page(cookie);
  assert.match(html, /<p class="figure">10 /);
  assert.match(html, /security\.chainbreak\.analyze/);
  assert.equal(html.includes(token), false);

  // Another company's key cannot be revoked from here.
  assert.equal((await form(`/conta/chaves/${globexKey.id}/revogar`, { csrf }, cookie)).status, 404);
  assert.equal((await (await api.admin('/overview')).json()).keys.find((key) => key.id === globexKey.id).status, 'active');

  // The member registers the company's own Linear credentials; they never come back.
  assert.equal((await form('/conta/destinos', { csrf, approverEmail: 'ana@acme.example', linearApiKey: LINEAR_KEY }, cookie)).status, 400);
  const saved = await form('/conta/destinos', {
    csrf, approverEmail: 'ana@acme.example', linearApiKey: LINEAR_KEY, linearTeamId: '11111111-2222-4333-8444-555555555555',
  }, cookie);
  assert.equal(saved.status, 303);
  html = await page(cookie);
  assert.match(html, /11111111-2222-4333-8444-555555555555/);
  assert.doesNotMatch(html, /lin_api/);
  const overview = await (await api.admin('/overview')).json();
  assert.equal(overview.connections.find((item) => item.id === acme.id).integrations.linear.configured, true);
  assert.equal(overview.connections.find((item) => item.id === globex.id).integrations, null);

  // Revoking the key stops it at once.
  const ownKey = overview.keys.find((key) => key.connectionId === acme.id);
  assert.equal((await form(`/conta/chaves/${ownKey.id}/revogar`, { csrf }, cookie)).status, 303);
  assert.equal((await api.rpc('/mcp', 'tools/list', {}, { Authorization: `Bearer ${token}` })).status, 401);
  const audit = (await (await api.admin('/audit?tenantId=acme')).json()).entries.map((entry) => entry.capabilityId);
  for (const action of ['portal.key.created', 'portal.key.revoked', 'portal.integrations.saved']) assert.equal(audit.includes(action), true, action);

  // Signing out ends the session; removing the member ends every session of theirs.
  assert.equal((await form('/conta/sair', { csrf }, cookie)).status, 303);
  assert.match(await page(cookie), /Enviar link de acesso/);
  emails.length = 0;
  const again = await signIn('ana@acme.example');
  assert.match(await page(again), /Acme Pagamentos/);
  await api.admin(`/connections/${acme.id}/members`, { method: 'DELETE', body: { email: 'ana@acme.example' } });
  assert.match(await page(again), /Enviar link de acesso/);

  // The LAB demo has no customer area.
  const lab = await startPublicDemo({ PORT: 0, MCP_PORT: 0, CERBERUS_MODE: 'observe', ...portalEnv }, { deliveryFetch });
  t.after(lab.close);
  assert.doesNotMatch(await (await fetch(client(lab.port).origin + '/conta')).text(), /Enviar link de acesso/);
});
