import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';
import { ActionEngineError, createSecurityActionRuntime, DeliveryError, DeliveryService, PlanLedger } from '../dist/index.js';

const SECRET = 'integrations-test-secret-with-at-least-32-characters';
const LINEAR_KEY = 'lin_api_test_key_used_only_in_tests_000000';
const SLACK_TOKEN = 'xoxb-test-token-used-only-in-tests-000000';
const TEAM = '11111111-2222-4333-8444-555555555555';
const CHANNEL = 'C0123ABCDEF';
const TICKET = {
  fingerprint: 'a'.repeat(24), severity: 'P1', title: 'ci → secrets → outside',
  summary: 'Um colaborador externo alcança segredos.', details: ['Política violada: P-1'],
};

/** Stand-in for Resend, Linear and Slack. Records every request. */
function fakeNetwork({ emailStatus = 200 } = {}) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    const body = JSON.parse(init.body);
    const host = new URL(url).hostname;
    calls.push({ host, authorization: init.headers.Authorization, body });
    const json = (status, payload) => new Response(JSON.stringify(payload), { status, headers: { 'Content-Type': 'application/json' } });
    if (host === 'api.resend.com') return json(emailStatus, emailStatus === 200 ? { id: 'email_1' } : { message: 'down' });
    if (host === 'api.linear.app') {
      return body.query.includes('issueCreate')
        ? json(200, { data: { issueCreate: { success: true, issue: { id: 'i1', identifier: 'SEC-7', url: 'https://linear.app/acme/issue/SEC-7' } } } })
        : json(200, { data: { issues: { nodes: [] } } });
    }
    if (host === 'slack.com') return json(200, { ok: true });
    throw new Error('unexpected host ' + host);
  };
  const to = (host) => calls.filter((call) => call.host === host);
  return { calls, fetchImpl, to };
}

function service(t, overrides = {}) {
  const network = overrides.network ?? fakeNetwork();
  const clock = { value: new Date('2026-12-14T12:00:00.000Z') };
  const deliveries = new DeliveryService({
    dbPath: ':memory:', secret: SECRET, publicBaseUrl: 'https://kitty.example.com',
    email: { apiKey: 're_test_key_used_only_in_tests', from: 'ScriptKitty <aprovacao@example.com>' },
    fetchImpl: network.fetchImpl, now: () => clock.value, ...overrides.options,
  });
  t.after(() => deliveries.close());
  return { deliveries, network, clock };
}

const configure = (deliveries, tenantId = 'acme') => deliveries.setIntegrations(tenantId, {
  approverEmail: 'seguranca@acme.example', linear: { apiKey: LINEAR_KEY, teamId: TEAM }, slack: { botToken: SLACK_TOKEN, channelId: CHANNEL },
});
const propose = (deliveries, extra = {}) => deliveries.propose({
  tenantId: 'acme', principalId: 'key:1', analysisId: 'an-1', pathId: 'p-1', ticket: TICKET, ...extra,
});
/** The approval link exists only in the email sent to the approver. */
function linkFrom(network) {
  const email = network.to('api.resend.com').at(-1);
  const match = /https:\/\/kitty\.example\.com\/aprovar\/([0-9a-f-]{36})\/([A-Za-z0-9_-]{43})/.exec(email.body.text);
  return { id: match[1], token: match[2], email };
}

test('customer credentials are encrypted on disk and never returned', (t) => {
  const directory = mkdtempSync(path.join(tmpdir(), 'scriptkitty-deliveries-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const dbPath = path.join(directory, 'deliveries.sqlite');
  const { deliveries } = service(t, { options: { dbPath } });
  const view = configure(deliveries);
  assert.deepEqual(view.linear, { configured: true, teamId: TEAM });
  assert.deepEqual(view.slack, { configured: true, channelId: CHANNEL });
  assert.doesNotMatch(JSON.stringify(view), /lin_api|xoxb/);
  const stored = readFileSync(dbPath).toString('latin1');
  assert.equal(stored.includes(LINEAR_KEY), false);
  assert.equal(stored.includes(SLACK_TOKEN), false);

  const invalid = [
    { approverEmail: 'not-an-email', slack: { botToken: SLACK_TOKEN, channelId: CHANNEL } },
    { approverEmail: 'a@acme.example' },
    { approverEmail: 'a@acme.example', linear: { apiKey: LINEAR_KEY, teamId: 'team' } },
    { approverEmail: 'a@acme.example', slack: { botToken: 'xoxp-user-token-not-a-bot-token-000', channelId: CHANNEL } },
    { approverEmail: 'a@acme.example', slack: { botToken: SLACK_TOKEN, channelId: '#general' } },
  ];
  for (const input of invalid) assert.throws(() => deliveries.setIntegrations('acme', input), DeliveryError);
  assert.throws(() => new DeliveryService({ dbPath: ':memory:', secret: 'short', publicBaseUrl: 'https://x.example', email: { apiKey: 'k', from: 'a@b.co' } }), /32/);
  assert.throws(() => new DeliveryService({ dbPath: ':memory:', secret: SECRET, publicBaseUrl: 'http://x.example', email: { apiKey: 'k', from: 'a@b.co' } }), /https/);
});

test('a proposal sends nothing until the approver decides, and the link works once', async (t) => {
  const { deliveries, network } = service(t);
  configure(deliveries);
  const proposed = await propose(deliveries);
  assert.equal(proposed.delivery.status, 'PENDING_HUMAN_APPROVAL');
  assert.deepEqual(proposed.delivery.targets, ['linear', 'slack']);
  const { id, token, email } = linkFrom(network);
  assert.deepEqual(email.body.to, ['seguranca@acme.example']);
  // The caller (an AI client) gets the delivery, never the link.
  assert.equal(JSON.stringify(proposed).includes(token), false);
  assert.equal(network.to('api.linear.app').length + network.to('slack.com').length, 0);

  // Asking again does not email the approver twice.
  const again = await propose(deliveries);
  assert.equal(again.alreadyPending, true);
  assert.equal(again.delivery.deliveryId, id);
  assert.equal(network.to('api.resend.com').length, 1);

  // Opening the link (a mail scanner does) changes nothing; a wrong token shows nothing.
  assert.equal(deliveries.preview(id, 'A'.repeat(43)), null);
  assert.equal(await deliveries.decide(id, 'A'.repeat(43), 'approve'), null);
  assert.equal(deliveries.preview(id, token).delivery.status, 'PENDING_HUMAN_APPROVAL');
  assert.equal(network.to('api.linear.app').length, 0);

  const sent = await deliveries.decide(id, token, 'approve');
  assert.equal(sent.status, 'SENT');
  assert.equal(sent.results.linear.reference, 'SEC-7');
  assert.equal(network.to('api.linear.app').every((call) => call.authorization === LINEAR_KEY), true);
  const created = network.to('api.linear.app').find((call) => call.body.query.includes('issueCreate'));
  assert.equal(created.body.variables.input.teamId, TEAM);
  assert.match(created.body.variables.input.description, /não exploração confirmada/);
  assert.doesNotMatch(created.body.variables.input.description, /LAB/);
  const [alert] = network.to('slack.com');
  assert.equal(alert.authorization, `Bearer ${SLACK_TOKEN}`);
  assert.equal(alert.body.channel, CHANNEL);
  assert.match(alert.body.text, /SEC-7/);

  // Single use: a second approval or a late refusal does nothing.
  const before = network.calls.length;
  assert.equal((await deliveries.decide(id, token, 'approve')).status, 'SENT');
  assert.equal((await deliveries.decide(id, token, 'reject')).status, 'SENT');
  assert.equal(network.calls.length, before);
  assert.doesNotMatch(JSON.stringify(deliveries.list('acme')), /lin_api|xoxb/);
  assert.deepEqual(deliveries.list('globex'), []);
  assert.equal(deliveries.get('globex', id), null);
});

test('a refused or expired proposal never reaches Linear or Slack', async (t) => {
  const { deliveries, network, clock } = service(t);
  configure(deliveries);
  await propose(deliveries);
  const first = linkFrom(network);
  assert.equal((await deliveries.decide(first.id, first.token, 'reject')).status, 'REJECTED');
  assert.equal((await deliveries.decide(first.id, first.token, 'approve')).status, 'REJECTED');

  await propose(deliveries, { targets: ['slack'] });
  const second = linkFrom(network);
  assert.notEqual(second.id, first.id);
  clock.value = new Date('2026-12-18T12:00:00.000Z');
  assert.equal((await deliveries.decide(second.id, second.token, 'approve')).status, 'EXPIRED');
  assert.equal(network.to('api.linear.app').length + network.to('slack.com').length, 0);
});

test('a proposal fails closed without an approver, a configured target or a delivered email', async (t) => {
  const { deliveries } = service(t);
  await assert.rejects(propose(deliveries), (error) => error instanceof DeliveryError && error.code === 'NOT_CONFIGURED');
  deliveries.setIntegrations('acme', { approverEmail: 'a@acme.example', slack: { botToken: SLACK_TOKEN, channelId: CHANNEL } });
  await assert.rejects(propose(deliveries, { targets: ['linear'] }), (error) => error.code === 'NOT_CONFIGURED');

  const down = service(t, { network: fakeNetwork({ emailStatus: 500 }) });
  configure(down.deliveries);
  await assert.rejects(propose(down.deliveries), (error) => error.code === 'EMAIL_FAILED');
  assert.equal(down.deliveries.list('acme')[0].status, 'FAILED');
  assert.equal(down.network.to('api.linear.app').length + down.network.to('slack.com').length, 0);
});

test('the MCP tools propose only for the caller\'s own analysis and follow the plan', async (t) => {
  const { deliveries, network } = service(t);
  configure(deliveries, 'acme');
  configure(deliveries, 'globex');
  configure(deliveries, 'solo');
  const runtime = createSecurityActionRuntime({
    publicDemo: true, deliveries,
    plans: new PlanLedger({ assignments: { acme: 'team', globex: 'team' } }),
  });
  t.after(() => runtime.close());
  const principal = (tenantId) => ({
    principalId: 'user:' + tenantId, tenantId, roles: [tenantId === 'solo' ? 'security-analyst' : 'oauth-client'],
    scopes: ['security:analyze', 'security:read', 'security:remediate'],
  });
  const call = (tenantId, id, input) => runtime.engine.invoke(id, input, { principal: principal(tenantId) });

  const analysis = await call('acme', 'security.chainbreak.analyze', { fixtureId: 'payments-lab/unsafe-rollout' });
  const pathId = analysis.analysis.paths[0].pathId;
  const proposed = await call('acme', 'security.deliveries.propose', { analysisId: analysis.analysisId, pathId });
  assert.equal(proposed.delivery.status, 'PENDING_HUMAN_APPROVAL');
  assert.equal(proposed.requiresHumanApproval, true);
  assert.equal(proposed.mergeAllowed, false);
  assert.equal(proposed.deployAllowed, false);
  assert.equal(proposed.autoApplyAllowed, false);
  assert.equal(JSON.stringify(proposed).includes(linkFrom(network).token), false);
  assert.equal(network.to('api.linear.app').length + network.to('slack.com').length, 0);

  await assert.rejects(call('globex', 'security.deliveries.propose', { analysisId: analysis.analysisId, pathId }), ActionEngineError);
  await assert.rejects(call('acme', 'security.deliveries.propose', { analysisId: analysis.analysisId, pathId: 'missing' }),
    (error) => error instanceof ActionEngineError && error.code === 'NOT_FOUND');
  assert.equal((await call('globex', 'security.deliveries.list', {})).deliveries.length, 0);
  assert.equal((await call('acme', 'security.deliveries.list', {})).deliveries.length, 1);

  // The community plan keeps everything local.
  const solo = await call('solo', 'security.chainbreak.analyze', { fixtureId: 'payments-lab/unsafe-rollout' });
  await assert.rejects(call('solo', 'security.deliveries.propose', { analysisId: solo.analysisId, pathId: solo.analysis.paths[0].pathId }),
    (error) => error instanceof ActionEngineError && error.code === 'FORBIDDEN');

  // Without the service the tools do not exist.
  const lab = createSecurityActionRuntime({ publicDemo: true });
  t.after(() => lab.close());
  assert.equal(lab.engine.list().some((tool) => tool.id.startsWith('security.deliveries.')), false);
});
