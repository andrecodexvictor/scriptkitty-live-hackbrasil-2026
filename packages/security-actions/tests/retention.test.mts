import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  createAtRestCipher,
  createSecurityActionRuntime,
  CustomerGraphStore,
  DeliveryService,
  PlanLedger,
} from '../dist/index.js';

const MARKER = 'prazo-vencido-4409';
const DAY = 86_400_000;
const START = Date.parse('2026-12-01T12:00:00.000Z');
const FIXTURES = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../fixtures/payments-lab');
const SCOPES = ['security:analyze', 'security:read', 'security:remediate', 'security:status'];
const principal = (tenantId) => ({ principalId: 'user:' + tenantId, tenantId, roles: ['oauth-client'], scopes: SCOPES });
const iso = (ms) => new Date(ms).toISOString();

function markedGraph() {
  const raw = readFileSync(path.join(FIXTURES, 'unsafe-rollout.json'), 'utf8');
  let text = raw;
  for (const node of JSON.parse(raw).nodes) text = text.replaceAll(`"${node.nodeId}"`, `"${MARKER}-${node.nodeId}"`);
  return JSON.parse(text);
}

function directory(t) {
  const folder = mkdtempSync(path.join(tmpdir(), 'scriptkitty-retention-'));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  return folder;
}

const diskText = (folder) => readdirSync(folder).map((name) => readFileSync(path.join(folder, name)).toString('latin1')).join('\n');

test('analyses and graphs older than the cutoff are removed for every tenant; newer ones stay', async (t) => {
  const folder = directory(t);
  let clock = START;
  const customerGraphs = new CustomerGraphStore({ dbPath: path.join(folder, 'graphs.sqlite') });
  const runtime = createSecurityActionRuntime({
    publicDemo: true,
    customerGraphs,
    dbPath: path.join(folder, 'analyses.sqlite'),
    now: () => iso(clock),
    plans: new PlanLedger({ assignments: { acme: 'team', globex: 'team' } }),
  });
  t.after(() => { runtime.close(); customerGraphs.close(); });
  const call = (tenantId, id, input) => runtime.engine.invoke(id, input, { principal: principal(tenantId) });

  const oldAcme = await call('acme', 'security.chainbreak.analyze_graph', { graphId: 'pagamentos', graph: markedGraph() });
  const oldGlobex = await call('globex', 'security.chainbreak.analyze_graph', { graphId: 'pagamentos', graph: markedGraph() });
  // Not encrypted here on purpose: the marker is on disk, so the test can prove the delete scrubs it.
  assert.match(diskText(folder), new RegExp(MARKER));

  clock = START + 12 * DAY;
  const fresh = await call('acme', 'security.chainbreak.analyze_graph', {
    graphId: 'cobrancas', graph: JSON.parse(readFileSync(path.join(FIXTURES, 'unsafe-rollout.json'), 'utf8')),
  });

  const cutoff = iso(clock - 10 * DAY);
  const removed = runtime.store.purgeBefore(cutoff);
  assert.equal(removed.security_analyses, 2);
  assert.equal(customerGraphs.purgeAllBefore(cutoff), 2);

  await assert.rejects(call('acme', 'security.chainbreak.get', { analysisId: oldAcme.analysisId }));
  await assert.rejects(call('globex', 'security.chainbreak.get', { analysisId: oldGlobex.analysisId }));
  const kept = await call('acme', 'security.chainbreak.get', { analysisId: fresh.analysisId });
  assert.deepEqual(kept.analysis.paths, fresh.analysis.paths);
  assert.equal(customerGraphs.countGraphs('acme'), 1);
  assert.equal(customerGraphs.countGraphs('globex'), 0);
  assert.doesNotMatch(diskText(folder), new RegExp(MARKER), 'nothing of the removed content is left in free pages or in the log');

  // Running it again removes nothing.
  assert.equal(runtime.store.purgeBefore(cutoff).security_analyses, 0);
  assert.equal(customerGraphs.purgeAllBefore(cutoff), 0);
  assert.throws(() => runtime.store.purgeBefore('ontem'));
});

test('old deliveries are removed with their finding; one still waiting for a valid approval is kept', async (t) => {
  const folder = directory(t);
  let clock = START;
  const deliveries = new DeliveryService({
    dbPath: path.join(folder, 'deliveries.sqlite'),
    secret: 'integrations-test-secret-with-at-least-32-characters',
    publicBaseUrl: 'https://kitty.example.com',
    email: { apiKey: 're_test_key_used_only_in_tests', from: 'ScriptKitty <aprovacao@example.com>' },
    fetchImpl: async () => new Response(JSON.stringify({ id: 'email_1' }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    cipher: createAtRestCipher({ secret: 'data-encryption-test-secret-with-32-characters' }),
    now: () => new Date(clock),
  });
  t.after(() => deliveries.close());
  deliveries.setIntegrations('acme', {
    approverEmail: 'seguranca@acme.example',
    linear: { apiKey: 'lin_api_test_key_used_only_in_tests_000000', teamId: '11111111-2222-4333-8444-555555555555' },
  });
  const ticket = (n) => ({ fingerprint: String(n).repeat(24), severity: 'P1', title: `achado ${n}`, summary: 'Resumo.', details: [] });
  const old = await deliveries.propose({ tenantId: 'acme', principalId: 'key:1', analysisId: 'an-1', pathId: 'p-1', ticket: ticket(1) });

  // Still inside its approval window: kept even when the cutoff is after its creation.
  clock = START + DAY;
  assert.equal(deliveries.purgeBefore(iso(clock)), 0);

  clock = START + 11 * DAY;
  const recent = await deliveries.propose({ tenantId: 'acme', principalId: 'key:1', analysisId: 'an-2', pathId: 'p-2', ticket: ticket(2) });
  assert.equal(deliveries.purgeBefore(iso(clock - 10 * DAY)), 1);
  assert.equal(deliveries.get('acme', old.delivery.deliveryId), null);
  assert.equal(deliveries.list('acme').length, 1);
  assert.equal(deliveries.list('acme')[0].deliveryId, recent.delivery.deliveryId);
  // The customer's integration settings are not content with a retention period.
  assert.ok(deliveries.integrationsView('acme'));
});
