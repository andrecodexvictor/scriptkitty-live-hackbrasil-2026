import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  AtRestError,
  createAtRestCipher,
  createSecurityActionRuntime,
  CustomerGraphStore,
  DeliveryService,
  PlanLedger,
} from '../dist/index.js';

const SECRET = 'data-encryption-test-secret-with-32-characters';
const MARKER = 'cofre-sigiloso-7731';
const FIXTURES = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../fixtures/payments-lab');
const SCOPES = ['security:analyze', 'security:read', 'security:remediate', 'security:status'];
const principal = (tenantId) => ({ principalId: 'user:' + tenantId, tenantId, roles: ['oauth-client'], scopes: SCOPES });

/** The fixture with every node id renamed to carry a marker that must never reach the disk in clear. */
function markedGraph() {
  const raw = readFileSync(path.join(FIXTURES, 'unsafe-rollout.json'), 'utf8');
  const graph = JSON.parse(raw);
  let text = raw;
  for (const node of graph.nodes) text = text.replaceAll(`"${node.nodeId}"`, `"${MARKER}-${node.nodeId}"`);
  return JSON.parse(text);
}

function directory(t) {
  const folder = mkdtempSync(path.join(tmpdir(), 'scriptkitty-at-rest-'));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  return folder;
}

/** Every byte SQLite left in the folder: database, write-ahead log and shared memory files. */
const diskText = (folder) => readdirSync(folder).map((name) => readFileSync(path.join(folder, name)).toString('latin1')).join('\n');

function open(folder, cipher) {
  const customerGraphs = new CustomerGraphStore({ dbPath: path.join(folder, 'graphs.sqlite'), cipher });
  const runtime = createSecurityActionRuntime({
    publicDemo: true,
    customerGraphs,
    dbPath: path.join(folder, 'analyses.sqlite'),
    cipher,
    plans: new PlanLedger({ assignments: { acme: 'team', globex: 'team' } }),
  });
  const call = (tenantId, id, input) => runtime.engine.invoke(id, input, { principal: principal(tenantId) });
  const close = () => { runtime.close(); customerGraphs.close(); };
  return { call, close, customerGraphs };
}

test('with a secret, a customer graph and its analysis never reach the disk in clear', async (t) => {
  const folder = directory(t);
  const first = open(folder, createAtRestCipher({ secret: SECRET }));
  const analyzed = await first.call('acme', 'security.chainbreak.analyze_graph', { graphId: 'pagamentos', graph: markedGraph() });
  assert.ok(analyzed.analysis.paths.length > 0);
  assert.match(JSON.stringify(analyzed.analysis.paths), new RegExp(MARKER), 'the marker is part of the findings');
  first.close();
  assert.doesNotMatch(diskText(folder), new RegExp(MARKER));

  const second = open(folder, createAtRestCipher({ secret: SECRET }));
  const read = await second.call('acme', 'security.chainbreak.get', { analysisId: analyzed.analysisId });
  assert.deepEqual(read.analysis.paths, analyzed.analysis.paths);
  second.close();

  // Without the secret the data is not readable, and the failure is explicit.
  const keyless = open(folder, undefined);
  await assert.rejects(keyless.call('acme', 'security.chainbreak.get', { analysisId: analyzed.analysisId }));
  keyless.close();
  const wrong = createAtRestCipher({ secret: 'a-different-secret-with-at-least-32-characters' });
  assert.throws(() => open(folder, wrong), (error) => error instanceof AtRestError && error.code === 'KEY_UNKNOWN');
});

test('data stored before encryption was turned on is sealed at the next start and stays readable', async (t) => {
  const folder = directory(t);
  const plain = open(folder, undefined);
  const analyzed = await plain.call('acme', 'security.chainbreak.analyze_graph', { graphId: 'pagamentos', graph: markedGraph() });
  plain.close();
  assert.match(diskText(folder), new RegExp(MARKER));

  const sealed = open(folder, createAtRestCipher({ secret: SECRET }));
  const read = await sealed.call('acme', 'security.chainbreak.get', { analysisId: analyzed.analysisId });
  assert.deepEqual(read.analysis.paths, analyzed.analysis.paths);
  sealed.close();
  assert.doesNotMatch(diskText(folder), new RegExp(MARKER), 'no plain copy is left in free pages or in the log');
});

test('a sealed graph moved to another tenant does not open', (t) => {
  const folder = directory(t);
  const cipher = createAtRestCipher({ secret: SECRET });
  const store = new CustomerGraphStore({ dbPath: path.join(folder, 'graphs.sqlite'), cipher });
  t.after(() => store.close());
  store.put('acme', 'pagamentos', 'a'.repeat(64), { nodes: [MARKER] }, '2026-12-18T12:00:00.000Z');
  assert.deepEqual(store.get('acme', 'pagamentos', 'a'.repeat(64)), { nodes: [MARKER] });
  (store as any).db.prepare("UPDATE customer_graphs SET tenant_id = 'globex'").run();
  assert.throws(() => store.get('globex', 'pagamentos', 'a'.repeat(64)), (error) => error instanceof AtRestError);
});

test('the finding text of a delivery waiting for approval is sealed on disk', async (t) => {
  const folder = directory(t);
  const deliveries = new DeliveryService({
    dbPath: path.join(folder, 'deliveries.sqlite'),
    secret: 'integrations-test-secret-with-at-least-32-characters',
    publicBaseUrl: 'https://kitty.example.com',
    email: { apiKey: 're_test_key_used_only_in_tests', from: 'ScriptKitty <aprovacao@example.com>' },
    fetchImpl: async () => new Response(JSON.stringify({ id: 'email_1' }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    cipher: createAtRestCipher({ secret: SECRET }),
  });
  deliveries.setIntegrations('acme', {
    approverEmail: 'seguranca@acme.example',
    linear: { apiKey: 'lin_api_test_key_used_only_in_tests_000000', teamId: '11111111-2222-4333-8444-555555555555' },
  });
  const { delivery } = await deliveries.propose({
    tenantId: 'acme', principalId: 'key:1', analysisId: 'an-1', pathId: 'p-1',
    ticket: { fingerprint: 'a'.repeat(24), severity: 'P1', title: `ci → ${MARKER}`, summary: `Alcança ${MARKER}.`, details: [] },
  });
  assert.match(delivery.title, new RegExp(MARKER));
  assert.equal(deliveries.list('acme')[0].title, delivery.title);
  deliveries.close();
  assert.doesNotMatch(diskText(folder), new RegExp(MARKER));
});
