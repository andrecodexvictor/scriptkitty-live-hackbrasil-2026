import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  ActionEngineError,
  createSecurityActionRuntime,
  CustomerGraphStore,
  PlanLedger,
} from '../dist/index.js';

const FIXTURES = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../fixtures/payments-lab');
const fixture = (name) => JSON.parse(readFileSync(path.join(FIXTURES, name + '.json'), 'utf8'));
const SCOPES = ['security:analyze', 'security:read', 'security:remediate', 'security:status'];
// Comunidade has no remote MCP access, so its principal is a local one.
const principal = (tenantId) => ({ principalId: 'user:' + tenantId, tenantId, roles: [tenantId === 'solo' ? 'security-analyst' : 'oauth-client'], scopes: SCOPES });

function setup(t, assignments = { acme: 'team', globex: 'team' }, now = { value: '2026-12-14T12:00:00.000Z' }) {
  const customerGraphs = new CustomerGraphStore({ dbPath: ':memory:' });
  const runtime = createSecurityActionRuntime({
    publicDemo: true,
    customerGraphs,
    plans: new PlanLedger({ assignments, now: () => new Date(now.value) }),
    now: () => now.value,
  });
  t.after(() => { runtime.close(); customerGraphs.close(); });
  const call = (tenantId, id, input) => runtime.engine.invoke(id, input, { principal: principal(tenantId) });
  return { runtime, customerGraphs, call, now };
}

const refuses = (code, pattern) => (error) => {
  assert.ok(error instanceof ActionEngineError, String(error));
  assert.equal(error.code, code);
  if (pattern) assert.match(error.publicMessage ?? error.message, pattern);
  return true;
};

test('analyze_graph is absent unless a customer graph store is configured', (t) => {
  const runtime = createSecurityActionRuntime({ publicDemo: true });
  t.after(() => runtime.close());
  assert.equal(runtime.engine.getCapability('security.chainbreak.analyze_graph'), undefined);
  assert.equal(runtime.engine.list().length, 8);
});

test('a customer graph is bound to the authenticated tenant, analyzed, stored and replayed', async (t) => {
  const { call } = setup(t);
  // The payload claims another tenant everywhere; the engine must ignore it.
  const graph = fixture('unsafe-rollout');
  assert.equal(graph.tenantId, 'payments-lab');

  const first = await call('acme', 'security.chainbreak.analyze_graph', { graphId: 'pagamentos', graph });
  assert.equal(first.dataSource, 'CUSTOMER_GRAPH');
  assert.equal(first.idempotentReplay, false);
  assert.equal(first.analysis.tenantId, 'acme');
  assert.equal(first.analysis.fixtureId, 'customer/pagamentos');
  assert.equal(first.analysis.inputSha256, first.inputSha256);
  assert.ok(first.analysis.paths.length > 0);
  assert.equal(first.analysis.paths.every((item) => item.status !== 'EXPLOIT_CONFIRMED'), true);
  assert.equal(first.externalExecution, false);
  assert.doesNotMatch(JSON.stringify(first), /"tenantId":"payments-lab"/);

  const replay = await call('acme', 'security.chainbreak.analyze_graph', { graphId: 'pagamentos', graph });
  assert.equal(replay.idempotentReplay, true);
  assert.equal(replay.analysisId, first.analysisId);

  const fetched = await call('acme', 'security.chainbreak.get', { analysisId: first.analysisId });
  assert.equal(fetched.analysis.analysisId, first.analysisId);
  await assert.rejects(call('globex', 'security.chainbreak.get', { analysisId: first.analysisId }),
    (error) => error instanceof ActionEngineError && ['FORBIDDEN', 'NOT_FOUND'].includes(error.code));

  const clean = await call('acme', 'security.chainbreak.analyze_graph', { graphId: 'pagamentos', graph: fixture('remediated') });
  assert.notEqual(clean.analysisId, first.analysisId);
  assert.equal(clean.analysis.paths.length, 0);
});

test('a proposed correction is checked against the stored customer graph, per tenant', async (t) => {
  const { call, customerGraphs } = setup(t);
  const analyzed = await call('acme', 'security.chainbreak.analyze_graph', { graphId: 'pagamentos', graph: fixture('unsafe-rollout') });
  const pathId = analyzed.analysis.paths[0].pathId;
  const checked = await call('acme', 'security.remediation.spec', { analysisId: analyzed.analysisId, pathId, verifyInMemory: true });
  assert.equal(checked.verification.beforeSha256, analyzed.inputSha256);
  assert.equal(checked.verification.remainingPaths < checked.verification.beforePaths, true);
  assert.equal(checked.verification.releaseDecision, 'PENDING_HUMAN_APPROVAL');
  assert.equal(checked.autoApplyAllowed, false);

  assert.equal(customerGraphs.get('globex', 'pagamentos', analyzed.inputSha256), null);
  assert.equal(customerGraphs.purgeBefore('acme', '2099-01-01T00:00:00.000Z'), 1);
  await assert.rejects(
    call('acme', 'security.remediation.spec', { analysisId: analyzed.analysisId, pathId, verifyInMemory: true }),
    refuses('NOT_FOUND', /no longer stored/),
  );
});

test('malformed, oversized or foreign-shaped graphs are refused without echoing their contents', async (t) => {
  const { call } = setup(t);
  const base = fixture('baseline');
  const secret = 'do-not-echo-this-label';
  const analyze = (graphId, graph) => call('acme', 'security.chainbreak.analyze_graph', { graphId, graph });

  for (const graphId of ['', 'Has Space', '../etc', 'payments-lab/baseline', 'x'.repeat(64)]) {
    await assert.rejects(analyze(graphId, base), refuses('INPUT_INVALID'));
  }
  await assert.rejects(analyze('g', { ...base, nodes: 'nope' }), refuses('INPUT_INVALID', /nodes must be an array/));
  await assert.rejects(analyze('g', { ...base, policies: [] }), refuses('INPUT_INVALID'));
  await assert.rejects(
    analyze('g', { ...base, nodes: [{ ...base.nodes[0], kind: secret }, ...base.nodes.slice(1)] }),
    (error) => refuses('INPUT_INVALID')(error) && !JSON.stringify([error.message, error.publicMessage]).includes(secret),
  );
  const many = Array.from({ length: 501 }, (_, index) => ({ ...base.nodes[0], nodeId: 'n' + index }));
  await assert.rejects(analyze('g', { ...base, nodes: many }), refuses('INPUT_INVALID', /limit is 500/));
  await assert.rejects(
    analyze('g', { ...base, description: 'x'.repeat(200_001) }),
    refuses('INPUT_INVALID', /limit is 200000/),
  );
});

test('the plan limits how many services a tenant keeps and how long graphs are retained', async (t) => {
  const now = { value: '2026-12-01T00:00:00.000Z' };
  const { call, customerGraphs } = setup(t, { solo: 'community' }, now);
  const graph = fixture('baseline');
  const first = await call('solo', 'security.chainbreak.analyze_graph', { graphId: 'loja', graph });
  await call('solo', 'security.chainbreak.analyze_graph', { graphId: 'loja', graph: fixture('remediated') });
  await assert.rejects(
    call('solo', 'security.chainbreak.analyze_graph', { graphId: 'estoque', graph }),
    refuses('FORBIDDEN', /covers 1 service/),
  );
  assert.equal(customerGraphs.countGraphs('solo'), 1);

  // Comunidade keeps 7 days: a later analysis drops what is older.
  now.value = '2026-12-10T00:00:00.000Z';
  await call('solo', 'security.chainbreak.analyze_graph', { graphId: 'loja', graph: fixture('negative-control') });
  assert.equal(customerGraphs.get('solo', 'loja', first.inputSha256), null);
  assert.equal(customerGraphs.countGraphs('solo'), 1);
});

test('the advisory review accepts an analysis of a customer graph and still requires a human', async (t) => {
  const { runtime } = setup(t);
  const reviewer = { ...principal('acme'), scopes: [...SCOPES, 'security:judge'] };
  const analyzed = await runtime.engine.invoke('security.chainbreak.analyze_graph',
    { graphId: 'pagamentos', graph: fixture('unsafe-rollout') }, { principal: reviewer });
  const judged = await runtime.engine.invoke('security.judge.evaluate',
    { analysisId: analyzed.analysisId, expectedInputSha256: analyzed.inputSha256 }, { principal: reviewer });
  assert.equal(judged.adjudication.requiresHumanReview, true);
  assert.equal(judged.adjudication.exploitConfirmed, false);
  assert.notEqual(judged.adjudication.decisionSource, 'LIVE');
});
