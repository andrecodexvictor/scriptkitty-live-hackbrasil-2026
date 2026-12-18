import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ActionEngineError, createSecurityActionRuntime, CUSTOMER_INVENTORY_LIMITS, PlanLedger } from '../dist/index.js';

const principal = (tenantId, scopes = ['security:analyze']) => ({ principalId: 'key:' + tenantId, tenantId, roles: ['oauth-client'], scopes });
const routes = [
  { path: '/', methods: ['GET'], kind: 'page' },
  { path: '/healthz', methods: ['GET'], kind: 'health' },
  { path: '/webhooks/pix', methods: ['POST'], kind: 'machine' },
  { path: '/api/charges', methods: ['GET', 'POST'], kind: 'api', authenticated: true },
  { path: '/api/charges/:id', methods: ['GET'], kind: 'api', authenticated: true },
  { path: '/admin/users', methods: ['GET'], kind: 'api', authenticated: true },
];

function setup(t, options = { customerInventories: true }) {
  const runtime = createSecurityActionRuntime({ publicDemo: true, plans: new PlanLedger({ assignments: { acme: 'team' } }), ...options });
  t.after(() => runtime.close());
  const call = (id, input, who = principal('acme')) => runtime.engine.invoke(id, input, { principal: who });
  return { runtime, call };
}
const refuses = (code, pattern) => (error) => {
  assert.ok(error instanceof ActionEngineError, String(error));
  assert.equal(error.code, code);
  if (pattern) assert.match(error.publicMessage ?? error.message, pattern);
  return true;
};

test('inventory tools are absent unless customer inventories are enabled', (t) => {
  const { runtime } = setup(t, {});
  assert.equal(runtime.engine.getCapability('security.gate.plan_inventory'), undefined);
  assert.equal(runtime.engine.getCapability('security.gate.verify_inventory'), undefined);
  // The LAB-only gate tools stay out of the public catalog in both cases.
  assert.equal(runtime.engine.getCapability('security.gate.plan'), undefined);
});

test('plans a gate for the submitted routes: exemptions, locks, same result for the same inventory', async (t) => {
  const { call } = setup(t);
  const withEnv = [...routes, { path: '/.env', methods: ['GET'], kind: 'page' }];
  const plan = await call('security.gate.plan_inventory', { inventoryId: 'simpay-back', routes: withEnv });

  assert.equal(plan.inventoryId, 'simpay-back');
  assert.equal(plan.routeCount, withEnv.length);
  assert.equal(plan.dataSource, 'CUSTOMER_INVENTORY');
  assert.equal(plan.stored, false);
  assert.equal(plan.spec.appId, 'simpay-back');
  assert.deepEqual(plan.spec.exemptPaths, ['/healthz', '/webhooks/pix']);
  assert.equal(plan.spec.routes.find((route) => route.path === '/admin/users').challengeAs, 'JSON');
  for (const lock of ['autoApplyAllowed', 'mergeAllowed', 'deployAllowed', 'externalExecution']) assert.equal(plan[lock], false);
  assert.equal(plan.requiresHumanApproval, true);

  // Deterministic: the same inventory gives the same specification.
  const again = await call('security.gate.plan_inventory', { inventoryId: 'simpay-back', routes: withEnv });
  assert.equal(again.specSha256, plan.specSha256);
});

test('verifies with synthetic traffic in memory and returns a receipt', async (t) => {
  const { call } = setup(t);
  const receipt = await call('security.gate.verify_inventory', { inventoryId: 'simpay-back', routes });
  assert.equal(receipt.status, 'VERIFIED_IN_LAB');
  assert.equal(receipt.checks.every((check) => check.passed), true);
  assert.match(receipt.merkleRoot, /^[0-9a-f]{64}$/);
  assert.equal(receipt.releaseDecision, 'PENDING_HUMAN_APPROVAL');
  assert.equal(receipt.externalExecution, false);
  const plan = await call('security.gate.plan_inventory', { inventoryId: 'simpay-back', routes });
  assert.equal(receipt.specSha256, plan.specSha256);
});

test('the customer never receives the rules of the gate', async (t) => {
  const { call } = setup(t);
  // Real scanner paths among the routes: the answer must not say which ones are decoys.
  const probing = [...routes, ...['/.env', '/actuator/health', '/not-a-decoy'].map((path) => ({ path, methods: ['GET'], kind: 'page' }))];
  for (const targetMode of ['SUSPECT', 'ALL']) {
    const plan = await call('security.gate.plan_inventory', { inventoryId: 'simpay-back', routes: probing, targetMode });
    assert.deepEqual(Object.keys(plan.spec).sort(), [
      'appId', 'exemptPaths', 'failureMode', 'issues', 'robotPaths', 'rollout', 'routes', 'summaryVersion', 'targetMode',
    ]);
    assert.deepEqual(plan.spec.issues, []);
    const guarded = (path) => {
      const { path: _, ...rest } = plan.spec.routes.find((route) => route.path === path);
      return rest;
    };
    assert.deepEqual(guarded('/.env'), guarded('/not-a-decoy'));

    const receipt = await call('security.gate.verify_inventory', { inventoryId: 'simpay-back', routes: probing, targetMode });
    assert.equal('gateStats' in receipt, false);
    for (const profile of receipt.profiles) {
      assert.deepEqual(Object.keys(profile).sort(), ['challenged', 'onlySuccess', 'profile', 'restricted']);
    }
    const text = JSON.stringify([plan, receipt]);
    assert.doesNotMatch(text, /trapPaths|ladder|ceilingScore|minScore|restrictSeconds|passTtl|"bits"|wp-login|phpmyadmin|ScanGate\(|auth_request|AtRequest/);
  }
});

test('route problems are still reported', async (t) => {
  const { call } = setup(t);
  const plan = await call('security.gate.plan_inventory', {
    inventoryId: 'app', routes: [...routes, routes[0], { path: '/__gate/x', methods: ['GET'], kind: 'page' }],
  });
  assert.deepEqual(plan.spec.issues.map((issue) => issue.code).sort(), ['DUPLICATE_ROUTE', 'RESERVED_PATH']);
});

test('refuses malformed inventories without echoing the received values', async (t) => {
  const { call } = setup(t);
  const secret = 'https://interno.exemplo/segredo?token=abc';
  const bad = [
    [{ path: secret, methods: ['GET'], kind: 'page' }],
    [{ path: '/ok', methods: ['GET'], kind: 'page', description: secret }],
    [{ path: '/ok', methods: ['TRACE'], kind: 'page' }],
    [{ path: '//evil.example/x', methods: ['GET'], kind: 'page' }],
    [{ path: '/ok', methods: ['GET'], kind: 'admin' }],
    [],
    Array.from({ length: CUSTOMER_INVENTORY_LIMITS.maxRoutes + 1 }, (_, i) => ({ path: '/r' + i, methods: ['GET'], kind: 'page' })),
  ];
  for (const list of bad) {
    for (const id of ['security.gate.plan_inventory', 'security.gate.verify_inventory']) {
      await assert.rejects(call(id, { inventoryId: 'app', routes: list }), (error) => {
        refuses('INPUT_INVALID')(error);
        assert.doesNotMatch((error.publicMessage ?? '') + error.message, /segredo|evil\.example|TRACE/);
        return true;
      });
    }
  }
  await assert.rejects(call('security.gate.plan_inventory', { inventoryId: '../etc', routes }), refuses('INPUT_INVALID'));
  await assert.rejects(call('security.gate.plan_inventory', { inventoryId: 'app', routes, extra: true }), refuses('INPUT_INVALID'));
});

test('needs the analyze permission', async (t) => {
  const { call } = setup(t);
  await assert.rejects(
    call('security.gate.plan_inventory', { inventoryId: 'app', routes }, principal('acme', ['security:read'])),
    refuses('FORBIDDEN')
  );
});

test('overlapping routes (a static path beside a parameter, one pattern per method) do not penalize legitimate sessions', async (t) => {
  const { call } = setup(t);
  const overlapping = [
    { path: '/merchants/:slug', methods: ['GET'], kind: 'api' },
    { path: '/merchants/me', methods: ['PATCH'], kind: 'api', authenticated: true },
    { path: '/charges/:id', methods: ['GET'], kind: 'api', authenticated: true },
    { path: '/charges/:code', methods: ['DELETE'], kind: 'api', authenticated: true },
  ];
  const started = Date.now();
  const receipt = await call('security.gate.verify_inventory', { inventoryId: 'sobrepostas', routes: overlapping });
  assert.equal(receipt.status, 'VERIFIED_IN_LAB');
  const legitimate = receipt.profiles.find((profile) => profile.profile === 'legitimate');
  assert.deepEqual(legitimate, { profile: 'legitimate', challenged: false, restricted: false, onlySuccess: true });
  assert.equal(receipt.profiles.find((profile) => profile.profile === 'scanner').restricted, true);
  assert.ok(Date.now() - started < 5_000);
});

test('the largest accepted inventory is verified well within the time limit', async (t) => {
  const { call } = setup(t);
  const many = Array.from({ length: CUSTOMER_INVENTORY_LIMITS.maxRoutes }, (_, i) =>
    i % 2 ? { path: `/r${i}/me`, methods: ['PATCH'], kind: 'api' } : { path: `/r${i + 1}/:id`, methods: ['GET'], kind: 'api', authenticated: true });
  const started = Date.now();
  const receipt = await call('security.gate.verify_inventory', { inventoryId: 'grande', routes: many, targetMode: 'ALL' });
  assert.equal(receipt.status, 'VERIFIED_IN_LAB');
  assert.ok(Date.now() - started < 5_000);
});

test('a verification does not hold the main thread', async (t) => {
  const { call } = setup(t);
  let ticks = 0;
  const timer = setInterval(() => { ticks += 1; }, 1);
  t.after(() => clearInterval(timer));
  const receipt = await call('security.gate.verify_inventory', { inventoryId: 'simpay-back', routes });
  assert.equal(receipt.status, 'VERIFIED_IN_LAB');
  assert.ok(ticks > 5, `the event loop ran ${ticks} times during the verification`);
});
