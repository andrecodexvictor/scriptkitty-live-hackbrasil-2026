import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { test } from 'node:test';
import {
  GATE_LEVELS,
  levelForScore,
  leadingZeroBits,
  matchesRoute,
  planScanGate,
  protectWithScanGate,
  ScanGate,
  solveChallenge,
  solutionValid,
  suffixServedRoutes,
  verifyScanGate,
  type GateInventory,
} from '../dist/scan-gate/index.js';

const key = Buffer.alloc(32, 7);
const scanner = { kind: 'network' as const, address: '203.0.113.66' };
const session = { kind: 'session' as const, identity: { tenantId: 'tenant-a', serviceId: 'portal', subjectId: 'user-1' } };
const inventory = (name: string) =>
  JSON.parse(readFileSync(new URL(`../../../fixtures/gate-lab/${name}.json`, import.meta.url), 'utf8')) as GateInventory;

test('ladder maps scores to levels and checks proofs of work with one hash', () => {
  assert.equal(levelForScore(0).index, 0);
  assert.equal(levelForScore(3).bits, 18);
  assert.equal(levelForScore(100).index, GATE_LEVELS.length - 1);
  assert.equal(leadingZeroBits(Uint8Array.from([0, 0x10, 0xff])), 11);
  const counter = solveChallenge('lab-challenge', 12);
  assert.ok(counter !== undefined && solutionValid('lab-challenge', counter, 12));
  assert.equal(solutionValid('lab-challenge', '12a', 1), false);
});

test('observe mode only recommends; suspect mode challenges scored subjects and passes clean ones', () => {
  let now = 0;
  const observe = new ScanGate({ key, now: () => now });
  const trap = observe.inspect({ subject: scanner, method: 'GET', path: '/.env' });
  assert.equal(trap.action, 'PASS');
  assert.equal(trap.recommendedAction, 'DECOY');

  const gate = new ScanGate({ key, mode: 'SUSPECT', now: () => now });
  assert.equal(gate.inspect({ subject: session, method: 'GET', path: '/' }).action, 'PASS');
  assert.equal(gate.inspect({ subject: scanner, method: 'GET', path: '/.git/config' }).action, 'DECOY');
  now += 1000;
  const challenged = gate.inspect({ subject: scanner, method: 'GET', path: '/' });
  assert.equal(challenged.action, 'CHALLENGE');
  assert.equal(challenged.challenge?.bits, 21);
  assert.equal(gate.inspect({ subject: session, method: 'GET', path: '/' }).action, 'PASS');
});

test('a solved challenge earns a pass bound to the subject and the user agent; replays are refused', () => {
  let now = 0;
  const gate = new ScanGate({ key, mode: 'ALL', now: () => now });
  const decision = gate.inspect({ subject: scanner, method: 'GET', path: '/', userAgent: 'UA' });
  assert.ok(decision.challenge);
  const counter = solveChallenge(decision.challenge.token, decision.challenge.bits);
  assert.ok(counter);
  const result = gate.verify(scanner, 'UA', decision.challenge.token, counter);
  assert.equal(result.ok, true);
  assert.ok(result.ok);
  now += 100;
  assert.equal(gate.inspect({ subject: scanner, method: 'GET', path: '/', userAgent: 'UA', passToken: result.passToken }).reason, 'PASS_TOKEN');
  assert.notEqual(gate.inspect({ subject: scanner, method: 'GET', path: '/', userAgent: 'other', passToken: result.passToken }).reason, 'PASS_TOKEN');
  assert.notEqual(gate.inspect({ subject: { kind: 'network', address: '198.51.100.9' }, method: 'GET', path: '/', userAgent: 'UA', passToken: result.passToken }).reason, 'PASS_TOKEN');
  const replay = gate.verify(scanner, 'UA', decision.challenge.token, counter);
  assert.deepEqual(replay, { ok: false, reason: 'REPLAYED' });
  assert.deepEqual(gate.verify(scanner, 'UA', 'forged.token', '1'), { ok: false, reason: 'FORGED' });
});

test('the ceiling restricts the subject and recommends a block; exempt and robot paths are never scored', () => {
  let now = 0;
  const gate = new ScanGate({ key, mode: 'SUSPECT', exemptPaths: ['/api/webhooks'], restrictMs: 5_000, now: () => now });
  const decisions = [];
  for (let i = 0; i < 8; i += 1) decisions.push(gate.inspect({ subject: scanner, method: 'GET', path: `/.env.${i}`, userAgent: 'sqlmap/1.8' }));
  const restricted = gate.inspect({ subject: scanner, method: 'GET', path: '/' });
  assert.equal(restricted.action, 'RESTRICT');
  assert.ok(restricted.retryAfterSeconds && restricted.retryAfterSeconds <= 5);
  assert.equal(decisions.filter((d) => d.blockRecommended).length, 1);
  assert.equal(decisions.at(-1)?.action, 'RESTRICT');
  assert.equal(gate.inspect({ subject: scanner, method: 'POST', path: '/api/webhooks/payments' }).reason, 'EXEMPT');
  assert.equal(gate.inspect({ subject: scanner, method: 'GET', path: '/robots.txt' }).reason, 'ROBOT');
  assert.equal(gate.stats().activeRestrictions, 1);
  assert.ok(!JSON.stringify(gate.stats()).includes('203.0.113'));
});

test('exempt routes match whole segments and never shelter a trap', () => {
  const gate = new ScanGate({ key, mode: 'SUSPECT', exemptPaths: ['/health'] });
  assert.equal(gate.inspect({ subject: scanner, method: 'GET', path: '/health' }).reason, 'EXEMPT');
  assert.equal(gate.inspect({ subject: scanner, method: 'GET', path: '/health/live' }).reason, 'EXEMPT');
  assert.notEqual(gate.inspect({ subject: scanner, method: 'GET', path: '/healthcheck' }).reason, 'EXEMPT');
  assert.equal(gate.inspect({ subject: scanner, method: 'GET', path: '/health/backup.sql' }).action, 'DECOY');
  assert.equal(gate.inspect({ subject: scanner, method: 'GET', path: '/robots.txt.bak' }).action, 'DECOY');
});

test('a full score table fails closed: newcomers are challenged, traps still get the decoy', () => {
  const gate = new ScanGate({ key, mode: 'SUSPECT', capacity: 1 });
  gate.inspect({ subject: scanner, method: 'GET', path: '/.env' });
  const other = { kind: 'network' as const, address: '198.51.100.7' };
  const decision = gate.inspect({ subject: other, method: 'GET', path: '/' });
  assert.equal(decision.atCapacity, true);
  assert.equal(decision.action, 'CHALLENGE');
  assert.ok(decision.challenge);
  const counter = solveChallenge(decision.challenge.token, decision.challenge.bits);
  const solved = gate.verify(other, 'UA', decision.challenge.token, counter);
  assert.ok(solved.ok);
  const passed = gate.inspect({ subject: other, method: 'GET', path: '/', userAgent: 'UA', passToken: solved.passToken });
  assert.equal(passed.action, 'PASS');
  assert.equal(gate.inspect({ subject: other, method: 'GET', path: '/.git/config' }).action, 'DECOY');
});

test('unattributed traffic shares one bucket that is scored, never exempt', () => {
  const gate = new ScanGate({ key, mode: 'SUSPECT' });
  gate.inspect({ subject: { kind: 'unattributed' }, method: 'GET', path: '/.env' });
  const next = gate.inspect({ subject: { kind: 'network', address: 'not-an-ip' }, method: 'GET', path: '/' });
  assert.equal(next.action, 'CHALLENGE');
});

test('the planner exempts machine and health routes, drops colliding decoys and hashes the spec', () => {
  const spec = planScanGate({
    appId: 'demo',
    routes: [
      { path: '/', methods: ['GET'], kind: 'page' },
      { path: '/robots.txt', methods: ['GET'], kind: 'page' },
      { path: '/actuator/health', methods: ['GET'], kind: 'health' },
      { path: '/api/webhooks/pay', methods: ['POST'], kind: 'machine' },
      { path: '/__gate/x', methods: ['GET'], kind: 'page' },
    ],
  });
  assert.deepEqual(spec.exemptPaths, ['/actuator/health', '/api/webhooks/pay']);
  assert.ok(!spec.trapPaths.includes('/actuator'));
  assert.ok(!spec.robotPaths.includes('/robots.txt'));
  for (const field of ['exemptPaths', 'trapPaths', 'robotPaths'] as const) {
    assert.ok(spec.config.node.includes(`${field}: ${JSON.stringify(spec[field])},`));
  }
  assert.ok(spec.issues.some((i) => i.code === 'TRAP_COLLISION' && i.path === '/actuator'));
  assert.ok(spec.issues.some((i) => i.code === 'RESERVED_PATH'));
  assert.equal(spec.requiresHumanApproval, true);
  assert.equal(spec.failureMode.verdictWhenGateDown, 'INCONCLUSIVE');
  assert.match(spec.specSha256, /^[0-9a-f]{64}$/);
  assert.equal(planScanGate({ appId: 'demo', routes: [] }).specSha256, planScanGate({ appId: 'demo', routes: [] }).specSha256);
});

test('LAB verification contains the scanner and spares the other profiles, with a stable receipt', () => {
  for (const name of ['lab-app', 'payments-portal']) {
    for (const targetMode of ['SUSPECT', 'ALL'] as const) {
      const spec = planScanGate(inventory(name), { targetMode });
      const receipt = verifyScanGate(spec);
      assert.equal(receipt.status, 'VERIFIED_IN_LAB', `${name} ${targetMode}: ${receipt.checks.filter((c) => !c.passed).map((c) => c.id)}`);
      assert.equal(receipt.releaseDecision, 'PENDING_HUMAN_APPROVAL');
      assert.equal(receipt.autoApplyAllowed, false);
      assert.equal(verifyScanGate(spec).merkleRoot, receipt.merkleRoot);
    }
  }
});

test('HTTP gate rejects malformed solution bodies and stays available', async (t) => {
  const server = createServer(protectWithScanGate({
    gate: new ScanGate({ key }),
    resolveSubject: () => session,
    handleApplication: (_req, res) => { res.end('ok'); },
  }));
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const url = 'http://127.0.0.1:' + address.port;
  for (const body of ['null', '[]', 'false', '42', '"text"', '{}', '{', 'x'.repeat(2049)]) {
    const res = await fetch(url + '/__gate/verify', { method: 'POST', body });
    assert.equal(res.status, 400);
    assert.deepEqual(await res.json(), { error: 'body' });
  }
  assert.equal(await (await fetch(url)).text(), 'ok');
});

test('matchesRoute keeps segment boundaries and stays linear on many slashes (CodeQL js/polynomial-redos)', () => {
  assert.equal(matchesRoute('/health/live', ['/health/']), true);
  assert.equal(matchesRoute('/health', ['/health///']), true);
  assert.equal(matchesRoute('/healthcheck.sql', ['/health']), false);
  const started = performance.now();
  assert.equal(matchesRoute('/x', ['/' + '/'.repeat(100_000) + 'a']), false);
  assert.equal(matchesRoute('/x', ['/'.repeat(100_000)]), true); // only slashes = the root, as before
  assert.ok(performance.now() - started < 200);
});

test('a declared route that ends in a decoy suffix reaches the application; undeclared paths still get the decoy', () => {
  const spec = planScanGate({
    appId: 'reports',
    routes: [
      { path: '/', methods: ['GET'], kind: 'page' },
      { path: '/:slug', methods: ['GET'], kind: 'page' },
      { path: '/Export.sql', methods: ['GET'], kind: 'api' },
      { path: '/backup.sql', methods: ['GET'], kind: 'api' },
      { path: '/exports/:id.sql.gz', methods: ['GET'], kind: 'api' },
      { path: '/files/:file-name', methods: ['GET'], kind: 'api' },
      { path: '/hooks/nightly.bak', methods: ['POST'], kind: 'machine' },
    ],
  });
  const gate = new ScanGate({
    key, mode: 'SUSPECT', trapPaths: spec.trapPaths, robotPaths: spec.robotPaths, exemptPaths: spec.exemptPaths,
    servedRoutes: suffixServedRoutes(spec.routes),
  });
  const inspect = (path: string) => gate.inspect({ subject: session, method: 'GET', path });
  for (const path of ['/export.sql', '/EXPORT.SQL?day=1', '/backup.sql', '/exports/42.sql.gz', '/files/report.old', '/files/notes~']) {
    assert.equal(inspect(path).reason, 'CLEAN', path);
  }
  assert.equal(inspect('/hooks/nightly.bak').reason, 'EXEMPT');
  assert.equal(gate.record(session, '/hooks/nightly.bak', 404), 0);
  assert.equal(gate.stats().traps, 0);

  // Same suffixes anywhere else, a catch-all at the root and a catalog path stay decoys.
  const undeclared = ['/export.sql.bak', '/old/export.sql', '/exports/42.bak', '/exports/.sql.gz', '/files/a/b.sql', '/site.bak', '/.env'];
  for (const [i, path] of undeclared.entries()) {
    const subject = { kind: 'network' as const, address: `198.51.100.${i + 1}` };
    assert.equal(gate.inspect({ subject, method: 'GET', path }).action, 'DECOY', path);
  }

  const served = ['/backup.sql', '/Export.sql', '/exports/:id.sql.gz', '/files/:file-name', '/hooks/nightly.bak'];
  assert.deepEqual(suffixServedRoutes(spec.routes), served);
  assert.ok(spec.config.node.includes(`servedRoutes: ${JSON.stringify(served)},`));
  assert.ok(!spec.issues.some((i) => i.path.toLowerCase() === '/export.sql'));
  // Without "/:slug": with it nothing answers 404, and the synthetic solver is never challenged.
  const receipt = verifyScanGate(planScanGate({ appId: 'reports', routes: spec.routes.filter((r) => r.path !== '/:slug') }));
  assert.equal(receipt.status, 'VERIFIED_IN_LAB', String(receipt.checks.filter((c) => !c.passed).map((c) => c.id)));
});

test('the LAB verification fails when a legitimate client is handed a decoy', () => {
  const spec = planScanGate({ appId: 'demo', routes: [{ path: '/actuator/info', methods: ['GET'], kind: 'api' }] });
  const receipt = verifyScanGate({ ...spec, trapPaths: ['/actuator', ...spec.trapPaths] });
  assert.equal(receipt.status, 'INCONCLUSIVE');
  assert.equal(receipt.checks.find((c) => c.id === 'legitimate-unaffected')?.passed, false);
});
