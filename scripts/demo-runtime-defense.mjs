import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createHash, randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { RuntimeTrafficGuard, protectRuntimeHttp } from '@script-kitty/runtime-guardian';

const args = process.argv.slice(2);
if (args.some((arg) => arg !== '--json')) {
  console.error('Usage: node scripts/demo-runtime-defense.mjs [--json]');
  process.exit(2);
}

let now = 0;
const blockSeconds = 30;
const guard = new RuntimeTrafficGuard({
  // This key is for the reproducible synthetic receipt only.
  fingerprintKey: createHash('sha256').update('ScriptKitty runtime demo fixture').digest(),
  mode: 'LAB_ENFORCE',
  blockMs: blockSeconds * 1000,
  now: () => now,
});
const decoy = '/_runtime-inventory';
const routine = '/payments/status';
const denied = '/payments/restricted-inventory';
const reviewSession = randomUUID();
const baselineSession = randomUUID();
const separateTenant = randomUUID();
const identities = new Map([
  [reviewSession, { tenantId: 'payments-lab', serviceId: 'payments-api', subjectId: 'synthetic-review' }],
  [baselineSession, { tenantId: 'payments-lab', serviceId: 'payments-api', subjectId: 'synthetic-baseline' }],
  [separateTenant, { tenantId: 'parallel-lab', serviceId: 'payments-api', subjectId: 'synthetic-review' }],
]);
const decisions = [];
function resolveIdentity(req) {
  const authorization = req.headers.authorization;
  return authorization?.startsWith('Bearer ') ? identities.get(authorization.slice(7)) : undefined;
}

const server = createServer(protectRuntimeHttp({
  guard,
  decoyPath: decoy,
  resolveIdentity,
  onDecision: (decision) => decisions.push(decision),
  handleApplication(req, res, traffic) {
    if (!resolveIdentity(req)) {
      res.writeHead(401).end();
    } else if (req.url === denied) {
      // Fixed fixture for a verified deny from the application policy boundary.
      traffic.recordPolicyDenial();
      res.writeHead(403).end();
    } else if (req.url === routine) {
      res.writeHead(200).end('payments available');
    } else {
      res.writeHead(404).end();
    }
  },
}));

try {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = `http://127.0.0.1:${server.address().port}`;
  const trace = [];
  async function step(event, route, session, expected, extraHeaders = {}) {
    const response = await fetch(base + route, {
      headers: { ...(session ? { Authorization: `Bearer ${session}` } : {}), ...extraHeaders },
      signal: AbortSignal.timeout(5000),
    });
    await response.text();
    assert.equal(response.status, expected, event);
    trace.push({ event, httpStatus: response.status });
    return response;
  }

  await step('LEGITIMATE_BASELINE', routine, baselineSession, 200);
  await step('DECOY_SERVED', decoy, reviewSession, 200);
  await step('DECOY_ALONE_CANNOT_BLOCK', routine, reviewSession, 200);
  await step('VERIFIED_POLICY_DENY', denied, reviewSession, 403);
  const decision = decisions.at(-1);
  assert.deepEqual(decision.signals, ['DECOY_TOUCHED', 'POLICY_DENIED']);
  assert.equal(decision.action, 'BLOCK');
  assert.match(decision.fingerprint, /^[a-f0-9]{64}$/);
  const blocked = await step('TEMPORARY_BLOCK', routine, reviewSession, 429);
  assert.equal(blocked.headers.get('retry-after'), String(blockSeconds));
  await step('LEGITIMATE_CLIENT_UNAFFECTED', routine, baselineSession, 200);
  await step('OTHER_TENANT_UNAFFECTED', routine, separateTenant, 200);
  await step('FORGED_IDENTITY_IGNORED', routine, undefined, 401, {
    'X-Tenant-Id': 'payments-lab',
    'X-Subject-Id': 'synthetic-review',
  });
  now += blockSeconds * 1000;
  await step('BLOCK_EXPIRED', routine, reviewSession, 200);

  const receipt = {
    mode: 'LAB_ENFORCE',
    transport: 'HTTP_LOOPBACK',
    fixture: 'payments-lab',
    signalsRequired: decision.signals,
    blockSeconds,
    fingerprint: `${decision.fingerprint.slice(0, 12)}…`,
    trace,
    productionTested: false,
  };
  if (args.includes('--json')) {
    console.log(JSON.stringify(receipt, null, 2));
  } else {
    console.log('ScriptKitty Live · Runtime Guardian  /  LAB');
    for (const { event, httpStatus } of trace) console.log(`  ${event.padEnd(30)} HTTP ${httpStatus}`);
    console.log(`  ${receipt.fingerprint} · ${blockSeconds}s · tenant and service scoped`);
  }
} finally {
  if (server.listening) await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
}
