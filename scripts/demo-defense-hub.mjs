import { createServer } from 'node:http';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import assert from 'node:assert/strict';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { DefenseMemory } from '@script-kitty/company-context';
import {
  startDefenseHub,
  createDefenseSensor,
  ingressSource,
  protectHubHttp,
  connectSecurityMcpClient,
} from '@script-kitty/security-actions';

const folder = mkdtempSync(join(tmpdir(), 'checkout-'));
const path = join(folder, 'state.sqlite');
const policy = {
  tenantId: 'sandbox',
  serviceId: 'sales',
  version: 'lab',
  postgresDatabase: 'orders',
  mode: 'LAB_ENFORCE',
  blockSeconds: 90,
};
const token = () => randomBytes(32).toString('hex');
const roles = {
  ingress: token(),
  postgres: token(),
  operator: token(),
  review: token(),
  development: token(),
};
const signing = randomBytes(32);
const pg = new PGlite();
const accounts = new Map([
  [token(), 'visitor'],
  [token(), 'manager'],
]);
const [visitor, manager] = accounts.keys();
const identify = (req) => ingressSource(req, 'SESSION', accounts.get(req.headers.authorization?.slice(7)));
const open = () => new DefenseMemory(path, policy, signing);
let journal = open();
let hub, server;
async function rpc(role, name, args = {}) {
  const client = await connectSecurityMcpClient({ url: hub.url, token: roles[role] });
  try {
    return await client.callToolJson(name, args);
  } finally {
    await client.close();
  }
}
async function check(identity, route, status) {
  const response = await fetch('http://127.0.0.1:' + server.address().port + route, {
    headers: { authorization: 'Bearer ' + identity },
  });
  await response.arrayBuffer();
  assert.equal(response.status, status);
  console.log(accounts.get(identity), route, status);
  return response;
}
try {
  await pg.exec('CREATE TABLE salaries (amount numeric); CREATE ROLE cashier; SET ROLE cashier;');
  hub = await startDefenseHub(journal, roles, 0, path);
  const ingress = createDefenseSensor(hub.url, roles.ingress);
  const database = createDefenseSensor(hub.url, roles.postgres);
  const decoy = '/internal/archive';
  server = createServer(
    protectHubHttp({
      sensor: ingress,
      decoyPath: decoy,
      resolveSource: identify,
      async application(req, res, deny) {
        const source = identify(req);
        if (!source) return res.writeHead(401).end();
        if (req.url === '/payroll') {
          try {
            await pg.query('SELECT amount FROM salaries');
          } catch (err) {
            if (err.code !== '42501') throw err;
            await database.postgres(source, 'orders', err);
            return res.writeHead(403).end();
          }
        }
        if (req.url === '/admin') {
          await deny();
          return res.writeHead(403).end();
        }
        res.end('open');
      },
    }),
  );
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  await check(visitor, decoy, 200);
  await check(visitor, '/', 200);
  await check(visitor, '/payroll', 403);
  await check(visitor, '/', 429);
  await check(manager, '/', 200);
  const port = hub.port;
  await hub.close();
  journal.close();
  journal = open();
  hub = await startDefenseHub(journal, roles, port, path);
  await check(visitor, '/', 429);
  const { episodes } = (await rpc('review', 'runtime.report')).parsed;
  assert.equal(episodes[0].denialSignal, 'POSTGRES_PRIVILEGE_DENIED');
  const release = { episodeId: episodes[0].id, verdict: 'FALSE_POSITIVE' };
  assert.ok((await rpc('review', 'runtime.review_episode', release)).isError);
  assert.ok(!(await rpc('operator', 'runtime.review_episode', release)).isError);
  await check(visitor, '/', 200);
  assert.ok((await check(manager, '/admin', 403)).headers.get('link').includes(decoy));
  await check(manager, decoy, 200);
  await check(manager, '/', 429);
  const run = await rpc('development', 'security.chainbreak.analyze', {
    fixtureId: 'payments-lab/unsafe-rollout',
  });
  const fix = await rpc('development', 'security.remediation.spec', {
    analysisId: run.parsed.analysisId,
    pathId: run.parsed.analysis.paths[0].pathId,
    verifyInMemory: true,
  });
  const v = fix.parsed.verification;
  assert.deepEqual(
    [v.status, v.beforePaths, v.remainingPaths, v.preservedOperations, v.releaseDecision],
    ['VERIFIED_IN_LAB', 1, 0, 3, 'PENDING_HUMAN_APPROVAL'],
  );
  console.log(
    'PostgreSQL 42501 · restrição após reinício · revisão · ChainBreak 1 → 0 · 3 operações preservadas',
  );
} finally {
  if (server?.listening) await new Promise((resolve) => server.close(resolve));
  await hub?.close();
  journal.close();
  await pg.close();
  rmSync(folder, { recursive: true, force: true });
}
