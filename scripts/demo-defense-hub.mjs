import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { DefenseMemory } from '@script-kitty/company-context';
import {
  connectSecurityMcpClient,
  createDefenseSensor,
  ingressSource,
  protectHubHttp,
  startDefenseHub,
} from '@script-kitty/security-actions';

const dir = await mkdtemp(join(tmpdir(), 'scriptkitty-hub-'));
const database = new PGlite();
const keys = Object.fromEntries(
  ['ingress', 'postgres', 'review', 'operator', 'development'].map((role) => [
    role,
    randomBytes(32).toString('hex'),
  ]),
);
const policy = {
  tenantId: 'storefront-lab',
  serviceId: 'storefront',
  version: 'v1',
  postgresDatabase: 'storefront',
  mode: 'LAB_ENFORCE',
};
const fingerprintKey = randomBytes(32);
const file = join(dir, 'company.sqlite');
const sessions = new Map(['staff', 'customer'].map((id) => [randomBytes(32).toString('hex'), id]));
const [staff, customer] = sessions.keys();
let memory, hub, app, reviewer, operator, developer;
const steps = [];
try {
  await database.exec(
    'CREATE TABLE finance_balance (amount integer); CREATE ROLE storefront_reader; SET ROLE storefront_reader;',
  );
  memory = new DefenseMemory(file, policy, fingerprintKey);
  hub = await startDefenseHub(memory, keys, 0, file);
  const port = hub.port;
  const sensor = createDefenseSensor(hub.url, keys.ingress);
  const postgres = createDefenseSensor(hub.url, keys.postgres);
  const sourceFor = (req) =>
    ingressSource(req, 'SESSION', sessions.get(req.headers.authorization?.slice(7)));
  app = createServer(
    protectHubHttp({
      sensor,
      decoyPath: '/inventory/archive',
      resolveSource: sourceFor,
      async application(req, res, reportDenial) {
        const source = sourceFor(req);
        if (!source) return void res.writeHead(401).end();
        if (req.url === '/balance') {
          try {
            await database.query('SELECT amount FROM finance_balance');
          } catch (error) {
            if (error.code !== '42501') throw error;
            await postgres.postgres(source, 'storefront', error);
            res.writeHead(403).end();
            return;
          }
          throw new Error('The restricted fixture role unexpectedly had access.');
        }
        if (req.url === '/staff') {
          await reportDenial();
          res.writeHead(403).end();
          return;
        }
        res.writeHead(req.url === '/status' ? 200 : 404).end();
      },
    }),
  );
  app.listen(0, '127.0.0.1');
  await once(app, 'listening');
  const base = 'http://127.0.0.1:' + app.address().port;
  async function visit(label, path, session, status) {
    const response = await fetch(base + path, {
      headers: { Authorization: 'Bearer ' + session },
      signal: AbortSignal.timeout(5000),
    });
    await response.text();
    assert.equal(response.status, status, label);
    steps.push({ label, http: response.status });
    return response;
  }
  await visit('Sessão autorizada', '/status', customer, 200);
  await visit('Isca estática no ingresso', '/inventory/archive', staff, 200);
  await visit('Um sinal permite a operação normal', '/status', staff, 200);
  await visit('PostgreSQL recusou uma leitura por privilégio insuficiente', '/balance', staff, 403);
  const blocked = await visit('Contenção temporária da sessão correlacionada', '/status', staff, 429);
  assert.ok(Number(blocked.headers.get('retry-after')) > 0);
  await visit('Outra sessão continua operando', '/status', customer, 200);
  await hub.close();
  memory.close();
  memory = new DefenseMemory(file, policy, fingerprintKey);
  hub = await startDefenseHub(memory, keys, port, file);
  await visit('Restrição preservada após reabrir hub e memória', '/status', staff, 429);
  reviewer = await connectSecurityMcpClient({ url: hub.url, token: keys.review });
  const report = await reviewer.callToolJson('runtime.report');
  assert.equal(report.isError, false);
  const [episode] = report.parsed.episodes;
  assert.equal(episode.denialSignal, 'POSTGRES_PRIVILEGE_DENIED');
  assert.equal(report.parsed.episodes.length, 1);
  const verdict = { episodeId: episode.id, verdict: 'FALSE_POSITIVE' };
  assert.equal((await reviewer.callToolJson('runtime.review_episode', verdict)).isError, true);
  operator = await connectSecurityMcpClient({ url: hub.url, token: keys.operator });
  assert.equal((await operator.callToolJson('runtime.review_episode', verdict)).isError, false);
  await visit('Operador liberou a sessão após revisão', '/status', staff, 200);
  const denial = await visit('Recusa da aplicação oferece uma isca', '/staff', customer, 403);
  assert.match(denial.headers.get('link') ?? '', /<\/inventory\/archive>/);
  await visit('Isca é servida na visita que completa a correlação', '/inventory/archive', customer, 200);
  await visit('Próximo pedido recebe contenção', '/status', customer, 429);
  const after = await reviewer.callToolJson('runtime.report');
  assert.deepEqual(after.parsed.episodes.map((e) => e.denialSignal).sort(), [
    'POLICY_DENIED',
    'POSTGRES_PRIVILEGE_DENIED',
  ]);
  developer = await connectSecurityMcpClient({ url: hub.url, token: keys.development });
  const devTools = (await developer.listTools()).tools.map((tool) => tool.name);
  assert.equal(
    devTools.some((name) => name.startsWith('security.kali.')),
    false,
  );
  const analysis = await developer.callToolJson('security.chainbreak.analyze', {
    fixtureId: 'payments-lab/unsafe-rollout',
  });
  assert.equal(analysis.isError, false);
  const fix = await developer.callToolJson('security.remediation.spec', {
    analysisId: analysis.parsed.analysisId,
    pathId: analysis.parsed.analysis.paths[0].pathId,
    verifyInMemory: true,
  });
  assert.equal(fix.isError, false);
  const proof = fix.parsed.verification;
  assert.equal(proof.status, 'VERIFIED_IN_LAB');
  assert.deepEqual([proof.beforePaths, proof.remainingPaths, proof.preservedOperations], [1, 0, 3]);
  assert.equal((await developer.callToolJson('runtime.review_episode', verdict)).isError, true);
  console.log(steps.map((step) => step.http + '  ' + step.label).join('\n'));
  console.log(
    'MCP · 2 episódios, 2 identificadores de evidência por episódio · proposta ChainBreak no mesmo endpoint · PostgreSQL embarcado · LAB',
  );
} finally {
  await developer?.close();
  await operator?.close();
  await reviewer?.close();
  if (app?.listening) await new Promise((resolve) => app.close(resolve));
  await hub?.close();
  memory?.close();
  await database.close();
  await rm(dir, { recursive: true, force: true });
}
