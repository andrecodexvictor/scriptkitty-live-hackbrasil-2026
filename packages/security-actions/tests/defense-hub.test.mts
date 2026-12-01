import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import type { IncomingMessage } from 'node:http';
import { test } from 'node:test';
import { DefenseMemory } from '../../company-context/dist/index.js';
import {
  createSecurityActionRuntime,
  createDefenseSensor,
  ingressSource,
  startDefenseHub,
} from '../dist/index.js';

test('separates sensor and analyst scopes, validates database and derives tenant from credentials', async (t) => {
  const memory = new DefenseMemory(
    ':memory:',
    { tenantId: 'acme', serviceId: 'search', version: 'v1', postgresDatabase: 'customers' },
    randomBytes(32),
  );
  t.after(() => memory.close());
  const runtime = createSecurityActionRuntime({ defenseMemory: memory });
  t.after(() => runtime.close());
  const { engine } = runtime;
  const source = { kind: 'SESSION', value: 'trusted' } as const;
  const event = {
    source,
    observedAt: Date.now(),
    eventId: randomUUID(),
    database: 'customers',
    sqlState: '42501',
  };
  const context = (role: string, tenantId = 'acme') => ({
    principal: { principalId: role, roles: [role], scopes: ['runtime:' + role], tenantId },
  });
  await assert.rejects(engine.invoke('runtime.postgres_denial', event, context('ingress')), /FORBIDDEN/);
  await assert.rejects(
    engine.invoke('runtime.ingress_event', { ...event, signal: 'DECOY_TOUCHED' }, context('review')),
    /FORBIDDEN/,
  );
  await assert.rejects(
    engine.invoke('runtime.postgres_denial', { ...event, database: 'other' }, context('postgres')),
    /FORBIDDEN/,
  );
  await assert.rejects(
    engine.invoke('runtime.postgres_denial', { ...event, sqlState: '00000' }, context('postgres')),
    /INPUT_INVALID/,
  );
  await assert.rejects(
    engine.invoke('runtime.postgres_denial', { ...event, query: 'select' }, context('postgres')),
    /INPUT_INVALID/,
  );
  await assert.rejects(
    engine.invoke('runtime.report', { tenantId: 'other' }, context('review')),
    /FORBIDDEN/,
  );
  await assert.rejects(engine.invoke('runtime.report', {}, context('review', 'other')), /FORBIDDEN/);
  await assert.rejects(
    engine.invoke(
      'runtime.review_episode',
      { episodeId: randomUUID(), verdict: 'CONFIRMED' },
      context('review'),
    ),
    /FORBIDDEN/,
  );
  const key = randomBytes(32).toString('hex');
  await assert.rejects(
    startDefenseHub(
      memory,
      { ingress: key, postgres: key, review: key, operator: key, development: key },
      0,
    ),
  );
  assert.throws(() => createDefenseSensor('http://example.org/mcp', key));
  const handle = await startDefenseHub(
    memory,
    {
      ingress: key,
      postgres: randomUUID(),
      review: randomUUID(),
      operator: randomUUID(),
      development: randomUUID(),
    },
    0,
  );
  try {
    await assert.rejects(createDefenseSensor(handle.url, 'wrong').inspect(source), /401/);
    assert.equal(
      await createDefenseSensor(handle.url, 'wrong').postgres(source, 'customers', { code: '00000' }),
      undefined,
    );
  } finally {
    await handle.close();
  }
  assert.deepEqual(memory.telemetry(), []);
});

test('uses authenticated sessions or direct socket peers, ignoring client-provided identity headers', () => {
  const req = {
    socket: { remoteAddress: '192.0.2.10' },
    headers: { 'x-forwarded-for': '192.0.2.11', 'x-subject': 'other' },
  } as unknown as IncomingMessage;
  assert.equal(ingressSource(req, 'SESSION'), undefined);
  assert.deepEqual(ingressSource(req, 'SESSION', 'valid'), { kind: 'SESSION', value: 'valid' });
  assert.deepEqual(ingressSource(req, 'DIRECT_IP'), { kind: 'DIRECT_IP', value: '192.0.2.10' });
});
