import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { DefenseMemory } from '../dist/index.js';

for (const mode of ['LAB_ENFORCE', 'OBSERVE'] as const) {
  test('Journal · ' + mode + ' · pair correlation, replay, release and retention', (t) => {
    let now = 500_000;
    const config = {
      tenantId: 'lab',
      serviceId: 'shop',
      version: 'one',
      identityMode: 'SESSION_AND_DIRECT_IP' as const,
      mode,
    };
    const journal = new DefenseMemory(':memory:', config, randomBytes(32), () => now);
    t.after(() => journal.close());
    const source = { kind: config.identityMode, value: 'customer', peerIp: '192.0.2.6' };
    const event = () => ({ eventId: randomUUID(), observedAt: now, source });
    const peer = { kind: 'DIRECT_IP' as const, value: '::ffff:192.0.2.6' };
    const visit = event();
    journal.record(visit, 'DECOY_TOUCHED');
    journal.record({ ...event(), source: { ...source, value: 'different' } }, 'POLICY_DENIED');
    assert.equal(journal.recent().length, 0);
    const rejected = event();
    journal.record(rejected, 'POSTGRES_PRIVILEGE_DENIED');
    journal.record(rejected, 'POSTGRES_PRIVILEGE_DENIED');
    assert.throws(() => journal.record(rejected, 'POLICY_DENIED'));
    now += 10000;
    assert.equal(journal.inspect(peer).retryAfterSeconds, 20);
    assert.equal(
      journal.inspect({ ...source, peerIp: '192.0.2.99' }).action,
      mode === 'OBSERVE' ? 'PASS' : 'BLOCK',
    );
    const [episode] = journal.recent();
    assert.equal(episode.decoyEventId, visit.eventId);
    assert.equal(episode.denialEventId, rejected.eventId);
    journal.review(String(episode.id), 'FALSE_POSITIVE');
    assert.equal(journal.inspect(peer).recommendedAction, 'PASS');
    now += 30000;
    journal.record(event(), 'POLICY_DENIED');
    assert.equal(journal.recent().length, 1);
    journal.record(event(), 'DECOY_TOUCHED');
    assert.equal(journal.recent()[0].reviewPriority, 'REVIEW_POLICY');
    journal.reload({ ...config, version: 'two' });
    journal.reload(config);
    assert.equal(journal.inspect(peer).recommendedAction, 'PASS');
    assert.throws(() => journal.reload({ ...config, tenantId: 'elsewhere' }));
    now += 8 * 86400000;
    journal.prune();
    assert.equal(journal.recent().length, 0);
  });
}

test('retention never deletes another tenant or service in a shared database', () => {
  const dir = mkdtempSync(join(tmpdir(), 'journal-'));
  const db = join(dir, 'shared.sqlite');
  const policy = { tenantId: 'first', serviceId: 'shop', version: 'one' };
  const owner = new DefenseMemory(db, policy, randomBytes(32), () => 1000);
  try {
    const event = { eventId: randomUUID(), observedAt: 1000, source: { kind: 'SESSION' as const, value: 'a' } };
    owner.record(event, 'POLICY_DENIED');
    for (const change of [{ tenantId: 'second' }, { serviceId: 'different' }]) {
      new DefenseMemory(db, { ...policy, ...change }, randomBytes(32), () => 900000000).close();
      assert.equal(owner.telemetry()[0]?.total, 1);
    }
  } finally {
    owner.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
