import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DefenseMemory } from '../dist/index.js';

const key = randomBytes(32);
const policy = {
  tenantId: 'shop',
  serviceId: 'checkout',
  version: 'one',
  mode: 'LAB_ENFORCE',
  blockSeconds: 2,
  correlationSeconds: 5,
} as const;
const subject = { kind: 'SESSION', value: 'server-session-X' } as const;
const observation = (observedAt: number, source = subject) => ({
  source,
  eventId: randomUUID(),
  observedAt,
});

test('isolates scopes, deduplicates events and separates policy generations across restart or rollback', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'defense-memory-'));
  const file = join(dir, 'hub.sqlite');
  const now = 1_000_000;
  const memory = new DefenseMemory(file, policy, key, () => now);
  const other = new DefenseMemory(file, { ...policy, tenantId: 'other' }, key, () => now);
  t.after(() => {
    other.close();
    memory.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const decoy = observation(now);
  memory.record(decoy, 'DECOY_TOUCHED');
  memory.record(decoy, 'DECOY_TOUCHED');
  assert.equal(memory.telemetry()[0].total, 1);
  assert.throws(() => memory.record(decoy, 'POLICY_DENIED'), /different observation/);
  assert.equal(other.record(observation(now), 'POLICY_DENIED').action, 'PASS');
  memory.record(observation(now), 'POSTGRES_PRIVILEGE_DENIED');
  assert.equal(memory.inspect(subject).action, 'BLOCK');
  assert.equal(other.recent().length, 0);
  assert.throws(() => other.review(memory.recent()[0].id, 'FALSE_POSITIVE'));
  assert.doesNotMatch(JSON.stringify(memory.recent()), /server-session-X/);
  const reopened = new DefenseMemory(file, policy, key, () => now);
  try {
    assert.equal(reopened.inspect(subject).action, 'BLOCK');
  } finally {
    reopened.close();
  }
  assert.throws(() => memory.reload({ ...policy, tenantId: 'other' }));
  assert.throws(() => memory.reload({ ...policy, blockSeconds: 60_000 }));
  assert.equal(memory.inspect(subject).action, 'BLOCK');
  memory.reload({ ...policy, version: 'two', mode: 'OBSERVE' });
  memory.reload(policy);
  assert.equal(memory.inspect(subject).action, 'PASS');
  assert.equal(memory.recent().length, 1);
});

test('reviews inform recurrence, release active false positives, preserve TTL and expire history', (t) => {
  let now = 1_000_000;
  const memory = new DefenseMemory(':memory:', policy, key, () => now);
  t.after(() => memory.close());
  const correlate = () => {
    memory.record(observation(now), 'POLICY_DENIED');
    return memory.record(observation(now), 'DECOY_TOUCHED');
  };
  assert.equal(correlate().action, 'DECOY');
  const [first] = memory.recent();
  assert.equal(memory.inspect(subject).retryAfterSeconds, 2);
  now += 1000;
  assert.equal(memory.record(observation(now), 'DECOY_TOUCHED').retryAfterSeconds, 1);
  memory.review(first.id, 'FALSE_POSITIVE');
  memory.review(first.id, 'FALSE_POSITIVE');
  assert.throws(() => memory.review(first.id, 'CONFIRMED'));
  assert.equal(memory.inspect(subject).action, 'PASS');
  assert.equal(memory.record(observation(now), 'POLICY_DENIED').action, 'PASS');
  now += 1100;
  assert.equal(memory.inspect(subject).action, 'PASS');
  assert.equal(correlate().action, 'DECOY');
  const [second] = memory.recent();
  assert.equal(second.priorFalsePositives, 1);
  assert.equal(second.episodesInRetention, 2);
  assert.equal(second.reviewPriority, 'REVIEW_POLICY');
  const cutoff = now + 7 * 86400_000 + 1;
  now = cutoff;
  memory.prune();
  assert.deepEqual(memory.recent(), []);
  assert.deepEqual(memory.telemetry(), []);
  assert.throws(() => memory.review(first.id, 'CONFIRMED'));
});

test('requires fresh distinct evidence, canonicalizes direct peer IPs and defaults to observation', (t) => {
  let now = 1_000_000;
  const memory = new DefenseMemory(
    ':memory:',
    { ...policy, identityMode: 'DIRECT_IP', mode: undefined },
    key,
    () => now,
  );
  t.after(() => memory.close());
  const ip = { kind: 'DIRECT_IP' as const, value: '::ffff:192.0.2.45' };
  const event = () => ({ eventId: randomUUID(), observedAt: now, source: ip });
  assert.throws(() => memory.inspect(subject));
  assert.throws(() => memory.inspect({ ...ip, value: '192.0.2.45, 127.0.0.1' }));
  assert.throws(() => memory.record({ ...event(), observedAt: now - 5100 }, 'POLICY_DENIED'));
  assert.throws(() => memory.record({ ...event(), observedAt: now + 5000 }, 'POLICY_DENIED'));
  memory.record(event(), 'DECOY_TOUCHED');
  now += 5001;
  memory.record(event(), 'POLICY_DENIED');
  assert.equal(memory.recent().length, 0);
  memory.record(event(), 'DECOY_TOUCHED');
  assert.equal(memory.inspect({ ...ip, value: '192.0.2.45' }).recommendedAction, 'BLOCK');
  assert.equal(memory.inspect(ip).action, 'PASS');
  assert.equal(memory.inspect({ ...ip, value: '192.0.2.46' }).recommendedAction, 'PASS');
  now += 2000;
  assert.equal(memory.inspect(ip).recommendedAction, 'PASS');
});

test('paired policy requires the same session AND peer as evidence, then restricts either with a shared expiry and review', (t) => {
  const now = 1_000_000;
  const memory = new DefenseMemory(
    ':memory:',
    { ...policy, identityMode: 'SESSION_AND_DIRECT_IP' },
    key,
    () => now,
  );
  t.after(() => memory.close());
  const source = { kind: 'SESSION_AND_DIRECT_IP' as const, value: 'a', peerIp: '192.0.2.5' };
  const sameSession = { ...source, peerIp: '192.0.2.6' };
  const other = { ...sameSession, value: 'b' };
  const anonymous = { kind: 'DIRECT_IP' as const, value: source.peerIp };
  const record = (s, signal) =>
    memory.record({ source: s, observedAt: now, eventId: randomUUID() }, signal);
  record(source, 'DECOY_TOUCHED');
  record(sameSession, 'POLICY_DENIED');
  record(anonymous, 'POLICY_DENIED');
  assert.equal(memory.recent().length, 0);
  record(source, 'POLICY_DENIED');
  assert.equal(memory.inspect(sameSession).action, 'BLOCK');
  assert.equal(memory.inspect(anonymous).action, 'BLOCK');
  assert.equal(memory.inspect(other).action, 'PASS');
  const [incident] = memory.recent();
  assert.match(incident.peerFingerprint, /^[0-9a-f]{64}$/);
  memory.review(incident.id, 'FALSE_POSITIVE');
  assert.equal(memory.inspect(sameSession).action, 'PASS');
  assert.equal(memory.inspect(anonymous).action, 'PASS');
});
