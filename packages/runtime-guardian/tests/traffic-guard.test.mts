import assert from 'node:assert/strict';
import { test } from 'node:test';
import { RuntimeTrafficGuard } from '../dist/index.js';

const fingerprintKey = Buffer.alloc(32, 1);
const subject = { tenantId: 'tenant-a', serviceId: 'payments', subjectId: 'opaque-session' };

test('requires two distinct signals and expires a scoped block without extending it on retries', () => {
  let now = 0;
  const guard = new RuntimeTrafficGuard({ fingerprintKey, mode: 'LAB_ENFORCE', now: () => now, blockMs: 3000 });
  const first = guard.inspect(subject, true);
  assert.equal(first.action, 'DECOY');
  assert.equal(guard.inspect(subject, true).action, 'DECOY');
  assert.equal(guard.inspect(subject).action, 'PASS');
  const block = guard.recordPolicyDenial(subject);
  assert.equal(block.action, 'BLOCK');
  assert.equal(block.fingerprint, first.fingerprint);
  assert.deepEqual(block.signals, ['DECOY_TOUCHED', 'POLICY_DENIED']);
  assert.ok(!JSON.stringify(block).includes(subject.subjectId));
  assert.equal(guard.inspect({ ...subject, tenantId: 'tenant-b' }).action, 'PASS');
  assert.equal(guard.inspect({ ...subject, serviceId: 'invoices' }).action, 'PASS');
  assert.equal(guard.inspect(undefined).action, 'PASS');
  now = 2000;
  assert.equal(guard.inspect(subject, true).retryAfterSeconds, 1);
  now = 3000;
  assert.equal(guard.inspect(subject).action, 'PASS');
});

test('observe mode returns recommendations without changing application traffic', () => {
  const guard = new RuntimeTrafficGuard({ fingerprintKey });
  assert.equal(guard.recordPolicyDenial(subject).action, 'PASS');
  const decision = guard.inspect(subject, true);
  assert.equal(decision.recommendedAction, 'BLOCK');
  assert.equal(decision.action, 'PASS');
  assert.equal(guard.inspect(undefined, true).fingerprint, undefined);
});

test('keeps the table bounded, expires correlation windows, and preserves active blocks', () => {
  let now = 0;
  const guard = new RuntimeTrafficGuard({ fingerprintKey, mode: 'LAB_ENFORCE', now: () => now, capacity: 1, correlationWindowMs: 1000 });
  const other = { ...subject, subjectId: 'other' };
  guard.inspect(subject, true);
  assert.equal(guard.recordPolicyDenial(other).atCapacity, true);
  now = 1000;
  assert.equal(guard.recordPolicyDenial(subject).action, 'PASS');
  assert.equal(guard.inspect(subject, true).action, 'BLOCK');
  assert.equal(guard.inspect(other, true).atCapacity, true);
  assert.equal(guard.inspect(subject).action, 'BLOCK');
  now += 60_000;
  assert.equal(guard.recordPolicyDenial(other).atCapacity, undefined);
});
