import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  GATE_WORKER_LIMITS,
  GateVerificationBusyError,
  planScanGate,
  verifyScanGate,
  verifyScanGateInWorker,
  type GateInventory,
} from '../dist/scan-gate/index.js';

const inventory = JSON.parse(
  readFileSync(new URL('../../../fixtures/gate-lab/payments-portal.json', import.meta.url), 'utf8')
) as GateInventory;
const spec = planScanGate({ appId: inventory.appId, routes: inventory.routes });

test('the worker returns the same receipt as the direct verification', async () => {
  assert.deepEqual(await verifyScanGateInWorker(spec), verifyScanGate(spec));
});

test('an aborted verification is refused, running or still waiting, and the slots come back', async () => {
  await assert.rejects(verifyScanGateInWorker(spec, { signal: AbortSignal.abort(new Error('late')) }), /late/);

  const controller = new AbortController();
  // More calls than slots: some are running and some waiting when the signal fires.
  const calls = Array.from({ length: GATE_WORKER_LIMITS.maxRunning + 3 }, () => verifyScanGateInWorker(spec, { signal: controller.signal }));
  const settled = Promise.allSettled(calls);
  controller.abort(new Error('stop'));
  for (const result of await settled) {
    assert.equal(result.status, 'rejected');
    assert.match(String((result as PromiseRejectedResult).reason), /stop/);
  }
  assert.equal((await verifyScanGateInWorker(spec)).status, 'VERIFIED_IN_LAB');
});

test('calls beyond the waiting line are refused at once; the others finish', async () => {
  const accepted = GATE_WORKER_LIMITS.maxRunning + GATE_WORKER_LIMITS.maxWaiting;
  const results = await Promise.allSettled(Array.from({ length: accepted + 2 }, () => verifyScanGateInWorker(spec)));
  const refused = results.filter((result) => result.status === 'rejected') as PromiseRejectedResult[];
  assert.equal(refused.length, 2);
  assert.ok(refused.every((result) => result.reason instanceof GateVerificationBusyError));
});

test('a worker failure rejects and gives the slot back', async () => {
  const broken = { ...spec, routes: null } as unknown as typeof spec;
  for (let i = 0; i < GATE_WORKER_LIMITS.maxRunning + 1; i += 1) await assert.rejects(verifyScanGateInWorker(broken));
  assert.equal((await verifyScanGateInWorker(spec)).status, 'VERIFIED_IN_LAB');
});
