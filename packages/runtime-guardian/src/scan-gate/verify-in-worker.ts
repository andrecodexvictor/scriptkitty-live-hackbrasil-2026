/**
 * @file packages/runtime-guardian/src/scan-gate/verify-in-worker.ts
 * @description Runs the LAB verification in a worker thread. The simulation is pure CPU work
 * (proof-of-work included), so on the main thread it would hold every other request of the server
 * and no time limit could interrupt it.
 */

import { Worker } from 'node:worker_threads';
import type { GateSpec } from './plan.js';
import type { GateVerification } from './verify.js';

export const GATE_WORKER_LIMITS = Object.freeze({ maxRunning: 2, maxWaiting: 16, maxHeapMb: 128 });

/** Raised when too many verifications are already waiting; the caller may try again later. */
export class GateVerificationBusyError extends Error {
  constructor() {
    super('Too many gate verifications are waiting');
    this.name = 'GateVerificationBusyError';
  }
}

let running = 0;
const waiting: Array<() => void> = [];

function abortReason(signal: AbortSignal): Error {
  return signal.reason instanceof Error ? signal.reason : new Error('Gate verification aborted');
}

/** Resolves when a slot is free. Every resolved call must be followed by one `release()`. */
function acquire(signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.reject(abortReason(signal));
  if (running < GATE_WORKER_LIMITS.maxRunning) {
    running += 1;
    return Promise.resolve();
  }
  if (waiting.length >= GATE_WORKER_LIMITS.maxWaiting) return Promise.reject(new GateVerificationBusyError());
  return new Promise((resolve, reject) => {
    const start = () => {
      signal?.removeEventListener('abort', giveUp);
      resolve();
    };
    const giveUp = () => {
      waiting.splice(waiting.indexOf(start), 1);
      reject(abortReason(signal as AbortSignal));
    };
    waiting.push(start);
    signal?.addEventListener('abort', giveUp, { once: true });
  });
}

function release(): void {
  const next = waiting.shift();
  // The slot passes straight to the next in line, so `running` does not change.
  if (next) next();
  else running -= 1;
}

function runWorker(spec: GateSpec, signal?: AbortSignal): Promise<GateVerification> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(abortReason(signal));
    const worker = new Worker(new URL('./verify-worker.js', import.meta.url), {
      workerData: spec,
      // The simulation needs no configuration: the server's secrets stay out of the thread.
      env: {},
      execArgv: [],
      resourceLimits: { maxOldGenerationSizeMb: GATE_WORKER_LIMITS.maxHeapMb },
    });
    let finished = false;
    const finish = (settle: () => void) => {
      // The thread also emits `exit` after a message or an error: only the first event counts.
      if (finished) return;
      finished = true;
      signal?.removeEventListener('abort', onAbort);
      // The slot is only given back once the thread is really gone.
      void worker.terminate().then(settle, settle);
    };
    const onAbort = () => finish(() => reject(abortReason(signal as AbortSignal)));
    signal?.addEventListener('abort', onAbort, { once: true });
    worker.once('message', (receipt: GateVerification) => finish(() => resolve(receipt)));
    worker.once('error', (error) => finish(() => reject(error)));
    worker.once('exit', (code) => finish(() => reject(new Error(`Gate verification worker exited with code ${code}`))));
  });
}

/**
 * Same result as `verifyScanGate`, off the main thread. Aborting the signal stops the thread.
 * Example: const receipt = await verifyScanGateInWorker(spec, { signal: AbortSignal.timeout(15_000) });
 */
export async function verifyScanGateInWorker(spec: GateSpec, options: { signal?: AbortSignal } = {}): Promise<GateVerification> {
  await acquire(options.signal);
  try {
    return await runWorker(spec, options.signal);
  } finally {
    release();
  }
}
