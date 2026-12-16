/**
 * @file packages/runtime-guardian/src/scan-gate/verify-worker.ts
 * @description Worker thread entry point: verifies one gate specification and exits. It only runs
 * the in-memory simulation; it opens no file or socket. Started by verify-in-worker.ts.
 */

import { parentPort, workerData } from 'node:worker_threads';
import type { GateSpec } from './plan.js';
import { verifyScanGate } from './verify.js';

parentPort?.postMessage(verifyScanGate(workerData as GateSpec));
