/**
 * @file packages/runtime-guardian/src/scan-gate/index.ts
 * @description Anti-scan gate: decaying suspicion score, proof-of-work ladder, signed passes,
 * decoys, LAB planning and verification. Ideas from the Cerberus gate; see docs/GATE_ANTI_VARREDURA.md.
 */

export * from './levels.js';
export * from './signals.js';
export * from './route-template.js';
export * from './subject.js';
export * from './tokens.js';
export * from './gate.js';
export * from './plan.js';
export * from './verify.js';
export * from './verify-in-worker.js';
export * from './http.js';
export { GATE_WORKER_SOURCE, renderChallengePage, challengePageCsp } from './assets.js';
