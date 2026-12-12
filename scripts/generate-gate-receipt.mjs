#!/usr/bin/env node
/**
 * @file scripts/generate-gate-receipt.mjs
 * @description Writes the anti-scan gate LAB receipt shown by the showcase
 * (vercel-app/src/gate-verification.json). Run after `npm run build`.
 * Inventories: fixtures/gate-lab/*.json (lab-app is real; payments-portal is synthetic).
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { planScanGate, verifyScanGate } from '../packages/runtime-guardian/dist/scan-gate/index.js';

const receipts = [];
for (const name of ['lab-app', 'payments-portal']) {
  const inventory = JSON.parse(readFileSync(new URL(`../fixtures/gate-lab/${name}.json`, import.meta.url), 'utf8'));
  const spec = planScanGate(inventory, { targetMode: 'SUSPECT' });
  const receipt = verifyScanGate(spec);
  receipts.push({
    appId: spec.appId,
    synthetic: Boolean(inventory.synthetic),
    targetMode: spec.targetMode,
    status: receipt.status,
    specSha256: spec.specSha256,
    merkleRoot: receipt.merkleRoot,
    exemptPaths: spec.exemptPaths,
    decoys: spec.trapPaths.length,
    ladder: spec.ladder,
    profiles: receipt.profiles,
    checks: receipt.checks.map(({ id, passed }) => ({ id, passed })),
    releaseDecision: receipt.releaseDecision,
  });
}

const out = new URL('../vercel-app/src/gate-verification.json', import.meta.url);
writeFileSync(out, `${JSON.stringify({ schema: 'scriptkitty.scan-gate.receipt.v1', mode: 'LAB', receipts }, null, 2)}\n`);
console.log(receipts.map((r) => `${r.appId}: ${r.status} merkle ${r.merkleRoot.slice(0, 12)}`).join('\n'));
