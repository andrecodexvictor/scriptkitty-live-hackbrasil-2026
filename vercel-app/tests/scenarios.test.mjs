import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { VERCEL_SCENARIOS } from '../src/scenarios.ts';

for (const [id, scenario] of Object.entries(VERCEL_SCENARIOS)) {
  test(`${id} displays the canonical fixture metadata and operations`, () => {
    const fixture = JSON.parse(readFileSync(new URL(`../../fixtures/${id}.json`, import.meta.url), 'utf8'));
    assert.equal(scenario.id, fixture.fixtureId);
    assert.equal(scenario.inputSha256, fixture.declaredInputSha256);
    assert.equal(scenario.policyVersion, fixture.policyVersion);
    assert.deepEqual(
      scenario.operations.map(({ id }) => id).sort(),
      fixture.legitimateOperations.map(({ operationId }) => operationId).sort(),
    );
  });
}

test('the landing comparison matches the ChainBreak verification snapshot', () => {
  const verification = JSON.parse(readFileSync(new URL('../src/payments-verification.json', import.meta.url), 'utf8'));
  for (const result of [verification.baseline, verification.rollout, verification.mitigated]) {
    const scenario = VERCEL_SCENARIOS[result.fixtureId];
    assert.equal(scenario.inputSha256, result.inputSha256);
    assert.equal(scenario.pathsCount, result.routes);
    assert.equal(scenario.operations.length, result.operations);
    assert.equal(scenario.operations.filter((operation) => operation.preserved).length, result.preserved);
  }
  assert.equal(verification.counterfactual.appliedInMemory, true);
  assert.equal(verification.counterfactual.removedEdge, verification.proposal);
  assert.equal(verification.counterfactual.routes, verification.mitigated.routes);
  assert.equal(verification.counterfactual.preserved, verification.mitigated.preserved);
  assert.ok(VERCEL_SCENARIOS[verification.rollout.fixtureId].edges.some(({ edgeId }) => edgeId === verification.proposal));
  assert.ok(!VERCEL_SCENARIOS[verification.mitigated.fixtureId].edges.some(({ edgeId }) => edgeId === verification.proposal));
});
