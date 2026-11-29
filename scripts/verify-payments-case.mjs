import assert from 'node:assert/strict';
import {
  analyzeFixture,
  loadFixtureGraph,
  verifyPolicyRemoval,
} from '../packages/chainbreak/dist/index.js';

const [baseline, rollout, mitigated] = ['baseline', 'unsafe-rollout', 'remediated'].map((variant) => {
  const analysis = analyzeFixture(`payments-lab/${variant}`);
  assert.equal(analysis.status, 'COMPLETED', variant);
  assert.equal(analysis.mode, 'LAB', variant);
  return analysis;
});

assert.equal(baseline.paths.length, 0);
assert.equal(rollout.paths.length, 1);
assert.equal(mitigated.paths.length, 0);
const path = rollout.paths[0];
assert.equal(path.status, 'PATH_VALIDATED');
const proposal = rollout.remediationSpecs[0];
assert.equal(proposal.actions.length, 1);
assert.equal(proposal.actions[0].actionType, 'REMOVE_EDGE');
assert.equal(proposal.requiresHumanApproval, true);
assert.equal(proposal.autoApplyAllowed, false);

const action = proposal.actions[0];
const { after: recheck, removedEdge, verification } = verifyPolicyRemoval(loadFixtureGraph(rollout.fixtureId), rollout, proposal);
assert.equal(verification, 'VERIFIED_IN_LAB');
assert.equal(removedEdge, action.edgeId);
assert.equal(recheck.status, 'COMPLETED');
assert.equal(recheck.paths.length, mitigated.paths.length);
assert.deepEqual(recheck.legitimateOperations, mitigated.legitimateOperations);

const summarize = (result) => ({
  fixtureId: result.fixtureId,
  inputSha256: result.inputSha256,
  routes: result.paths.length,
  operations: result.legitimateOperations.length,
  preserved: result.legitimateOperations.filter((operation) => operation.preserved).length,
});
const before = summarize(rollout);
const after = summarize(mitigated);
assert.equal(before.operations, after.operations);
assert.equal(after.preserved, after.operations);
assert.equal(after.operations, 3);

console.log(JSON.stringify({
  engine: 'ChainBreak',
  mode: 'LAB',
  baseline: summarize(baseline),
  rollout: before,
  mitigated: after,
  finding: path.status,
  policy: path.violatedPolicyId,
  proposal: action.edgeId,
  counterfactual: { ...summarize(recheck), removedEdge: action.edgeId, appliedInMemory: true },
  requiresHumanApproval: proposal.requiresHumanApproval,
  workflows: mitigated.legitimateOperations.map((operation) => operation.operationId),
}, null, 2));
