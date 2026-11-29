import { analyzePolicyGraph, ChainBreakError } from './analyzer.js';
import { computePolicyGraphSha256, verifyGraphIntegrity } from './crypto.js';
import { PolicyGraphInputSchema, type RemediationSpec, type SecurityAnalysis } from './schemas.js';

/** Verifies a single permission removal on a copy of the analyzed LAB fixture. */
export function verifyPolicyRemoval(
  rawGraph: Record<string, unknown>,
  before: SecurityAnalysis,
  proposal: RemediationSpec
) {
  const graph = PolicyGraphInputSchema.parse(rawGraph);
  const action = proposal.actions[0];
  if (
    before.status !== 'COMPLETED' ||
    before.analysisId !== proposal.analysisId ||
    before.tenantId !== proposal.tenantId ||
    before.fixtureId !== graph.fixtureId ||
    before.fixtureId !== proposal.fixtureId ||
    before.policyVersion !== graph.policyVersion ||
    !before.paths.some(({ pathId, status }) => pathId === proposal.pathId && status === 'PATH_VALIDATED') ||
    !verifyGraphIntegrity(rawGraph, before.inputSha256).valid ||
    proposal.actions.length !== 1 ||
    action.actionType !== 'REMOVE_EDGE'
  ) {
    throw new ChainBreakError('COUNTERFACTUAL_UNSUPPORTED', 'Verification requires one removal from the original analyzed LAB policy.');
  }

  const edges = graph.edges.filter(({ edgeId }) => edgeId !== action.edgeId);
  if (edges.length !== graph.edges.length - 1) {
    throw new ChainBreakError('COUNTERFACTUAL_UNSUPPORTED', 'The proposed permission must exist exactly once in the original policy.');
  }

  const candidate = { ...graph, edges };
  candidate.declaredInputSha256 = computePolicyGraphSha256(candidate);
  const after = analyzePolicyGraph(candidate);
  const preserved = new Set(after.legitimateOperations
    .filter(({ preserved }) => preserved)
    .map(({ operationId }) => operationId));
  const expected = before.legitimateOperations.map(({ operationId }) => operationId);
  const preservesWorkflows = expected.length > 0 && expected.every((id) => preserved.has(id));
  const verification = after.status === 'COMPLETED' && after.paths.length === 0 && preservesWorkflows
    ? 'VERIFIED_IN_LAB'
    : 'INCONCLUSIVE';

  return { after, removedEdge: action.edgeId, verification } as const;
}
