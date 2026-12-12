import { labClient } from './lab-client';
import { VERCEL_SCENARIOS, type ScenarioId } from './scenarios';
export type Analysis = {
  analysisId: string;
  inputSha256: string;
  paths: { pathId: string; edges: { edgeId: string }[] }[];
};
type Receipt = {
  status: string;
  beforeSha256: string;
  removedEdge: string;
  beforePaths: number;
  remainingPaths: number;
  preservedOperations: number;
  operations: number;
  releaseDecision: string;
};

export function labSteps(
  print: (line: string) => void,
  draw: (id: ScenarioId, analysis: Analysis, removed?: string) => void,
) {
  const call = labClient(print);
  let rollout: Analysis, receipt: Receipt;
  async function analyze(fixtureId: ScenarioId) {
    const { analysis } = await call('security.chainbreak.analyze', { fixtureId });
    if (analysis.inputSha256 !== VERCEL_SCENARIOS[fixtureId].inputSha256) throw new Error();
    draw(fixtureId, analysis);
    print(`  ${fixtureId.split('/')[1]} · paths=${analysis.paths.length}`);
    return analysis as Analysis;
  }
  const steps = [
    async () => {
      const base = await analyze('payments-lab/baseline');
      if (base.paths.length) throw new Error();
    },
    async () => {
      rollout = await analyze('payments-lab/unsafe-rollout');
      if (!rollout.paths.length) throw new Error();
    },
    async () => {
      const { adjudication } = await call('security.judge.evaluate', {
        analysisId: rollout.analysisId,
        expectedInputSha256: rollout.inputSha256,
      });
      print(`  ${adjudication.decisionSource} · ${adjudication.status}`);
      if (!adjudication.requiresHumanReview) throw new Error();
    },
    async () => {
      receipt = (
        await call('security.remediation.spec', {
          analysisId: rollout.analysisId,
          pathId: rollout.paths[0].pathId,
          verifyInMemory: true,
        })
      ).verification;
      if (
        receipt.status !== 'VERIFIED_IN_LAB' ||
        receipt.beforeSha256 !== rollout.inputSha256 ||
        receipt.releaseDecision !== 'PENDING_HUMAN_APPROVAL'
      )
        throw new Error();
      print('  − ' + receipt.removedEdge);
      draw('payments-lab/unsafe-rollout', rollout, receipt.removedEdge);
    },
    async () => {
      const after = await analyze('payments-lab/remediated');
      if (
        after.paths.length !== 0 ||
        receipt.remainingPaths !== 0 ||
        receipt.preservedOperations !== receipt.operations
      )
        throw new Error();
      print('  ' + receipt.releaseDecision);
    },
  ];
  return {
    steps,
    get receipt() {
      return receipt;
    },
  };
}
