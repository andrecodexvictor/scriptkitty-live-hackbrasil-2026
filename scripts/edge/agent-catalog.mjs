// Stable public names for clients that only accept letters, numbers and underscores.
// An addition to the internal catalog must be reviewed before it becomes remotely callable.
const guides = new Map([
  [
    'security.status',
    'Start here. Report the synthetic ScriptKitty LAB status and locked release controls.',
  ],
  [
    'security.chainbreak.analyze',
    'Analyze fixtureId payments-lab/baseline, payments-lab/unsafe-rollout, payments-lab/remediated or payments-lab/negative-control. Returns analysisId, inputSha256 and paths.',
  ],
  ['security.chainbreak.get', 'Retrieve an existing synthetic analysis using analysisId.'],
  [
    'security.judge.evaluate',
    'Run offline advisory review with analysisId and expectedInputSha256 from the analysis. Human approval is mandatory.',
  ],
  [
    'security.remediation.spec',
    'Test a proposed permission removal on a copy. Use analysisId, pathId and verifyInMemory=true. Does not modify a repository or deploy.',
  ],
  ['security.evidence.get', 'Check evidence using analysisId or evidenceId from this lab.'],
  ['security.audit.start', 'Start a synthetic payments-lab audit using fixtureId. Returns auditId.'],
  ['security.audit.get', 'Read the synthetic audit using auditId or analysisId.'],
]);

// Registered only by a production deployment that keeps customer graphs.
const optionalGuides = new Map([
  [
    'security.chainbreak.analyze_graph',
    'Analyze the caller\'s own access graph (chainbreak.graph.v1). Send graphId and graph. Returns analysisId, inputSha256 and paths. Nothing is executed against the caller\'s systems.',
  ],
  [
    'security.gate.plan_inventory',
    'Plan an anti-scan gate for the caller\'s own route inventory. Send inventoryId and routes (path, methods, kind: page|api|machine|health, authenticated). Returns a summary: how each route is guarded, exemptions, rollout phases. The detection rules are not returned. A proposal only; nothing is applied or stored.',
  ],
  [
    'security.gate.verify_inventory',
    'Check that plan with synthetic traffic in memory (scanner, legitimate session, second tenant, crawler). Same input as plan_inventory. Returns a receipt. It does not test the deployed application.',
  ],
  [
    'security.routes.review_responses',
    'Warn when a route returns sensitive data such as a CPF, password, token or card. Read the caller\'s code and send inventoryId and routes (path, methods, authenticated, responseFields). responseFields lists field names like "customer.cpf"; when a name is vague, send { name, contains, masked }, with contains such as "cpf" or "not_sensitive". Never send values. Tell the user each finding, the routes without fields and that only what was sent was reviewed.',
  ],
  [
    'security.deliveries.propose',
    'Ask a person at the customer to approve a Linear issue and/or Slack alert for one finding. Send analysisId and pathId. Nothing is sent by this call; the registered approver decides by email. Do not ask the user for the approval link.',
  ],
  [
    'security.deliveries.list',
    'List proposed deliveries and whether a person approved, refused or let each one expire.',
  ],
]);

export function agentCatalog(engine, { portable = true, name = 'scriptkitty-live-lab' } = {}) {
  const names = new Map();
  const catalog = engine
    .list()
    .filter((tool) => guides.has(tool.id) || optionalGuides.has(tool.id))
    .map((tool) => {
      const id = portable ? 'scriptkitty_' + tool.id.slice('security.'.length).replaceAll('.', '_') : tool.id;
      names.set(id, tool.id);
      return portable ? { ...tool, id, description: guides.get(tool.id) ?? optionalGuides.get(tool.id) } : tool;
    });
  if ([...guides.keys()].some((id) => ![...names.values()].includes(id))) throw new Error('Incomplete public LAB catalog');
  return {
    name: portable ? name : engine.name,
    version: engine.version,
    list: () => catalog,
    invoke(name, input, context) {
      const id = names.get(name);
      if (!id) throw new Error('Unknown public tool');
      return engine.invoke(id, input, context);
    },
  };
}
