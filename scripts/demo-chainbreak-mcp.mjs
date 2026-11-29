import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const client = new Client({ name: 'scriptkitty-judge-demo', version: '1.0.0' });
const transport = new StdioClientTransport({
  command: process.execPath,
  cwd: fileURLToPath(new URL('..', import.meta.url)),
  args: ['apps/mcp-server/dist/index.js'],
  env: { SCRIPT_KITTY_DB_PATH: ':memory:', SCRIPT_KITTY_TENANT_ID: 'payments-lab' },
  stderr: 'pipe',
});

async function analyze(fixtureId) {
  const response = await client.callTool({
    name: 'security.chainbreak.analyze',
    arguments: { fixtureId },
  });
  assert.equal(Boolean(response.isError), false, JSON.stringify(response.content));
  assert.equal(response.content[0]?.type, 'text');
  const { analysis, mode } = JSON.parse(response.content[0].text);
  assert.equal(mode, 'LAB');
  assert.equal(analysis.fixtureId, fixtureId);
  assert.equal(analysis.status, 'COMPLETED');
  const preserved = analysis.legitimateOperations.filter((operation) => operation.preserved).length;
  return {
    fixtureId,
    routes: analysis.paths.length,
    workflows: `${preserved}/${analysis.legitimateOperations.length}`,
    finding: analysis.paths[0]?.status,
    pathId: analysis.paths[0]?.pathId,
    analysisId: analysis.analysisId,
  };
}

try {
  await client.connect(transport);
  const server = client.getServerVersion();
  assert.equal(server?.name, 'script-kitty-mcp-server');
  const { tools } = await client.listTools();
  assert.ok(tools.some(({ name }) => name === 'security.chainbreak.analyze'));
  const before = await analyze('payments-lab/unsafe-rollout');
  const after = await analyze('payments-lab/remediated');
  assert.equal(before.finding, 'PATH_VALIDATED');
  assert.equal(before.routes, 1);
  const proposal = await client.callTool({
    name: 'security.remediation.spec',
    arguments: { analysisId: before.analysisId, pathId: before.pathId, verifyInMemory: true },
  });
  assert.equal(Boolean(proposal.isError), false, JSON.stringify(proposal.content));
  const { verification } = JSON.parse(proposal.content[0].text);
  assert.equal(verification.status, 'VERIFIED_IN_LAB');
  assert.equal(verification.remainingPaths, 0);
  assert.equal(verification.preservedOperations, 3);
  assert.equal(verification.releaseDecision, 'PENDING_HUMAN_APPROVAL');
  assert.equal(after.routes, 0);
  assert.equal(after.workflows, '3/3');
  console.log('ScriptKitty Live · MCP stdio');
  console.log(`Server   ${server.name} v${server.version}`);
  console.log('Tools    security.chainbreak.analyze · security.remediation.spec');
  console.log('Mode     LAB · synthetic policy fixtures');
  for (const result of [before, after]) {
    console.log(`\n${result.fixtureId}`);
    console.log(`  Forbidden paths       ${result.routes}`);
    console.log(`  Workflows preserved  ${result.workflows}`);
    if (result.finding) console.log(`  Finding              ${result.finding}`);
    console.log(`  Analysis             ${result.analysisId}`);
  }
  console.log(`\nIn-memory verification  ${verification.status}`);
  console.log(`Release decision        ${verification.releaseDecision}`);
} finally {
  await client.close();
}
