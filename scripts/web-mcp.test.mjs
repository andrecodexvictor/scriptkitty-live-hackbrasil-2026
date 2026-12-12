import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { agentCatalog } from './edge/agent-catalog.mjs';
import { startPublicDemo } from './serve-public-demo.mjs';

for (const route of ['/mcp', '/agent/mcp']) {
  test('official SDK verifies all eight tools via ' + route, () => verifyCatalog(route));
}

async function verifyCatalog(route) {
  const demo = await startPublicDemo({ PORT: 0, MCP_PORT: 0 });
  const origin = 'http://127.0.0.1:' + demo.port;
  const endpoint = new URL(route, origin);
  const transport = new StreamableHTTPClientTransport(endpoint, {
    requestInit: { headers: { Origin: origin } },
  });
  const client = new Client({ name: 'scriptkitty-web-test', version: '1.0' });
  const used = new Set();
  async function call(name, args = {}) {
    if (route === '/agent/mcp') name = 'scriptkitty_' + name.slice('security.'.length).replaceAll('.', '_');
    const result = await client.callTool({ name, arguments: args });
    assert.ok(!result.isError, name);
    assert.ok(result.structuredContent, name);
    used.add(name);
    return result.structuredContent;
  }
  try {
    await client.connect(transport);
    assert.ok(transport.sessionId);
    const catalog = await client.listTools();
    const judge = catalog.tools.find(tool => /judge[._]evaluate$/.test(tool.name));
    assert.ok(judge);
    assert.equal(judge.inputSchema.properties.model, undefined);
    const audit = catalog.tools.find(tool => /audit[._]start$/.test(tool.name));
    const unsupported = await client.callTool({name: audit.name, arguments:{targetRef: 'other-project'}});
    assert.equal(unsupported.isError, true);
    const info = await call('security.status');
    assert.equal(info.mode, 'LAB');
    assert.equal(info.jevProviderStatus, 'NOT_CONFIGURED');
    const fixtureId = 'payments-lab/unsafe-rollout';
    const { analysis } = await call('security.chainbreak.analyze', { fixtureId });
    const { analysisId, inputSha256, paths } = analysis;
    assert.equal(paths.length, 1);
    const stored = await call('security.chainbreak.get', { analysisId });
    assert.equal(stored.analysis.inputSha256, inputSha256);
    const { adjudication } = await call('security.judge.evaluate', {
      analysisId,
      expectedInputSha256: inputSha256,
    });
    assert.equal(adjudication.decisionSource, 'MOCK');
    assert.equal(adjudication.requiresHumanReview, true);
    const spec = await call('security.remediation.spec', {
      analysisId,
      pathId: paths[0].pathId,
      verifyInMemory: true,
    });
    assert.equal(spec.requiresHumanApproval, true);
    assert.equal(spec.deployAllowed, false);
    assert.equal(spec.verification.status, 'VERIFIED_IN_LAB');
    assert.equal(spec.verification.remainingPaths, 0);
    assert.equal(spec.verification.preservedOperations, 3);
    const evidence = await call('security.evidence.get', { analysisId });
    assert.equal(evidence.verified, true);
    const { auditId } = await call('security.audit.start', { fixtureId });
    const report = await call('security.audit.get', { auditId });
    assert.equal(report.auditId, auditId);
    assert.equal(report.externalExecution, false);
    assert.deepEqual(used, new Set(catalog.tools.map((t) => t.name)));
    assert.equal(used.size, 8);
    await transport.terminateSession();
  } finally {
    await client.close();
    await demo.close();
  }
}

test('normal SDK reconnections do not raise suspicion when SSE is unavailable', async (t) => {
  const demo = await startPublicDemo({ PORT: 0, MCP_PORT: 0 });
  t.after(demo.close);
  const origin = 'http://127.0.0.1:' + demo.port;
  for (const route of ['/mcp', '/agent/mcp', '/mcp', '/agent/mcp', '/mcp']) {
    const client = new Client({ name: 'reconnect-test', version: '1.0' });
    const transport = new StreamableHTTPClientTransport(new URL(route, origin));
    try {
      await client.connect(transport);
      assert.equal((await client.listTools()).tools.length, 8);
      await transport.terminateSession();
    } finally {
      await client.close();
    }
  }
  const state = await (await fetch(origin + '/__pow/whoami')).json();
  assert.equal(state.score, 0);
});

test('neither public catalog inherits new internal tools', () => {
  const ids = ['security.status', 'security.chainbreak.analyze', 'security.chainbreak.get',
    'security.judge.evaluate', 'security.remediation.spec', 'security.evidence.get',
    'security.audit.start', 'security.audit.get', 'security.tasks.sync', 'repository.audit'];
  const engine = {
    list: () => ids.map((id) => ({ id })),
    invoke: (name) => name,
  };
  for (const portable of [false, true]) {
    const catalog = agentCatalog(engine, { portable });
    assert.equal(catalog.list().length, 8);
    assert.equal(catalog.invoke(portable ? 'scriptkitty_status' : 'security.status'), 'security.status');
    for (const name of ['security.tasks.sync', 'scriptkitty_tasks_sync', 'repository.audit']) {
      assert.throws(() => catalog.invoke(name), /Unknown public tool/);
    }
  }
});
