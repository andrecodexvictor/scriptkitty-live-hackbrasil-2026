import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createSecurityActionRuntime, startMcpHttpServer } from '@script-kitty/security-actions';

const analyzeTool = 'security.chainbreak.analyze';
const getTool = 'security.chainbreak.get';
const reviewTool = 'security.remediation.spec';
const toolIds = [analyzeTool, getTool, reviewTool];
const fixtureId = 'payments-lab/unsafe-rollout';
const origin = 'http://127.0.0.1:43100';
const tokens = {
  review: randomBytes(32).toString('hex'),
  other: randomBytes(32).toString('hex'),
};
const fixturesDir = fileURLToPath(new URL('../fixtures/payments-lab/', import.meta.url));
const directory = await mkdtemp(join(tmpdir(), 'scriptkitty-http-'));
const dbPath = join(directory, 'verification.sqlite');

async function withServer(verify) {
  const runtime = createSecurityActionRuntime({ fixturesDir, dbPath });
  let server;
  try {
    const engine = runtime.engine;
    server = await startMcpHttpServer({
      ...engine,
      list: () => engine.list().filter(({ id }) => toolIds.includes(id)),
    }, {
      host: '127.0.0.1',
      port: 0,
      allowedOrigins: [origin],
      requireOriginHeader: true,
      allowStatelessRequests: false,
      tokens: {
        [tokens.review]: {
          tenantId: 'review', principalId: 'reviewer', scopes: ['security:analyze', 'security:read', 'security:remediate'],
        },
        [tokens.other]: { tenantId: 'other', principalId: 'other-reader', scopes: ['security:read'] },
      },
    });
    return await verify(server.url);
  } finally {
    try {
      await server?.close();
    } finally {
      runtime.close();
    }
  }
}

async function withClient(url, token, verify) {
  const transport = new StreamableHTTPClientTransport(new URL(url), {
    requestInit: { headers: { Authorization: `Bearer ${token}`, Origin: origin } },
  });
  const client = new Client({ name: 'scriptkitty-http-verifier', version: '1.0.0' });
  try {
    await client.connect(transport);
    assert.ok(transport.sessionId);
    return await verify(client);
  } finally {
    await client.close();
  }
}

async function assertHttpStatus(url, headers, expected) {
  const response = await fetch(url, { method: 'POST', headers, signal: AbortSignal.timeout(5000) });
  await response.text();
  assert.equal(response.status, expected);
  return response.status;
}

try {
  const first = await withServer(async (url) => {
    const missingBearer = await assertHttpStatus(url, { Origin: origin }, 401);
    const invalidOrigin = await assertHttpStatus(url, {
      Origin: 'https://untrusted.example',
      Authorization: `Bearer ${tokens.review}`,
    }, 403);

    return withClient(url, tokens.review, async (client) => {
      const { tools } = await client.listTools();
      assert.deepEqual(tools.map(({ name }) => name).sort(), toolIds);

      const result = await client.callTool({ name: analyzeTool, arguments: { fixtureId } });
      assert.equal(Boolean(result.isError), false, JSON.stringify(result.content));
      const { analysis } = result.structuredContent;
      assert.equal(analysis.status, 'COMPLETED');
      assert.equal(analysis.fixtureId, fixtureId);
      assert.equal(analysis.tenantId, 'review');
      assert.equal(analysis.mode, 'LAB');
      assert.equal(analysis.productionTested, false);
      assert.equal(analysis.paths.length, 1);
      assert.equal(analysis.paths[0].status, 'PATH_VALIDATED');
      return { analysis, missingBearer, invalidOrigin };
    });
  });

  const { analysis } = first;
  const request = { name: getTool, arguments: { analysisId: analysis.analysisId } };
  const reopened = await withServer(async (url) => {
    const receipt = await withClient(url, tokens.review, async (client) => {
      const result = await client.callTool(request);
      assert.equal(Boolean(result.isError), false, JSON.stringify(result.content));
      const stored = result.structuredContent;
      assert.equal(stored.analysis.analysisId, analysis.analysisId);
      assert.equal(stored.analysis.tenantId, analysis.tenantId);
      assert.equal(stored.analysis.inputSha256, analysis.inputSha256);
      assert.deepEqual(stored.analysis.paths, analysis.paths);
      assert.ok(stored.evidence.length > 0);
      assert.ok(stored.evidence.every(({ verified }) => verified));
      const review = await client.callTool({ name: reviewTool, arguments: {
        analysisId: analysis.analysisId,
        pathId: analysis.paths[0].pathId,
        verifyInMemory: true,
      } });
      assert.equal(Boolean(review.isError), false, JSON.stringify(review.content));
      const proof = review.structuredContent.verification;
      assert.equal(proof.status, 'VERIFIED_IN_LAB');
      assert.equal(proof.beforePaths, 1);
      assert.equal(proof.remainingPaths, 0);
      assert.equal(proof.operations, 3);
      assert.equal(proof.preservedOperations, 3);
      assert.equal(proof.beforeSha256, analysis.inputSha256);
      assert.equal(proof.evidenceCount, stored.evidence.length);
      assert.match(proof.evidenceMerkleRoot, /^[a-f0-9]{64}$/);
      assert.equal(proof.releaseDecision, 'PENDING_HUMAN_APPROVAL');
      assert.equal(review.structuredContent.autoApplyAllowed, false);
      return proof;
    });
    const crossTenant = await withClient(url, tokens.other, async (client) => {
      const result = await client.callTool(request);
      assert.equal(result.isError, true);
      assert.equal(result.content[0]?.type, 'text');
      const { code } = JSON.parse(result.content[0].text);
      assert.equal(code, 'FORBIDDEN');
      return code;
    });
    return { receipt, crossTenant };
  });

  console.log(JSON.stringify({
    transport: 'MCP Streamable HTTP',
    host: '127.0.0.1',
    mode: analysis.mode,
    tools: toolIds,
    fixtureId,
    analysisId: analysis.analysisId,
    inputSha256: analysis.inputSha256,
    finding: analysis.paths[0].status,
    retrievedAfterRestart: true,
    verification: reopened.receipt,
    denied: { missingBearer: first.missingBearer, invalidOrigin: first.invalidOrigin, crossTenant: reopened.crossTenant },
  }, null, 2));
} finally {
  await rm(directory, { recursive: true, force: true });
}
