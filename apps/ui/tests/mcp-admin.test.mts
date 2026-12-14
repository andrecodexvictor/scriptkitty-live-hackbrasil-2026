import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  buildMcpClientConfig,
  McpAdminApi,
  McpAdminApiError,
} from '../src/admin-api.ts';

const overview = {
  mode: 'LAB', productionTested: false, externalExecution: false, deployAllowed: false,
  mcpPath: '/mcp', connections: [], keys: [],
};

test('admin browser API keeps the credential in Authorization and never in the URL or payload', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return Response.json(overview);
  };
  const api = new McpAdminApi('admin-secret-token', fetchImpl);
  assert.deepEqual(await api.overview(), overview);
  assert.equal(calls[0].url, '/api/admin/overview');
  assert.equal(calls[0].init.headers.Authorization, 'Bearer admin-secret-token');
  assert.equal(calls[0].init.credentials, 'same-origin');
  assert.equal(calls[0].init.body, undefined);
});

test('admin browser API surfaces fail-closed backend statuses without treating them as success', async () => {
  const api = new McpAdminApi('token', async () => Response.json({ status: 'NOT_CONFIGURED', error: 'mcp_admin_not_configured', message: 'Not configured' }, { status: 503 }));
  await assert.rejects(api.overview(), (error) => error instanceof McpAdminApiError && error.status === 503 && error.code === 'mcp_admin_not_configured');
});

test('generated MCP client configuration contains only the customer endpoint and one-time customer key', () => {
  const config = buildMcpClientConfig('https://scriptkitty.example/mcp', 'sk_mcp_customer-secret');
  const parsed = JSON.parse(config);
  assert.deepEqual(parsed, {
    mcpServers: {
      'scriptkitty-live': {
        url: 'https://scriptkitty.example/mcp',
        headers: { Authorization: 'Bearer sk_mcp_customer-secret' },
      },
    },
  });
  assert.equal(config.includes('MCP_ADMIN_TOKEN'), false);
});
