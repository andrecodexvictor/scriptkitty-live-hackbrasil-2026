import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startPublicDemo } from './serve-public-demo.mjs';

async function lab(t) {
  const demo = await startPublicDemo({ PORT: 0, MCP_PORT: 0, CERBERUS_MODE: 'observe' });
  t.after(demo.close);
  const url = 'http://127.0.0.1:' + demo.port;
  const get = (path, options) => fetch(url + path, options);
  const rpc = (method, params, headers = {}) =>
    get('/mcp', {
      method: 'POST',
      headers: { Origin: url, 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
  return { get, rpc };
}
test('hosted console, media ranges and errors use separate caching rules', async (t) => {
  const { get } = await lab(t);
  for (const prefix of ['/', '/console/']) {
    const html = await (await get(prefix)).text();
    const asset = html.match(/<script[^>]+src="([^"]+)"/)?.[1];
    assert.ok(asset?.startsWith(prefix + 'assets/'));
    const script = await get(asset);
    assert.match(script.headers.get('cache-control'), /immutable/);
    await script.body.cancel();
  }
  for (const [path, range, status] of [
    ['/assets/absent.js', '', 404],
    ['/demo/scriptkitty-runtime.mp4', 'bytes=0-15', 206],
    ['/demo/scriptkitty-runtime.mp4', 'bytes=999999999-', 416],
  ]) {
    const res = await get(path, { headers: range ? { Range: range } : {} });
    assert.equal(res.status, status);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    if (range) assert.match(res.headers.get('content-range'), /^bytes /);
    if (status === 206) assert.equal((await res.arrayBuffer()).byteLength, 16);
  }
});
test('browser sees only the public LAB catalog and no server secrets', async (t) => {
  const { get, rpc } = await lab(t);
  const config = await (await get('/api/demo-config')).json();
  assert.equal(config.mcpUrl, '/mcp');
  assert.equal(config.deployAllowed, false);
  assert.doesNotMatch(JSON.stringify(config), /token|bearer/i);
  const list = await (await rpc('tools/list', {}, { Authorization: 'Bearer ignored' })).json();
  assert.deepEqual(list.result.tools.map((x) => x.name).sort(), [
    'security.audit.get',
    'security.audit.start',
    'security.chainbreak.analyze',
    'security.chainbreak.get',
    'security.evidence.get',
    'security.judge.evaluate',
    'security.remediation.spec',
    'security.status',
  ]);
  const response = await rpc('tools/call', {
    name: 'security.chainbreak.analyze',
    arguments: { fixtureId: 'payments-lab/unsafe-rollout' },
  });
  assert.equal((await response.json()).result.structuredContent.analysis.paths.length, 1);
  assert.equal((await rpc('tools/call', { name: 'runtime.release' })).status, 403);
  assert.equal((await rpc('tools/list', {}, { Origin: 'https://other.invalid' })).status, 403);
  assert.equal((await rpc('tools/list', { data: 'x'.repeat(65536) })).status, 413);
});

test('OAuth discovery requires the authenticator and an eligible tenant, preserving the exact issuer', async (t) => {
  const issuer = 'https://login.example.test/team/';
  const config = {
    OAUTH_ISSUER: issuer,
    OAUTH_AUDIENCE: 'https://demo.example.test/mcp',
    OAUTH_JWKS_URL: 'https://login.example.test/jwks',
    OAUTH_TENANT_PLANS: JSON.stringify({ acme: 'team' }),
  };
  for (const override of [{ OAUTH_JWKS_URL: '' }, { OAUTH_TENANT_PLANS: '{"acme":"community"}' }, {}]) {
    const demo = await startPublicDemo({ PORT: 0, MCP_PORT: 0, ...config, ...override });
    t.after(demo.close);
    const url = 'http://127.0.0.1:' + demo.port;
    const response = await fetch(url + '/.well-known/oauth-protected-resource');
    if (Object.keys(override).length) {
      assert.equal(response.status, 503);
      continue;
    }
    assert.equal(response.status, 200);
    const metadata = await response.json();
    assert.deepEqual(metadata.authorization_servers, [issuer]);
    assert.equal(metadata.resource, config.OAUTH_AUDIENCE);
    const auth = await (await fetch(url + '/.well-known/oauth-authorization-server')).json();
    assert.equal(auth.issuer, issuer);
    assert.equal(auth.jwks_uri, config.OAUTH_JWKS_URL);
    const denied = await fetch(url + '/mcp', {
      method: 'POST', headers: { Authorization: 'Bearer invalid', 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(denied.status, 401);
    assert.match(denied.headers.get('www-authenticate'), /resource_metadata=/);
  }
});
