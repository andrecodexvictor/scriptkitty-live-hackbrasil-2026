import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SessionQuota, startPublicDemo, TokenRateLimiter } from './serve-public-demo.mjs';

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

test('MCP sessions are capped per client and per network; a client at its cap reuses its oldest slot', () => {
  const quota = new SessionQuota({ perClient: 2, perNetwork: 3, ttlMs: 1000 });
  const a = { key: 'a', network: 'n1' };
  const b = { key: 'b', network: 'n1' };
  quota.add('s1', a, 0);
  quota.add('s2', a, 10);
  assert.deepEqual(quota.admit(a, 20), { ok: true, evict: 's1' });
  assert.deepEqual(quota.admit(b, 20), { ok: true });
  quota.add('s3', b, 20);
  // The network holds 3 sessions: a newcomer from it is refused, another network is not.
  assert.deepEqual(quota.admit({ key: 'c', network: 'n1' }, 30), { ok: false });
  assert.deepEqual(quota.admit({ key: 'c', network: 'n2' }, 30), { ok: true });
  // Idle sessions expire with the engine TTL and free their slots.
  assert.deepEqual(quota.admit({ key: 'c', network: 'n1' }, 1100), { ok: true });
});

test('random bearer strings cannot fill the token limiter and lock real tokens out', () => {
  const limiter = new TokenRateLimiter({ maxRequests: 2, maxBuckets: 3 });
  assert.equal(limiter.check('real', 0).allowed, true);
  for (let i = 0; i < 10; i += 1) limiter.check('random-' + i, 0);
  assert.equal(limiter.buckets.size, 3);
  assert.equal(limiter.check('new-real-token', 0).allowed, true);
});

test('in "all" mode the browser is challenged but MCP and OAuth discovery stay reachable for API clients', async (t) => {
  const demo = await startPublicDemo({ PORT: 0, MCP_PORT: 0, CERBERUS_MODE: 'all' });
  t.after(demo.close);
  const url = 'http://127.0.0.1:' + demo.port;
  assert.equal((await fetch(url + '/', { headers: { Accept: 'text/html' } })).status, 403);
  const list = await fetch(url + '/mcp', {
    method: 'POST',
    headers: { Origin: url, 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  });
  assert.equal(list.status, 200);
  await list.body?.cancel();
  assert.equal((await fetch(url + '/.well-known/oauth-protected-resource')).status, 503);
  const decoy = await fetch(url + '/.env'); // still a trap: slow decoy, not the app
  assert.equal(decoy.headers.get('content-type'), 'text/plain; charset=utf-8');
  await decoy.body?.cancel();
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
