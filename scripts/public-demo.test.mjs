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
