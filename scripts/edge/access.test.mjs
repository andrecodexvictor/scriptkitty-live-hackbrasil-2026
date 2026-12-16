import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import express from 'express';
import { accessControl, originKey } from './access.mjs';
import { proofValid } from './verification.mjs';

async function mount(t, mode) {
  const app = express();
  app.use(accessControl({ CERBERUS_MODE: mode }));
  app.use((req, res) => res.send('demo'));
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  return (path, opts) => fetch('http://127.0.0.1:' + server.address().port + path, opts);
}

test('challenge, authenticated pass, aggregate metrics and replay rejection', async (t) => {
  const get = await mount(t, 'all');
  const page = await get('/', { headers: { Accept: 'text/html' } });
  assert.match(await page.text(), /new Worker/);
  const challengeResponse = await get('/mcp');
  assert.equal(challengeResponse.status, 403);
  const { challenge, bits } = await challengeResponse.json();
  assert.equal(bits, 14);
  let counter = 0;
  while (!proofValid(challenge, counter, bits)) counter++;
  const solve = () =>
    get('/__pow/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ challenge, counter }),
    });
  const verified = await solve();
  assert.equal(verified.status, 200);
  const cookie = verified.headers.get('set-cookie').split(';')[0];
  assert.equal(await (await get('/', { headers: { cookie } })).text(), 'demo');
  assert.equal((await solve()).status, 403);
  const metrics = await (await get('/__pow/stats')).json();
  assert.equal(metrics.solved, 1);
  assert.equal(metrics.refused, 1);
  assert.equal(JSON.stringify(metrics).includes(challenge), false);
});

test('observe records trap hits without interfering with traffic', async (t) => {
  const get = await mount(t, 'observe');
  assert.equal(await (await get('/.env')).text(), 'demo');
  assert.equal((await get('/')).status, 200);
  assert.equal((await (await get('/__pow/stats')).json()).wouldChallenge, 1);
});
test('suspect mode serves an isolated lure then asks for a proof', async (t) => {
  const get = await mount(t, 'suspect');
  const lure = await get('/archive.sql');
  const reader = lure.body.getReader();
  const data = await reader.read();
  assert.match(new TextDecoder().decode(data.value), /Archived demo/);
  await reader.cancel();
  assert.equal((await (await get('/mcp')).json()).error, 'pow_required');
});

test('rate limit key: edge origin first; without it, IPv6 counts by network', () => {
  const key = (ip, origin) => originKey({ ip }, { locals: origin ? { visit: { origin: { key: origin } } } : {} });
  assert.equal(key('2001:db8::1', 'origem-da-borda'), 'origem-da-borda');
  assert.equal(key('203.0.113.7'), '203.0.113.7');
  assert.equal(key('2001:db8:0:1::1'), key('2001:db8:0:1:ffff::2'));
  assert.notEqual(key('2001:db8:0:1::1'), key('2001:db9:0:1::1'));
  assert.equal(key(undefined), 'unknown');
});
