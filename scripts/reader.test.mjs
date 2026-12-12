import assert from 'node:assert/strict';
import { test } from 'node:test';
import { startPublicDemo } from './serve-public-demo.mjs';
import payments from '../vercel-app/src/payments-verification.json' with { type: 'json' };

test('a plain HTTP reader can discover the demo, evidence and complete MCP guide', async t => {
  const server = await startPublicDemo({ PORT: 0, MCP_PORT: 0 });
  t.after(server.close);
  const base = 'http://127.0.0.1:' + server.port;
  const get = async (path, type) => {
    const response = await fetch(base + path);
    assert.equal(response.status, 200, path);
    assert.match(response.headers.get('content-type'), type, path);
    return response.text();
  };
  const html = await get('/', /text\/html/);
  const main = html.match(/<main\b[^>]*>([\s\S]+?)<\/main>/)?.[1];
  // The h1 carries the value proposition (SEO); the brand stays visible right above it.
  assert.match(main, /<h1\b[^>]*>Encontre as falhas de segurança do seu app antes de um invasor\.<\/h1>/);
  assert.match(main, /ScriptKitty Live/);
  assert.equal(main.match(/<h1\b/g)?.length, 1);
  assert.match(main, /href="\/index\.md"/);
  assert.match(main, /href="\/llms\.txt"/);
  assert.match(main, /3\/3/);
  const schema = JSON.parse(html.match(/<script type="application\/ld\+json">([\s\S]+?)<\/script>/)[1]);
  assert.equal(schema['@type'], 'SoftwareApplication');

  const robots = await get('/robots.txt', /text\/plain/);
  assert.match(robots, /^Allow: \/$/m);
  assert.match(robots, /^Disallow: \/agent\/$/m);
  const index = await get('/llms.txt', /text\/plain/);
  const guide = await get('/llms-full.txt', /text\/plain/);
  const summary = await get('/index.md', /text\/markdown/);
  for (const text of [index, guide, summary]) {
    assert.match(text, /^# ScriptKitty Live/);
    for (const [, ref] of text.matchAll(/\]\(([^)]+)\)/g)) {
      const url = new URL(ref, base);
      if (url.hostname === 'github.com') continue;
      const head = await fetch(base + url.pathname, {method:'HEAD'});
      assert.equal(head.status, 200, ref);
    }
  }
  const sitemap = robots.match(/^Sitemap: (https:\/\/.+)\/sitemap.xml$/m);
  if (sitemap) {
    const xml = await get('/sitemap.xml', /xml/);
    assert.ok(xml.includes('<loc>' + sitemap[1] + '/</loc>'));
    assert.ok(html.includes('rel="canonical" href="' + sitemap[1] + '/"'));
    assert.ok(index.includes(sitemap[1] + '/index.md'));
  }
  assert.ok(guide.includes(payments.counterfactual.removedEdge));
  const result = await fetch(base + '/agent/mcp', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body:JSON.stringify({jsonrpc:'2.0', id:1, method:'tools/list', params:{}}),
  });
  const { tools } = (await result.json()).result;
  const names = [...guide.matchAll(/^- (scriptkitty_\w+) /gm)].map(m => m[1]);
  assert.deepEqual(names.sort(), tools.map(tool => tool.name).sort());
});
