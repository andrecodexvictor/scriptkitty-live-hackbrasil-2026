import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { constants, openSync, closeSync, fstatSync, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';
import entries from '../skills/coverage.json' with { type: 'json' };

const root = new URL('../', import.meta.url);
const pack = new URL('skills/', root);
const plan = (...args) => spawnSync(process.execPath, ['skills/plan.mjs', ...args], {
  cwd: root, encoding: 'utf8',
});

test('each installed directory has a unique selector and a matching SKILL.md', () => {
  const folders = readdirSync(pack).filter(name => name.startsWith('scriptkitty-'));
  assert.deepEqual(folders.sort(), entries.map(e => e.skill).sort());
  assert.equal(new Set(entries.map(e => e.id)).size, entries.length);
  const descriptions = new Set();
  for (const {id, skill, title, category} of entries) {
    assert.match(id, /^[a-z0-9]+(-[a-z0-9]+)*$/);
    assert.match(skill, /^scriptkitty-[a-z0-9]+(-[a-z0-9]+)*$/);
    assert.ok(title.trim() && category.trim() && skill.length <= 64, skill);
    assert.ok(lstatSync(new URL(skill, pack)).isDirectory(), skill);
    const url = new URL(skill + '/SKILL.md', pack);
    const file = openSync(url, constants.O_RDONLY | constants.O_NOFOLLOW);
    let content;
    try {
      assert.ok(fstatSync(file).isFile(), skill);
      content = readFileSync(file, 'utf8').replaceAll('\r\n', '\n');
    } finally {
      closeSync(file);
    }
    // The pack uses simple single-line YAML fields, safe for clients without a YAML library.
    const header = /^---\nname: (.+)\ndescription: (.+)\n---\n\n# .+/u.exec(content);
    assert.equal(header?.[1], skill, skill);
    const description = header[2].trim();
    assert.ok(description.length >= 30 && description.length <= 1024 && !description.includes(': '), skill);
    assert.ok(!descriptions.has(description), skill);
    descriptions.add(description);
    assert.match(content, /^3\. /m, skill);
    for (const [,path] of content.matchAll(/`(?:node )?((?:scripts|skills|packages|vercel-app|evidence)\/[\w./-]+)`/g)) {
      assert.ok(!path.includes('..') && lstatSync(new URL(path, root)).isFile(), path);
    }
  }
});

test('routing selects the complete pack, deduplicates matches and refuses unknown IDs', () => {
  const all = plan('--all');
  assert.equal(all.status, 0, all.stderr);
  for (const {skill} of entries) assert.ok(all.stdout.includes('skills/' + skill + '/SKILL.md'), skill);
  const mixed = plan('WORKFLOW', 'repository-review', 'scriptkitty-repository-review', 'AGENTSEC_MCP');
  assert.equal(mixed.status, 0);
  assert.equal(mixed.stdout.match(/SKILL\.md/g)?.length, 6);
  assert.equal(plan('unknown-skill').status, 2);
});

test('all 24 adapter domains match local IDs and categories', async () => {
  const { EMBEDDED_OWASP_SKILLS_CATALOG: adapter } = await import('../packages/adapters/dist/owasp-skills-adapter.js');
  const domains = adapter.skills.filter(s => s.kind === 'domain');
  assert.equal(domains.length, 24);
  assert.deepEqual(
    entries.filter(e => e.id.startsWith('security-')).map(e => [e.id, e.category]).sort(),
    domains.map(d => [d.name, d.category]).sort(),
  );
  for(const [category, count] of Object.entries({ WORKFLOW: 5, ROUTER: 1, INTEGRATION: 4 })) {
    assert.equal(entries.filter(e => e.category === category).length, count);
  }
});
