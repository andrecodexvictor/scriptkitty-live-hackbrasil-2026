import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { withLocalReview } from './repository-audit.mjs';

test('repository review is disabled by default', async () => {
  await withLocalReview(undefined, async (connect) => {
    const dev = await connect('development');
    try {
      assert.ok(!(await dev.listTools()).tools.some((t) => t.name === 'repository.audit'));
    } finally {
      await dev.close();
    }
  });
});

test('private MCP reports only committed metadata, never paths, scripts or working tree changes', async (t) => {
  const root = mkdtempSync(join(tmpdir(), 'private-checkout-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();
  git('init', '-q');
  writeFileSync(
    join(root, 'package.json'),
    JSON.stringify({
      name: 'internal-name',
      scripts: { test: 'touch should-never-run' },
    }),
  );
  git('add', 'package.json');
  git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'Fixture');
  const expectedCommit = git('rev-parse', 'HEAD');
  writeFileSync(join(root, 'package-lock.json'), '{}');
  await withLocalReview(root, async (connect) => {
    const dev = await connect('development');
    try {
      const call = (args) => dev.callToolJson('repository.audit', args);
      const { parsed, isError } = await call({ expectedCommit });
      assert.equal(isError, false);
      assert.equal(parsed.commit, expectedCommit);
      assert.equal(parsed.rootTestScript, 'PRESENT');
      assert.equal(parsed.rootNodeLock, 'MISSING');
      assert.equal(parsed.agentGuardrails, 'INCONCLUSIVE');
      assert.doesNotMatch(JSON.stringify(parsed), /internal-name|private-checkout|should-never-run/);
      assert.equal(existsSync(join(root, 'should-never-run')), false);
      assert.ok((await call({ path: root })).isError);
      assert.ok((await call({ expectedCommit: '0'.repeat(40) })).isError);
    } finally {
      await dev.close();
    }
    for (const role of ['review', 'ingress', 'operator', 'postgres']) {
      const client = await connect(role);
      try {
        assert.ok((await client.callToolJson('repository.audit')).isError, role);
      } finally {
        await client.close();
      }
    }
  });
});
