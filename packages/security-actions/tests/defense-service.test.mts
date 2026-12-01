import assert from 'node:assert/strict';
import { test } from 'node:test';
import { once } from 'node:events';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { parseEnv } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';
import { connectSecurityMcpClient } from '../dist/index.js';

test(
  'self-hosted process keeps its credentials, rejects invalid policies and picks up a valid edit automatically',
  { timeout: 20000 },
  async (t) => {
    const parent = await mkdtemp(join(tmpdir(), 'scriptkitty-lifecycle-'));
    const dir = join(parent, 'state');
    t.after(() => rm(parent, { recursive: true, force: true }));
    const script = fileURLToPath(new URL('../../../scripts/defense-hub.mjs', import.meta.url));
    const init = () =>
      spawnSync(process.execPath, [script, dir, '--init', 'trial', 'app'], { encoding: 'utf8' });
    assert.equal(init().status, 0);
    const secrets = await readFile(join(dir, '.env'), 'utf8');
    assert.notEqual(init().status, 0);
    assert.equal(await readFile(join(dir, '.env'), 'utf8'), secrets);

    const child = spawn(process.execPath, [script, dir], {
      env: { ...process.env, HUB_PORT: '0' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let logs = '';
    child.stdout.on('data', (b) => {
      logs += b;
    });
    child.stderr.on('data', (b) => {
      logs += b;
    });
    const exit = once(child, 'exit');
    try {
      let url;
      for (let n = 0; n < 60 && !url; n++) {
        await delay(50);
        url = /http:\/\/127\.0\.0\.1:\d+\/mcp/.exec(logs)?.[0];
      }
      assert.ok(url, 'Hub did not start');
      const credentials = parseEnv(secrets);
      const reviewer = await connectSecurityMcpClient({ url, token: credentials.HUB_REVIEW });
      try {
        const report = async () => {
          const response = await reviewer.callToolJson('runtime.report');
          assert.equal(response.isError, false);
          return response.parsed as { policy: { version: string; mode: string } };
        };
        const path = join(dir, 'policy.json');
        const initial = JSON.parse(await readFile(path, 'utf8'));
        assert.equal((await report()).policy.mode, 'OBSERVE');
        await writeFile(path, '{"bad":true}');
        if (process.platform !== 'win32') child.kill('SIGHUP');
        for (let i = 0; i < 65 && !logs.includes('Política recusada'); i++) await delay(100);
        assert.match(logs, /Política recusada/);
        assert.equal((await report()).policy.version, initial.version);
        await writeFile(path, JSON.stringify({ ...initial, version: 'v2' }));
        for (let i = 0; i < 65 && !logs.includes('Política carregada'); i++) await delay(100);
        assert.equal((await report()).policy.version, 'v2');
        for (const secret of Object.values(credentials)) assert.equal(logs.includes(secret), false);
      } finally {
        await reviewer.close();
      }
    } finally {
      child.kill('SIGTERM');
      await exit;
    }
  },
);
