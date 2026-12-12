import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { deepStrictEqual } from 'node:assert/strict';

// Only the trusted ScriptKitty checkout is built here. For a different project
// use audit:repo, which reads committed metadata without running its scripts.
const cwd = fileURLToPath(new URL('../', import.meta.url));
const npm = process.env.npm_execpath;
if (!npm || process.argv.length !== 2) throw new Error('Use npm run audit:local without arguments');

function git(...args) {
  return execFileSync('git', args, {cwd, encoding: 'utf8'}).trim();
}
const head = git('rev-parse', 'HEAD');
const dirty = git('status', '--porcelain') !== '';
console.log('ScriptKitty LAB', head, dirty ? '· alterações locais' : '· árvore limpa');
function run(...args) {
  execFileSync(process.execPath, args, {cwd, stdio: 'inherit', env: {...process.env, UI_BASE:'/console/'}});
}
function verifySnapshot(name, ...args) {
  const received = execFileSync(process.execPath, args, {cwd, encoding: 'utf8'});
  const expected = readFileSync(new URL('../vercel-app/src/' + name + '-verification.json', import.meta.url), 'utf8');
  deepStrictEqual(JSON.parse(received), JSON.parse(expected));
  console.log('Evidência reproduzida ·', name);
}

run(npm, 'run', 'build');
run(npm, 'run', 'typecheck', '--workspaces', '--if-present');
run(npm, '--prefix', 'vercel-app', 'run', 'build');
run(npm, '--prefix', 'vercel-app', 'test');
run(npm, 'run', 'audit:skills');
run(npm, 'test', '-w', 'packages/runtime-guardian', '-w', 'packages/chainbreak', '-w', 'apps/ui');
run('--test', 'packages/company-context/tests/journal.test.mts', 'scripts/repository-audit.test.mjs');
run('--test', '--test-name-pattern=executes validate_ai_guardrails', 'apps/mcp-server/tests/mcp-server.test.mts');
run(npm, 'run', 'test:cerberus');
run(npm, 'run', 'test:public');
run(npm, 'run', 'demo:hub');
verifySnapshot('payments', 'scripts/verify-payments-case.mjs');
verifySnapshot('runtime', 'scripts/demo-runtime-defense.mjs', '--json');
run('scripts/repository-audit.mjs', cwd, head);
if (git('rev-parse', 'HEAD') !== head) throw new Error('A revisão mudou durante a auditoria.');
console.log('Testes locais concluídos. A aprovação de release continua pendente.');
