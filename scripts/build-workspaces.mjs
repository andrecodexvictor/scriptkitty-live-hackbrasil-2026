import { spawnSync } from 'node:child_process';

const npm = process.env.npm_execpath;
if (!npm) {
  console.error('Run this script through npm run build.');
  process.exit(1);
}

const steps = [
  ['build', [
    'packages/contracts',
    'packages/chainbreak',
    'packages/company-context',
    'packages/jev-judge',
    'packages/evidence',
    'packages/quality-gate',
    'packages/runtime-guardian',
    'packages/adapters',
    'packages/remediation-engine',
  ]],
  // Assessment depends on the standalone engine. The full action catalog
  // depends on the assessment package, so compile the engine first.
  ['build:engine', ['packages/security-actions']],
  ['build', [
    'packages/kali-mcp-assessment',
    'packages/security-actions',
    'packages/patchcat-orchestrator',
    'apps/cli',
    'apps/mcp-server',
    'apps/lab-app',
    'apps/ui',
  ]],
];

for (const [script, workspaces] of steps) {
  const result = spawnSync(process.execPath, [
    npm, 'run', script, ...workspaces.map((workspace) => `--workspace=${workspace}`),
  ], { stdio: 'inherit' });
  if (result.error) console.error(result.error.message);
  if (result.signal) console.error(`npm stopped on ${result.signal}`);
  if (result.status !== 0) process.exit(result.status ?? 1);
}
