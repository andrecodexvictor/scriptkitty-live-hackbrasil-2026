import { execFile } from 'node:child_process';
import { lstatSync, realpathSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { promisify } from 'node:util';
import { z } from 'zod/v3';
import { ActionEngineError, defineCapability } from './engine.js';

const run = promisify(execFile);
const revision = z.string().regex(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/);
const count = z.number().int().nonnegative();
const evidence = z.enum(['PRESENT', 'MISSING', 'INCONCLUSIVE']);
const output = z
  .object({
    commit: revision,
    scope: z.literal('COMMITTED_TREE'),
    files: count,
    excludedLinksAndSubmodules: count,
    workflows: count,
    skillGuides: count,
    testFiles: count,
    ownership: evidence,
    rootNodeLock: evidence,
    rootTestScript: evidence,
    agentGuardrails: z.literal('INCONCLUSIVE'),
    humanReviewRequired: z.literal(true),
    productionTested: z.literal(false),
  })
  .strict();

// Bind a single checkout on the operator side. Never accept paths, refs or commands from MCP.
export function repositoryReview(directory: string, tenantId: string) {
  if (!isAbsolute(directory)) throw new Error('Expected an absolute repository root');
  const cwd = realpathSync(directory);
  if (!lstatSync(join(cwd, '.git')).isDirectory()) throw new Error('Expected a local Git checkout');
  async function git(signal: AbortSignal, ...args: string[]) {
    const { stdout } = await run('git', ['--git-dir=.git', '--no-replace-objects', ...args], {
      cwd,
      signal,
      timeout: 4000,
      maxBuffer: 8 * 1024 * 1024,
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        SystemRoot: process.env.SystemRoot,
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null',
        GIT_NO_LAZY_FETCH: '1',
        GIT_ALLOW_PROTOCOL: '',
        GIT_TERMINAL_PROMPT: '0',
      },
    });
    return stdout;
  }

  let running = false;
  return defineCapability({
    id: 'repository.audit',
    title: 'Local repository controls',
    description:
      'Review committed control artifacts at the configured HEAD. Returns aggregate evidence only.',
    access: { requiredScopes: ['repository:review'], requiredRoles: ['development'], timeoutMs: 10000 },
    annotations: { readOnly: true, destructive: false, openWorld: false },
    inputSchema: z.object({ expectedCommit: revision.optional() }).strict(),
    outputSchema: output,
    async run({ expectedCommit }, ctx) {
      if (ctx.tenantId !== tenantId) throw new ActionEngineError('FORBIDDEN', 'Wrong tenant');
      if (running) throw new ActionEngineError('EXECUTION_FAILED', 'Review in progress');
      running = true;
      try {
        const commit = revision.parse(
          (await git(ctx.signal, 'rev-parse', '--verify', 'HEAD^{commit}')).trim(),
        );
        if (expectedCommit && expectedCommit !== commit)
          throw new ActionEngineError('INPUT_INVALID', 'Checkout revision changed');
        const tree = await git(ctx.signal, 'ls-tree', '-rz', commit);
        const records = tree.split('\0').filter(Boolean);
        const files = records
          .filter((r) => /^100(?:644|755) blob /.test(r))
          .map((r) => r.slice(r.indexOf('\t') + 1));
        const present = (condition: boolean) => (condition ? ('PRESENT' as const) : ('MISSING' as const));
        let rootTestScript: z.infer<typeof evidence> = 'INCONCLUSIVE';
        let rootNodeLock: z.infer<typeof evidence> = 'INCONCLUSIVE';
        if (files.includes('package.json')) {
          rootNodeLock = present(
            [
              'package-lock.json',
              'npm-shrinkwrap.json',
              'pnpm-lock.yaml',
              'yarn.lock',
              'bun.lock',
              'bun.lockb',
            ].some((file) => files.includes(file)),
          );
          const manifest = await git(ctx.signal, 'cat-file', 'blob', commit + ':package.json');
          try {
            const command = JSON.parse(manifest)?.scripts?.test;
            rootTestScript = present(typeof command === 'string' && command.trim().length > 0);
          } catch {
            // A malformed manifest cannot establish a test declaration.
          }
        }
        return {
          commit,
          scope: 'COMMITTED_TREE' as const,
          files: files.length,
          excludedLinksAndSubmodules: records.length - files.length,
          workflows: files.filter((file) => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(file)).length,
          skillGuides: files.filter((file) => /(^|\/)SKILL\.md$/.test(file)).length,
          testFiles: files.filter((file) => /\.(test|spec)\.[cm]?[tj]sx?$|(^|\/)test_[^/]+\.py$/.test(file))
            .length,
          ownership: present(
            ['CODEOWNERS', '.github/CODEOWNERS', 'docs/CODEOWNERS'].some((file) => files.includes(file)),
          ),
          rootNodeLock,
          rootTestScript,
          agentGuardrails: 'INCONCLUSIVE' as const,
          humanReviewRequired: true as const,
          productionTested: false as const,
        };
      } catch (error) {
        if (error instanceof ActionEngineError) throw error;
        throw new ActionEngineError(
          'EXECUTION_FAILED',
          'Committed metadata unavailable or above review limits',
        );
      } finally {
        running = false;
      }
    },
  });
}
