import type { DefenseMemory } from '../../company-context/dist/index.js';
import { createSecurityActionRuntime } from './capabilities.js';
import { startMcpHttpServer } from './mcp-http.js';

export async function startDefenseHub(
  memory: DefenseMemory,
  keys: { ingress: string; postgres: string; review: string; operator: string; development: string },
  port = 3848,
  dbPath = ':memory:',
) {
  const roles = ['ingress', 'postgres', 'review', 'operator', 'development'] as const;
  const tokens = roles.map((role) => keys[role]);
  if (
    tokens.some((token) => typeof token !== 'string' || !/^[A-Za-z0-9_-]{32,128}$/.test(token)) ||
    new Set(tokens).size !== roles.length
  ) {
    throw new Error('Use five distinct random bearer keys (32–128 URL-safe characters).');
  }
  const runtime = createSecurityActionRuntime({
    name: 'scriptkitty-defense-hub',
    dbPath,
    defenseMemory: memory,
  });
  try {
    const handle = await startMcpHttpServer(runtime.engine, {
      host: '127.0.0.1',
      port,
      maxRequestBodyBytes: 8192,
      rateLimit: { maxRequests: 6000, windowMs: 60_000 },
      tokens: Object.fromEntries(
        roles.map((role) => [
          keys[role],
          {
            principalId: 'hub-' + role,
            tenantId: memory.policy.tenantId,
            roles: [role],
            scopes:
              role === 'development'
                ? ['runtime:review', 'security:analyze', 'security:read', 'security:remediate']
                : ['runtime:' + role],
          },
        ]),
      ),
    });
    return {
      ...handle,
      async close() {
        try {
          await handle.close();
        } finally {
          runtime.close();
        }
      },
    };
  } catch (error) {
    runtime.close();
    throw error;
  }
}
