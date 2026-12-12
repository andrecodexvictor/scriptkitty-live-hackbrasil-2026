import { z } from 'zod/v3';
import type { DefenseMemory } from '../../company-context/dist/index.js';
import { createSecurityActionRuntime } from './capabilities.js';
import { startMcpHttpServer } from './mcp-http.js';

const grants = {
  review: ['runtime:review'],
  operator: ['runtime:operator'],
  postgres: ['runtime:postgres'],
  ingress: ['runtime:ingress'],
  development: ['security:analyze', 'security:read', 'security:remediate', 'runtime:review'],
};
export type HubCredentials = Record<keyof typeof grants, string>;

export async function startDefenseHub(
  memory: DefenseMemory,
  keys: HubCredentials,
  port = 3848,
  dbPath = ':memory:',
  repositoryRoot?: string,
) {
  const roles = Object.keys(grants) as (keyof HubCredentials)[];
  const tokens = Object.fromEntries(
    roles.map((role) => [
      z
        .string()
        .regex(/^[\w-]{32,128}$/)
        .parse(keys[role]),
      {
        tenantId: memory.policy.tenantId,
        principalId: 'sensor/' + role,
        roles: [role],
        scopes: role === 'development' && repositoryRoot
          ? [...grants[role], 'repository:review']
          : grants[role],
      },
    ]),
  );
  if (Object.keys(tokens).length !== roles.length) throw new Error('Each role needs a unique credential');
  const runtime = createSecurityActionRuntime({ defenseMemory: memory, repositoryRoot, dbPath, name: 'scriptkitty-hub' });
  try {
    const listener = await startMcpHttpServer(runtime.engine, {
      port,
      tokens,
      maxRequestBodyBytes: 8192,
      rateLimit: { windowMs: 60000, maxRequests: 6000 },
    });
    return { ...listener, close: () => listener.close().finally(() => runtime.close()) };
  } catch (error) {
    runtime.close();
    throw error;
  }
}
