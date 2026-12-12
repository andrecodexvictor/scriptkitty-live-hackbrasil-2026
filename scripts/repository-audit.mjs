import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DefenseMemory } from '@script-kitty/company-context';
import { connectSecurityMcpClient, startDefenseHub } from '@script-kitty/security-actions';

// One-shot, in-memory private service. Credentials never leave this process.
export async function withLocalReview(root, review) {
  const roles = ['development', 'review', 'operator', 'postgres', 'ingress'];
  const keys = Object.fromEntries(roles.map((role) => [role, randomBytes(32).toString('hex')]));
  const memory = new DefenseMemory(
    ':memory:',
    {
      tenantId: 'local',
      serviceId: 'repository',
      version: 'v1',
    },
    randomBytes(32),
  );
  let hub;
  try {
    hub = await startDefenseHub(memory, keys, 0, ':memory:', root);
    const connect = (role) => connectSecurityMcpClient({ url: hub.url, token: keys[role] });
    return await review(connect);
  } finally {
    await hub?.close();
    memory.close();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const root = resolve(process.argv[2] ?? '.');
  await withLocalReview(root, async (connect) => {
    const client = await connect('development');
    try {
      const { isError, parsed } = await client.callToolJson('repository.audit', {
        expectedCommit: process.argv[3],
      });
      if (isError) throw new Error('Repository review failed. Check the Git checkout and revision.');
      console.log(JSON.stringify(parsed, null, 2));
    } finally {
      await client.close();
    }
  });
}
