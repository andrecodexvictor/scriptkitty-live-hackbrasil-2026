import { parseEnv } from 'node:util';
import { randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { DefenseMemory, DefensePolicySchema } from '@script-kitty/company-context';
import { startDefenseHub } from '@script-kitty/security-actions';

process.umask(0o077);
const [dir, command, tenantId, serviceId, postgresDatabase, ...rest] = process.argv.slice(2);
if (!dir || (command && command !== '--init') || rest.length)
  throw new Error('npm run hub -- DIRECTORY [--init COMPANY SERVICE [DATABASE]]');
const policyFile = join(dir, 'policy.json');
const keyFile = join(dir, '.env');
const db = join(dir, 'company.sqlite');
const roles = ['ingress', 'postgres', 'development', 'operator', 'review'];
const variables = [...roles, 'fingerprint'].map((role) => 'HUB_' + role.toUpperCase());

if (command) {
  const defaults = DefensePolicySchema.parse({ tenantId, serviceId, postgresDatabase, version: 'v1' });
  mkdirSync(dir, { mode: 0o700 });
  writeFileSync(
    keyFile,
    variables.map((name) => name + '=' + randomBytes(32).toString('hex') + '\n').join(''),
    { flag: 'wx' },
  );
  writeFileSync(policyFile, JSON.stringify(defaults, null, 2) + '\n', { flag: 'wx' });
  console.log('Perfil criado em modo de observação em', dir);
} else {
  if (
    process.platform !== 'win32' &&
    [dir, keyFile, policyFile].some((path) => (statSync(path).mode & 0o077) !== 0)
  )
    throw new Error('Acesso restrito ao usuário do serviço é obrigatório.');
  const auth = parseEnv(readFileSync(keyFile, 'utf8'));
  if (
    !/^[\da-f]{64}$/i.test(auth.HUB_FINGERPRINT ?? '') ||
    new Set(variables.map((name) => auth[name])).size !== variables.length
  )
    throw new Error('Credenciais incompletas ou repetidas.');
  const tokens = Object.fromEntries(roles.map((role) => [role, auth['HUB_' + role.toUpperCase()]]));
  const read = () => readFileSync(policyFile, 'utf8');
  let applied = read();
  const journal = new DefenseMemory(db, JSON.parse(applied), Buffer.from(auth.HUB_FINGERPRINT, 'hex'));
  const service = await startDefenseHub(journal, tokens, Number(process.env.HUB_PORT ?? 3848), db, process.env.HUB_REPOSITORY_ROOT);
  console.log('ScriptKitty', service.url, journal.policy.mode);
  function update() {
    try {
      const next = read();
      if (applied === next) return;
      journal.reload(JSON.parse(next));
      applied = next;
      console.log('Política carregada', journal.policy.version);
    } catch {
      console.error('Política recusada. Mantendo a versão', journal.policy.version);
    }
  }
  const reload = setInterval(update, 5000);
  const cleanup = setInterval(() => {
    try {
      journal.prune();
    } catch {
      console.error('Falha ao expirar incidentes');
    }
  }, 60000);
  process.on('SIGHUP', update);
  function shutdown() {
    process.off('SIGTERM', shutdown);
    process.off('SIGINT', shutdown);
    clearInterval(cleanup);
    clearInterval(reload);
    service.close().finally(() => journal.close());
  }
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
}
