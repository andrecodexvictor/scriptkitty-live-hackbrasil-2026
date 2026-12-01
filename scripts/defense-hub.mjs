import { randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseEnv } from 'node:util';
import { DefenseMemory, DefensePolicySchema } from '@script-kitty/company-context';
import { startDefenseHub } from '@script-kitty/security-actions';

process.umask(0o077);
const args = process.argv.slice(2);
const [directory, verb, tenantId, serviceId, postgresDatabase] = args;
if (
  !directory ||
  args.length > 5 ||
  (verb && verb !== '--init') ||
  (verb === '--init' && (!tenantId || !serviceId))
) {
  console.error('Usage: npm run hub -- DIRECTORY [--init TENANT SERVICE [POSTGRES_DATABASE]]');
  process.exit(2);
}
const dir = resolve(directory);
const policyPath = join(dir, 'policy.json');
const secretPath = join(dir, '.env');
if (verb === '--init') {
  const policy = DefensePolicySchema.parse({ tenantId, serviceId, postgresDatabase, version: 'v1' });
  mkdirSync(dir, { mode: 0o700 }); // An existing installation must keep its keys.
  writeFileSync(policyPath, JSON.stringify(policy, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
  const credentials = ['INGRESS', 'POSTGRES', 'REVIEW', 'OPERATOR', 'DEVELOPMENT', 'FINGERPRINT'].map(
    (name) => 'HUB_' + name + '=' + randomBytes(32).toString('hex'),
  );
  writeFileSync(secretPath, credentials.join('\n') + '\n', { flag: 'wx', mode: 0o600 });
  console.log('Política OBSERVE e chaves independentes criadas em ' + dir);
} else {
  if (process.platform !== 'win32' && (statSync(secretPath).mode | statSync(dir).mode) & 0o077) {
    throw new Error('Use um diretório privado (0700) e credenciais com modo 0600.');
  }
  const keys = parseEnv(readFileSync(secretPath, 'utf8'));
  if (
    !/^[a-f0-9]{64}$/i.test(keys.HUB_FINGERPRINT ?? '') ||
    [
      keys.HUB_INGRESS,
      keys.HUB_POSTGRES,
      keys.HUB_REVIEW,
      keys.HUB_OPERATOR,
      keys.HUB_DEVELOPMENT,
    ].includes(keys.HUB_FINGERPRINT)
  ) {
    throw new Error('A chave HMAC deve ser exclusiva e conter 32 bytes em hexadecimal.');
  }
  const port = Number(process.env.HUB_PORT ?? 3848);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('Porta inválida.');
  let lastPolicyText = readFileSync(policyPath, 'utf8');
  const memory = new DefenseMemory(
    join(dir, 'company.sqlite'),
    JSON.parse(lastPolicyText),
    Buffer.from(keys.HUB_FINGERPRINT, 'hex'),
  );
  const handle = await startDefenseHub(
    memory,
    {
      ingress: keys.HUB_INGRESS,
      postgres: keys.HUB_POSTGRES,
      review: keys.HUB_REVIEW,
      operator: keys.HUB_OPERATOR,
      development: keys.HUB_DEVELOPMENT,
    },
    port,
    join(dir, 'company.sqlite'),
  );
  console.log(
    'ScriptKitty · ' +
      memory.policy.tenantId +
      '/' +
      memory.policy.serviceId +
      ' · ' +
      memory.policy.mode +
      ' · ' +
      handle.url,
  );
  const cleanup = setInterval(() => {
    try {
      memory.prune();
    } catch {
      console.error('Falha na expiração de telemetria. Verifique o volume de estado.');
    }
  }, 60_000);
  cleanup.unref();
  let lastRejectedText;
  function refreshPolicy() {
    let text;
    try {
      text = readFileSync(policyPath, 'utf8');
      if (text === lastPolicyText) {
        lastRejectedText = undefined;
        return;
      }
      memory.reload(JSON.parse(text));
      lastPolicyText = text;
      lastRejectedText = undefined;
      console.log('Política carregada: ' + memory.policy.version + ' · ' + memory.policy.mode);
    } catch {
      const rejected = text ?? null;
      if (rejected !== lastRejectedText)
        console.error('Política recusada. A última política válida continua ativa.');
      lastRejectedText = rejected;
    }
  }
  process.on('SIGHUP', refreshPolicy);
  const reloadTimer = setInterval(refreshPolicy, 5000);
  reloadTimer.unref();
  let stopping = false;
  async function close() {
    if (stopping) return;
    stopping = true;
    clearInterval(cleanup);
    clearInterval(reloadTimer);
    try {
      await handle.close();
    } finally {
      memory.close();
    }
  }
  process.once('SIGTERM', close);
  process.once('SIGINT', close);
}
