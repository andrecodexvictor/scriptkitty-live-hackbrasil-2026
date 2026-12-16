import { ipKeyGenerator, rateLimit } from 'express-rate-limit';
import express from 'express';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { attribution } from './attribution.mjs';
import { levelFor, Reputation, trap } from './reputation.mjs';
import { Proofs, proofValid } from './verification.mjs';

const worker = fileURLToPath(new URL('./worker.js', import.meta.url));
const wasm = createRequire(import.meta.url).resolve('hash-wasm/dist/sha256.umd.min.js');

function waitPage(puzzle) {
  return `<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
 <title>ScriptKitty · Verificação</title>
 <style>body{margin:0;display:grid;min-height:100dvh;place-items:center;background:#0c121a;color:#f2f6fa;font:1rem system-ui}main{padding:2rem}progress{width:100%;accent-color:#64cdb1}small{color:#64cdb1;font-family:monospace}button{padding:.7rem 1rem}</style>
 <main><small>ScriptKitty Live</small><h1>Verificando o acesso</h1><progress></progress><p role="status">Esta página abre automaticamente após a verificação.</p>
 <button hidden>Repetir verificação</button><noscript>Ative o JavaScript para continuar.</noscript></main>
 <script>
 const task=new Worker('/__pow/worker.js');
 function retry(){
 document.querySelector('progress').hidden=true;
 document.querySelector('p').textContent='A verificação não terminou. Tente de novo.';
 const button=document.querySelector('button');button.hidden=false;button.onclick=()=>location.reload();
 }
 task.onerror=retry;task.onmessage=event=>event.data?location.reload():retry();
 task.postMessage(${JSON.stringify(puzzle)});
 </script></html>`;
}

function decoys() {
  let open = 0;
  const lines = ['# Archived demo configuration', 'ENVIRONMENT=lab', 'STORE=inventory', 'INVENTORY_ROWS=0'];
  return (res) => {
    if (open >= 32) return res.status(429).end();
    open++;
    res.type('text/plain');
    let index = 0;
    res.write(lines[index++] + '\n');
    const timer = setInterval(() => {
      res.write(lines[index++] + '\n');
      if (index >= lines.length) {
        clearInterval(timer);
        res.end();
      }
    }, 3000);
    res.once('close', () => {
      open--;
      clearInterval(timer);
    });
  };
}

/**
 * Chave de um limitador de taxa: a origem já resolvida pela borda. Sem ela, o endereço da conexão;
 * em IPv6 conta a rede, porque um visitante pode trocar de endereço dentro da própria rede.
 */
export const originKey = (req, res) =>
  res.locals.visit?.origin?.key ?? (req.ip ? ipKeyGenerator(req.ip) : 'unknown');

// Limit expensive routes independently, using the identity already resolved by the edge.
export function routeLimit() {
  return rateLimit({
    windowMs: 60_000, limit: 180, legacyHeaders: false,
    keyGenerator: (_req, res) => res.locals.visit.origin.key,
  });
}

// Linear scan: a regex like /\/+$/ backtracks polynomially on long runs of "/" in request paths.
function withoutTrailingSlash(path) {
  let end = path.length;
  while (end > 1 && path.charCodeAt(end - 1) === 47) end -= 1;
  return path.slice(0, end);
}

// `machinePaths`: API routes whose clients cannot run the browser PoW worker (MCP, OAuth discovery).
// They skip only the challenge; bans, traps, scoring and rate limits still apply.
export function accessControl(env = process.env, { machinePaths = [], machinePathPrefixes = [] } = {}) {
  const machine = new Set(machinePaths);
  const machinePrefixes = machinePathPrefixes.map((prefix) => withoutTrailingSlash(prefix));
  const mode = env.CERBERUS_MODE ?? 'suspect';
  const rate = Number(env.PUBLIC_RATE_LIMIT ?? 180);
  if (
    !['off', 'observe', 'suspect', 'all'].includes(mode) ||
    !Number.isSafeInteger(rate) ||
    rate < 1 ||
    rate > 10000
  )
    throw new Error('Invalid traffic settings');
  const identify = attribution(env);
  const bansEnabled = env.CERBERUS_BANS !== 'off' && ['suspect', 'all'].includes(mode);
  const table = new Reputation(rate, bansEnabled);
  const proofs = new Proofs(env.CERBERUS_SECRET);
  const decoy = decoys();
  const api = express.Router();
  let cleanupAt = 0;
  api.use((req, res, next) => {
    if (Date.now() >= cleanupAt) {
      proofs.prune();
      table.prune();
      cleanupAt = Date.now() + 60000;
    }
    const origin = identify(req);
    const state = table.track(origin);
    res.locals.score = (points) => {
      if (mode !== 'off') state.add(points);
    };
    if (mode !== 'off') {
      res.once('finish', () => {
        if (res.statusCode === 405 && res.locals.mcpStreamUnsupported) return;
        state.finish(res.statusCode, req.path);
      });
    }
    if (state.limited()) return res.status(429).set('Retry-After', '60').end();
    res.locals.visit = {
      state,
      origin,
      identity: JSON.stringify([origin.network, req.get('user-agent') ?? '']),
    };
    next();
  });
  api.get('/__pow/whoami', (req, res) => {
    const { state } = res.locals.visit;
    res.json({
      mode,
      score: Math.round(state.score * 100) / 100,
      blocked: state.blocked,
      level: levelFor(state.score).level,
    });
  });
  api.get('/__pow/stats', (req, res) =>
    res.json({
      mode,
      bansEnabled,
      ...table.stats,
      activeBans: [...table.clients.values()].filter((r) => r.until > Date.now()).length,
    }),
  );
  const assetLimit = routeLimit();
  api.get('/__pow/worker.js', assetLimit, (req, res) => res.sendFile(worker, { cacheControl: false }));
  api.get('/__pow/sha256.js', assetLimit, (req, res) => res.sendFile(wasm, { cacheControl: false }));
  api.post('/__pow/verify', express.json({ limit: 2048, inflate: false }), (req, res) => {
    const { state, identity } = res.locals.visit;
    const { challenge, counter } = req.body ?? {};
    const { bits, level, life } = levelFor(state.score);
    if (
      state.blocked ||
      !proofs.valid(challenge, 'challenge', identity, level) ||
      !proofValid(challenge, counter, bits) ||
      !proofs.valid(challenge, 'challenge', identity, level, true)
    ) {
      res.locals.score(2);
      table.stats.refused++;
      return res.status(403).json({ error: 'invalid_proof' });
    }
    const pass = proofs.issue('pass', identity, level, life);
    res.cookie('__cerberus', pass, {
      httpOnly: true,
      sameSite: 'lax',
      secure: req.secure || req.get('origin')?.startsWith('https://'),
      maxAge: 1000 * life,
    });
    table.stats.solved++;
    res.json({ ok: true });
  });
  api.use((req, res, next) => {
    const { state, identity, origin } = res.locals.visit;
    if (mode === 'off' || origin.allowed) return next();
    if (state.blocked)
      return res.status(403).set('Retry-After', String(state.retry)).json({ error: 'blocked' });
    if (trap(req.path)) {
      table.stats.traps++;
      state.add(8);
      return mode === 'observe' ? next() : decoy(res);
    }
    if (/\b(sqlmap|nuclei|ffuf|nikto|masscan)\b/i.test(req.get('user-agent') ?? '')) state.add(3);
    const requestPath = withoutTrailingSlash(req.path);
    if (machine.has(requestPath) || machinePrefixes.some((prefix) => requestPath.startsWith(prefix + '/'))) return next();
    const cookie = req.get('cookie')?.match(/(?:^|;\s*)__cerberus=([^;]+)/)?.[1];
    const required = levelFor(state.score);
    if (cookie && proofs.valid(cookie, 'pass', identity, required.level)) return next();
    if (cookie) {
      res.clearCookie('__cerberus');
      state.add(4);
    }
    const { level, bits } = levelFor(state.score);
    if (level === 0 && mode !== 'all') return next();
    if (mode === 'observe') {
      table.stats.wouldChallenge++;
      return next();
    }
    table.stats.challenges++;
    const puzzle = {
      error: 'pow_required',
      challenge: proofs.issue('challenge', identity, level, 600),
      bits,
      worker: '/__pow/worker.js',
      verify: '/__pow/verify',
    };
    res.status(403);
    if (req.method === 'GET' && req.get('accept')?.includes('text/html'))
      return res.type('html').send(waitPage(puzzle));
    res.json(puzzle);
  });
  return api;
}
