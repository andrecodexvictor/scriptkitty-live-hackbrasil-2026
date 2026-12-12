/**
 * @file packages/runtime-guardian/src/scan-gate/assets.ts
 * @description Browser side of the gate: a Web Worker that searches for the proof-of-work counter
 * (SHA-256 with the constant prefix hashed once) and the challenge page shown to navigations.
 * Same rule as levels.ts: SHA-256(challenge ":" counter) must start with `bits` zero bits.
 */

export const GATE_WORKER_SOURCE = String.raw`'use strict';
const K = new Int32Array([
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
const W = new Int32Array(64);
function block(H, b, o) {
  for (let i = 0; i < 16; i++) { const j = o + i * 4; W[i] = (b[j] << 24) | (b[j + 1] << 16) | (b[j + 2] << 8) | b[j + 3]; }
  for (let i = 16; i < 64; i++) {
    const x = W[i - 15], y = W[i - 2];
    W[i] = (W[i - 16] + (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) + W[i - 7] +
      (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10))) | 0;
  }
  let a = H[0], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7], bb = H[1];
  for (let i = 0; i < 64; i++) {
    const t1 = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
    const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & bb) ^ (a & c) ^ (bb & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = bb; bb = a; a = (t1 + t2) | 0;
  }
  H[0] = (H[0] + a) | 0; H[1] = (H[1] + bb) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
  H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
}
function zeros(H) { let n = 0; for (let i = 0; i < 8; i++) { const z = Math.clz32(H[i]); n += z; if (z !== 32) break; } return n; }
function solve(challenge, bits, start, step, report) {
  const prefix = new TextEncoder().encode(challenge + ':');
  const full = prefix.length - (prefix.length % 64);
  const mid = new Int32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
  for (let o = 0; o < full; o += 64) block(mid, prefix, o);
  const rest = prefix.subarray(full), buf = new Uint8Array(128), H = new Int32Array(8);
  for (let counter = start, tried = 0; ; counter += step) {
    const digits = String(counter), tail = rest.length + digits.length;
    buf.fill(0); buf.set(rest, 0);
    for (let i = 0; i < digits.length; i++) buf[rest.length + i] = digits.charCodeAt(i);
    buf[tail] = 0x80;
    const end = tail + 9 <= 64 ? 64 : 128, bitsLen = (prefix.length + digits.length) * 8;
    buf[end - 4] = (bitsLen >>> 24) & 255; buf[end - 3] = (bitsLen >>> 16) & 255; buf[end - 2] = (bitsLen >>> 8) & 255; buf[end - 1] = bitsLen & 255;
    H.set(mid); block(H, buf, 0); if (end === 128) block(H, buf, 64);
    if (zeros(H) >= bits) return digits;
    if (++tried === 65536) { report(tried); tried = 0; }
  }
}
if (typeof module !== 'undefined') module.exports = { solve };
else self.onmessage = (ev) => {
  const d = ev.data;
  self.postMessage({ type: 'found', counter: solve(d.challenge, d.bits, d.start, d.step, (n) => self.postMessage({ type: 'progress', count: n })) });
};
`;

const COPY = {
  pt: {
    title: 'Verificando seu navegador',
    lead: 'Checagem automática contra varredura de rotas. A página abre sozinha em seguida.',
    working: 'Calculando…',
    failed: 'Não foi possível confirmar. Recarregue a página.',
  },
  en: {
    title: 'Checking your browser',
    lead: 'Automatic check against route scanning. The page opens by itself afterwards.',
    working: 'Computing…',
    failed: 'Could not confirm. Reload the page.',
  },
} as const;

function escapeAttribute(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

export function challengePageCsp(nonce: string): string {
  return `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; worker-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;
}

/** Challenge page in the ScriptKitty palette; the puzzle travels as a data attribute, not inline code. */
export function renderChallengePage(input: { nonce: string; lang: 'pt' | 'en'; challenge: string; bits: number; redirect: string }): string {
  const t = COPY[input.lang];
  const config = escapeAttribute(JSON.stringify({ challenge: input.challenge, bits: input.bits, redirect: input.redirect, failed: t.failed }));
  return `<!doctype html>
<html lang="${input.lang === 'pt' ? 'pt-BR' : 'en'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">
<title>${t.title} · ScriptKitty Live</title>
<style nonce="${input.nonce}">
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:16px;background:#0C121A;color:#F2F6FA;font:16px/1.5 "IBM Plex Sans",system-ui,sans-serif}
main{width:100%;max-width:440px;background:#111C28;border:1px solid #273A4D;border-radius:12px;padding:28px 24px}
h1{margin:0 0 6px;font-size:1.15rem;font-weight:600}p{margin:0 0 16px;color:#9DB0C1;font-size:.95rem}
.track{height:6px;border-radius:3px;background:#273A4D;overflow:hidden}.bar{height:100%;width:4%;background:#79B7F3;transition:width .3s}
.status{margin:12px 0 0;font:.82rem "IBM Plex Mono",ui-monospace,monospace}
</style></head><body>
<main id="gate" data-config="${config}"><h1>${t.title}</h1><p>${t.lead}</p>
<div class="track"><div class="bar" id="bar"></div></div><p class="status" id="status" role="status">${t.working}</p></main>
<script nonce="${input.nonce}">
(()=>{const root=document.getElementById('gate'),cfg=JSON.parse(root.dataset.config),bar=document.getElementById('bar'),status=document.getElementById('status');
const n=Math.max(1,Math.min(navigator.hardwareConcurrency||2,8)),ws=[];let tried=0,done=false;const expected=Math.pow(2,cfg.bits);
for(let i=0;i<n;i++){const w=new Worker('/__gate/worker.js');ws.push(w);
w.onmessage=async(e)=>{if(done)return;if(e.data.type==='progress'){tried+=e.data.count;bar.style.width=Math.max(4,Math.min(97,(1-Math.exp(-tried/expected))*100))+'%';return;}
done=true;ws.forEach(x=>x.terminate());try{const r=await fetch('/__gate/verify',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({challenge:cfg.challenge,counter:e.data.counter})});
if(r.ok){bar.style.width='100%';location.replace(cfg.redirect);}else if(r.status===410||r.status===409){location.reload();}else{status.textContent=cfg.failed;}}catch{status.textContent=cfg.failed;}};
w.onerror=()=>{status.textContent=cfg.failed;};w.postMessage({challenge:cfg.challenge,bits:cfg.bits,start:i,step:n});}})();
</script></body></html>
`;
}
