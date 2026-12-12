/**
 * @file packages/runtime-guardian/src/scan-gate/http.ts
 * @description Node HTTP adapter for the anti-scan gate. The caller resolves the subject from its
 * own authentication or from a proxy it trusts; the adapter never reads identity headers itself.
 * Gate endpoints live under /__gate/: the worker, the solution check and aggregate stats.
 */

import { randomBytes } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { challengePageCsp, GATE_WORKER_SOURCE, renderChallengePage } from './assets.js';
import type { GateDecision, ScanGate } from './gate.js';
import type { GateSubject } from './subject.js';

export const GATE_PASS_COOKIE = '__sk_gate';

export interface ScanGateHttpOptions {
  gate: ScanGate;
  resolveSubject(request: IncomingMessage): GateSubject;
  handleApplication(request: IncomingMessage, response: ServerResponse): void | Promise<void>;
  /** Mark the pass cookie Secure (true behind HTTPS). */
  secureCookie?: boolean | ((request: IncomingMessage) => boolean);
  /** Serve aggregate counters at /__gate/stats (no addresses or pseudonyms). */
  exposeStats?: boolean;
  onDecision?(decision: GateDecision, request: IncomingMessage): void;
}

const NO_STORE = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'X-Robots-Tag': 'noindex' };

function sendJson(response: ServerResponse, status: number, body: unknown, headers: Record<string, string | number> = {}): void {
  response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ...NO_STORE, ...headers });
  response.end(JSON.stringify(body));
}

function readCookie(request: IncomingMessage, name: string): string | undefined {
  for (const part of String(request.headers.cookie ?? '').split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key === name) return rest.join('=');
  }
  return undefined;
}

/** A top-level browser navigation; fetch, APIs and POSTs get JSON. */
export function wantsHtml(request: IncomingMessage): boolean {
  if (request.method !== 'GET' && request.method !== 'HEAD') return false;
  if (request.headers['x-requested-with']) return false;
  return String(request.headers.accept ?? '').includes('text/html');
}

/** Keeps only same-site relative paths after a solved challenge (no open redirect). */
export function safeRedirect(uri: string | undefined): string {
  const value = String(uri ?? '/');
  if (!value.startsWith('/') || value.startsWith('//') || value.startsWith('/\\') || value.startsWith('/__gate/') || /[\r\n]/.test(value)) return '/';
  return value;
}

function decoyBody(path: string): string {
  const lower = path.toLowerCase();
  if (lower.includes('.git')) return '[core]\n\trepositoryformatversion = 0\n\tbare = false\n';
  if (lower.includes('.env') || lower.includes('.aws')) return 'APP_ENV=lab\nDB_HOST=10.20.0.14\nDB_PASSWORD=lab-decoy\n';
  return JSON.stringify({ service: 'inventory', entries: [] });
}

function readBody(request: IncomingMessage, limit: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    request.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > limit) {
        // Keep nothing more; the caller answers 400 and closes the connection.
        reject(new Error('body too large'));
        return;
      }
      chunks.push(chunk);
    });
    request.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    request.on('error', reject);
  });
}

export function protectWithScanGate(options: ScanGateHttpOptions): (request: IncomingMessage, response: ServerResponse) => Promise<void> {
  const secure = (request: IncomingMessage) =>
    typeof options.secureCookie === 'function' ? options.secureCookie(request) : Boolean(options.secureCookie);
  const passCookie = (request: IncomingMessage, token: string, maxAgeSeconds: number) =>
    `${GATE_PASS_COOKIE}=${token}; Path=/; Max-Age=${maxAgeSeconds}; HttpOnly; SameSite=Lax${secure(request) ? '; Secure' : ''}`;
  // Spent tokens and restrictions only shrink on prune(); run it at most once a minute, no timer to leak.
  let pruneAt = 0;

  return async (request, response) => {
    if (Date.now() >= pruneAt) {
      pruneAt = Date.now() + 60_000;
      options.gate.prune();
    }
    const url = new URL(request.url ?? '/', 'http://gate.local');
    const path = url.pathname;
    const subject = options.resolveSubject(request);
    const userAgent = typeof request.headers['user-agent'] === 'string' ? request.headers['user-agent'] : undefined;

    if (path === '/__gate/worker.js' && (request.method === 'GET' || request.method === 'HEAD')) {
      response.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'public, max-age=3600', 'X-Content-Type-Options': 'nosniff' });
      response.end(request.method === 'HEAD' ? undefined : GATE_WORKER_SOURCE);
      return;
    }
    if (path === '/__gate/stats' && options.exposeStats && request.method === 'GET') {
      sendJson(response, 200, options.gate.stats());
      return;
    }
    if (path === '/__gate/verify') {
      if (request.method !== 'POST') return sendJson(response, 405, { error: 'method' }, { Allow: 'POST' });
      let body: unknown;
      try {
        body = JSON.parse(await readBody(request, 2048));
      } catch {
        // Answer 400, then drop the connection so an oversized or trickled body cannot hold the socket.
        response.once('finish', () => request.destroy());
        return sendJson(response, 400, { error: 'body' }, { Connection: 'close' });
      }
      if (!body || typeof body !== 'object' || Array.isArray(body) ||
          !('challenge' in body) || !('counter' in body)) {
        return sendJson(response, 400, { error: 'body' });
      }
      const result = options.gate.verify(subject, userAgent, body.challenge, body.counter);
      if (!result.ok) {
        const status = result.reason === 'EXPIRED' ? 410 : result.reason === 'REPLAYED' ? 409 : 400;
        return sendJson(response, status, { error: result.reason.toLowerCase() });
      }
      return sendJson(response, 200, { ok: true, level: result.level, expiresIn: result.expiresInSeconds, once: result.once }, {
        'Set-Cookie': passCookie(request, result.passToken, result.expiresInSeconds),
      });
    }
    if (path.startsWith('/__gate/')) return sendJson(response, 404, { error: 'not_found' });

    const decision = options.gate.inspect({
      subject, method: request.method ?? 'GET', path, userAgent, passToken: readCookie(request, GATE_PASS_COOKIE),
    });
    if (decision.recommendedAction !== 'PASS' || decision.atCapacity) options.onDecision?.(decision, request);

    if (decision.action === 'RESTRICT') {
      return sendJson(response, 429, { error: 'restricted' }, { 'Retry-After': decision.retryAfterSeconds ?? 60 });
    }
    if (decision.action === 'DECOY') {
      response.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', ...NO_STORE });
      response.end(request.method === 'HEAD' ? undefined : decoyBody(path));
      return;
    }
    if (decision.action === 'CHALLENGE' && decision.challenge) {
      const { token, bits, level, expiresAt } = decision.challenge;
      if (!wantsHtml(request)) {
        return sendJson(response, 403, { error: 'pow_required', challenge: token, bits, level, expiresAt, verify: '/__gate/verify', worker: '/__gate/worker.js' });
      }
      const nonce = randomBytes(16).toString('base64url');
      const lang = /^\s*pt/i.test(String(request.headers['accept-language'] ?? '')) ? 'pt' : 'en';
      response.writeHead(403, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': challengePageCsp(nonce), ...NO_STORE });
      response.end(request.method === 'HEAD' ? undefined : renderChallengePage({ nonce, lang, challenge: token, bits, redirect: safeRedirect(`${url.pathname}${url.search}`) }));
      return;
    }

    if (decision.renewedPass) response.setHeader('Set-Cookie', passCookie(request, decision.renewedPass, 7200));
    response.on('finish', () => options.gate.record(subject, path, response.statusCode));
    await options.handleApplication(request, response);
  };
}
