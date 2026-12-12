/**
 * @file packages/security-actions/src/oauth.ts
 * @description Remote MCP access for ChatGPT, Claude and other clients: this server is an OAuth 2.1
 * resource server. Access tokens are JWTs from the login provider, checked against its public keys
 * (JWKS): signature, issuer, audience, expiry. The `tenant_id` and `scope` claims become the
 * principal. Without configuration, remote access stays off (fail closed). The authorization
 * server itself is the provider (Authentik, WorkOS or similar), never code in this repository.
 */

import { createHash, createPublicKey, timingSafeEqual, verify as verifySignature, type JsonWebKey, type KeyObject } from 'node:crypto';
import type { AuthPrincipal } from './engine.js';
import { REMOTE_CLIENT_ROLE, type PlanLedger } from './plans.js';

/** Scopes a remote token may grant. Wildcards (`*`, `security:*`) are never accepted from a token. */
export const OAUTH_SUPPORTED_SCOPES = [
  'security:status',
  'security:analyze',
  'security:read',
  'security:judge',
  'security:remediate',
] as const;

export type OAuthAlgorithm = 'RS256' | 'ES256' | 'EdDSA';

export interface OAuthResourceConfig {
  issuer: string;
  audience: string;
  /** https URL of the provider's JWKS; or `jwks` inline (tests, air-gapped setups). */
  jwksUrl?: string;
  jwks?: { keys: JsonWebKey[] };
  algorithms?: OAuthAlgorithm[];
  tenantClaim?: string;
  clockSkewSeconds?: number;
  jwksCacheMs?: number;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

/** OAUTH_ISSUER, OAUTH_AUDIENCE and OAUTH_JWKS_URL; undefined (remote access off) when any is missing. */
export function oauthConfigFromEnv(env: NodeJS.ProcessEnv = process.env): OAuthResourceConfig | undefined {
  const issuer = env.OAUTH_ISSUER?.trim();
  const audience = env.OAUTH_AUDIENCE?.trim();
  const jwksUrl = env.OAUTH_JWKS_URL?.trim();
  if (!issuer || !audience || !jwksUrl) return undefined;
  return { issuer, audience, jwksUrl };
}

/** Body for /.well-known/oauth-protected-resource (RFC 9728), served by the public proxy. */
export function protectedResourceMetadata(input: { resource: string; issuer: string }): Record<string, unknown> {
  return {
    resource: input.resource,
    authorization_servers: [input.issuer],
    scopes_supported: [...OAUTH_SUPPORTED_SCOPES],
    bearer_methods_supported: ['header'],
    resource_name: 'ScriptKitty Live · PatchCat MCP',
  };
}

/** WWW-Authenticate value that points MCP clients to the metadata above. */
export function oauthChallengeHeader(resourceMetadataUrl: string): string {
  return `Bearer resource_metadata="${resourceMetadataUrl}"`;
}

interface JwtParts {
  header: { alg?: string; kid?: string; typ?: string };
  payload: Record<string, unknown>;
  signingInput: Buffer;
  signature: Buffer;
}

function decodeJson(segment: string): Record<string, unknown> | undefined {
  try {
    const value = JSON.parse(Buffer.from(segment, 'base64url').toString('utf8'));
    return value && typeof value === 'object' && !Array.isArray(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

function splitJwt(token: string): JwtParts | undefined {
  if (token.length > 8192) return undefined;
  const parts = token.split('.');
  if (parts.length !== 3 || parts.some((p) => !/^[A-Za-z0-9_-]+$/.test(p))) return undefined;
  const header = decodeJson(parts[0]);
  const payload = decodeJson(parts[1]);
  if (!header || !payload) return undefined;
  return {
    header: header as JwtParts['header'],
    payload,
    signingInput: Buffer.from(`${parts[0]}.${parts[1]}`),
    signature: Buffer.from(parts[2], 'base64url'),
  };
}

function signatureValid(alg: OAuthAlgorithm, key: KeyObject, data: Buffer, signature: Buffer): boolean {
  if (alg === 'RS256') return verifySignature('sha256', data, key, signature);
  if (alg === 'ES256') return verifySignature('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, signature);
  return verifySignature(null, data, key, signature);
}

function audienceMatches(aud: unknown, expected: string): boolean {
  return aud === expected || (Array.isArray(aud) && aud.includes(expected));
}

function grantedScopes(payload: Record<string, unknown>): string[] {
  const raw = typeof payload.scope === 'string' ? payload.scope.split(/\s+/) : Array.isArray(payload.scp) ? payload.scp : [];
  const supported = new Set<string>(OAUTH_SUPPORTED_SCOPES);
  return [...new Set(raw.filter((s): s is string => typeof s === 'string' && supported.has(s)))];
}

class JwksCache {
  private keys = new Map<string, KeyObject>();
  private fetchedAt?: number;
  private lastAttempt = -Infinity;
  private refreshing?: Promise<void>;

  constructor(private readonly config: OAuthResourceConfig) {
    if (config.jwks) this.load(config.jwks);
    if (config.jwksUrl && !/^https:\/\//.test(config.jwksUrl)) {
      throw new Error(`OAUTH_JWKS_URL must be https, got "${config.jwksUrl}".`);
    }
  }

  private load(jwks: { keys: JsonWebKey[] }): void {
    const next = new Map<string, KeyObject>();
    for (const jwk of jwks.keys ?? []) {
      if (typeof jwk.kid !== 'string' || (jwk as { use?: string }).use === 'enc') continue;
      try {
        next.set(jwk.kid, createPublicKey({ key: jwk, format: 'jwk' }));
      } catch {
        // Ignore keys this runtime cannot load; tokens signed with them are refused.
      }
    }
    this.keys = next;
  }

  async get(kid: string, now: number): Promise<KeyObject | undefined> {
    const ttl = this.config.jwksCacheMs ?? 600_000;
    if (!this.config.jwksUrl) return this.keys.get(kid);
    const fresh = () => this.fetchedAt !== undefined && now - this.fetchedAt < ttl;
    // Renew at 80% of the TTL so cached keys keep answering while the provider is asked again.
    const ageing = this.fetchedAt === undefined || now - this.fetchedAt >= ttl * 0.8;
    // Pause between attempts so a failing provider is not hammered.
    const cooled = now - this.lastAttempt >= Math.min(ttl / 5, 30_000);
    if (!this.refreshing && cooled && (ageing || !this.keys.has(kid))) {
      this.lastAttempt = now;
      this.refreshing = this.refresh(now).finally(() => {
        this.refreshing = undefined;
      });
    }
    // Every concurrent caller shares one fetch; it only waits when the cache cannot answer alone.
    if (this.refreshing && (!fresh() || !this.keys.has(kid))) await this.refreshing;
    // Keys past their TTL are refused even if the provider is down (fail closed).
    if (!fresh()) return undefined;
    return this.keys.get(kid);
  }

  private async refresh(now: number): Promise<void> {
    try {
      const response = await (this.config.fetchImpl ?? fetch)(this.config.jwksUrl!, {
        headers: { accept: 'application/json' },
        redirect: 'error',
        signal: AbortSignal.timeout(5_000),
      });
      if (response.ok) {
        this.load((await response.json()) as { keys: JsonWebKey[] });
        this.fetchedAt = now;
      }
    } catch {
      // Missing provider data cannot renew the validity of cached keys.
    }
  }
}

/**
 * Builds the `authenticateToken` hook for `startMcpHttpServer`. Returns null (HTTP 401) for any
 * token that fails a check, and for tenants whose plan does not include remote MCP.
 * Example: startMcpHttpServer(engine, { authenticateToken: createOAuthAuthenticator(oauthConfigFromEnv()!, { plans }) })
 */
export function createOAuthAuthenticator(
  config: OAuthResourceConfig,
  options: { plans?: PlanLedger } = {}
): (token: string) => Promise<AuthPrincipal | null> {
  const algorithms = new Set<OAuthAlgorithm>(config.algorithms ?? ['RS256', 'ES256', 'EdDSA']);
  const skew = config.clockSkewSeconds ?? 60;
  const tenantClaim = config.tenantClaim ?? 'tenant_id';
  const now = config.now ?? Date.now;
  const jwks = new JwksCache(config);

  return async (token) => {
    if (!options.plans) return null;
    const jwt = splitJwt(token);
    if (!jwt) return null;
    const alg = jwt.header.alg as OAuthAlgorithm;
    if (!algorithms.has(alg) || typeof jwt.header.kid !== 'string') return null;
    const key = await jwks.get(jwt.header.kid, now());
    if (!key || !signatureValid(alg, key, jwt.signingInput, jwt.signature)) return null;

    const p = jwt.payload;
    const nowSec = Math.floor(now() / 1000);
    if (p.iss !== config.issuer || !audienceMatches(p.aud, config.audience)) return null;
    if (typeof p.exp !== 'number' || p.exp + skew < nowSec) return null;
    if (typeof p.nbf === 'number' && p.nbf - skew > nowSec) return null;
    if (typeof p.iat === 'number' && p.iat - skew > nowSec) return null;
    const tenantId = p[tenantClaim];
    if (typeof tenantId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(tenantId)) return null;
    if (typeof p.sub !== 'string' || p.sub.length === 0 || p.sub.length > 128) return null;
    const scopes = grantedScopes(p);
    if (scopes.length === 0) return null;
    if (!options.plans.planFor(tenantId).remoteMcp) return null;

    return {
      principalId: `oauth:${p.sub}`,
      tenantId,
      roles: [REMOTE_CLIENT_ROLE],
      scopes,
      ...(typeof p.jti === 'string' ? { tokenId: p.jti.slice(0, 128) } : {}),
    };
  };
}

/** Static tokens (LAB, hub roles) first, then OAuth. Either may be absent. */
export function combineAuthenticators(
  staticTokens: Record<string, AuthPrincipal> | undefined,
  oauth: ((token: string) => Promise<AuthPrincipal | null>) | undefined
): (token: string) => Promise<AuthPrincipal | null> {
  const digest = (value: string) => createHash('sha256').update(value).digest();
  const known = Object.entries(staticTokens ?? {}).map(([configured, principal]) => [digest(configured), principal] as const);
  return async (token) => {
    const presented = digest(token);
    let match: AuthPrincipal | null = null;
    for (const [configured, principal] of known) {
      if (timingSafeEqual(presented, configured) && match === null) match = principal;
    }
    return match ?? (oauth ? oauth(token) : null);
  };
}
