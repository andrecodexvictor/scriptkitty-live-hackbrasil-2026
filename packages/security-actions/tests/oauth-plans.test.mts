import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import * as path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  ActionEngineError,
  combineAuthenticators,
  connectSecurityMcpClient,
  createOAuthAuthenticator,
  createSecurityActionRuntime,
  oauthChallengeHeader,
  oauthConfigFromEnv,
  PLAN_CATALOG,
  PlanLedger,
  protectedResourceMetadata,
  startMcpHttpServer,
  type AuthPrincipal,
} from '../dist/index.js';

const FIXTURES_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../fixtures/payments-lab');
const ISSUER = 'https://login.example.test/application/o/scriptkitty/';
const AUDIENCE = 'https://scriptkitty.live/mcp';
const NOW = Date.UTC(2026, 11, 12, 15, 0, 0);

const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const jwks = {
  keys: [
    { ...rsa.publicKey.export({ format: 'jwk' }), kid: 'rsa-1', alg: 'RS256', use: 'sig' },
    { ...ec.publicKey.export({ format: 'jwk' }), kid: 'ec-1', alg: 'ES256', use: 'sig' },
  ],
};

const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');

function jwt(claims: Record<string, unknown>, opts: { alg?: string; kid?: string; key?: KeyObject } = {}): string {
  const alg = opts.alg ?? 'RS256';
  const header = { alg, kid: opts.kid ?? (alg === 'ES256' ? 'ec-1' : 'rsa-1'), typ: 'at+jwt' };
  const input = `${b64(header)}.${b64(claims)}`;
  const signature = alg === 'ES256'
    ? sign('sha256', Buffer.from(input), { key: opts.key ?? ec.privateKey, dsaEncoding: 'ieee-p1363' })
    : sign('sha256', Buffer.from(input), opts.key ?? rsa.privateKey);
  return `${input}.${signature.toString('base64url')}`;
}

const base = (extra: Record<string, unknown> = {}) => ({
  iss: ISSUER, aud: AUDIENCE, sub: 'user-123', tenant_id: 'acme-pay',
  scope: 'security:status security:analyze security:read', iat: NOW / 1000 - 10, exp: NOW / 1000 + 600, ...extra,
});

const teamPlans = () => new PlanLedger({ assignments: { 'acme-pay': 'team' }, now: () => new Date(NOW) });

test('OAuth: a valid JWT becomes a remote principal with only the supported scopes', async () => {
  const auth = createOAuthAuthenticator({ issuer: ISSUER, audience: AUDIENCE, jwks, now: () => NOW }, { plans: teamPlans() });
  const principal = await auth(jwt(base({ scope: 'security:analyze security:* * admin', jti: 'tok-1' })));
  assert.deepEqual(principal, {
    principalId: 'oauth:user-123', tenantId: 'acme-pay', roles: ['oauth-client'], scopes: ['security:analyze'], tokenId: 'tok-1',
  });
  assert.ok(await auth(jwt(base({ aud: ['other', AUDIENCE] }), { alg: 'ES256' })));
});

test('OAuth: every failed check returns null (HTTP 401)', async () => {
  const auth = createOAuthAuthenticator({ issuer: ISSUER, audience: AUDIENCE, jwks, now: () => NOW }, { plans: teamPlans() });
  const other = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const valid = jwt(base());
  const cases: Array<[string, string]> = [
    ['wrong issuer', jwt(base({ iss: 'https://evil.example/' }))],
    ['wrong audience', jwt(base({ aud: 'https://other.example/mcp' }))],
    ['expired', jwt(base({ exp: NOW / 1000 - 3600 }))],
    ['not yet valid', jwt(base({ nbf: NOW / 1000 + 3600 }))],
    ['forged signature', jwt(base(), { key: other.privateKey })],
    ['tampered payload', `${valid.split('.')[0]}.${b64(base({ tenant_id: 'victim' }))}.${valid.split('.')[2]}`],
    ['unknown key id', jwt(base(), { kid: 'rotated-away' })],
    ['alg none', `${b64({ alg: 'none', kid: 'rsa-1' })}.${b64(base())}.`],
    ['HS256', `${b64({ alg: 'HS256', kid: 'rsa-1' })}.${b64(base())}.c2ln`],
    ['no supported scope', jwt(base({ scope: 'openid profile' }))],
    ['bad tenant', jwt(base({ tenant_id: '../other' }))],
    ['missing subject', jwt(base({ sub: '' }))],
    ['garbage', 'not-a-jwt'],
  ];
  for (const [label, token] of cases) assert.equal(await auth(token), null, label);
});

test('OAuth: the Comunidade plan has no remote access; JWKS is fetched over https and cached', async () => {
  let fetches = 0;
  const fetchImpl = (async () => {
    fetches += 1;
    return new Response(JSON.stringify(jwks), { status: 200 });
  }) as typeof fetch;
  const community = new PlanLedger({ now: () => new Date(NOW) });
  const remote = { issuer: ISSUER, audience: AUDIENCE, jwksUrl: 'https://login.example.test/jwks.json', fetchImpl, now: () => NOW };
  assert.equal(await createOAuthAuthenticator(remote, { plans: community })(jwt(base())), null);
  const team = createOAuthAuthenticator(remote, { plans: teamPlans() });
  assert.ok(await team(jwt(base())));
  assert.ok(await team(jwt(base())));
  assert.equal(fetches, 2); // one per authenticator, then cached
  assert.throws(() => createOAuthAuthenticator({ ...remote, jwksUrl: 'http://login.example.test/jwks.json' }), /https/);
  assert.equal(oauthConfigFromEnv({ OAUTH_ISSUER: ISSUER, OAUTH_AUDIENCE: AUDIENCE }), undefined);
  assert.deepEqual(protectedResourceMetadata({ resource: AUDIENCE, issuer: ISSUER }).authorization_servers, [ISSUER]);
});

test('OAuth denies missing plans and expired keys when the provider is offline', async () => {
  const cfg = { issuer: ISSUER, audience: AUDIENCE, now: () => NOW };
  const token = jwt(base());
  assert.equal(await createOAuthAuthenticator({ ...cfg, jwks })(token), null);
  let time = NOW;
  const auth = createOAuthAuthenticator({
    ...cfg, now: () => time, jwksUrl: 'https://login.example.test/keys', jwksCacheMs: 1000,
    fetchImpl: async () => time === NOW ? Response.json(jwks) : new Response(null, { status: 503 }),
  }, { plans: teamPlans() });
  assert.ok(await auth(token));
  time += 1001;
  assert.equal(await auth(token), null);
});

test('OAuth: concurrent requests share one JWKS fetch and cached keys keep answering during renewal', async () => {
  let time = NOW;
  let fetches = 0;
  let release: () => void = () => {};
  const fetchImpl = (async () => {
    fetches += 1;
    if (fetches > 1) await new Promise<void>((resolve) => { release = resolve; });
    return Response.json(jwks);
  }) as typeof fetch;
  const auth = createOAuthAuthenticator({
    issuer: ISSUER, audience: AUDIENCE, jwksUrl: 'https://login.example.test/keys', jwksCacheMs: 10_000,
    fetchImpl, now: () => time,
  }, { plans: teamPlans() });
  const token = jwt(base());
  // Cold start: every concurrent caller waits on the same fetch instead of getting 401.
  const cold = await Promise.all([auth(token), auth(token), auth(token)]);
  assert.ok(cold.every(Boolean));
  assert.equal(fetches, 1);
  // At 80% of the TTL a renewal starts; cached keys answer without waiting for it.
  time += 8_000;
  const during = await Promise.all([auth(token), auth(token)]);
  assert.ok(during.every(Boolean));
  assert.equal(fetches, 2);
  release();
});

test('Engine refuses remote principals when the runtime has no plan enforcement', async () => {
  const runtime = createSecurityActionRuntime({ fixturesDir: FIXTURES_DIR });
  const remote: AuthPrincipal = { principalId: 'oauth:user-123', tenantId: 'acme-pay', roles: ['oauth-client'], scopes: ['security:status'] };
  try {
    await assert.rejects(
      runtime.engine.invoke('security.status', {}, { principal: remote, source: 'test' }),
      (err: unknown) => err instanceof ActionEngineError && err.code === 'FORBIDDEN'
    );
  } finally {
    runtime.close();
  }
});

test('Plans: unmetered LAB tenants are not charged locally but stay closed to remote access', () => {
  const plans = new PlanLedger({ now: () => new Date(NOW), unmeteredTenants: ['payments-lab'] });
  const local: AuthPrincipal = { principalId: 'public-demo', tenantId: 'payments-lab', roles: ['security-operator'], scopes: [] };
  for (let i = 0; i < 200; i += 1) assert.equal(plans.admit({ capabilityId: 'x', costUnits: 10, principal: local }).allowed, true);
  assert.equal(plans.usage('payments-lab').usedCostUnits, 0);
  const remote = { ...local, roles: ['oauth-client'] };
  assert.equal(plans.admit({ capabilityId: 'x', costUnits: 10, principal: remote }).allowed, false);
});

test('Plans: approved catalog, monthly budget and remote access enforced by the engine', async () => {
  assert.equal(PLAN_CATALOG.team.priceBrlMonthly, 490);
  assert.equal(PLAN_CATALOG.business.priceBrlMonthly, 1990);
  assert.equal(PLAN_CATALOG.community.remoteMcp, false);
  assert.equal(PLAN_CATALOG.enterprise.monthlyCostUnits, null);

  const plans = new PlanLedger({ now: () => new Date(NOW) });
  const runtime = createSecurityActionRuntime({ fixturesDir: FIXTURES_DIR, plans });
  const local: AuthPrincipal = { principalId: 'dev', tenantId: 'acme-pay', roles: ['security-analyst'], scopes: ['security:analyze', 'security:read', 'security:status', 'security:remediate'] };
  const remote: AuthPrincipal = { ...local, principalId: 'oauth:user-123', roles: ['oauth-client'] };
  try {
    await assert.rejects(
      runtime.engine.invoke('security.status', {}, { principal: remote, source: 'test' }),
      (err: unknown) => err instanceof ActionEngineError && err.code === 'FORBIDDEN'
    );
    await assert.rejects(runtime.engine.invoke('security.chainbreak.analyze', {}, { principal: local, source: 'test' }),
      (err: unknown) => err instanceof ActionEngineError && err.code === 'INPUT_INVALID');
    assert.equal(plans.admit({ capabilityId: 'invalid', costUnits: -1, principal: local }).allowed, false);
    assert.equal(plans.usage(local.tenantId).usedCostUnits, 0);
    const budget = PLAN_CATALOG.community.monthlyCostUnits ?? 0;
    for (let used = 0; used < budget - 10; used += 10) {
      plans.admit({ capabilityId: 'warm-up', costUnits: 10, principal: local });
    }
    const last = await runtime.engine.invoke<{ analysis: { analysisId: string } }>('security.chainbreak.analyze', { fixtureId: 'payments-lab/baseline' }, { principal: local, source: 'test' });
    assert.ok(last.analysis.analysisId);
    await assert.rejects(
      runtime.engine.invoke('security.chainbreak.analyze', { fixtureId: 'payments-lab/baseline' }, { principal: local, source: 'test' }),
      (err: unknown) => err instanceof ActionEngineError && err.code === 'BUDGET_EXCEEDED'
    );
    assert.equal(plans.usage('acme-pay').remainingCostUnits, 0);
  } finally {
    runtime.close();
  }
});

for (const plan of ['community', 'team'] as const) {
test('Plans: LAB tasks stay offline on ' + plan, async () => {
  let called = false;
  const fetchImpl = (async () => {
    called = true;
    return new Response('{}');
  }) as typeof fetch;
  const runtime = createSecurityActionRuntime({
    fixturesDir: FIXTURES_DIR,
    plans: new PlanLedger({ assignments: { 'acme-pay': plan }, now: () => new Date(NOW) }),
    integrations: { linear: { apiKey: 'k', teamId: 't', fetchImpl }, slack: { botToken: 'x', channelId: 'C', fetchImpl } },
  });
  const principal: AuthPrincipal = { principalId: 'dev', tenantId: 'acme-pay', roles: [], scopes: ['security:analyze', 'security:remediate'] };
  try {
    const analyzed = await runtime.engine.invoke<{ analysis: { analysisId: string } }>('security.chainbreak.analyze', { fixtureId: 'payments-lab/unsafe-rollout' }, { principal, source: 'test' });
    const synced = await runtime.engine.invoke<{ tasks: Array<{ linearResult: { state: string }; slackResult: { state: string } }> }>(
      'security.tasks.sync', { analysisId: analyzed.analysis.analysisId }, { principal, source: 'test' });
    assert.equal(synced.tasks[0].linearResult.state, plan === 'team' ? 'BLOCKED_IN_LAB' : 'PLAN_NOT_INCLUDED');
    assert.equal(synced.tasks[0].slackResult.state, plan === 'team' ? 'BLOCKED_IN_LAB' : 'PLAN_NOT_INCLUDED');
    assert.equal(called, false);
  } finally {
    runtime.close();
  }
});

}

test('Remote MCP over HTTP: OAuth JWT in, plan shown in status, 401 points to the resource metadata', async () => {
  const plans = teamPlans();
  const runtime = createSecurityActionRuntime({ fixturesDir: FIXTURES_DIR, plans });
  const metadataUrl = 'https://scriptkitty.live/.well-known/oauth-protected-resource';
  const server = await startMcpHttpServer(runtime.engine, {
    host: '127.0.0.1',
    port: 0,
    authenticateToken: combineAuthenticators(undefined, createOAuthAuthenticator({ issuer: ISSUER, audience: AUDIENCE, jwks }, { plans })),
    wwwAuthenticate: oauthChallengeHeader(metadataUrl),
  });
  const origin = `http://127.0.0.1:${server.port}`;
  const token = jwt({ ...base(), iat: Math.floor(Date.now() / 1000) - 5, exp: Math.floor(Date.now() / 1000) + 600 });
  try {
    const unauthorized = await fetch(server.url, { method: 'POST', headers: { 'content-type': 'application/json', origin }, body: '{}' });
    assert.equal(unauthorized.status, 401);
    assert.equal(unauthorized.headers.get('www-authenticate'), `Bearer resource_metadata="${metadataUrl}"`);

    const client = await connectSecurityMcpClient({ url: server.url, token, origin, correlationId: 'corr-oauth' });
    try {
      const status = await client.callToolJson<{ components: { plan: { planId: string; enforced: boolean } } }>('security.status', {});
      assert.equal(status.isError, false);
      assert.equal(status.parsed.components.plan.planId, 'team');
      assert.equal(status.parsed.components.plan.enforced, true);
      const remediate = await client.callToolJson<{ code: string }>('security.tasks.sync', { analysisId: 'x' });
      assert.equal(remediate.isError, true);
      assert.equal(remediate.parsed.code, 'FORBIDDEN'); // token did not grant security:remediate
    } finally {
      await client.close();
    }
  } finally {
    await server.close();
    runtime.close();
  }
});
