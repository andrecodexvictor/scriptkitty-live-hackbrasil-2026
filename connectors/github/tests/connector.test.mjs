import assert from 'node:assert/strict';
import { test } from 'node:test';
import { analyzePolicyGraph } from '../../../packages/chainbreak/dist/index.js';
import { collectOrganization } from '../src/collect.mjs';
import { createGitHubClient } from '../src/github-api.mjs';
import { buildAccessGraph, summarize } from '../src/graph.mjs';
import { fakeGitHub, TOKEN } from './fake-github.mjs';

const NOW = () => new Date('2026-12-14T12:00:00.000Z');
const collect = (github, options = {}) =>
  collectOrganization(createGitHubClient({ token: TOKEN, fetchImpl: github.fetchImpl }), 'acme', { now: NOW, ...options });

// The server binds a graph to the tenant before analysis; do the same here.
function analyze(graph) {
  const bound = {
    ...graph, fixtureId: 'customer/github-acme', tenantId: 'acme',
    nodes: graph.nodes.map((node) => ({ ...node, tenantId: 'acme' })),
    edges: graph.edges.map((edge) => ({ ...edge, tenantId: 'acme' })),
  };
  return analyzePolicyGraph(bound, { tenantId: 'acme', now: NOW().toISOString() });
}

test('the client only reads, only from the configured GitHub origin, and keeps the token there', async () => {
  const github = fakeGitHub();
  await collect(github);
  assert.ok(github.requests.length > 5);
  for (const { url, init } of github.requests) {
    assert.equal(url.origin, 'https://api.github.com');
    assert.equal(init.method, 'GET');
    assert.equal(init.redirect, 'error');
    assert.equal(init.headers.Authorization, `Bearer ${TOKEN}`);
    assert.equal(init.body, undefined);
  }
  assert.throws(() => createGitHubClient({ token: TOKEN, apiUrl: 'http://github.example.com/api/v3' }), /https/);
  assert.throws(() => createGitHubClient({ token: TOKEN, apiUrl: 'https://user:pw@github.example.com' }), /Invalid/);
  assert.throws(() => createGitHubClient({ token: '' }), /token/);
  await assert.rejects(collectOrganization(createGitHubClient({ token: TOKEN, fetchImpl: github.fetchImpl }), 'acme/../x'), /Invalid organization/);
});

test('the snapshot holds permissions and counts, never secret names or values', async () => {
  const github = fakeGitHub();
  const snapshot = await collect(github);
  assert.deepEqual(snapshot.repositories.map((repo) => repo.name), ['docs', 'payments-api']);
  const payments = snapshot.repositories[1];
  assert.deepEqual(payments.outsideCollaborators, [
    { login: 'auditor-y', permission: 'pull' }, { login: 'contractor-x', permission: 'push' },
  ]);
  assert.equal(payments.repositorySecretCount, 2);
  assert.equal(payments.organizationSecretCount, 1);
  const docs = snapshot.repositories[0];
  assert.equal(docs.organizationSecretCount, 1);
  assert.equal(docs.writeDeployKeys, 1);
  assert.deepEqual(snapshot.gaps, []);
  assert.doesNotMatch(JSON.stringify(snapshot), /STRIPE_KEY|DB_URL|NPM_TOKEN|DOCS_KEY/);
  assert.doesNotMatch(JSON.stringify(buildAccessGraph(snapshot)), /STRIPE_KEY|DB_URL|NPM_TOKEN|DOCS_KEY|test-github-token/);
});

test('an outside collaborator with write access to a repository with secrets is one validated path', async () => {
  const snapshot = await collect(fakeGitHub());
  const graph = buildAccessGraph(snapshot);
  assert.deepEqual(buildAccessGraph(snapshot), graph);
  const analysis = analyze(graph);
  assert.equal(analysis.status, 'COMPLETED');
  assert.equal(analysis.paths.length, 1);
  assert.equal(analysis.paths[0].status, 'PATH_VALIDATED');
  assert.deepEqual(analysis.paths[0].edges.map((edge) => edge.edgeId), [
    'e-outside-contractor-x-run-payments-api', 'e-actions-read-secrets-payments-api', 'e-secrets-unprotected-payments-api',
  ]);
  assert.match(analysis.paths[0].edges[0].sourceRef, /^github:acme\/payments-api\/collaborators\/contractor-x#permission=push$/);
  // Members using the same secrets is the operation a correction must keep.
  assert.deepEqual(analysis.legitimateOperations.map((op) => [op.operationId, op.preserved]), [['op-members-ci-payments-api', true]]);
  assert.equal(analysis.remediationSpecs[0].preservesLegitimateOperations, true);
  const summary = summarize(snapshot, graph);
  assert.equal(summary.repositoriesInGraph, 1);
  assert.equal(summary.outsideWritersInGraph, 1);
  assert.equal(summary.notModelled.repositoriesWithWriteDeployKeys, 1);
});

test('read-only outsiders, repositories without secrets and members alone produce no path', async () => {
  const readOnly = await collect(fakeGitHub({
    '/repos/acme/payments-api/collaborators': [{ login: 'auditor-y', permissions: { pull: true, triage: true } }],
  }));
  assert.equal(analyze(buildAccessGraph(readOnly)).paths.length, 0);

  const noSecrets = await collect(fakeGitHub({
    '/orgs/acme/actions/secrets': { secrets: [] },
    '/repos/acme/payments-api/actions/secrets': { secrets: [] },
  }));
  const analysis = analyze(buildAccessGraph(noSecrets));
  assert.equal(analysis.status, 'COMPLETED');
  assert.equal(analysis.paths.length, 0);
});

test('a section that cannot be read is a gap, said out loud, and a bad token stops everything', async () => {
  const snapshot = await collect(fakeGitHub({
    '/repos/acme/payments-api/collaborators': 403,
    '/orgs/acme/actions/secrets': 403,
  }));
  assert.deepEqual(snapshot.gaps, [
    { what: 'organization-secrets', repo: null, status: 403 },
    { what: 'outside-collaborators', repo: 'payments-api', status: 403 },
  ]);
  const graph = buildAccessGraph(snapshot);
  assert.match(graph.description, /Incomplete: 2 section\(s\) could not be read/);
  assert.equal(summarize(snapshot, graph).gaps.length, 2);

  await assert.rejects(collect(fakeGitHub({ '/orgs/acme/repos': 401 })), /refused the token/);
  const missing = await collect(fakeGitHub(), { repos: ['payments-api', 'nope'] });
  assert.deepEqual(missing.repositories.map((repo) => repo.name), ['payments-api']);
  assert.deepEqual(missing.gaps, [{ what: 'repository-not-found', repo: 'nope', status: 404 }]);
});

test('long lists are read page by page', async () => {
  const many = Array.from({ length: 150 }, (_, index) => ({ name: `svc-${String(index).padStart(3, '0')}`, private: true, archived: false }));
  const github = fakeGitHub({
    '/orgs/acme/repos': (url) => many.slice((Number(url.searchParams.get('page')) - 1) * 100, Number(url.searchParams.get('page')) * 100),
  });
  const snapshot = await collect(github);
  assert.equal(snapshot.repositories.length, 150);
  assert.equal(snapshot.gaps.filter((gap) => gap.what === 'repositories').length, 0);
});
