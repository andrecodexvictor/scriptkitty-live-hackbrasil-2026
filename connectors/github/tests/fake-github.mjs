// An in-memory GitHub REST API for tests. Records every request it receives.

export const TOKEN = 'test-github-token-used-only-in-tests-0000';

export function fakeGitHub(overrides = {}) {
  const person = (login, level) => ({
    login,
    permissions: { admin: level === 'admin', maintain: level === 'maintain', push: ['admin', 'maintain', 'push'].includes(level), triage: false, pull: true },
  });
  const routes = {
    '/orgs/acme/repos': [
      { name: 'payments-api', private: true, visibility: 'private', archived: false },
      { name: 'docs', private: false, visibility: 'public', archived: false },
      { name: 'old-thing', private: true, visibility: 'private', archived: true },
    ],
    '/orgs/acme/actions/secrets': { secrets: [{ name: 'NPM_TOKEN', visibility: 'private' }, { name: 'DOCS_KEY', visibility: 'selected' }] },
    '/orgs/acme/actions/secrets/DOCS_KEY/repositories': { repositories: [{ name: 'docs' }] },
    '/repos/acme/payments-api/collaborators': [person('contractor-x', 'push'), person('auditor-y', 'pull')],
    '/repos/acme/payments-api/actions/secrets': { secrets: [{ name: 'DB_URL' }, { name: 'STRIPE_KEY' }] },
    '/repos/acme/payments-api/keys': [{ id: 1, read_only: true }],
    '/repos/acme/docs/collaborators': [person('auditor-y', 'pull')],
    '/repos/acme/docs/actions/secrets': { secrets: [] },
    '/repos/acme/docs/keys': [{ id: 2, read_only: false }],
    ...overrides,
  };
  const requests = [];
  const fetchImpl = async (url, init) => {
    const target = new URL(url);
    requests.push({ url: target, init });
    const value = routes[target.pathname];
    if (typeof value === 'number') return new Response('{}', { status: value });
    if (value === undefined) return new Response('{}', { status: 404 });
    const body = typeof value === 'function' ? value(target) : value;
    return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  return { fetchImpl, requests };
}
