// Reads what the graph needs from one GitHub organization. Read-only; nothing is written to GitHub.
// A section that cannot be read becomes a gap. A gap never counts as "no risk".

import { GitHubApiError } from './github-api.mjs';

const ORG_PATTERN = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/;
const REPO_PATTERN = /^[A-Za-z0-9._-]{1,100}$/;
const LOGIN_PATTERN = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}(\[bot\])?$/;
const CONCURRENCY = 5;

function permissionOf(collaborator) {
  const granted = collaborator?.permissions ?? {};
  for (const level of ['admin', 'maintain', 'push', 'triage', 'pull']) if (granted[level] === true) return level;
  return 'none';
}

async function mapLimited(items, worker) {
  const results = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, items.length) }, async () => {
    while (next < items.length) {
      const index = next++;
      results[index] = await worker(items[index]);
    }
  }));
  return results;
}

export async function collectOrganization(client, org, { repos = null, now = () => new Date() } = {}) {
  if (!ORG_PATTERN.test(org)) throw new Error('Invalid organization name');
  if (repos && repos.some((name) => !REPO_PATTERN.test(name))) throw new Error('Invalid repository name in the filter');
  const gaps = [];
  const attempt = async (what, repo, action, fallback) => {
    try {
      return await action();
    } catch (error) {
      if (!(error instanceof GitHubApiError)) throw error;
      // 401 means the token itself is wrong: stop instead of producing an empty graph.
      if (error.status === 401) throw new Error('GitHub refused the token (401).');
      gaps.push({ what, repo, status: error.status });
      return fallback;
    }
  };
  const o = encodeURIComponent(org);

  // Without the repository list there is nothing to analyze: stop instead of producing an empty graph.
  let listed;
  try {
    listed = await client.list(`/orgs/${o}/repos?type=all`);
  } catch (error) {
    if (!(error instanceof GitHubApiError)) throw error;
    throw new Error(error.status === 401
      ? 'GitHub refused the token (401).'
      : `Could not list the repositories of ${org} (GitHub answered ${error.status}).`);
  }
  if (listed.truncated) gaps.push({ what: 'repositories', repo: null, status: 'truncated' });
  const wanted = repos ? new Set(repos.map((name) => name.toLowerCase())) : null;
  const active = listed.items
    .filter((repo) => typeof repo?.name === 'string' && REPO_PATTERN.test(repo.name))
    .filter((repo) => repo.archived !== true && repo.disabled !== true)
    .filter((repo) => !wanted || wanted.has(repo.name.toLowerCase()));
  for (const name of wanted ?? []) {
    if (!active.some((repo) => repo.name.toLowerCase() === name)) gaps.push({ what: 'repository-not-found', repo: name, status: 404 });
  }

  // Organization secrets reach repositories according to their visibility.
  const orgSecrets = await attempt('organization-secrets', null, async () => {
    const { items, truncated } = await client.list(`/orgs/${o}/actions/secrets`, (body) => body?.secrets);
    if (truncated) gaps.push({ what: 'organization-secrets', repo: null, status: 'truncated' });
    return mapLimited(items, async (secret) => ({
      visibility: secret.visibility,
      selected: secret.visibility === 'selected'
        ? new Set((await client.list(`/orgs/${o}/actions/secrets/${encodeURIComponent(secret.name)}/repositories`,
            (body) => body?.repositories)).items.map((repo) => repo.name))
        : null,
    }));
  }, []);
  const orgSecretCount = (repo) => orgSecrets.filter((secret) =>
    secret.visibility === 'all' ||
    (secret.visibility === 'private' && repo.visibility !== 'public') ||
    (secret.visibility === 'selected' && secret.selected.has(repo.name))).length;

  const repositories = await mapLimited(active, async (repo) => {
    const r = `/repos/${o}/${encodeURIComponent(repo.name)}`;
    const outside = await attempt('outside-collaborators', repo.name, async () => {
      const { items, truncated } = await client.list(`${r}/collaborators?affiliation=outside`);
      if (truncated) gaps.push({ what: 'outside-collaborators', repo: repo.name, status: 'truncated' });
      return items
        .filter((person) => typeof person?.login === 'string' && LOGIN_PATTERN.test(person.login))
        .map((person) => ({ login: person.login, permission: permissionOf(person) }));
    }, []);
    const secretCount = await attempt('repository-secrets', repo.name,
      async () => (await client.list(`${r}/actions/secrets`, (body) => body?.secrets)).items.length, 0);
    const writeDeployKeys = await attempt('deploy-keys', repo.name,
      async () => (await client.list(`${r}/keys`)).items.filter((key) => key?.read_only === false).length, 0);
    return {
      name: repo.name,
      visibility: repo.visibility === 'public' || repo.private === false ? 'public' : 'private',
      outsideCollaborators: outside.sort((a, b) => a.login.localeCompare(b.login)),
      repositorySecretCount: secretCount,
      organizationSecretCount: orgSecretCount(repo),
      writeDeployKeys,
    };
  });

  return {
    schemaVersion: 'github.snapshot.v1',
    organization: org,
    collectedAt: now().toISOString(),
    repositories: repositories.sort((a, b) => a.name.localeCompare(b.name)),
    gaps: gaps.sort((a, b) => `${a.repo ?? ''}:${a.what}`.localeCompare(`${b.repo ?? ''}:${b.what}`)),
  };
}
