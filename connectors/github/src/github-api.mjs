// Minimal read-only GitHub REST client. Only GET, only the configured API origin, bounded pages.

const DEFAULT_API = 'https://api.github.com';
const MAX_PAGES = 20;
const PER_PAGE = 100;

export class GitHubApiError extends Error {
  constructor(status, route) {
    super(`GitHub API ${status} on ${route}`);
    this.name = 'GitHubApiError';
    this.status = status;
    this.route = route;
  }
}

export function createGitHubClient({ token, apiUrl = DEFAULT_API, fetchImpl = fetch, timeoutMs = 15_000 } = {}) {
  if (typeof token !== 'string' || token.trim().length < 20) throw new Error('A GitHub token is required (GITHUB_TOKEN).');
  const base = new URL(apiUrl);
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname);
  if (base.protocol !== 'https:' && !(base.protocol === 'http:' && loopback)) throw new Error('The GitHub API URL must use https://');
  if (base.username || base.password || base.search || base.hash) throw new Error('Invalid GitHub API URL');
  const root = base.href.replace(/\/+$/, '');
  let requests = 0;

  async function request(route) {
    // Routes are built from API responses; never let one leave the configured origin.
    const url = new URL(root + route);
    if (url.origin !== base.origin) throw new Error('Refusing to call a different origin');
    requests += 1;
    const response = await fetchImpl(url, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${token}`,
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'scriptkitty-github-connector',
      },
    });
    if (!response.ok) throw new GitHubApiError(response.status, route.split('?')[0]);
    return response.json();
  }

  /** All pages of a list route. `pick` unwraps envelopes such as { secrets: [...] }. */
  async function list(route, pick = (body) => body) {
    const items = [];
    for (let page = 1; page <= MAX_PAGES; page += 1) {
      const separator = route.includes('?') ? '&' : '?';
      const batch = pick(await request(`${route}${separator}per_page=${PER_PAGE}&page=${page}`));
      if (!Array.isArray(batch)) throw new Error(`Unexpected GitHub response on ${route.split('?')[0]}`);
      items.push(...batch);
      if (batch.length < PER_PAGE) return { items, truncated: false };
    }
    return { items, truncated: true };
  }

  return { get: request, list, requestCount: () => requests };
}
