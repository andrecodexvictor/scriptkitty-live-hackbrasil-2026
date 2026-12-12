/**
 * @file packages/runtime-guardian/src/scan-gate/signals.ts
 * @description What raises a subject's suspicion score, and the path catalogs the gate uses.
 */

/** Points per signal. A legitimate visitor stays near 0; level 1 starts at 3. */
export const GATE_POINTS = Object.freeze({
  trap: 8,
  forgedToken: 4,
  scannerAgent: 3,
  badSolution: 2,
  notFound: 1,
  badMethod: 1,
  badRequest: 0.5,
  challengeServed: 0.5,
  burst: 5,
});

export type GateSignal = keyof typeof GATE_POINTS;

/** Paths no visitor of a typical web app asks for: only scanners do. */
export const DEFAULT_TRAP_PATHS: readonly string[] = Object.freeze([
  '/.env', '/.git/', '/.git', '/.svn/', '/.hg/', '/.aws/', '/.ssh/', '/.docker',
  '/.ds_store', '/.htpasswd', '/.htaccess', '/.vscode/', '/.idea/',
  '/wp-login.php', '/wp-admin', '/wp-config', '/wp-content', '/wp-includes', '/xmlrpc.php',
  '/phpmyadmin', '/pma/', '/myadmin', '/adminer', '/phpinfo', '/info.php',
  '/actuator', '/server-status', '/server-info', '/cgi-bin/',
  '/vendor/phpunit', '/_ignition', '/docker-compose', '/.travis.yml',
  '/db.sql', '/database.sql', '/dump.sql', '/backup.sql',
  '/boaform/', '/hnap1', '/solr/', '/manager/html',
]);

/** Files and suffixes that are database dumps or editor leftovers anywhere in the tree. */
export const DEFAULT_TRAP_SUFFIXES: readonly string[] = Object.freeze(['.sql', '.sql.gz', '.bak', '.old', '.swp', '~']);

/** Crawler discovery files: never scored, never challenged (search engines, Firecrawl, LLM agents). */
export const DEFAULT_ROBOT_PATHS: readonly string[] = Object.freeze([
  '/robots.txt', '/sitemap.xml', '/llms.txt', '/llms-full.txt', '/.well-known/security.txt', '/favicon.ico',
]);

/** Paths the gate itself serves; an application route may never use them. */
export const GATE_RESERVED_PREFIX = '/__gate/';

const SCANNER_AGENT =
  /(sqlmap|nikto|nuclei|ffuf|gobuster|dirbuster|\bdirb\b|feroxbuster|wfuzz|zgrab|masscan|nmap|wpscan|whatweb|httpx|acunetix|netsparker|openvas|nessus|jaeles|\bprobe\b|pentest)/i;

export function isScannerAgent(userAgent: string | undefined): boolean {
  return typeof userAgent === 'string' && SCANNER_AGENT.test(userAgent);
}

export function normalizePath(path: string): string {
  const bare = (path.split('?', 1)[0] ?? '/').split('#', 1)[0] ?? '/';
  return bare.toLowerCase();
}

/** Prefix match on a normalized path; a catalog entry ending in "/" also matches the bare folder. */
export function matchesPrefix(path: string, prefixes: readonly string[]): boolean {
  const lower = normalizePath(path);
  return prefixes.some((prefix) => {
    const p = prefix.toLowerCase();
    return lower === p || lower.startsWith(p) || (p.endsWith('/') && lower === p.slice(0, -1));
  });
}

/**
 * Route match with a segment boundary, for exempt and robot routes: "/health" matches "/health" and
 * "/health/live" but not "/healthcheck.sql". An entry ending in "/" matches its subtree.
 */
function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) end -= 1; // '/', without a regex (CodeQL js/polynomial-redos)
  return value.slice(0, end);
}

export function matchesRoute(path: string, routes: readonly string[]): boolean {
  const lower = normalizePath(path);
  return routes.some((route) => {
    const r = trimTrailingSlashes(route.toLowerCase());
    return lower === r || lower === r + '/' || lower.startsWith(r + '/');
  });
}

export function isTrapPath(path: string, prefixes: readonly string[], suffixes: readonly string[] = DEFAULT_TRAP_SUFFIXES): boolean {
  const lower = normalizePath(path);
  return matchesPrefix(lower, prefixes) || suffixes.some((suffix) => lower.endsWith(suffix));
}

/** Points the response status is worth, scored once the application answered. */
export function statusPoints(status: number): number {
  if (status === 404) return GATE_POINTS.notFound;
  if (status === 405) return GATE_POINTS.badMethod;
  if (status === 400) return GATE_POINTS.badRequest;
  return 0;
}
