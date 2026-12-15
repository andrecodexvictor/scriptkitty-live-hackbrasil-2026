#!/usr/bin/env node
// Builds the access graph of a GitHub organization and, only when asked, sends it for analysis.
// The GitHub token stays on this machine: it is sent to the GitHub API and nowhere else.

import { writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { createGitHubClient } from '../src/github-api.mjs';
import { collectOrganization } from '../src/collect.mjs';
import { buildAccessGraph, summarize } from '../src/graph.mjs';
import { sendForAnalysis } from '../src/send.mjs';

const HELP = `Usage: scriptkitty-github-graph --org <organization> [options]

  --org <name>        GitHub organization to read (required)
  --repos <a,b,c>     Only these repositories
  --out <file>        Write the graph JSON to this file (default: graph.json)
  --graph-id <id>     Identifier of this service in ScriptKitty (default: github-<org>)
  --send <url>        Send the graph to this ScriptKitty MCP endpoint (https://.../mcp)
  --allow-gaps        Continue when some sections could not be read
  --api-url <url>     GitHub Enterprise Server API (default: https://api.github.com)

Environment:
  GITHUB_TOKEN        Read-only token. Fine-grained: Metadata, Administration and Secrets (read)
                      on the repositories, plus organization Secrets (read).
  SCRIPTKITTY_MCP_KEY ScriptKitty key with the security:analyze permission (only with --send)
`;

async function main() {
  const { values } = parseArgs({
    options: {
      org: { type: 'string' }, repos: { type: 'string' }, out: { type: 'string', default: 'graph.json' },
      'graph-id': { type: 'string' }, send: { type: 'string' }, 'allow-gaps': { type: 'boolean', default: false },
      'api-url': { type: 'string' }, help: { type: 'boolean', default: false },
    },
  });
  if (values.help || !values.org) {
    process.stdout.write(HELP);
    return values.help ? 0 : 2;
  }
  const client = createGitHubClient({ token: process.env.GITHUB_TOKEN, apiUrl: values['api-url'] });
  const snapshot = await collectOrganization(client, values.org, {
    repos: values.repos ? values.repos.split(',').map((name) => name.trim()).filter(Boolean) : null,
  });
  const graph = buildAccessGraph(snapshot);
  const summary = summarize(snapshot, graph);
  writeFileSync(values.out, JSON.stringify(graph, null, 2) + '\n', { mode: 0o600 });
  console.log(JSON.stringify({ ...summary, graphFile: values.out, githubRequests: client.requestCount() }, null, 2));

  if (snapshot.gaps.length > 0 && !values['allow-gaps']) {
    console.error(`\n${snapshot.gaps.length} section(s) could not be read (see "gaps"). The graph is incomplete, so it was not sent.`);
    console.error('Fix the token permissions, or pass --allow-gaps to continue knowing the result is partial.');
    return 3;
  }
  if (!values.send) {
    console.error('\nGraph written. Review it, then run again with --send <url> to analyze it.');
    return 0;
  }
  const result = await sendForAnalysis({
    url: values.send,
    key: process.env.SCRIPTKITTY_MCP_KEY,
    graphId: values['graph-id'] ?? `github-${values.org.toLowerCase()}`,
    graph,
  });
  console.log(JSON.stringify(result, null, 2));
  return 0;
}

main().then((code) => { process.exitCode = code; }, (error) => {
  console.error('Error: ' + (error?.message ?? error));
  process.exitCode = 1;
});
