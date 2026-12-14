// Sends a graph to ScriptKitty's analyze_graph tool over MCP (JSON-RPC over HTTPS).

export async function sendForAnalysis({ url, key, graphId, graph, fetchImpl = fetch }) {
  const endpoint = new URL(url);
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(endpoint.hostname);
  if (endpoint.protocol !== 'https:' && !(endpoint.protocol === 'http:' && loopback)) {
    throw new Error('The ScriptKitty endpoint must use https://');
  }
  if (endpoint.username || endpoint.password) throw new Error('Invalid ScriptKitty endpoint');
  if (typeof key !== 'string' || key.trim().length < 20) throw new Error('SCRIPTKITTY_MCP_KEY is required to send the graph.');
  const response = await fetchImpl(endpoint, {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(30_000),
    headers: {
      Authorization: `Bearer ${key}`,
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({
      jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: { name: 'security.chainbreak.analyze_graph', arguments: { graphId, graph } },
    }),
  });
  if (!response.ok) throw new Error(`ScriptKitty answered ${response.status}`);
  const payload = await response.json();
  if (payload.error || payload.result?.isError) {
    const detail = payload.error?.message ?? payload.result?.content?.[0]?.text ?? 'analysis refused';
    throw new Error(`ScriptKitty refused the graph: ${String(detail).slice(0, 300)}`);
  }
  const result = payload.result?.structuredContent;
  if (!result?.analysisId) throw new Error('Unexpected answer from ScriptKitty');
  return {
    analysisId: result.analysisId,
    inputSha256: result.inputSha256,
    status: result.status,
    paths: (result.analysis?.paths ?? []).map((path) => ({
      pathId: path.pathId,
      status: path.status,
      edges: (path.edges ?? []).map((edge) => edge.edgeId),
    })),
    humanApprovalRequired: true,
  };
}
