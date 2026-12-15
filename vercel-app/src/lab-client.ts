export async function request(path: string, options: RequestInit = {}) {
  const send = () =>
    fetch(path, { ...options, cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(15000) });
  let response = await send();
  if (response.status === 403) {
    const data = await response.json();
    if (data.error !== 'pow_required') throw new Error();
    await new Promise<void>((resolve, reject) => {
      const worker = new Worker('/__pow/worker.js');
      worker.onerror = () => {
        worker.terminate();
        reject();
      };
      worker.onmessage = (event) => (event.data === true ? resolve() : reject());
      worker.postMessage(data);
    });
    response = await send();
  }
  if (!response.ok || !response.headers.get('content-type')?.includes('application/json'))
    throw new Error();
  return response.json();
}

export async function hostedLab() {
  try {
    const cfg = await request('/api/demo-config');
    return (
      cfg.publicDemo === true && cfg.mode === 'LAB' && cfg.mcpUrl === '/mcp' && cfg.deployAllowed === false &&
      // A company server has no anonymous access: the page keeps its recorded example there.
      cfg.anonymousAccess !== false
    );
  } catch {
    return false;
  }
}

export function labClient(print: (line: string) => void) {
  let seq = 0;
  async function call(name: string, args: Record<string, unknown>) {
    const start = performance.now();
    const id = ++seq;
    const data = await request('/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ id, jsonrpc: '2.0', method: 'tools/call', params: { name, arguments: args } }),
    });
    const result = data.result?.structuredContent;
    const locked =
      name === 'security.remediation.spec'
        ? result?.requiresHumanApproval === true &&
          result.autoApplyAllowed === false &&
          result.mergeAllowed === false &&
          result.deployAllowed === false
        : result?.mode === 'LAB';
    if (data.id !== id || data.result?.isError || !locked) throw new Error();
    print(`> ${name}   ${Math.round(performance.now() - start)} ms`);
    return result;
  }
  return call;
}
