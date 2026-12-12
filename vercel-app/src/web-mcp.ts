import { request } from './lab-client';

const allowed = new Set([
  'scriptkitty_status',
  'scriptkitty_chainbreak_analyze',
  'scriptkitty_chainbreak_get',
  'scriptkitty_judge_evaluate',
  'scriptkitty_remediation_spec',
  'scriptkitty_evidence_get',
  'scriptkitty_audit_start',
  'scriptkitty_audit_get',
]);
type Tool = { name: string; description: string; inputSchema: Record<string, unknown> };
type Args = Record<string, unknown>;
type Context = {
  modelContext?: {
    registerTool: (tool: Tool & { execute: (args: Args) => Promise<unknown> }) => void | Promise<void>;
  };
};

export const endpoint = '/agent/mcp';
let seq = 0;
async function rpc(method: string, params: Args) {
  const id = ++seq;
  const response = await request(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
  });
  if (response.id !== id || response.error || !response.result) throw new Error('MCP unavailable');
  return response.result;
}

export async function connectAgents() {
  const { tools } = await rpc('tools/list', {});
  if (
    !Array.isArray(tools) ||
    tools.length !== allowed.size ||
    new Set(tools.map((t) => t.name)).size !== allowed.size ||
    tools.some(
      (t) => !allowed.has(t.name) || typeof t.description !== 'string' || t.inputSchema?.type !== 'object',
    )
  )
    throw new Error('Unknown catalog');
  const call = async (name: string, args: Args = {}) => {
    if (!allowed.has(name)) throw new Error('Unknown tool');
    return rpc('tools/call', { name, arguments: args });
  };
  const context = (document as Context).modelContext ?? (navigator as Context).modelContext;
  let registered = 0;
  if (window.top === window && window.isSecureContext && context?.registerTool) {
    for (const { name, description, inputSchema } of tools as Tool[]) {
      try {
        await context.registerTool({
          name,
          description,
          inputSchema,
          execute: async (args) => call(name, args),
        });
        registered++;
      } catch {
        break;
      }
    }
  }
  return { tools: tools as Tool[], registered, call };
}

export type AgentConnection = Awaited<ReturnType<typeof connectAgents>>;
