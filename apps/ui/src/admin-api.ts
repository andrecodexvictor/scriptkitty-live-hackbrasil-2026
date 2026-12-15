export type McpPlanId = 'team' | 'business' | 'enterprise';
export type McpConnectionStatus = 'active' | 'suspended';
export type McpKeyStatus = 'active' | 'expired' | 'revoked' | 'connection_suspended';

export interface McpConnection {
  id: string;
  name: string;
  tenantId: string;
  planId: McpPlanId;
  status: McpConnectionStatus;
  createdAt: string;
  updatedAt: string;
  keyCount: number;
  /** Null when deliveries are off on this server or nothing is registered for this customer. */
  integrations?: McpIntegrations | null;
  /** Subscription billed through Asaas, when the customer signed up on the site. */
  billing?: { status: 'TRIAL' | 'ACTIVE' | 'OVERDUE' | 'SUSPENDED' | 'CANCELLED'; cycle: 'MONTHLY' | 'YEARLY'; nextDueDate: string | null; environment: 'sandbox' | 'production' } | null;
  /** E-mails that may sign in to this customer's area. */
  members?: string[];
}

/** What the server tells about a customer's Linear and Slack. Credentials are never returned. */
export interface McpIntegrations {
  approverEmail: string;
  linear: { configured: boolean; teamId: string | null };
  slack: { configured: boolean; channelId: string | null };
  updatedAt: string;
}

export interface McpIntegrationsInput {
  approverEmail: string;
  linear?: { apiKey: string; teamId: string };
  slack?: { botToken: string; channelId: string };
}

export interface McpAccessKey {
  id: string;
  connectionId: string;
  name: string;
  prefix: string;
  scopes: string[];
  createdAt: string;
  expiresAt: string;
  revokedAt: string | null;
  lastUsedAt: string | null;
  status: McpKeyStatus;
}

export interface McpAdminOverview {
  mode: 'LAB';
  productionTested: false;
  externalExecution: false;
  deployAllowed: false;
  mcpPath: '/mcp';
  connections: McpConnection[];
  keys: McpAccessKey[];
  deliveriesEnabled?: boolean;
  customerAreaEnabled?: boolean;
  /** LAB: public demo with synthetic data. PRODUCTION: authenticated customers. */
  serviceMode?: 'LAB' | 'PRODUCTION';
}

export interface CreatedMcpKey {
  key: McpAccessKey;
  token: string;
  mcpPath: '/mcp';
  notice: string;
}

export class McpAdminApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'McpAdminApiError';
    this.status = status;
    this.code = code;
  }
}

async function parseResponse(response: Response): Promise<Record<string, unknown>> {
  const payload = await response.json().catch(() => ({})) as Record<string, unknown>;
  if (!response.ok) {
    throw new McpAdminApiError(
      typeof payload.message === 'string' ? payload.message : `A requisição falhou com HTTP ${response.status}.`,
      response.status,
      typeof payload.error === 'string' ? payload.error : 'REQUEST_FAILED',
    );
  }
  return payload;
}

export class McpAdminApi {
  private token: string;
  private readonly fetchImpl: typeof fetch;

  constructor(token: string, fetchImpl: typeof fetch = fetch.bind(globalThis)) {
    this.token = token;
    this.fetchImpl = fetchImpl;
  }

  setToken(token: string): void {
    this.token = token;
  }

  private async request(route: string, init: { method?: string; body?: unknown } = {}): Promise<Record<string, unknown>> {
    const response = await this.fetchImpl(`/api/admin${route}`, {
      method: init.method ?? 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: {
        Accept: 'application/json',
        Authorization: `Bearer ${this.token}`,
        ...(init.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
    });
    return parseResponse(response);
  }

  async overview(): Promise<McpAdminOverview> {
    return await this.request('/overview') as unknown as McpAdminOverview;
  }

  async createConnection(input: { name: string; tenantId: string; planId: McpPlanId }): Promise<McpConnection> {
    const payload = await this.request('/connections', { method: 'POST', body: input });
    return payload.connection as McpConnection;
  }

  async setConnectionStatus(id: string, status: McpConnectionStatus): Promise<McpConnection> {
    const payload = await this.request(`/connections/${encodeURIComponent(id)}`, { method: 'PATCH', body: { status } });
    return payload.connection as McpConnection;
  }

  async createKey(connectionId: string, input: { name: string; durationMinutes: number; scopes?: string[] }): Promise<CreatedMcpKey> {
    return await this.request(`/connections/${encodeURIComponent(connectionId)}/keys`, {
      method: 'POST',
      body: input,
    }) as unknown as CreatedMcpKey;
  }

  async setIntegrations(connectionId: string, input: McpIntegrationsInput): Promise<McpIntegrations> {
    const payload = await this.request(`/connections/${encodeURIComponent(connectionId)}/integrations`, { method: 'PUT', body: input });
    return payload.integrations as McpIntegrations;
  }

  async removeIntegrations(connectionId: string): Promise<void> {
    await this.request(`/connections/${encodeURIComponent(connectionId)}/integrations`, { method: 'DELETE' });
  }

  async addMember(connectionId: string, email: string): Promise<void> {
    await this.request(`/connections/${encodeURIComponent(connectionId)}/members`, { method: 'POST', body: { email } });
  }

  async removeMember(connectionId: string, email: string): Promise<void> {
    await this.request(`/connections/${encodeURIComponent(connectionId)}/members`, { method: 'DELETE', body: { email } });
  }

  async revokeKey(id: string): Promise<McpAccessKey> {
    const payload = await this.request(`/keys/${encodeURIComponent(id)}/revoke`, { method: 'POST', body: {} });
    return payload.key as McpAccessKey;
  }
}

export function buildMcpClientConfig(endpoint: string, token: string): string {
  return JSON.stringify({
    mcpServers: {
      'scriptkitty-live': {
        url: endpoint,
        headers: { Authorization: `Bearer ${token}` },
      },
    },
  }, null, 2);
}
