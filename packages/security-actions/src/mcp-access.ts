/**
 * @file packages/security-actions/src/mcp-access.ts
 * @description Persistent, fail-closed customer connections and expiring MCP access keys.
 * Only HMAC-SHA-256 key digests are persisted; plaintext credentials are returned once.
 */

import {
  createHmac,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import * as path from 'node:path';
import { z } from 'zod/v3';
import type { AuthPrincipal } from './engine.js';
import { OAUTH_SUPPORTED_SCOPES } from './oauth.js';
import { PLAN_CATALOG, REMOTE_CLIENT_ROLE, type PlanId, type PlanLedger } from './plans.js';

const TENANT_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const KEY_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const MAX_TTL_MINUTES = 525_600;

export const MCP_CONNECTION_STATUSES = ['active', 'suspended'] as const;
export type McpConnectionStatus = (typeof MCP_CONNECTION_STATUSES)[number];
export type McpKeyStatus = 'active' | 'expired' | 'revoked' | 'connection_suspended';

const ConnectionSchema = z.object({
  id: z.string().uuid(),
  name: z.string().trim().min(2).max(80),
  tenantId: z.string().regex(TENANT_ID_PATTERN),
  planId: z.enum(['community', 'team', 'business', 'enterprise']),
  status: z.enum(MCP_CONNECTION_STATUSES),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
}).strict();

const StoredKeySchema = z.object({
  id: z.string().uuid(),
  connectionId: z.string().uuid(),
  name: z.string().trim().min(2).max(80),
  prefix: z.string().min(12).max(32),
  digest: z.string().regex(/^[a-f0-9]{64}$/),
  scopes: z.array(z.enum(OAUTH_SUPPORTED_SCOPES)).min(1),
  createdAt: z.string().datetime(),
  expiresAt: z.string().datetime(),
  revokedAt: z.string().datetime().nullable(),
  lastUsedAt: z.string().datetime().nullable(),
}).strict();

const AccessStateSchema = z.object({
  schemaVersion: z.literal(1),
  connections: z.array(ConnectionSchema),
  keys: z.array(StoredKeySchema),
}).strict();

type StoredConnection = z.infer<typeof ConnectionSchema>;
type StoredKey = z.infer<typeof StoredKeySchema>;
type AccessState = z.infer<typeof AccessStateSchema>;

export interface McpConnectionView extends StoredConnection {
  keyCount: number;
}

export interface McpAccessKeyView extends Omit<StoredKey, 'digest'> {
  status: McpKeyStatus;
}

export interface CreatedMcpAccessKey {
  key: McpAccessKeyView;
  token: string;
}

export class McpAccessError extends Error {
  constructor(
    readonly code: 'INVALID_INPUT' | 'NOT_FOUND' | 'CONFLICT' | 'REMOTE_ACCESS_NOT_INCLUDED',
    message: string,
    readonly httpStatus = 400,
  ) {
    super(message);
    this.name = 'McpAccessError';
  }
}

export interface McpAccessStoreOptions {
  dbPath: string;
  hashSecret: string;
  now?: () => Date;
}

function emptyState(): AccessState {
  return { schemaVersion: 1, connections: [], keys: [] };
}

function tokenDigest(token: string, secret: string): Buffer {
  return createHmac('sha256', secret).update(token, 'utf8').digest();
}

function assertTenantId(value: string): string {
  const tenantId = typeof value === 'string' ? value.trim() : '';
  if (!TENANT_ID_PATTERN.test(tenantId) || tenantId === 'payments-lab') {
    throw new McpAccessError('INVALID_INPUT', 'Use um identificador de cliente único com 1 a 64 letras, números, pontos, sublinhados ou hifens.');
  }
  return tenantId;
}

function assertName(value: string, label: string): string {
  const name = typeof value === 'string' ? value.trim() : '';
  if (name.length < 2 || name.length > 80) {
    throw new McpAccessError('INVALID_INPUT', `${label} precisa ter entre 2 e 80 caracteres.`);
  }
  return name;
}

function assertScopes(value: unknown): StoredKey['scopes'] {
  // Omitted scopes keep the historical behaviour: a key with every supported scope.
  if (value === undefined || value === null) return [...OAUTH_SUPPORTED_SCOPES];
  const supported = new Set<string>(OAUTH_SUPPORTED_SCOPES);
  if (!Array.isArray(value) || value.length === 0 || value.some((scope) => typeof scope !== 'string' || !supported.has(scope))) {
    throw new McpAccessError('INVALID_INPUT', `Escolha ao menos uma permissão entre: ${OAUTH_SUPPORTED_SCOPES.join(', ')}.`);
  }
  return OAUTH_SUPPORTED_SCOPES.filter((scope) => value.includes(scope));
}

function assertPlan(value: string): PlanId {
  if (!Object.prototype.hasOwnProperty.call(PLAN_CATALOG, value)) {
    throw new McpAccessError('INVALID_INPUT', 'Plano de assinatura desconhecido.');
  }
  const planId = value as PlanId;
  if (!PLAN_CATALOG[planId].remoteMcp) {
    throw new McpAccessError(
      'REMOTE_ACCESS_NOT_INCLUDED',
      'O plano escolhido não inclui acesso MCP remoto.',
      409,
    );
  }
  return planId;
}

export class McpAccessStore {
  readonly dbPath: string;
  private readonly hashSecret: string;
  private readonly now: () => Date;
  private state: AccessState;

  constructor(options: McpAccessStoreOptions) {
    if (!options.dbPath.trim() || options.dbPath === ':memory:') {
      throw new Error('MCP_ACCESS_DB_PATH must name a persistent JSON file.');
    }
    if (options.hashSecret.length < 32) {
      throw new Error('MCP_KEY_HASH_SECRET must contain at least 32 characters.');
    }
    this.dbPath = path.resolve(options.dbPath);
    this.hashSecret = options.hashSecret;
    this.now = options.now ?? (() => new Date());
    this.state = this.load();
  }

  private load(): AccessState {
    if (!existsSync(this.dbPath)) return emptyState();
    let raw: unknown;
    try {
      raw = JSON.parse(readFileSync(this.dbPath, 'utf8'));
    } catch {
      throw new Error('MCP access store is unreadable or contains invalid JSON; refusing remote access.');
    }
    const parsed = AccessStateSchema.safeParse(raw);
    if (!parsed.success) {
      throw new Error('MCP access store schema is invalid; refusing remote access.');
    }
    const tenantIds = new Set<string>();
    const connectionIds = new Set<string>();
    for (const connection of parsed.data.connections) {
      if (tenantIds.has(connection.tenantId) || connectionIds.has(connection.id) || connection.tenantId === 'payments-lab') {
        throw new Error('MCP access store contains duplicate or reserved connections.');
      }
      tenantIds.add(connection.tenantId);
      connectionIds.add(connection.id);
    }
    const keyIds = new Set<string>();
    for (const key of parsed.data.keys) {
      if (keyIds.has(key.id) || !connectionIds.has(key.connectionId)) {
        throw new Error('MCP access store contains an orphan or duplicate key.');
      }
      keyIds.add(key.id);
    }
    return parsed.data;
  }

  private persist(): void {
    const directory = path.dirname(this.dbPath);
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const temporary = `${this.dbPath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
    try {
      writeFileSync(temporary, `${JSON.stringify(this.state, null, 2)}\n`, { mode: 0o600 });
      renameSync(temporary, this.dbPath);
      chmodSync(this.dbPath, 0o600);
    } finally {
      if (existsSync(temporary)) {
        try {
          unlinkSync(temporary);
        } catch {
          // The original persistence error is more useful than cleanup failure.
        }
      }
    }
  }

  private connectionById(id: string): StoredConnection {
    const connection = this.state.connections.find((item) => item.id === id);
    if (!connection) throw new McpAccessError('NOT_FOUND', 'Conexão MCP não encontrada.', 404);
    return connection;
  }

  private keyStatus(key: StoredKey): McpKeyStatus {
    if (key.revokedAt) return 'revoked';
    if (Date.parse(key.expiresAt) <= this.now().getTime()) return 'expired';
    const connection = this.state.connections.find((item) => item.id === key.connectionId);
    if (!connection || connection.status !== 'active') return 'connection_suspended';
    return 'active';
  }

  private keyView(key: StoredKey): McpAccessKeyView {
    const { digest: _digest, ...publicFields } = key;
    return { ...publicFields, scopes: [...key.scopes], status: this.keyStatus(key) };
  }

  listConnections(): McpConnectionView[] {
    return this.state.connections
      .map((connection) => ({
        ...connection,
        keyCount: this.state.keys.filter((key) => key.connectionId === connection.id).length,
      }))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  listKeys(): McpAccessKeyView[] {
    return this.state.keys
      .map((key) => this.keyView(key))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  applyPlanAssignments(plans: PlanLedger): void {
    for (const connection of this.state.connections) plans.assign(connection.tenantId, connection.planId);
  }

  createConnection(input: { name: string; tenantId: string; planId: string }, plans?: PlanLedger): McpConnectionView {
    const tenantId = assertTenantId(input.tenantId);
    if (this.state.connections.some((item) => item.tenantId === tenantId)) {
      throw new McpAccessError('CONFLICT', 'Já existe uma conexão para este cliente.', 409);
    }
    const timestamp = this.now().toISOString();
    const connection: StoredConnection = {
      id: randomUUID(),
      name: assertName(input.name, 'O nome da conexão'),
      tenantId,
      planId: assertPlan(input.planId),
      status: 'active',
      createdAt: timestamp,
      updatedAt: timestamp,
    };
    this.state.connections.push(connection);
    try {
      this.persist();
    } catch (error) {
      this.state.connections.pop();
      throw error;
    }
    plans?.assign(tenantId, connection.planId);
    return { ...connection, keyCount: 0 };
  }

  setConnectionStatus(id: string, status: McpConnectionStatus): McpConnectionView {
    if (!MCP_CONNECTION_STATUSES.includes(status)) {
      throw new McpAccessError('INVALID_INPUT', 'O status da conexão precisa ser ativa ou suspensa.');
    }
    const connection = this.connectionById(id);
    const previous = connection.status;
    connection.status = status;
    connection.updatedAt = this.now().toISOString();
    try {
      this.persist();
    } catch (error) {
      connection.status = previous;
      throw error;
    }
    return {
      ...connection,
      keyCount: this.state.keys.filter((key) => key.connectionId === id).length,
    };
  }

  createKey(input: { connectionId: string; name: string; durationMinutes: number; scopes?: unknown }): CreatedMcpAccessKey {
    const connection = this.connectionById(input.connectionId);
    if (connection.status !== 'active') {
      throw new McpAccessError('CONFLICT', 'Reative a conexão antes de emitir uma chave.', 409);
    }
    if (!PLAN_CATALOG[connection.planId].remoteMcp) {
      throw new McpAccessError('REMOTE_ACCESS_NOT_INCLUDED', 'Este plano não inclui acesso MCP remoto.', 409);
    }
    if (!Number.isSafeInteger(input.durationMinutes) || input.durationMinutes < 1 || input.durationMinutes > MAX_TTL_MINUTES) {
      throw new McpAccessError('INVALID_INPUT', 'A duração da chave precisa ser um número inteiro de 1 a 525600 minutos.');
    }
    const scopes = assertScopes(input.scopes);
    const nowMs = this.now().getTime();
    const id = randomUUID();
    const token = `sk_mcp_${id}_${randomBytes(32).toString('base64url')}`;
    const key: StoredKey = {
      id,
      connectionId: connection.id,
      name: assertName(input.name, 'O nome da chave'),
      prefix: `sk_mcp_${id.slice(0, 8)}…`,
      digest: tokenDigest(token, this.hashSecret).toString('hex'),
      scopes,
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + input.durationMinutes * 60_000).toISOString(),
      revokedAt: null,
      lastUsedAt: null,
    };
    this.state.keys.push(key);
    try {
      this.persist();
    } catch (error) {
      this.state.keys.pop();
      throw error;
    }
    return { key: this.keyView(key), token };
  }

  revokeKey(id: string): McpAccessKeyView {
    const key = this.state.keys.find((item) => item.id === id);
    if (!key) throw new McpAccessError('NOT_FOUND', 'Chave de acesso MCP não encontrada.', 404);
    if (key.revokedAt) throw new McpAccessError('CONFLICT', 'Esta chave de acesso MCP já foi revogada.', 409);
    key.revokedAt = this.now().toISOString();
    try {
      this.persist();
    } catch (error) {
      key.revokedAt = null;
      throw error;
    }
    return this.keyView(key);
  }

  authenticateToken(token: string): AuthPrincipal | null {
    const match = /^sk_mcp_([0-9a-f-]{36})_([A-Za-z0-9_-]{43})$/.exec(token);
    if (!match || !KEY_ID_PATTERN.test(match[1])) return null;
    const key = this.state.keys.find((item) => item.id === match[1]);
    if (!key) return null;
    const expected = Buffer.from(key.digest, 'hex');
    const presented = tokenDigest(token, this.hashSecret);
    if (expected.length !== presented.length || !timingSafeEqual(expected, presented)) return null;
    if (this.keyStatus(key) !== 'active') return null;
    const connection = this.connectionById(key.connectionId);
    if (!PLAN_CATALOG[connection.planId].remoteMcp) return null;

    const nowMs = this.now().getTime();
    const previousLastUsed = key.lastUsedAt;
    if (!key.lastUsedAt || nowMs - Date.parse(key.lastUsedAt) >= 60_000) {
      key.lastUsedAt = new Date(nowMs).toISOString();
      try {
        this.persist();
      } catch {
        key.lastUsedAt = previousLastUsed;
        return null;
      }
    }
    return {
      principalId: `mcp-key:${connection.tenantId}:${key.id}`,
      tenantId: connection.tenantId,
      roles: [REMOTE_CLIENT_ROLE],
      scopes: [...key.scopes],
      tokenId: key.id,
    };
  }
}
