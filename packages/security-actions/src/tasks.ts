/**
 * @file packages/security-actions/src/tasks.ts
 * @description Turns ChainBreak findings into tracked tasks: one ticket per finding fingerprint,
 * kept per tenant. LAB never constructs a remote delivery adapter.
 */

import {
  fingerprintFinding,
  type FindingSeverity,
  type FindingTicket,
} from '../../adapters/dist/finding-ticket.js';
import type { LinearIssuesConfig } from '../../adapters/dist/linear-issues-adapter.js';
import type { SlackNotifyConfig } from '../../adapters/dist/slack-notify-adapter.js';

export interface IntegrationsOptions {
  linear?: LinearIssuesConfig;
  slack?: SlackNotifyConfig;
}

/** Reads LINEAR_API_KEY, LINEAR_TEAM_ID, LINEAR_REVIEW_STATE_ID, SLACK_BOT_TOKEN and SLACK_CHANNEL_ID. */
export function integrationsFromEnv(env: NodeJS.ProcessEnv = process.env): IntegrationsOptions {
  const value = (name: string) => env[name]?.trim() || undefined;
  return {
    linear: { apiKey: value('LINEAR_API_KEY'), teamId: value('LINEAR_TEAM_ID'), reviewStateId: value('LINEAR_REVIEW_STATE_ID') },
    slack: { botToken: value('SLACK_BOT_TOKEN'), channelId: value('SLACK_CHANNEL_ID') },
  };
}

export interface FindingPathLike {
  pathId: string;
  startIdentity: string;
  edges: Array<{ edgeId: string; to: string; sourceRef: string; dataClassification: string }>;
  violatedPolicyId: string;
  status: string;
  riskRecommendation: string;
  nonTechnicalSummary: string;
}

export interface AnalysisRefLike {
  analysisId: string;
  fixtureId: string;
  inputSha256: string;
}

export type TaskStatus = 'OPEN' | 'FIX_VERIFIED_PENDING_REVIEW';

export interface TaskRecord {
  fingerprint: string;
  severity: FindingSeverity;
  title: string;
  analysisId: string;
  pathId: string;
  status: TaskStatus;
  linear: { identifier: string; url: string } | null;
  updatedAt: string;
}

function shortNode(nodeId: string): string {
  return nodeId.includes(':') ? nodeId.slice(nodeId.indexOf(':') + 1) : nodeId;
}

export function severityOf(recommendation: string): FindingSeverity {
  return recommendation === 'P0' || recommendation === 'P1' || recommendation === 'P2' || recommendation === 'P3'
    ? recommendation
    : 'P2';
}

export function findingFingerprint(tenantId: string, path: Pick<FindingPathLike, 'violatedPolicyId' | 'edges'>): string {
  if (!tenantId?.trim()) throw new Error('A tenant is required for task correlation');
  return fingerprintFinding(['tenant-v1', tenantId, path.violatedPolicyId, ...path.edges.map((e) => e.edgeId)]);
}

/** A route has a stable ticket within one authenticated tenant only. */
export function ticketFromPath(tenantId: string, path: FindingPathLike, analysis: AnalysisRefLike): FindingTicket {
  const hops = [shortNode(path.startIdentity), ...path.edges.map((e) => shortNode(e.to))];
  const restricted = path.edges.find((e) => e.dataClassification === 'RESTRICTED') ?? path.edges[0];
  return {
    fingerprint: findingFingerprint(tenantId, path),
    severity: severityOf(path.riskRecommendation),
    title: hops.join(' → '),
    summary: path.nonTechnicalSummary,
    details: [
      `Status: ${path.status} (rota provada no grafo de política, não exploração)`,
      `Política violada: ${path.violatedPolicyId}`,
      `Referência: ${restricted?.sourceRef ?? '—'}`,
      `Análise: ${analysis.analysisId} (${analysis.fixtureId})`,
      `SHA-256 da entrada: ${analysis.inputSha256}`,
    ],
  };
}

/** Tasks per tenant. A tenant only ever sees fingerprints it synced itself. */
export class TaskRegistry {
  private readonly byTenant = new Map<string, Map<string, TaskRecord>>();

  get(tenantId: string, fingerprint: string): TaskRecord | undefined {
    return this.byTenant.get(tenantId)?.get(fingerprint);
  }

  /** Stores the record; returns true when the fingerprint is new for this tenant. */
  put(tenantId: string, record: TaskRecord): boolean {
    let tasks = this.byTenant.get(tenantId);
    if (!tasks) {
      tasks = new Map();
      this.byTenant.set(tenantId, tasks);
    }
    const isNew = !tasks.has(record.fingerprint);
    tasks.set(record.fingerprint, record);
    return isNew;
  }

  list(tenantId: string): TaskRecord[] {
    return [...(this.byTenant.get(tenantId)?.values() ?? [])].sort((a, b) => a.severity.localeCompare(b.severity) || a.title.localeCompare(b.title));
  }
}

// Credentials are not authorization. Never retain secrets or transport callbacks in LAB.
export function createTaskIntegrations(options: IntegrationsOptions = {}) {
  const state = (configured: boolean) => configured ? 'BLOCKED_IN_LAB' as const : 'NOT_CONFIGURED' as const;
  return {
    integrations: {
      linear: state(Boolean(options.linear?.apiKey && options.linear.teamId)),
      slack: state(Boolean(options.slack?.botToken && options.slack.channelId)),
    },
    registry: new TaskRegistry(),
  };
}
