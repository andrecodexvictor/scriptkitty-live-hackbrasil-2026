/**
 * @file packages/adapters/src/linear-issues-adapter.ts
 * @description One Linear issue per PatchCat finding. Creates the issue the first time a
 * fingerprint is seen and comments on it afterwards; can move it to a review state when a fix is
 * verified in the LAB. It never closes an issue: closing stays a human decision.
 * Without an API key and team id the adapter reports NOT_CONFIGURED and sends nothing.
 */

import { sanitizeOutput, withTimeout } from './execution-boundary.js';
import {
  assertHttpsEndpoint,
  fingerprintMarker,
  renderTicketMarkdown,
  type FindingSeverity,
  type FindingTicket,
  type NotifyState,
} from './finding-ticket.js';

export interface LinearIssuesConfig {
  apiKey?: string;
  teamId?: string;
  /** Optional workflow state an issue moves to when its fix is verified in the LAB. */
  reviewStateId?: string;
  endpoint?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export interface LinearIssueRef {
  id: string;
  identifier: string;
  url: string;
}

export type LinearUpsertResult =
  | { state: 'NOT_CONFIGURED' }
  | { state: 'SENT'; action: 'created' | 'commented'; issue: LinearIssueRef }
  | { state: 'ERROR'; error: string };

export interface LinearOpenTask extends LinearIssueRef {
  title: string;
  priority: number;
  stateName: string;
  fingerprint: string | null;
}

/** Linear priority: 1 Urgent, 2 High, 3 Medium, 4 Low. */
export const LINEAR_PRIORITY: Record<FindingSeverity, number> = { P0: 1, P1: 2, P2: 3, P3: 4 };

const FIND_BY_MARKER = `query FindIssue($teamId: ID!, $marker: String!) {
  issues(first: 1, filter: { team: { id: { eq: $teamId } }, description: { contains: $marker } }) {
    nodes { id identifier url }
  }
}`;
const CREATE_ISSUE = `mutation CreateIssue($input: IssueCreateInput!) {
  issueCreate(input: $input) { success issue { id identifier url } }
}`;
const CREATE_COMMENT = `mutation CreateComment($input: CommentCreateInput!) {
  commentCreate(input: $input) { success }
}`;
const MOVE_ISSUE = `mutation MoveIssue($id: String!, $input: IssueUpdateInput!) {
  issueUpdate(id: $id, input: $input) { success }
}`;
const LIST_OPEN = `query OpenTasks($teamId: ID!) {
  issues(first: 50, filter: {
    team: { id: { eq: $teamId } },
    description: { contains: "sk-fp:" },
    state: { type: { nin: ["completed", "canceled"] } }
  }) { nodes { id identifier url title priority description state { name } } }
}`;

export class LinearIssuesAdapter {
  private readonly endpoint: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(private readonly config: LinearIssuesConfig = {}) {
    this.endpoint = assertHttpsEndpoint(config.endpoint ?? 'https://api.linear.app/graphql', 'Linear');
    this.timeoutMs = config.timeoutMs ?? 8_000;
    this.fetchImpl = config.fetchImpl ?? fetch;
  }

  get state(): 'CONFIGURED' | 'NOT_CONFIGURED' {
    return this.config.apiKey && this.config.teamId ? 'CONFIGURED' : 'NOT_CONFIGURED';
  }

  /** Creates the issue for a new fingerprint, or comments on the existing one. */
  async upsert(ticket: FindingTicket, comment?: string): Promise<LinearUpsertResult> {
    if (this.state !== 'CONFIGURED') return { state: 'NOT_CONFIGURED' };
    try {
      const existing = await this.findByFingerprint(ticket.fingerprint);
      if (existing) {
        await this.comment(existing.id, comment ?? `Encontrado de novo pelo PatchCat.\n\n${renderTicketMarkdown(ticket)}`);
        return { state: 'SENT', action: 'commented', issue: existing };
      }
      const data = await this.graphql<{ issueCreate: { success: boolean; issue: LinearIssueRef } }>(CREATE_ISSUE, {
        input: {
          teamId: this.config.teamId,
          title: `[${ticket.severity}] ${sanitizeOutput(ticket.title)}`.slice(0, 250),
          description: renderTicketMarkdown(ticket),
          priority: LINEAR_PRIORITY[ticket.severity],
        },
      });
      if (!data.issueCreate.success) throw new Error('issueCreate returned success=false');
      return { state: 'SENT', action: 'created', issue: data.issueCreate.issue };
    } catch (err) {
      return { state: 'ERROR', error: err instanceof Error ? err.message : String(err) };
    }
  }

  /** Comments that the fix was verified in the LAB and moves the issue to review when configured. */
  async markVerified(fingerprint: string, note: string): Promise<{ state: NotifyState; issue?: LinearIssueRef; error?: string }> {
    if (this.state !== 'CONFIGURED') return { state: 'NOT_CONFIGURED' };
    try {
      const issue = await this.findByFingerprint(fingerprint);
      if (!issue) return { state: 'ERROR', error: `No issue for ${fingerprintMarker(fingerprint)}` };
      await this.comment(issue.id, note);
      if (this.config.reviewStateId) {
        const moved = await this.graphql<{ issueUpdate: { success: boolean } }>(
          MOVE_ISSUE, { id: issue.id, input: { stateId: this.config.reviewStateId } }
        );
        if (!moved.issueUpdate.success) throw new Error('issueUpdate returned success=false');
      }
      return { state: 'SENT', issue };
    } catch (err) {
      return { state: 'ERROR', error: err instanceof Error ? err.message : String(err) };
    }
  }

  async listOpen(): Promise<{ state: NotifyState; tasks: LinearOpenTask[]; error?: string }> {
    if (this.state !== 'CONFIGURED') return { state: 'NOT_CONFIGURED', tasks: [] };
    try {
      const data = await this.graphql<{
        issues: { nodes: Array<LinearIssueRef & { title: string; priority: number; description?: string; state: { name: string } }> };
      }>(LIST_OPEN, { teamId: this.config.teamId });
      const tasks = data.issues.nodes.map((n) => ({
        id: n.id, identifier: n.identifier, url: n.url, title: n.title, priority: n.priority, stateName: n.state.name,
        fingerprint: /sk-fp:([0-9a-f]{24})/.exec(n.description ?? '')?.[1] ?? null,
      }));
      return { state: 'SENT', tasks };
    } catch (err) {
      return { state: 'ERROR', tasks: [], error: err instanceof Error ? err.message : String(err) };
    }
  }

  private async findByFingerprint(fingerprint: string): Promise<LinearIssueRef | undefined> {
    const data = await this.graphql<{ issues: { nodes: LinearIssueRef[] } }>(FIND_BY_MARKER, {
      teamId: this.config.teamId, marker: fingerprintMarker(fingerprint),
    });
    return data.issues.nodes[0];
  }

  private async comment(issueId: string, body: string): Promise<void> {
    const data = await this.graphql<{ commentCreate: { success: boolean } }>(CREATE_COMMENT, { input: { issueId, body: sanitizeOutput(body) } });
    if (!data.commentCreate.success) throw new Error('commentCreate returned success=false');
  }

  private async graphql<T>(query: string, variables: Record<string, unknown>): Promise<T> {
    const response = await withTimeout(
      this.fetchImpl(this.endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: String(this.config.apiKey) },
        body: JSON.stringify({ query, variables }),
      }),
      this.timeoutMs,
      'Linear request'
    );
    const payload = (await response.json()) as { data?: T; errors?: Array<{ message?: string }> };
    if (!response.ok || payload.errors?.length || !payload.data) {
      throw new Error(`Linear API ${response.status}: ${payload.errors?.[0]?.message ?? 'no data'}`);
    }
    return payload.data;
  }
}
