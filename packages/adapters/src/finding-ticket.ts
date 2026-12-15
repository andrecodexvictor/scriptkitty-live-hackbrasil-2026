/**
 * @file packages/adapters/src/finding-ticket.ts
 * @description Shared shape for a PatchCat finding sent to a task tracker or a chat channel.
 * The fingerprint is stable across analyses of the same route, so a finding maps to one issue.
 */

import { createHash } from 'node:crypto';
import { sanitizeOutput } from './execution-boundary.js';

export type FindingSeverity = 'P0' | 'P1' | 'P2' | 'P3';

export interface FindingTicket {
  /** Stable id of the finding: hash of the tenant, violated policy and route edges. */
  fingerprint: string;
  severity: FindingSeverity;
  title: string;
  summary: string;
  details: string[];
  links?: Array<{ label: string; url: string }>;
  /** Closing line of the issue and the alert. Defaults to the LAB wording. */
  footer?: string;
}

export type NotifyState = 'NOT_CONFIGURED' | 'SENT' | 'ERROR';

/** Marker written into every issue so the tracker can be searched by fingerprint. */
export function fingerprintMarker(fingerprint: string): string {
  return `sk-fp:${fingerprint}`;
}

export function fingerprintFinding(parts: readonly string[]): string {
  return createHash('sha256').update(JSON.stringify(['scriptkitty.finding.v1', ...parts])).digest('hex').slice(0, 24);
}

/** Markdown body with every line passed through secret redaction. */
export function renderTicketMarkdown(ticket: FindingTicket): string {
  const lines = [
    sanitizeOutput(ticket.summary),
    '',
    ...ticket.details.map((d) => `- ${sanitizeOutput(d)}`),
    ...(ticket.links?.length ? ['', ...ticket.links.map((l) => `- [${sanitizeOutput(l.label)}](${l.url})`)] : []),
    '',
    `PatchCat · ${fingerprintMarker(ticket.fingerprint)} · ${sanitizeOutput(ticket.footer ?? 'LAB · revisão humana obrigatória')}`,
  ];
  return lines.join('\n');
}

const HTTPS_URL = /^https:\/\/[A-Za-z0-9.-]+(?::\d+)?(?:\/[^\s]*)?$/;

/** Endpoints are fixed by configuration, never by tool input; only https is accepted. */
export function assertHttpsEndpoint(url: string, label: string): string {
  if (!HTTPS_URL.test(url)) throw new Error(`${label} endpoint must be an https URL, got "${url}".`);
  return url;
}
