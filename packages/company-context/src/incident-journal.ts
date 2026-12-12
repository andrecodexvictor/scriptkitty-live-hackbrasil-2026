import { createHash, createHmac, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';

const identifier = z
  .string()
  .max(80)
  .regex(/^[\w.-]+$/);
const duration = z.number().int().min(1).max(300);
const mode = z.enum(['OBSERVE', 'LAB_ENFORCE']);
const identity = z.enum(['SESSION', 'DIRECT_IP', 'SESSION_AND_DIRECT_IP']);
const subject = z.string().min(1).max(128);
const address = z.string().ip();
const week = 604_800_000;

export const DefensePolicySchema = z
  .object({
    tenantId: identifier,
    serviceId: identifier,
    version: identifier,
    mode: mode.default('OBSERVE'),
    identityMode: identity.default('SESSION'),
    postgresDatabase: identifier.optional(),
    correlationSeconds: duration.default(60),
    blockSeconds: duration.default(30),
    reviewAfterEpisodes: z.number().int().min(2).max(50).default(2),
  })
  .strict();
export const DefenseSourceSchema = z.union([
  z.object({ kind: z.literal('SESSION'), value: subject }).strict(),
  z.object({ kind: z.literal('DIRECT_IP'), value: address }).strict(),
  z.object({ kind: z.literal('SESSION_AND_DIRECT_IP'), value: subject, peerIp: address }).strict(),
]);
export const DefenseEventSchema = z
  .object({
    eventId: z.string().uuid(),
    observedAt: z.number().int().safe().nonnegative(),
    source: DefenseSourceSchema,
  })
  .strict();
export const FeedbackSchema = z.enum(['CONFIRMED', 'FALSE_POSITIVE']);
export const DefenseSignalSchema = z.enum(['POLICY_DENIED', 'POSTGRES_PRIVILEGE_DENIED', 'DECOY_TOUCHED']);
const action = z.enum(['PASS', 'BLOCK', 'DECOY']);
export const DefenseDecisionSchema = z
  .object({
    mode,
    recommendedAction: action,
    action,
    retryAfterSeconds: duration.optional(),
  })
  .strict()
  .refine(
    (d) =>
      d.action === (d.mode === 'OBSERVE' ? 'PASS' : d.recommendedAction) &&
      (d.recommendedAction === 'BLOCK') === (d.retryAfterSeconds !== undefined),
  );
export type DefensePolicy = z.output<typeof DefensePolicySchema>;
export type DefenseSource = z.output<typeof DefenseSourceSchema>;
export type DefenseEvent = z.output<typeof DefenseEventSchema>;
export type DefenseSignal = z.output<typeof DefenseSignalSchema>;

function ipKey(ip: string) {
  if (isIP(ip) === 4) return ip;
  const canonical = new URL('https://[' + ip + ']/').hostname.slice(1, -1);
  if (!canonical.startsWith('::ffff:')) return canonical;
  return canonical
    .slice(7)
    .split(':')
    .flatMap((hex) => {
      const word = Number.parseInt(hex, 16);
      return [word >>> 8, word & 255];
    })
    .join('.');
}

// Column names are the persistent pilot format. Only pseudonyms cross this boundary.
const schema = `
  PRAGMA busy_timeout=2000;
  PRAGMA journal_mode=WAL;
  PRAGMA foreign_keys=ON;
  CREATE TABLE IF NOT EXISTS defense_policies(
    tenant TEXT, service TEXT, generation TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(tenant,service));
  CREATE TABLE IF NOT EXISTS defense_events(
    tenant TEXT, service TEXT, event_id TEXT, signal TEXT NOT NULL, fingerprint TEXT NOT NULL,
    peer_fingerprint TEXT, revision TEXT NOT NULL, received INTEGER NOT NULL, observed INTEGER NOT NULL,
    eligible INTEGER NOT NULL, PRIMARY KEY(tenant,service,event_id));
  CREATE TABLE IF NOT EXISTS defense_episodes(
    id TEXT PRIMARY KEY, tenant TEXT NOT NULL, service TEXT NOT NULL, revision TEXT NOT NULL,
    policy_version TEXT NOT NULL, mode TEXT NOT NULL, opened INTEGER NOT NULL, expires INTEGER NOT NULL,
    identity_mode TEXT NOT NULL, fingerprint TEXT NOT NULL, peer_fingerprint TEXT, decoy_id TEXT NOT NULL,
    denial_id TEXT NOT NULL, denial_signal TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS defense_reviews(
    episode_id TEXT PRIMARY KEY REFERENCES defense_episodes(id) ON DELETE CASCADE, reviewed INTEGER NOT NULL, verdict TEXT NOT NULL);
  CREATE INDEX IF NOT EXISTS journal_window ON defense_events(tenant,service,revision,fingerprint,peer_fingerprint,observed);
  CREATE INDEX IF NOT EXISTS journal_hour ON defense_events(tenant,service,received);
  CREATE INDEX IF NOT EXISTS journal_history ON defense_episodes(tenant,service,fingerprint,opened);
  CREATE INDEX IF NOT EXISTS journal_active ON defense_episodes(tenant,service,revision,expires);
  CREATE INDEX IF NOT EXISTS journal_recent ON defense_episodes(tenant,service,opened);
`;
