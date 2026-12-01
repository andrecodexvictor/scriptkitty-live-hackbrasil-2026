import { createHash, createHmac, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';

const label = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/);
export const DefensePolicySchema = z
  .object({
    tenantId: label,
    serviceId: label,
    version: label,
    mode: z.enum(['OBSERVE', 'LAB_ENFORCE']).default('OBSERVE'),
    identityMode: z.enum(['SESSION', 'DIRECT_IP', 'SESSION_AND_DIRECT_IP']).default('SESSION'),
    postgresDatabase: label.optional(),
    correlationSeconds: z.number().int().min(1).max(300).default(60),
    blockSeconds: z.number().int().min(1).max(300).default(30),
    reviewAfterEpisodes: z.number().int().min(2).max(50).default(2),
  })
  .strict();
export type DefensePolicy = z.infer<typeof DefensePolicySchema>;

const sourceValue = z.string().min(1).max(128);
export const DefenseSourceSchema = z.union([
  z.object({ kind: z.enum(['SESSION', 'DIRECT_IP']), value: sourceValue }).strict(),
  z.object({ kind: z.literal('SESSION_AND_DIRECT_IP'), value: sourceValue, peerIp: sourceValue }).strict(),
]);
export type DefenseSource = z.infer<typeof DefenseSourceSchema>;
export const DefenseSignalSchema = z.enum(['DECOY_TOUCHED', 'POLICY_DENIED', 'POSTGRES_PRIVILEGE_DENIED']);
export type DefenseSignal = z.infer<typeof DefenseSignalSchema>;
export const DefenseEventSchema = z
  .object({
    source: DefenseSourceSchema,
    eventId: z.string().uuid(),
    observedAt: z.number().int().nonnegative().safe(),
  })
  .strict();

const retentionMs = 7 * 24 * 60 * 60 * 1000;
const ActionSchema = z.enum(['PASS', 'DECOY', 'BLOCK']);
export const DefenseDecisionSchema = z
  .object({
    action: ActionSchema,
    recommendedAction: ActionSchema,
    mode: DefensePolicySchema.shape.mode.removeDefault(),
    retryAfterSeconds: z.number().int().positive().optional(),
  })
  .strict()
  .refine(
    (decision) => decision.recommendedAction !== 'BLOCK' || decision.retryAfterSeconds !== undefined,
    'Blocking decisions require an expiry.',
  );

export const FeedbackSchema = z.enum(['CONFIRMED', 'FALSE_POSITIVE']);
export const EpisodeSchema = z.object({
  id: z.string().uuid(),
  fingerprint: z.string().length(64),
  openedAt: z.number(),
  expiresAt: z.number(),
  peerFingerprint: z.string().length(64).nullable(),
  identityMode: DefensePolicySchema.shape.identityMode.removeDefault(),
  policyVersion: label,
  mode: DefensePolicySchema.shape.mode.removeDefault(),
  decoyEventId: z.string().uuid(),
  denialEventId: z.string().uuid(),
  denialSignal: DefenseSignalSchema,
  episodesInRetention: z.number().int().positive(),
  reviewPriority: z.enum(['ROUTINE', 'ELEVATED', 'REVIEW_POLICY']),
  feedback: FeedbackSchema.nullable(),
  priorFalsePositives: z.number().int().nonnegative(),
});

function normalizedIp(value: string): string {
  const version = isIP(value);
  if (!version || value.includes('%')) throw new Error('Invalid direct socket IP.');
  if (version === 4) return value;
  const host = new URL('http://[' + value + ']').hostname.slice(1, -1);
  const mapped = /^::ffff:([a-f0-9]{1,4}):([a-f0-9]{1,4})$/.exec(host);
  if (!mapped) return host;
  const high = parseInt(mapped[1], 16),
    low = parseInt(mapped[2], 16);
  return [high >> 8, high & 255, low >> 8, low & 255].join('.');
}

/** Company-scoped, transactional memory for trusted runtime sensors. */
export class DefenseMemory {
  private readonly db: DatabaseSync;
  private readonly key: Buffer;
  private policyValue: DefensePolicy;
  private revision: string;

  constructor(
    dbPath: string,
    policy: z.input<typeof DefensePolicySchema>,
    key: Uint8Array,
    private readonly now = Date.now,
  ) {
    if (key.length < 32) throw new Error('Fingerprint key must contain at least 32 bytes.');
    this.key = Buffer.from(key);
    this.policyValue = Object.freeze(DefensePolicySchema.parse(policy));
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA foreign_keys=ON;
      PRAGMA busy_timeout=3000;
      PRAGMA journal_mode=WAL;
      CREATE TABLE IF NOT EXISTS defense_policies (
        tenant TEXT, service TEXT, digest TEXT NOT NULL, generation TEXT NOT NULL, PRIMARY KEY (tenant,service)
      );
      CREATE TABLE IF NOT EXISTS defense_events (
        tenant TEXT, service TEXT, event_id TEXT, revision TEXT NOT NULL, fingerprint TEXT NOT NULL,
        peer_fingerprint TEXT, signal TEXT NOT NULL, eligible INTEGER NOT NULL, observed INTEGER NOT NULL, received INTEGER NOT NULL,
        PRIMARY KEY (tenant, service, event_id)
      );
      CREATE INDEX IF NOT EXISTS defense_match ON defense_events (tenant,service,revision,fingerprint,observed DESC);
      CREATE INDEX IF NOT EXISTS defense_telemetry ON defense_events (tenant,service,received);
      CREATE INDEX IF NOT EXISTS defense_events_retention ON defense_events (received);
      CREATE TABLE IF NOT EXISTS defense_episodes (
        id TEXT PRIMARY KEY, tenant TEXT NOT NULL, service TEXT NOT NULL, revision TEXT NOT NULL,
        fingerprint TEXT NOT NULL, peer_fingerprint TEXT, identity_mode TEXT NOT NULL, opened INTEGER NOT NULL, expires INTEGER NOT NULL,
        policy_version TEXT NOT NULL, mode TEXT NOT NULL, decoy_id TEXT NOT NULL, denial_id TEXT NOT NULL, denial_signal TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS defense_reviews (
        episode_id TEXT PRIMARY KEY REFERENCES defense_episodes(id) ON DELETE CASCADE,
        verdict TEXT NOT NULL, reviewed INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS defense_latest ON defense_episodes (tenant,service,revision,fingerprint,expires DESC);
      CREATE INDEX IF NOT EXISTS defense_peer ON defense_episodes (tenant,service,revision,peer_fingerprint,expires DESC);
      CREATE INDEX IF NOT EXISTS defense_history ON defense_episodes (tenant,service,fingerprint,opened DESC);
      CREATE INDEX IF NOT EXISTS defense_recent ON defense_episodes (tenant,service,opened DESC);
      CREATE INDEX IF NOT EXISTS defense_episodes_retention ON defense_episodes (opened);
    `);
    this.revision = this.activate(this.policy);
    this.prune();
  }

  get policy() {
    return this.policyValue;
  }
  private get scope() {
    return [this.policy.tenantId, this.policy.serviceId];
  }
  private activate(policy: DefensePolicy) {
    const digest = createHash('sha256').update(JSON.stringify(policy)).digest('hex');
    const row = this.db
      .prepare(
        `INSERT INTO defense_policies (tenant,service,digest,generation) VALUES (?,?,?,?)
      ON CONFLICT(tenant,service) DO UPDATE SET digest=excluded.digest,
        generation=CASE WHEN digest=excluded.digest THEN generation ELSE excluded.generation END
      RETURNING generation`,
      )
      .get(policy.tenantId, policy.serviceId, digest, randomUUID());
    return String(row!.generation);
  }

  reload(input: unknown) {
    const next = DefensePolicySchema.parse(input);
    if (next.tenantId !== this.policy.tenantId || next.serviceId !== this.policy.serviceId) {
      throw new Error('Changing the configured tenant or service requires a separate instance.');
    }
    this.revision = this.activate(next);
    this.policyValue = Object.freeze(next);
  }

  private fingerprints(input: DefenseSource) {
    const source = DefenseSourceSchema.parse(input);
    const digest = (kind: 'SESSION' | 'DIRECT_IP', value: string) =>
      createHmac('sha256', this.key)
        .update(JSON.stringify(['scriptkitty.hub.v1', ...this.scope, kind, value]))
        .digest('hex');
    if (this.policy.identityMode === 'SESSION_AND_DIRECT_IP') {
      if (source.kind === 'DIRECT_IP')
        return { primary: null, peer: digest('DIRECT_IP', normalizedIp(source.value)) };
      if (source.kind === 'SESSION_AND_DIRECT_IP')
        return {
          primary: digest('SESSION', source.value),
          peer: digest('DIRECT_IP', normalizedIp(source.peerIp)),
        };
    } else if (source.kind === this.policy.identityMode) {
      return {
        primary: digest(source.kind, source.kind === 'SESSION' ? source.value : normalizedIp(source.value)),
        peer: null,
      };
    }
    throw new Error('Source kind differs from company policy.');
  }

  private decision(recommendation: z.infer<typeof ActionSchema>, ttl = 0) {
    return {
      mode: this.policy.mode,
      recommendedAction: recommendation,
      action: this.policy.mode === 'LAB_ENFORCE' ? recommendation : ('PASS' as const),
      ...(ttl > 0 ? { retryAfterSeconds: Math.ceil(ttl / 1000) } : {}),
    };
  }

  private activeTtl(primary: string | null, peer: string | null, now: number) {
    const row = this.db
      .prepare(
        `SELECT max(e.expires) AS expires FROM defense_episodes e
      LEFT JOIN defense_reviews r ON r.episode_id=e.id WHERE tenant=? AND service=? AND revision=?
      AND (fingerprint=? OR peer_fingerprint=?) AND expires>? AND coalesce(r.verdict,'')!='FALSE_POSITIVE'`,
      )
      .get(...this.scope, this.revision, primary, peer, now);
    return Math.max(0, Number(row?.expires ?? 0) - now);
  }

  inspect(source: DefenseSource) {
    const { primary, peer } = this.fingerprints(source);
    const ttl = this.activeTtl(primary, peer, this.now());
    return ttl > 0 ? this.decision('BLOCK', ttl) : this.decision('PASS');
  }

  record(input: z.infer<typeof DefenseEventSchema>, type: DefenseSignal) {
    const event = DefenseEventSchema.parse(input);
    const signal = DefenseSignalSchema.parse(type);
    const { primary, peer } = this.fingerprints(event.source);
    const fallback = signal === 'DECOY_TOUCHED' ? 'DECOY' : 'PASS';
    // After logout the peer can match an existing episode. New paired evidence requires a session.
    if (!primary) {
      const ttl = this.activeTtl(null, peer, this.now());
      return ttl > 0 ? this.decision('BLOCK', ttl) : this.decision(fallback);
    }
    const windowMs = this.policy.correlationSeconds * 1000;
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const now = this.now();
      const existing = this.db
        .prepare(
          'SELECT fingerprint, peer_fingerprint, signal, observed FROM defense_events WHERE tenant=? AND service=? AND event_id=?',
        )
        .get(...this.scope, event.eventId);
      if (
        existing &&
        (existing.fingerprint !== primary ||
          existing.peer_fingerprint !== peer ||
          existing.signal !== signal ||
          existing.observed !== event.observedAt)
      ) {
        throw new Error('Event ID was used for a different observation.');
      }
      if (!existing && (event.observedAt <= now - windowMs || event.observedAt > now + 1000)) {
        throw new Error('Observation outside the active correlation window.');
      }

      const ttlRemaining = this.activeTtl(primary, peer, now);
      let decision = ttlRemaining > 0 ? this.decision('BLOCK', ttlRemaining) : this.decision(fallback);
      if (!existing) {
        this.db
          .prepare(
            'INSERT INTO defense_events (tenant,service,event_id,revision,fingerprint,peer_fingerprint,signal,eligible,observed,received) VALUES (?,?,?,?,?,?,?,?,?,?)',
          )
          .run(
            ...this.scope,
            event.eventId,
            this.revision,
            primary,
            peer,
            signal,
            Number(ttlRemaining === 0),
            event.observedAt,
            now,
          );
        if (ttlRemaining === 0) {
          const last = this.db
            .prepare(
              `SELECT max(expires) AS expiry FROM defense_episodes
            WHERE tenant=? AND service=? AND revision=? AND fingerprint=? AND peer_fingerprint IS ?`,
            )
            .get(...this.scope, this.revision, primary, peer);
          const expiry = Number(last?.expiry ?? 0);
          const other = this.db
            .prepare(
              `SELECT event_id, signal FROM defense_events
            WHERE tenant=? AND service=? AND revision=? AND fingerprint=? AND peer_fingerprint IS ? AND observed>=? AND observed<? AND received>=?
            AND eligible=1 AND (signal='DECOY_TOUCHED') != ? ORDER BY observed DESC, event_id LIMIT 1`,
            )
            .get(
              ...this.scope,
              this.revision,
              primary,
              peer,
              Math.max(expiry, now - windowMs + 1, event.observedAt - windowMs + 1),
              event.observedAt + windowMs,
              expiry,
              Number(signal === 'DECOY_TOUCHED'),
            );
          if (other && event.observedAt >= expiry) {
            const decoy = signal === 'DECOY_TOUCHED';
            const ttl = this.policy.blockSeconds * 1000;
            this.db
              .prepare(
                `INSERT INTO defense_episodes
              (id,tenant,service,revision,fingerprint,peer_fingerprint,identity_mode,opened,expires,policy_version,mode,decoy_id,denial_id,denial_signal)
              VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
              )
              .run(
                randomUUID(),
                ...this.scope,
                this.revision,
                primary,
                peer,
                this.policy.identityMode,
                now,
                now + ttl,
                this.policy.version,
                this.policy.mode,
                decoy ? event.eventId : String(other.event_id),
                decoy ? String(other.event_id) : event.eventId,
                decoy ? String(other.signal) : signal,
              );
            // Deliver the static lure once when the visit itself completes correlation.
            decision = decoy ? this.decision('DECOY') : this.decision('BLOCK', ttl);
          }
        }
      }
      this.db.exec('COMMIT');
      return decision;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  review(episodeId: string, verdict: z.infer<typeof FeedbackSchema>) {
    z.string().uuid().parse(episodeId);
    FeedbackSchema.parse(verdict);
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const episode = this.db
        .prepare(
          `SELECT e.id,r.verdict FROM defense_episodes e
        LEFT JOIN defense_reviews r ON r.episode_id=e.id WHERE tenant=? AND service=? AND e.id=? AND e.opened>=?`,
        )
        .get(...this.scope, episodeId, this.now() - retentionMs);
      if (!episode) throw new Error('Unknown episode in the configured company and service.');
      if (episode.verdict && episode.verdict !== verdict)
        throw new Error('Episode already has a different review.');
      if (!episode.verdict)
        this.db
          .prepare('INSERT INTO defense_reviews (episode_id, verdict, reviewed) VALUES (?,?,?)')
          .run(episodeId, verdict, this.now());
      this.db.exec('COMMIT');
      return { episodeId, verdict };
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  telemetry() {
    return this.db
      .prepare(
        `SELECT signal, count(*) AS total, max(observed) AS lastSeen
      FROM defense_events WHERE tenant=? AND service=? AND received>=? GROUP BY signal ORDER BY signal`,
      )
      .all(...this.scope, this.now() - 3_600_000)
      .map((row) => ({
        signal: DefenseSignalSchema.parse(row.signal),
        total: Number(row.total),
        lastSeen: Number(row.lastSeen),
      }));
  }

  recent(limit = 20) {
    const count = z.number().int().min(1).max(100).parse(limit);
    const cutoff = this.now() - retentionMs;
    return this.db
      .prepare(
        `SELECT e.*, r.verdict,
      (SELECT count(*) FROM defense_episodes h WHERE h.tenant=e.tenant AND h.service=e.service
       AND h.fingerprint=e.fingerprint AND h.opened>=? AND h.opened<=e.opened) AS appearances,
      (SELECT count(*) FROM defense_episodes h JOIN defense_reviews f ON f.episode_id=h.id
       WHERE h.tenant=e.tenant AND h.service=e.service AND h.fingerprint=e.fingerprint AND f.verdict='FALSE_POSITIVE'
       AND h.opened>=? AND f.reviewed<=e.opened AND h.id!=e.id) AS prior_false
      FROM defense_episodes e LEFT JOIN defense_reviews r ON r.episode_id=e.id WHERE tenant=? AND service=? AND opened>=? ORDER BY opened DESC,id LIMIT ?`,
      )
      .all(cutoff, cutoff, ...this.scope, cutoff, count)
      .map((row) =>
        EpisodeSchema.parse({
          id: row.id,
          fingerprint: row.fingerprint,
          peerFingerprint: row.peer_fingerprint,
          identityMode: row.identity_mode,
          openedAt: row.opened,
          expiresAt: row.expires,
          mode: row.mode,
          policyVersion: row.policy_version,
          decoyEventId: row.decoy_id,
          denialEventId: row.denial_id,
          denialSignal: row.denial_signal,
          episodesInRetention: row.appearances,
          feedback: row.verdict,
          priorFalsePositives: row.prior_false,
          reviewPriority:
            Number(row.prior_false) > 0
              ? 'REVIEW_POLICY'
              : Number(row.appearances) >= this.policy.reviewAfterEpisodes
                ? 'ELEVATED'
                : 'ROUTINE',
        }),
      );
  }

  prune() {
    const cutoff = this.now() - retentionMs;
    this.db.prepare('DELETE FROM defense_events WHERE received < ?').run(cutoff);
    this.db.prepare('DELETE FROM defense_episodes WHERE opened < ?').run(cutoff);
  }

  close() {
    this.db.close();
  }
}
