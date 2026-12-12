import { createHash, createHmac, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod/v3';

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

export class DefenseMemory {
  private readonly connection: DatabaseSync;
  private readonly secret: Buffer;
  private config: DefensePolicy;
  private readonly scope: [string, string];
  private generation: string;

  constructor(
    path: string,
    policy: z.input<typeof DefensePolicySchema>,
    key: Uint8Array,
    private readonly clock = Date.now,
  ) {
    if (key.byteLength < 32) throw new RangeError('Expected a 256-bit HMAC key');
    this.secret = Buffer.from(key);
    this.config = Object.freeze(DefensePolicySchema.parse(policy));
    this.scope = [this.config.tenantId, this.config.serviceId];
    this.connection = new DatabaseSync(path);
    try {
      this.connection.exec(schema);
      this.generation = this.selectGeneration(this.config);
      this.prune();
    } catch (error) {
      this.close();
      throw error;
    }
  }

  get policy() {
    return this.config;
  }
  close() {
    this.connection.close();
  }
  private transaction<T>(fn: () => T): T {
    this.connection.exec('BEGIN IMMEDIATE');
    try {
      const output = fn();
      this.connection.exec('COMMIT');
      return output;
    } catch (error) {
      this.connection.exec('ROLLBACK');
      throw error;
    }
  }

  private selectGeneration(next: DefensePolicy) {
    return this.transaction(() => {
      const hash = createHash('sha256').update(JSON.stringify(next)).digest('hex');
      const current = this.connection
        .prepare('SELECT digest,generation FROM defense_policies WHERE tenant=? AND service=?')
        .get(...this.scope);
      if (current?.digest === hash) return String(current.generation);
      const epoch = randomUUID();
      this.connection
        .prepare(
          'INSERT OR REPLACE INTO defense_policies(tenant,service,digest,generation) VALUES(?,?,?,?)',
        )
        .run(...this.scope, hash, epoch);
      return epoch;
    });
  }
  reload(input: unknown) {
    const next = DefensePolicySchema.parse(input);
    if (next.tenantId !== this.scope[0] || next.serviceId !== this.scope[1])
      throw new Error('Tenant and service are fixed at startup');
    this.generation = this.selectGeneration(next);
    this.config = Object.freeze(next);
  }

  private keys(input: DefenseSource) {
    const src = DefenseSourceSchema.parse(input);
    const hash = (kind: string, value: string) =>
      createHmac('sha256', this.secret)
        .update(JSON.stringify(['scriptkitty.hub.v1', ...this.scope, kind, value]))
        .digest('hex');
    const session = src.kind === 'DIRECT_IP' ? null : hash('SESSION', src.value);
    const peer =
      src.kind === 'SESSION'
        ? null
        : hash('DIRECT_IP', ipKey(src.kind === 'DIRECT_IP' ? src.value : src.peerIp));
    const pair = this.config.identityMode === 'SESSION_AND_DIRECT_IP';
    if (src.kind !== this.config.identityMode && !(pair && src.kind === 'DIRECT_IP'))
      throw new Error('Identity mode mismatch');
    return pair ? { key: session, peer } : { key: session ?? peer, peer: null };
  }

  private decide(
    recommendedAction: z.infer<typeof action>,
    seconds?: number,
  ): z.infer<typeof DefenseDecisionSchema> {
    const mode = this.config.mode;
    return {
      mode,
      action: mode === 'OBSERVE' ? 'PASS' : recommendedAction,
      recommendedAction,
      ...(seconds ? { retryAfterSeconds: seconds } : {}),
    };
  }
  private restriction(key: string | null, peer: string | null, now: number) {
    const last = this.connection
      .prepare(
        `SELECT MAX(expires) AS until FROM defense_episodes e
      WHERE tenant=? AND service=? AND revision=? AND expires>? AND (fingerprint=? OR peer_fingerprint=?)
      AND NOT EXISTS (SELECT 1 FROM defense_reviews WHERE episode_id=e.id AND verdict='FALSE_POSITIVE')`,
      )
      .get(...this.scope, this.generation, now, key, peer);
    return last?.until ? this.decide('BLOCK', Math.ceil((Number(last.until) - now) / 1000)) : undefined;
  }
  inspect(source: DefenseSource) {
    const { key, peer } = this.keys(source);
    return this.restriction(key, peer, this.clock()) ?? this.decide('PASS');
  }

  record(raw: DefenseEvent, kind: DefenseSignal) {
    const event = DefenseEventSchema.parse(raw);
    const signal = DefenseSignalSchema.parse(kind);
    const { key, peer } = this.keys(event.source);
    const lure = signal === 'DECOY_TOUCHED';
    const base = this.decide(lure ? 'DECOY' : 'PASS');
    return this.transaction(() => {
      const now = this.clock();
      const active = this.restriction(key, peer, now);
      // After logout an address can still be contained, but cannot create new paired evidence.
      if (!key) return active ?? base;
      const existing = this.connection
        .prepare('SELECT * FROM defense_events WHERE tenant=? AND service=? AND event_id=?')
        .get(...this.scope, event.eventId);
      if (existing) {
        if (
          existing.signal !== signal ||
          existing.fingerprint !== key ||
          existing.peer_fingerprint !== peer ||
          existing.observed !== event.observedAt
        )
          throw new Error('ID already used for a different observation');
        return active ?? base;
      }
      const window = this.config.correlationSeconds * 1000;
      const age = now - event.observedAt;
      if (age >= window || age < -1000) throw new Error('Observation outside correlation window');
      const context = [...this.scope, this.generation, key, peer];
      this.connection
        .prepare(
          `INSERT INTO defense_events
        (tenant,service,revision,fingerprint,peer_fingerprint,event_id,signal,observed,received,eligible)
        VALUES(?,?,?,?,?,?,?,?,?,?)`,
        )
        .run(...context, event.eventId, signal, event.observedAt, now, active ? 0 : 1);
      if (active) return active;
      const other = this.connection
        .prepare(
          `SELECT event_id,signal FROM defense_events
        WHERE tenant=? AND service=? AND revision=? AND fingerprint=? AND peer_fingerprint IS ?
        AND eligible=1 AND observed>? AND abs(observed-?)<? AND (signal='DECOY_TOUCHED')<>?
        ORDER BY observed DESC,event_id LIMIT 1`,
        )
        .get(...context, now - window, event.observedAt, window, Number(lure));
      if (!other) return base;
      const last = this.connection
        .prepare(
          `SELECT MAX(expires) AS until FROM defense_episodes
        WHERE tenant=? AND service=? AND revision=? AND fingerprint=? AND peer_fingerprint IS ?`,
        )
        .get(...context);
      if (Number(last?.until) > event.observedAt) return base;
      const policy = this.config;
      const ttl = policy.blockSeconds;
      this.connection
        .prepare(
          `INSERT INTO defense_episodes
        (tenant,service,revision,fingerprint,peer_fingerprint,id,policy_version,mode,identity_mode,opened,expires,decoy_id,denial_id,denial_signal)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
        )
        .run(
          ...context,
          randomUUID(),
          policy.version,
          policy.mode,
          policy.identityMode,
          now,
          now + 1000 * ttl,
          lure ? event.eventId : String(other.event_id),
          lure ? String(other.event_id) : event.eventId,
          lure ? String(other.signal) : signal,
        );
      this.connection
        .prepare(
          `UPDATE defense_events SET eligible=0 WHERE tenant=? AND service=?
        AND revision=? AND fingerprint=? AND peer_fingerprint IS ? AND eligible=1`,
        )
        .run(...context);
      return lure ? base : this.decide('BLOCK', ttl);
    });
  }

  review(id: string, input: z.infer<typeof FeedbackSchema>) {
    const verdict = FeedbackSchema.parse(input);
    const now = this.clock();
    const result = this.connection
      .prepare(
        `INSERT INTO defense_reviews(episode_id,verdict,reviewed)
      SELECT id,?,? FROM defense_episodes WHERE tenant=? AND service=? AND id=? AND opened>=?
      ON CONFLICT(episode_id) DO UPDATE SET verdict=excluded.verdict WHERE verdict=excluded.verdict`,
      )
      .run(verdict, now, ...this.scope, id, now - week);
    if (!result.changes) throw new Error('Missing incident or conflicting review');
    return { episodeId: id, verdict };
  }
  telemetry() {
    return this.connection
      .prepare(
        `SELECT signal,count(*) AS total,max(observed) AS lastSeen
      FROM defense_events WHERE tenant=? AND service=? AND received>=? GROUP BY signal ORDER BY signal`,
      )
      .all(...this.scope, this.clock() - 3600000);
  }
  recent(limit = 20) {
    const since = this.clock() - week;
    return this.connection
      .prepare(
        `WITH history AS (
      SELECT e.*,r.verdict, count(*) OVER (PARTITION BY fingerprint ORDER BY opened,e.rowid) AS visits,
      coalesce(sum(r.verdict='FALSE_POSITIVE') OVER (PARTITION BY fingerprint ORDER BY opened,e.rowid
        ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING),0) AS mistakes
      FROM defense_episodes e LEFT JOIN defense_reviews r ON e.id=r.episode_id
      WHERE e.tenant=? AND e.service=? AND opened>=?)
      SELECT id, fingerprint, peer_fingerprint AS peerFingerprint, policy_version AS policyVersion, mode,
        identity_mode AS identityMode, opened AS openedAt,expires AS expiresAt,decoy_id AS decoyEventId,
        denial_id AS denialEventId,denial_signal AS denialSignal,verdict AS feedback,visits AS episodesInRetention,
        mistakes AS priorFalsePositives, CASE WHEN mistakes>0 THEN 'REVIEW_POLICY'
        WHEN visits>=? THEN 'ELEVATED' ELSE 'ROUTINE' END AS reviewPriority
      FROM history ORDER BY opened DESC,id LIMIT ?`,
      )
      .all(
        ...this.scope,
        since,
        this.config.reviewAfterEpisodes,
        z.number().int().min(1).max(100).parse(limit),
      );
  }
  prune() {
    const cutoff = this.clock() - week;
    this.transaction(() => {
      this.connection.prepare('DELETE FROM defense_events WHERE tenant=? AND service=? AND received<?').run(...this.scope, cutoff);
      this.connection.prepare('DELETE FROM defense_episodes WHERE tenant=? AND service=? AND opened<?').run(...this.scope, cutoff);
    });
  }
}
