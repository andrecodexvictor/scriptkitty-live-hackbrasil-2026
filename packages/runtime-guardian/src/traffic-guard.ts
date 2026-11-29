import { createHmac } from 'node:crypto';
import { performance } from 'node:perf_hooks';

export interface TrustedTrafficIdentity {
  tenantId: string;
  serviceId: string;
  subjectId: string;
}

export interface TrafficGuardOptions {
  fingerprintKey: Uint8Array;
  mode?: 'OBSERVE' | 'LAB_ENFORCE';
  correlationWindowMs?: number;
  blockMs?: number;
  capacity?: number;
  now?: () => number;
}

type TrafficAction = 'PASS' | 'DECOY' | 'BLOCK';
type Signal = 'DECOY_TOUCHED' | 'POLICY_DENIED';

export interface TrafficDecision {
  action: TrafficAction;
  recommendedAction: TrafficAction;
  fingerprint?: string;
  signals: Signal[];
  retryAfterSeconds?: number;
  atCapacity?: true;
}

interface SourceState {
  expiresAt: number;
  signals: Set<Signal>;
  blockedUntil?: number;
}

function boundedInteger(value: number, minimum: number, maximum: number, label: string): number {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new RangeError(`${label} must be between ${minimum} and ${maximum}.`);
  }
  return value;
}

/** Correlates application-owned signals. Identity must come from server-side authentication. */
export class RuntimeTrafficGuard {
  private readonly key: Buffer;
  private readonly mode: NonNullable<TrafficGuardOptions['mode']>;
  private readonly windowMs: number;
  private readonly blockMs: number;
  private readonly capacity: number;
  private readonly now: () => number;
  private readonly sources = new Map<string, SourceState>();

  constructor(options: TrafficGuardOptions) {
    if (options.fingerprintKey.byteLength < 32) {
      throw new Error('Traffic fingerprinting requires a key of at least 32 bytes.');
    }
    this.key = Buffer.from(options.fingerprintKey);
    this.mode = options.mode ?? 'OBSERVE';
    this.windowMs = boundedInteger(options.correlationWindowMs ?? 60_000, 1000, 300_000, 'Correlation window');
    this.blockMs = boundedInteger(options.blockMs ?? 60_000, 1000, 300_000, 'Block duration');
    this.capacity = boundedInteger(options.capacity ?? 1024, 1, 10_000, 'Source capacity');
    this.now = options.now ?? (() => performance.now());
  }

  /** Call after an authoritative application policy decision has denied access. */
  recordPolicyDenial(identity: TrustedTrafficIdentity | undefined): TrafficDecision {
    return this.evaluate(identity, 'POLICY_DENIED');
  }

  inspect(identity: TrustedTrafficIdentity | undefined, decoyRoute = false): TrafficDecision {
    return this.evaluate(identity, decoyRoute ? 'DECOY_TOUCHED' : undefined);
  }

  private evaluate(identity: TrustedTrafficIdentity | undefined, signal?: Signal): TrafficDecision {
    const fallback: TrafficAction = signal === 'DECOY_TOUCHED' ? 'DECOY' : 'PASS';
    const parts = identity && [identity.tenantId, identity.serviceId, identity.subjectId];
    if (!parts || !parts.every((part) => typeof part === 'string' && part.length > 0 && part.length <= 128)) {
      return this.result(fallback, signal ? [signal] : []);
    }

    const fingerprint = createHmac('sha256', this.key)
      .update(JSON.stringify(['scriptkitty.runtime.v1', ...parts]))
      .digest('hex');
    const now = this.now();
    let state = this.sources.get(fingerprint);
    if (state && state.expiresAt <= now) {
      this.sources.delete(fingerprint);
      state = undefined;
    }

    if (state?.blockedUntil !== undefined) {
      return {
        ...this.result('BLOCK', [...state.signals], fingerprint),
        retryAfterSeconds: Math.ceil((state.blockedUntil - now) / 1000),
      };
    }
    if (!signal) return this.result('PASS', [...(state?.signals ?? [])]);

    if (!state) {
      if (this.sources.size >= this.capacity) {
        for (const [key, entry] of this.sources) {
          if (entry.expiresAt <= now) this.sources.delete(key);
        }
      }
      if (this.sources.size >= this.capacity) {
        return { ...this.result(fallback, [signal]), atCapacity: true };
      }
      state = { expiresAt: now + this.windowMs, signals: new Set() };
      this.sources.set(fingerprint, state);
    }

    state.signals.add(signal);
    if (state.signals.has('DECOY_TOUCHED') && state.signals.has('POLICY_DENIED')) {
      state.blockedUntil = now + this.blockMs;
      state.expiresAt = state.blockedUntil;
      return { ...this.result('BLOCK', [...state.signals], fingerprint), retryAfterSeconds: Math.ceil(this.blockMs / 1000) };
    }
    return this.result(fallback, [...state.signals], fingerprint);
  }

  private result(recommendedAction: TrafficAction, signals: Signal[], fingerprint?: string): TrafficDecision {
    return {
      action: this.mode === 'LAB_ENFORCE' ? recommendedAction : 'PASS',
      recommendedAction,
      signals,
      ...(fingerprint ? { fingerprint } : {}),
    };
  }
}
