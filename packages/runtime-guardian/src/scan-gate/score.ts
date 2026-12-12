/**
 * @file packages/runtime-guardian/src/scan-gate/score.ts
 * @description Suspicion scores that halve every 10 minutes, plus the enumeration-burst detector.
 */

import { GATE_LEVELS, levelForScore } from './levels.js';

const HALF_LIFE_MS = 10 * 60_000;
const BURST_WINDOW_MS = 60_000;
const BURST_PATHS = 30;

interface Decaying {
  value: number;
  at: number;
}

interface Burst {
  start: number;
  total: number;
  notFound: number;
  paths: Set<string>;
  fired: boolean;
}

function decayed(item: Decaying, now: number): number {
  const elapsed = now - item.at;
  return elapsed <= 0 ? item.value : item.value * 0.5 ** (elapsed / HALF_LIFE_MS);
}

export class DecayingScores {
  private readonly scores = new Map<string, Decaying>();
  private readonly bursts = new Map<string, Burst>();

  constructor(private readonly now: () => number, private readonly capacity: number) {}

  get size(): number {
    return this.scores.size;
  }

  /** Whether a new subject can still be tracked after pruning. */
  hasRoomFor(key: string): boolean {
    if (this.scores.has(key) || this.scores.size < this.capacity) return true;
    this.prune(0.05);
    return this.scores.size < this.capacity;
  }

  add(key: string, points: number): number {
    const now = this.now();
    const item = this.scores.get(key) ?? { value: 0, at: now };
    item.value = decayed(item, now) + points;
    item.at = now;
    this.scores.set(key, item);
    return item.value;
  }

  get(key: string): number {
    const item = this.scores.get(key);
    return item ? decayed(item, this.now()) : 0;
  }

  /** True once per 60 s window when the subject asks for more than 30 paths, most of them 404. */
  burst(key: string, path: string, notFound: boolean): boolean {
    const now = this.now();
    let item = this.bursts.get(key);
    if (!item || now - item.start > BURST_WINDOW_MS) {
      item = { start: now, total: 0, notFound: 0, paths: new Set(), fired: false };
      this.bursts.set(key, item);
    }
    item.total += 1;
    if (notFound) item.notFound += 1;
    if (item.paths.size <= BURST_PATHS) item.paths.add(path);
    if (!item.fired && item.paths.size > BURST_PATHS && item.notFound * 2 > item.total) {
      item.fired = true;
      return true;
    }
    return false;
  }

  prune(floor = 0.05): void {
    const now = this.now();
    for (const [key, item] of this.scores) if (decayed(item, now) < floor) this.scores.delete(key);
    for (const [key, item] of this.bursts) if (now - item.start > BURST_WINDOW_MS) this.bursts.delete(key);
  }

  /** Tracked subjects per ladder level (aggregates only, no keys). */
  levelCounts(): number[] {
    const now = this.now();
    const counts = GATE_LEVELS.map(() => 0);
    for (const item of this.scores.values()) counts[levelForScore(decayed(item, now)).index] += 1;
    return counts;
  }
}
