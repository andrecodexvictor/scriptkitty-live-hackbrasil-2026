const minute = 60000;
const bans = [3600000, 86400000, 604800000];
const ladder = [0, 3, 8, 15, 25, 40];
export function levelFor(score) {
  const level = ladder.findLastIndex((n) => n <= score);
  return { level, bits: [14, 18, 21, 24, 26, 28][level], life: [43200, 7200, 1800, 300, 60, 60][level] };
}
export function trap(path) {
  return /(?:^|\/)(?:\.env(?:\.|$)|\.git(?:\/|$)|\.aws\/|wp-(?:login\.php|admin)|phpmyadmin)|\.(?:sql|bak|sqlite|pem)$/i.test(
    path,
  );
}
export class Reputation {
  clients = new Map();
  networks = new Map();
  stats = { bans: 0, traps: 0, solved: 0, refused: 0, wouldChallenge: 0, challenges: 0 };
  constructor(limit, ban, clock = Date.now, capacity = 8192) {
    this.capacity = capacity;
    this.clock = clock;
    this.limit = limit;
    this.ban = ban;
  }
  prune() {
    const now = this.clock();
    for (const table of [this.clients, this.networks]) {
      for (const [id, row] of table)
        if (now - row.at > 3600000 && now > row.until && now > row.historyUntil) table.delete(id);
    }
  }
  // At capacity, evict the least recently seen row that is not banned, so attackers rotating
  // addresses cannot push new visitors into one shared row. ponytail: O(capacity) scan, only when full.
  evict(map, now) {
    let victim;
    let oldest = Infinity;
    for (const [id, row] of map) {
      if (id !== 'overflow' && row.until <= now && row.at < oldest) {
        oldest = row.at;
        victim = id;
      }
    }
    if (victim === undefined) return false;
    map.delete(victim);
    return true;
  }
  bucket(map, id) {
    const now = this.clock();
    const key = map.has(id) || map.size < this.capacity || this.evict(map, now) ? id : 'overflow';
    let row = map.get(key);
    if (!row) {
      row = {
        score: 0,
        at: now,
        hits: [],
        until: 0,
        strikes: 0,
        historyUntil: 0,
        paths: new Map(),
        burst: 0,
      };
      map.set(key, row);
    }
    row.score *= 2 ** (-Math.max(0, now - row.at) / (10 * minute));
    row.at = now;
    return row;
  }
  track(client) {
    const now = this.clock();
    const local = this.bucket(this.clients, client.key);
    const group = this.bucket(this.networks, client.network);
    const limited = () => {
      local.hits = local.hits.filter((t) => now - t < minute);
      if (local.hits.length >= this.limit) return true;
      local.hits.push(now);
      return false;
    };
    const add = (points) => {
      if (client.allowed || local.until > this.clock()) return;
      local.score += points;
      group.score = Math.min(24.9, group.score + points * 0.1);
      // The shared overflow row is challenged by its score but never banned: a ban would hit every
      // visitor that lands in it.
      if (this.ban && local.score >= 60 && local !== this.clients.get('overflow')) {
        if (local.historyUntil <= now) local.strikes = 0;
        local.until = now + bans[Math.min(2, local.strikes++)];
        local.historyUntil = local.until + 7 * 86400000;
        local.score = 0;
        this.stats.bans++;
      }
    };
    const finish = (status, path) => {
      const points = { 400: 0.5, 401: 0.5, 404: 1, 405: 1, 429: 1, 413: 2 }[status];
      if (points) add(points);
      if (client.allowed) return;
      for (const [k, v] of local.paths) if (now - v.time >= minute) local.paths.delete(k);
      if (local.paths.size < 64) local.paths.set(path.slice(0, 128), { time: now, miss: status === 404 });
      if (
        local.paths.size > 30 &&
        now >= local.burst &&
        [...local.paths.values()].filter((v) => v.miss).length > local.paths.size / 2
      ) {
        local.burst = now + minute;
        add(5);
      }
    };
    return {
      add,
      finish,
      limited,
      get score() {
        return client.allowed ? 0 : Math.max(local.score, group.score);
      },
      get blocked() {
        return local.until > now;
      },
      get retry() {
        return Math.ceil((local.until - now) / 1000);
      },
    };
  }
}
