import { createHmac, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
export function proofValid(challenge, counter, bits) {
  if (!/^\d{1,16}$/.test(String(counter))) return false;
  const word = createHash('sha256')
    .update(challenge + ':' + counter)
    .digest()
    .readUInt32BE();
  return Math.clz32(word) >= bits;
}
// Spent nonces must be kept until they expire (replay protection), so the store is bounded per
// identity first: one client solving many cheap proofs exhausts its own quota, not everyone's.
const SPENT_PER_IDENTITY = 64;
const SPENT_TOTAL = 200_000;

export class Proofs {
  spent = new Map();
  owners = new Map();
  constructor(secret, clock = Date.now) {
    this.key = secret || randomBytes(32);
    this.clock = clock;
  }
  sign(message) {
    return createHmac('sha256', this.key).update(message).digest('base64url');
  }
  issue(type, identity, level, ttl) {
    const data = [
      type,
      this.sign(identity),
      level,
      this.clock() + ttl * 1000,
      randomBytes(16).toString('hex'),
    ];
    const encoded = Buffer.from(JSON.stringify(data)).toString('base64url');
    return encoded + '.' + this.sign(encoded);
  }
  prune() {
    for (const [nonce, { expires, owner }] of this.spent) {
      if (expires > this.clock()) continue;
      this.spent.delete(nonce);
      const left = this.owners.get(owner) - 1;
      if (left > 0) this.owners.set(owner, left);
      else this.owners.delete(owner);
    }
  }
  valid(token, type, identity, level, consume = false) {
    if (typeof token !== 'string' || token.length > 512) return false;
    const [data, mac, extra] = token.split('.');
    const expected = this.sign(data);
    if (
      extra !== undefined ||
      !mac ||
      Buffer.byteLength(mac) !== expected.length ||
      !timingSafeEqual(Buffer.from(expected), Buffer.from(mac))
    )
      return false;
    const [purpose, binding, strength, expires, nonce] = JSON.parse(
      Buffer.from(data, 'base64url').toString(),
    );
    if (
      type !== purpose ||
      binding !== this.sign(identity) ||
      strength < level ||
      expires <= this.clock() ||
      this.spent.has(nonce)
    )
      return false;
    if (consume || (strength === 5 && purpose === 'pass')) {
      const used = this.owners.get(binding) ?? 0;
      if (used >= SPENT_PER_IDENTITY || this.spent.size >= SPENT_TOTAL) return false;
      this.spent.set(nonce, { expires, owner: binding });
      this.owners.set(binding, used + 1);
    }
    return true;
  }
}
