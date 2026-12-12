import { createHmac, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
export function proofValid(challenge, counter, bits) {
  if (!/^\d{1,16}$/.test(String(counter))) return false;
  const word = createHash('sha256')
    .update(challenge + ':' + counter)
    .digest()
    .readUInt32BE();
  return Math.clz32(word) >= bits;
}
export class Proofs {
  spent = new Map();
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
    for (const [nonce, expires] of this.spent) if (expires <= this.clock()) this.spent.delete(nonce);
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
      if (this.spent.size >= 20000) return false;
      this.spent.set(nonce, expires);
    }
    return true;
  }
}
