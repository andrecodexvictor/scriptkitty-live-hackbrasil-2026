/**
 * @file packages/runtime-guardian/src/scan-gate/subject.ts
 * @description Who is asking, as pseudonyms. Authenticated sessions are correlated by an HMAC of
 * tenant, service and subject (IP and User-Agent stay out, as in the Runtime Guardian). A network
 * address counts only for unauthenticated traffic, and only when the caller took it from a proxy
 * it trusts. Anything else shares one bucket that is scored and never exempt (fail closed).
 */

import { createHmac } from 'node:crypto';
import { BlockList, isIP } from 'node:net';
import type { TrustedTrafficIdentity } from '../traffic-guard.js';

export type GateSubject =
  | { kind: 'session'; identity: TrustedTrafficIdentity }
  | { kind: 'network'; address: string }
  | { kind: 'unattributed' };

export interface SubjectKeys {
  kind: GateSubject['kind'];
  /** Key the score and restrictions are tracked under. */
  scoreKey: string;
  /** Key challenges and passes are bound to (a network block for addresses). */
  bindKey: string;
  /** Plain address, only for allowlist checks; never stored or returned. */
  address?: string;
}

function expandV6(address: string): string[] {
  let text = address;
  const v4 = /(\d{1,3}(?:\.\d{1,3}){3})$/.exec(text);
  if (v4) {
    const [a, b, c, d] = v4[1].split('.').map(Number);
    text = `${text.slice(0, -v4[1].length)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head, tail] = text.split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const fill = text.includes('::') ? Array<string>(8 - left.length - right.length).fill('0') : [];
  return [...left, ...fill, ...right].map((part) => part.padStart(4, '0'));
}

/** Normalizes a header value to a bare address: strips brackets and IPv4-mapped prefixes. */
export function parseAddress(raw: string): string | undefined {
  let value = raw.trim();
  if (value.startsWith('[') && value.includes(']')) value = value.slice(1, value.indexOf(']'));
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(value);
  if (mapped) value = mapped[1];
  return isIP(value) ? value.toLowerCase() : undefined;
}

/** One subscriber: the IPv4 address or the IPv6 /64. */
function clientOf(address: string): string {
  return isIP(address) === 6 ? `${expandV6(address).slice(0, 4).join(':')}::/64` : address;
}

/** Neighbours: /24 for IPv4, /48 for IPv6. A pass stays valid when a phone changes address inside it. */
function blockOf(address: string): string {
  return isIP(address) === 6 ? `${expandV6(address).slice(0, 3).join(':')}::/48` : `${address.split('.').slice(0, 3).join('.')}.0/24`;
}

export function buildCidrList(cidrs: readonly string[]): BlockList {
  const list = new BlockList();
  for (const raw of cidrs) {
    const [address, bits] = raw.trim().split('/');
    const family = isIP(address ?? '');
    if (!family || bits === undefined || !/^\d{1,3}$/.test(bits)) {
      throw new Error(`Invalid CIDR "${raw}"; expected address/bits such as 203.0.113.0/24.`);
    }
    list.addSubnet(address, Number(bits), family === 6 ? 'ipv6' : 'ipv4');
  }
  return list;
}

export function inCidrList(list: BlockList | undefined, address: string | undefined): boolean {
  if (!list || !address) return false;
  return list.check(address, isIP(address) === 6 ? 'ipv6' : 'ipv4');
}

export function subjectKeys(key: Buffer, subject: GateSubject): SubjectKeys {
  const pseudonym = (...parts: string[]) =>
    createHmac('sha256', key).update(JSON.stringify(['scriptkitty.scan-gate.v1', ...parts])).digest('hex');

  if (subject.kind === 'session') {
    const { tenantId, serviceId, subjectId } = subject.identity;
    const valid = [tenantId, serviceId, subjectId].every((p) => typeof p === 'string' && p.length > 0 && p.length <= 128);
    if (valid) {
      const id = pseudonym('session', tenantId, serviceId, subjectId);
      return { kind: 'session', scoreKey: id, bindKey: id };
    }
  }
  if (subject.kind === 'network') {
    const address = parseAddress(subject.address);
    if (address) {
      return {
        kind: 'network',
        scoreKey: pseudonym('network', clientOf(address)),
        bindKey: pseudonym('block', blockOf(address)),
        address,
      };
    }
  }
  const shared = pseudonym('unattributed');
  return { kind: 'unattributed', scoreKey: shared, bindKey: shared };
}
