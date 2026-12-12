import ipaddr from 'ipaddr.js';
import { isIP } from 'node:net';

// Published Cloudflare ingress networks, https://www.cloudflare.com/ips/
const providers = networks(
  '103.21.244.0/22,103.22.200.0/22,103.31.4.0/22,104.16.0.0/13,104.24.0.0/14,108.162.192.0/18,131.0.72.0/22,141.101.64.0/18,162.158.0.0/15,172.64.0.0/13,173.245.48.0/20,188.114.96.0/20,190.93.240.0/20,197.234.240.0/22,198.41.128.0/17,2400:cb00::/32,2405:8100::/32,2405:b500::/32,2606:4700::/32,2803:f800::/32,2a06:98c0::/29,2c0f:f248::/32',
);
function networks(list = '') {
  const ranges = list
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean)
    .map((v) => ipaddr.parseCIDR(v));
  return (ip) => ranges.some(([base, bits]) => ip.kind() === base.kind() && ip.match(base, bits));
}
function parse(value) {
  return typeof value === 'string' && isIP(value) ? ipaddr.process(value) : null;
}

export function attribution(env) {
  const trusted = networks(env.CERBERUS_TRUSTED_PROXIES);
  const exempt = networks(env.CERBERUS_ALLOWLIST);
  const cf = env.CERBERUS_CF_HEADER ?? 'auto';
  return (req) => {
    const direct = parse(req.socket.remoteAddress);
    let ip = direct;
    const forwarded = req.headers['x-forwarded-for'] ?? req.headers['x-real-ip'] ?? '';
    if (direct && trusted(direct)) {
      for (const hop of forwarded.split(',').reverse()) {
        if (!ip || (!trusted(ip) && ip.range() === 'unicast')) break;
        ip = parse(hop.trim());
      }
    }
    const providerHeader = parse(req.headers['cf-connecting-ip']);
    if (
      providerHeader &&
      cf !== 'never' &&
      direct &&
      ((ip && providers(ip)) || (trusted(direct) && (cf === 'always' || ip?.range() !== 'unicast')))
    ) {
      ip = providerHeader;
    }
    if (!ip || (ip.range() !== 'unicast' && !exempt(ip)))
      return { key: 'unattributed', network: 'unattributed', allowed: false };
    const bytes = Buffer.from(ip.toByteArray());
    const v4 = ip.kind() === 'ipv4';
    return {
      key: bytes.subarray(0, v4 ? 4 : 8).toString('hex'),
      network: bytes.subarray(0, v4 ? 3 : 6).toString('hex'),
      allowed: exempt(ip),
    };
  };
}
