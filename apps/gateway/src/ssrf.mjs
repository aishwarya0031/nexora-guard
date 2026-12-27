import dns from 'node:dns/promises';
import net from 'node:net';

/**
 * SSRF protection for outbound `streamable_http` MCP connections and approval webhooks.
 *
 * Blocks:
 * - Non-http/https schemes and URLs containing embedded userinfo credentials
 * - Loopback (127.0.0.0/8, ::1), unspecified (0.0.0.0/8, ::)
 * - RFC1918 private ranges (10/8, 172.16/12, 192.168/16)
 * - Link-local & cloud metadata (169.254/16, fe80::/10, fd00:ec2::254)
 * - Carrier-grade NAT (100.64/10), multicast, reserved, IPv4-mapped IPv6
 * unless the target hostname is explicitly listed in `allowlist`.
 */

export class SsrfBlockedError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message);
    this.name = 'SsrfBlockedError';
    this.code = 'SSRF_BLOCKED';
    this.statusCode = 400;
  }
}

/**
 * Parses dotted-quad IPv4 into a 32-bit unsigned integer, or null if not IPv4.
 * @param {string} ip
 * @returns {number | null}
 */
function ipv4ToInt(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let out = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    out = (out << 8) | n;
  }
  return out >>> 0;
}

/**
 * Returns true if an IPv4/IPv6 literal falls inside a blocked private/internal/metadata range.
 * @param {string} rawIp
 * @returns {boolean}
 */
export function isBlockedIpAddress(rawIp) {
  const ip = String(rawIp || '').trim().toLowerCase();
  if (!ip) return true;

  // Handle IPv4-mapped IPv6 (`::ffff:127.0.0.1` or `::ffff:7f00:1`)
  if (ip.startsWith('::ffff:')) {
    const rest = ip.slice('::ffff:'.length);
    if (net.isIPv4(rest)) return isBlockedIpAddress(rest);
    // Hex form `::ffff:7f00:0001`
    const hexMatch = rest.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
    if (hexMatch) {
      const hi = parseInt(hexMatch[1], 16);
      const lo = parseInt(hexMatch[2], 16);
      const v4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      return isBlockedIpAddress(v4);
    }
    return true;
  }

  const family = net.isIP(ip);
  if (family === 4) {
    const n = ipv4ToInt(ip);
    if (n === null) return true;
    const a = (n >>> 24) & 255;
    const b = (n >>> 16) & 255;
    if (a === 0) return true; // 0.0.0.0/8 unspecified
    if (a === 10) return true; // 10.0.0.0/8 RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
    if (a >= 224) return true; // multicast + reserved
    return false;
  }

  if (family === 6) {
    if (ip === '::' || ip === '::1') return true;
    if (/^(fc|fd)/i.test(ip)) return true; // fc00::/7 ULA (includes AWS fd00:ec2::254)
    if (/^fe[89ab]/i.test(ip)) return true; // fe80::/10 link-local
    if (/^ff/i.test(ip)) return true; // ff00::/8 multicast
    if (/^2001:db8:/i.test(ip)) return true; // documentation range
    return false;
  }

  return true;
}

/**
 * Validates an outbound URL against SSRF rules including DNS resolution.
 * @param {string} rawUrl
 * @param {{ allowlist?: string[]; lookupFn?: (host: string) => Promise<Array<{ address: string }>>; allowHttp?: boolean }} [opts]
 * @returns {Promise<URL>}
 */
export async function assertSafeOutboundUrl(rawUrl, opts = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    throw new SsrfBlockedError('Invalid outbound URL');
  }

  const allowHttp = opts.allowHttp !== false;
  if (parsed.protocol !== 'https:' && !(allowHttp && parsed.protocol === 'http:')) {
    throw new SsrfBlockedError(`Blocked URL scheme '${parsed.protocol}' (only http/https permitted)`);
  }
  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError('Embedded credentials in outbound URL are forbidden');
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname) {
    throw new SsrfBlockedError('Outbound URL missing hostname');
  }

  const allowlist = new Set((opts.allowlist || []).map((h) => h.trim().toLowerCase()).filter(Boolean));
  if (allowlist.has(hostname)) {
    return parsed;
  }

  if (hostname === 'localhost' || hostname.endsWith('.localhost') || hostname.endsWith('.internal')) {
    throw new SsrfBlockedError(`Blocked internal hostname '${hostname}'`);
  }

  // Literal IP check
  if (net.isIP(hostname) !== 0) {
    if (isBlockedIpAddress(hostname)) {
      throw new SsrfBlockedError(`Blocked private/loopback/metadata IP '${hostname}'`);
    }
    return parsed;
  }

  // Resolve DNS records and reject if ANY address points into a blocked range
  const lookup =
    opts.lookupFn ||
    ((host) => dns.lookup(host, { all: true, verbatim: true }));
  let addresses;
  try {
    addresses = await lookup(hostname);
  } catch {
    throw new SsrfBlockedError(`Unable to resolve outbound hostname '${hostname}'`);
  }
  if (!Array.isArray(addresses) || addresses.length === 0) {
    throw new SsrfBlockedError(`Hostname '${hostname}' resolved to no addresses`);
  }
  for (const entry of addresses) {
    if (isBlockedIpAddress(entry.address)) {
      throw new SsrfBlockedError(`Hostname '${hostname}' resolved to blocked address '${entry.address}'`);
    }
  }
  return parsed;
}
