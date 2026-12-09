// Network guard: every outbound connection made by the audit engine goes
// through here. It protects the machine running the audit from SSRF and DNS
// rebinding by (1) refusing hosts that resolve to non-public addresses and
// (2) pinning each host to the vetted address for the rest of the run, so a
// second DNS answer can never redirect a later request somewhere else.

import net from 'node:net';
import dnsNode from 'node:dns';
import { domainToASCII } from 'node:url';

const V4_BLOCKED = [
  ['0.0.0.0', 8, 'unspecified'],
  ['10.0.0.0', 8, 'private'],
  ['100.64.0.0', 10, 'carrier-grade-nat'],
  ['127.0.0.0', 8, 'loopback'],
  ['169.254.0.0', 16, 'link-local'],
  ['172.16.0.0', 12, 'private'],
  ['192.0.0.0', 24, 'reserved'],
  ['192.0.2.0', 24, 'documentation'],
  ['192.88.99.0', 24, 'reserved'],
  ['192.168.0.0', 16, 'private'],
  ['198.18.0.0', 15, 'benchmarking'],
  ['198.51.100.0', 24, 'documentation'],
  ['203.0.113.0', 24, 'documentation'],
  ['224.0.0.0', 4, 'multicast'],
  ['240.0.0.0', 4, 'reserved'],
];

// Inside 2000::/3 (global unicast) these ranges are still not public hosts.
const V6_BLOCKED = [
  ['2001::', 23, 'reserved'], // IETF protocol assignments incl. Teredo
  ['2001:db8::', 32, 'documentation'],
  ['2002::', 16, '6to4'],
  ['3fff::', 20, 'documentation'],
];

function v4ToInt(ip) {
  return ip.split('.').reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0;
}

function inV4(ip, base, prefix) {
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  return (v4ToInt(ip) & mask) === (v4ToInt(base) & mask);
}

function expandV6(ip) {
  let address = ip.split('%')[0].toLowerCase();
  let tailV4 = null;
  const lastColon = address.lastIndexOf(':');
  if (address.includes('.')) {
    tailV4 = address.slice(lastColon + 1);
    const n = v4ToInt(tailV4);
    address = `${address.slice(0, lastColon + 1)}${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }
  const [head, tail] = address.split('::');
  const headParts = head ? head.split(':') : [];
  const tailParts = tail !== undefined && tail !== '' ? tail.split(':') : [];
  const missing = tail === undefined ? 0 : 8 - headParts.length - tailParts.length;
  const groups = [...headParts, ...Array(Math.max(0, missing)).fill('0'), ...tailParts].map((g) => parseInt(g || '0', 16));
  return groups.length === 8 && groups.every((g) => Number.isInteger(g) && g >= 0 && g <= 0xffff) ? groups : null;
}

function inV6(groups, base, prefix) {
  const baseGroups = expandV6(base);
  let bits = prefix;
  for (let i = 0; i < 8 && bits > 0; i++) {
    const take = Math.min(16, bits);
    const mask = (0xffff << (16 - take)) & 0xffff;
    if ((groups[i] & mask) !== (baseGroups[i] & mask)) return false;
    bits -= take;
  }
  return true;
}

/**
 * Classify an IP literal.
 * @returns {{ip: string, family: 4|6|0, public: boolean, kind: string}}
 */
export function classifyIp(ip) {
  const family = net.isIP(ip.split('%')[0]);
  if (family === 4) {
    for (const [base, prefix, kind] of V4_BLOCKED) {
      if (inV4(ip, base, prefix)) return { ip, family, public: false, kind };
    }
    return { ip, family, public: true, kind: 'public' };
  }
  if (family === 6) {
    const groups = expandV6(ip);
    if (!groups) return { ip, family: 0, public: false, kind: 'invalid' };
    const embedded = (hi, lo) => `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
    // IPv4-mapped (::ffff:0:0/96) and NAT64 (64:ff9b::/96): judge the embedded IPv4 address.
    if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
      const inner = classifyIp(embedded(groups[6], groups[7]));
      return { ip, family, public: inner.public, kind: inner.public ? 'public' : `mapped-${inner.kind}` };
    }
    if (groups[0] === 0x64 && groups[1] === 0xff9b && groups.slice(2, 6).every((g) => g === 0)) {
      const inner = classifyIp(embedded(groups[6], groups[7]));
      return { ip, family, public: inner.public, kind: inner.public ? 'public' : `nat64-${inner.kind}` };
    }
    // Everything outside global unicast space (loopback, ULA, link-local, multicast, ...).
    if (!inV6(groups, '2000::', 3)) {
      let kind = 'reserved';
      if (groups.every((g) => g === 0)) kind = 'unspecified';
      else if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) kind = 'loopback';
      else if (inV6(groups, 'fc00::', 7)) kind = 'private';
      else if (inV6(groups, 'fe80::', 10)) kind = 'link-local';
      else if (inV6(groups, 'ff00::', 8)) kind = 'multicast';
      return { ip, family, public: false, kind };
    }
    for (const [base, prefix, kind] of V6_BLOCKED) {
      if (inV6(groups, base, prefix)) return { ip, family, public: false, kind };
    }
    return { ip, family, public: true, kind: 'public' };
  }
  return { ip, family: 0, public: false, kind: 'invalid' };
}

export class GuardError extends Error {
  constructor(code, message, detail = {}) {
    super(message);
    this.name = 'GuardError';
    this.code = code;
    Object.assign(this, detail);
  }
}

/** Convert a hostname to its ASCII (punycode) form; returns '' when invalid. */
export function toAsciiHost(host) {
  const h = String(host).trim().replace(/\.$/, '').toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) return net.isIPv6(h.slice(1, -1)) ? h.slice(1, -1) : '';
  if (net.isIP(h)) return h;
  if (h === '' || h.length > 253 || /[\s/\\@#?]/.test(h)) return '';
  const ascii = domainToASCII(h);
  if (!ascii || !/^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$/.test(ascii)) return '';
  return ascii;
}

export class NetGuard {
  /**
   * @param {object} options
   * @param {import('./dns-client.mjs').Resolver} [options.resolver]
   * @param {boolean} [options.allowPrivate] permit non-public addresses (opt-in; for staging/intranet you own)
   * @param {number[]} [options.allowedPorts] ports redirects may target
   */
  constructor({ resolver = null, allowPrivate = false, allowedPorts = [80, 443], osLookup = true, allowAddresses = [], mapPort = null } = {}) {
    this.resolver = resolver;
    this.allowPrivate = allowPrivate;
    this.allowedPorts = new Set(allowedPorts);
    this.osLookup = osLookup;
    // Test hooks: individually permitted addresses, and a (host, port) → port
    // mapping so a local mock can stand in for the standard ports.
    this.allowAddresses = new Set(allowAddresses);
    this.mapPort = mapPort ?? ((_host, port) => port);
    this.pinned = new Map();
  }

  checkAddress(ip, host = ip) {
    const info = classifyIp(ip);
    if (info.family === 0) throw new GuardError('invalid-address', `Invalid IP address for ${host}`, { host });
    if (!info.public && !this.allowPrivate && !this.allowAddresses.has(ip)) {
      throw new GuardError(
        'blocked-address',
        `${host} resolves to a non-public address (${info.kind}); refusing to connect`,
        { host, address: ip, kind: info.kind },
      );
    }
    return info;
  }

  /**
   * Resolve a host once, vet every address, and pin the result.
   * @returns {Promise<{host: string, address: string, family: 4|6, addresses: object[], cnames: object[]}>}
   */
  async resolve(hostInput) {
    const host = toAsciiHost(hostInput);
    if (!host) throw new GuardError('invalid-host', `Invalid host name: ${String(hostInput).slice(0, 80)}`);
    if (!this.pinned.has(host)) this.pinned.set(host, this.#resolve(host));
    return this.pinned.get(host);
  }

  async #resolve(host) {
    if (net.isIP(host)) {
      const info = this.checkAddress(host);
      return { host, address: host, family: info.family, addresses: [{ address: host, family: info.family }], cnames: [] };
    }
    let addresses = [];
    let cnames = [];
    let resolverFailed = !this.resolver;
    if (this.resolver) {
      const [a, aaaa] = await Promise.all([this.resolver.lookup(host, 'A'), this.resolver.lookup(host, 'AAAA')]);
      cnames = a.cnames.length ? a.cnames : aaaa.cnames;
      addresses = [
        ...a.records.map((r) => ({ address: r.address, family: 4 })),
        ...aaaa.records.map((r) => ({ address: r.address, family: 6 })),
      ];
      // Either lookup failing leaves the picture incomplete: with no address in hand
      // that is "could not resolve", not evidence that the name has no address.
      resolverFailed = a.status === 'error' || aaaa.status === 'error';
      if (addresses.length === 0 && !resolverFailed && (a.status === 'nxdomain' || aaaa.status === 'nxdomain')) {
        throw new GuardError('unresolvable', `${host} does not exist in DNS (NXDOMAIN)`, { host, cnames, dnsStatus: 'nxdomain' });
      }
    }
    if (addresses.length === 0 && resolverFailed && this.osLookup) {
      try {
        const found = await dnsNode.promises.lookup(host, { all: true, verbatim: true });
        addresses = found.map((f) => ({ address: f.address, family: f.family }));
      } catch {
        /* handled below */
      }
    }
    if (addresses.length === 0) {
      throw new GuardError('unresolvable', resolverFailed ? `${host} could not be resolved (DNS lookup failed)` : `${host} has no A or AAAA record`, { host, cnames, dnsStatus: resolverFailed ? 'error' : 'nodata' });
    }
    // Refuse the host if ANY address is non-public: a mixed answer is the
    // classic shape of a rebinding attempt.
    for (const entry of addresses) this.checkAddress(entry.address, host);
    const chosen = addresses.find((a) => a.family === 4) ?? addresses[0];
    return { host, address: chosen.address, family: chosen.family, addresses, cnames };
  }

  /** Validate a URL before fetching it. Throws GuardError when it must not be requested. */
  checkUrl(url, { allowAnyPort = false } = {}) {
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      throw new GuardError('blocked-scheme', `Unsupported URL scheme: ${url.protocol}`);
    }
    const port = url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80;
    if (!allowAnyPort && !this.allowedPorts.has(port)) {
      throw new GuardError('blocked-port', `Refusing to connect to port ${port}`, { port });
    }
    return port;
  }

  /** `lookup` implementation for net/tls/http that always answers with the pinned address. */
  static pinnedLookup(address, family) {
    return (_hostname, options, callback) => {
      const cb = typeof options === 'function' ? options : callback;
      if (typeof options === 'object' && options?.all) cb(null, [{ address, family }]);
      else cb(null, address, family);
    };
  }
}
