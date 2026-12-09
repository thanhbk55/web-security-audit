// Minimal DNS stub resolver (UDP with TCP fallback), zero dependencies.
//
// Node's built-in `dns` module cannot query DS/DNSKEY records or expose the
// AD flag and precise response codes, all of which this tool needs to tell
// "record is absent" apart from "could not be verified". This client only
// speaks to recursive resolvers (and, for the consistency check, to a zone's
// own authoritative name servers) using ordinary queries.

import dgram from 'node:dgram';
import net from 'node:net';
import dns from 'node:dns';
import { createHash, randomInt } from 'node:crypto';

export const TYPE = Object.freeze({
  A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28,
  OPT: 41, DS: 43, RRSIG: 46, DNSKEY: 48, CAA: 257,
});
const TYPE_NAME = Object.fromEntries(Object.entries(TYPE).map(([k, v]) => [v, k]));
const RCODE = ['NOERROR', 'FORMERR', 'SERVFAIL', 'NXDOMAIN', 'NOTIMP', 'REFUSED'];

const MAX_UDP_PAYLOAD = 1232;
const MAX_TCP_MESSAGE = 65535;

export class DnsError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'DnsError';
    this.code = code;
  }
}

/** Lower-case a DNS name and strip the trailing dot. */
export function normalizeName(name) {
  return String(name).trim().toLowerCase().replace(/\.$/, '');
}

export function encodeName(name) {
  const clean = normalizeName(name);
  if (clean === '') return Buffer.from([0]);
  const parts = [];
  let total = 1;
  for (const label of clean.split('.')) {
    const bytes = Buffer.from(label, 'latin1');
    if (bytes.length === 0 || bytes.length > 63 || /[^\x21-\x7e]/.test(label)) {
      throw new DnsError('invalid-name', `Invalid DNS name: ${JSON.stringify(name)}`);
    }
    parts.push(Buffer.from([bytes.length]), bytes);
    total += bytes.length + 1;
  }
  if (total > 255) throw new DnsError('invalid-name', 'DNS name is too long');
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

function readName(buf, start) {
  const labels = [];
  let offset = start;
  let end = -1;
  let jumps = 0;
  let octets = 0;
  for (;;) {
    if (offset >= buf.length) throw new DnsError('malformed', 'Truncated name');
    const len = buf[offset];
    if (len === 0) {
      offset += 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= buf.length) throw new DnsError('malformed', 'Truncated pointer');
      if (end < 0) end = offset + 2;
      offset = ((len & 0x3f) << 8) | buf[offset + 1];
      if (++jumps > 64) throw new DnsError('malformed', 'Compression loop');
      continue;
    }
    if (len > 63) throw new DnsError('malformed', 'Bad label length');
    octets += len + 1;
    if (octets > 255) throw new DnsError('malformed', 'Name exceeds 255 octets');
    const label = buf.subarray(offset + 1, offset + 1 + len);
    if (label.length !== len) throw new DnsError('malformed', 'Truncated label');
    // Printable ASCII only; anything else is escaped so it can never be
    // mistaken for a separator or smuggle control characters downstream.
    labels.push(
      Array.from(label, (c) =>
        c > 0x20 && c < 0x7f && c !== 0x2e && c !== 0x5c
          ? String.fromCharCode(c)
          : `\\${String(c).padStart(3, '0')}`,
      ).join(''),
    );
    offset += 1 + len;
  }
  return [labels.join('.').toLowerCase(), end < 0 ? offset : end];
}

function formatIPv6(bytes) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
  try {
    return new URL(`http://[${groups.join(':')}]/`).hostname.slice(1, -1);
  } catch {
    return groups.join(':');
  }
}

/** RFC 4034 Appendix B key tag over DNSKEY RDATA. */
export function dnskeyTag(rdata) {
  let ac = 0;
  for (let i = 0; i < rdata.length; i++) ac += i & 1 ? rdata[i] : rdata[i] << 8;
  ac += (ac >> 16) & 0xffff;
  return ac & 0xffff;
}

const DS_DIGESTS = { 1: 'sha1', 2: 'sha256', 4: 'sha384' };

/** Compute the DS digest (hex) of a DNSKEY for the given owner name, or null if unsupported. */
export function dsDigest(ownerName, dnskeyRdata, digestType) {
  const algo = DS_DIGESTS[digestType];
  if (!algo) return null;
  return createHash(algo).update(encodeName(ownerName)).update(dnskeyRdata).digest('hex');
}

function parseRdata(type, buf, offset, length) {
  const end = offset + length;
  const rdata = buf.subarray(offset, end);
  switch (type) {
    case TYPE.A:
      return length === 4 ? { address: Array.from(rdata).join('.') } : null;
    case TYPE.AAAA:
      return length === 16 ? { address: formatIPv6(rdata) } : null;
    case TYPE.NS:
    case TYPE.CNAME:
      return { target: readName(buf, offset)[0] };
    case TYPE.MX: {
      if (length < 3) return null;
      return { preference: buf.readUInt16BE(offset), exchange: readName(buf, offset + 2)[0] };
    }
    case TYPE.SOA: {
      const [mname, o1] = readName(buf, offset);
      const [rname, o2] = readName(buf, o1);
      if (o2 + 20 > buf.length) return null;
      return {
        mname,
        rname,
        serial: buf.readUInt32BE(o2),
        refresh: buf.readUInt32BE(o2 + 4),
        retry: buf.readUInt32BE(o2 + 8),
        expire: buf.readUInt32BE(o2 + 12),
        minimum: buf.readUInt32BE(o2 + 16),
      };
    }
    case TYPE.TXT: {
      const strings = [];
      let p = offset;
      while (p < end) {
        const len = buf[p];
        strings.push(buf.subarray(p + 1, Math.min(p + 1 + len, end)).toString('utf8'));
        p += 1 + len;
      }
      return { strings, text: strings.join('') };
    }
    case TYPE.CAA: {
      if (length < 2) return null;
      const tagLen = rdata[1];
      return {
        flags: rdata[0],
        tag: rdata.subarray(2, 2 + tagLen).toString('latin1').toLowerCase(),
        value: rdata.subarray(2 + tagLen).toString('utf8'),
      };
    }
    case TYPE.DS: {
      if (length < 4) return null;
      return {
        keyTag: rdata.readUInt16BE(0),
        algorithm: rdata[2],
        digestType: rdata[3],
        digest: rdata.subarray(4).toString('hex'),
      };
    }
    case TYPE.DNSKEY: {
      if (length < 4) return null;
      const flags = rdata.readUInt16BE(0);
      return {
        flags,
        zoneKey: Boolean(flags & 0x0100),
        sep: Boolean(flags & 0x0001),
        revoked: Boolean(flags & 0x0080),
        protocol: rdata[2],
        algorithm: rdata[3],
        keyTag: dnskeyTag(rdata),
        rdata: Buffer.from(rdata),
      };
    }
    case TYPE.RRSIG: {
      if (length < 18) return null;
      return {
        typeCovered: TYPE_NAME[rdata.readUInt16BE(0)] ?? rdata.readUInt16BE(0),
        algorithm: rdata[2],
        expiration: rdata.readUInt32BE(8),
        inception: rdata.readUInt32BE(12),
        keyTag: rdata.readUInt16BE(16),
        signer: readName(buf, offset + 18)[0],
      };
    }
    default:
      return { raw: rdata.toString('hex') };
  }
}

export function buildQuery({ id, name, type, rd = true, cd = false, edns = true, dnssecOk = true }) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  let flags = 0;
  if (rd) flags |= 0x0100;
  if (cd) flags |= 0x0010;
  header.writeUInt16BE(flags, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(edns ? 1 : 0, 10);
  const question = Buffer.concat([encodeName(name), Buffer.from([type >> 8, type & 0xff, 0, 1])]);
  if (!edns) return Buffer.concat([header, question]);
  const opt = Buffer.alloc(11);
  opt.writeUInt16BE(TYPE.OPT, 1);
  opt.writeUInt16BE(MAX_UDP_PAYLOAD, 3);
  if (dnssecOk) opt.writeUInt16BE(0x8000, 7); // DO bit
  return Buffer.concat([header, question, opt]);
}

export function parseMessage(buf) {
  if (buf.length < 12) throw new DnsError('malformed', 'Short DNS message');
  const flags = buf.readUInt16BE(2);
  const counts = [buf.readUInt16BE(4), buf.readUInt16BE(6), buf.readUInt16BE(8), buf.readUInt16BE(10)];
  // A reply to one of our queries carries exactly one question.
  if (counts[0] > 1) throw new DnsError('malformed', 'Unexpected question count');
  let offset = 12;
  for (let i = 0; i < counts[0]; i++) {
    offset = readName(buf, offset)[1] + 4;
  }
  const sections = [[], [], []];
  for (let s = 0; s < 3; s++) {
    for (let i = 0; i < counts[s + 1]; i++) {
      const [name, o1] = readName(buf, offset);
      if (o1 + 10 > buf.length) throw new DnsError('malformed', 'Truncated record');
      const type = buf.readUInt16BE(o1);
      const ttl = buf.readUInt32BE(o1 + 4);
      const rdlength = buf.readUInt16BE(o1 + 8);
      const rdStart = o1 + 10;
      if (rdStart + rdlength > buf.length) throw new DnsError('malformed', 'Truncated rdata');
      if (type !== TYPE.OPT) {
        let data = null;
        try {
          data = parseRdata(type, buf, rdStart, rdlength);
        } catch {
          data = null;
        }
        if (data) sections[s].push({ name, type: TYPE_NAME[type] ?? `TYPE${type}`, ttl, ...data });
      }
      offset = rdStart + rdlength;
    }
  }
  const rcode = flags & 0x000f;
  return {
    id: buf.readUInt16BE(0),
    rcode,
    rcodeName: RCODE[rcode] ?? `RCODE${rcode}`,
    flags: {
      aa: Boolean(flags & 0x0400),
      tc: Boolean(flags & 0x0200),
      rd: Boolean(flags & 0x0100),
      ra: Boolean(flags & 0x0080),
      ad: Boolean(flags & 0x0020),
      cd: Boolean(flags & 0x0010),
    },
    answers: sections[0],
    authority: sections[1],
    additional: sections[2],
  };
}

function udpExchange(address, port, message, id, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket(net.isIPv6(address) ? 'udp6' : 'udp4');
    let done = false;
    const finish = (err, data) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        socket.close();
      } catch {
        /* already closed */
      }
      if (err) reject(err);
      else resolve(data);
    };
    const timer = setTimeout(() => finish(new DnsError('timeout', `DNS timeout (${address})`)), timeoutMs);
    socket.on('error', (err) => finish(new DnsError('network', err.message)));
    socket.on('message', (data, rinfo) => {
      // Ignore datagrams that are not the reply to this exact query.
      if (rinfo.port !== port || data.length < 12 || data.readUInt16BE(0) !== id) return;
      finish(null, data);
    });
    socket.send(message, port, address, (err) => {
      if (err) finish(new DnsError('network', err.message));
    });
  });
}

function tcpExchange(address, port, message, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: address, port });
    const chunks = [];
    let received = 0;
    let expected = -1;
    let done = false;
    const finish = (err, data) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      socket.destroy();
      if (err) reject(err);
      else resolve(data);
    };
    const timer = setTimeout(() => finish(new DnsError('timeout', `DNS TCP timeout (${address})`)), timeoutMs);
    socket.on('error', (err) => finish(new DnsError('network', err.message)));
    socket.on('connect', () => {
      const len = Buffer.alloc(2);
      len.writeUInt16BE(message.length, 0);
      socket.write(Buffer.concat([len, message]));
    });
    socket.on('data', (chunk) => {
      chunks.push(chunk);
      received += chunk.length;
      if (received > MAX_TCP_MESSAGE + 2) return finish(new DnsError('malformed', 'Oversized DNS reply'));
      if (expected < 0 && received >= 2) expected = Buffer.concat(chunks).readUInt16BE(0);
      if (expected >= 0 && received >= expected + 2) {
        finish(null, Buffer.concat(chunks).subarray(2, 2 + expected));
      }
    });
    socket.on('close', () => finish(new DnsError('network', 'DNS TCP connection closed')));
  });
}

/** Parse "1.2.3.4", "1.2.3.4:5353", "::1", "[::1]:5353" into {address, port}. */
export function parseServer(spec) {
  const s = String(spec).trim();
  let m = /^\[([^\]]+)\](?::(\d+))?$/.exec(s);
  if (m) return { address: m[1], port: m[2] ? Number(m[2]) : 53 };
  if (net.isIP(s)) return { address: s, port: 53 };
  m = /^([^:]+):(\d+)$/.exec(s);
  if (m && net.isIPv4(m[1])) return { address: m[1], port: Number(m[2]) };
  throw new DnsError('invalid-server', `Invalid DNS server: ${spec}`);
}

export function systemServers() {
  const servers = [];
  for (const spec of dns.getServers()) {
    try {
      const server = parseServer(spec);
      // Scoped link-local addresses cannot be used reliably from dgram.
      if (!server.address.includes('%')) servers.push(server);
    } catch {
      /* skip unparsable entries */
    }
  }
  return servers;
}

/**
 * Recursive-resolver client with a per-instance cache.
 *
 * lookup() returns a normalised result:
 *   status: 'found' | 'nodata' | 'nxdomain' | 'error'
 *   records: matching records of the requested type (CNAME chains followed
 *            within the reply), cnames: aliases seen on the way
 */
export class Resolver {
  constructor({ servers, timeoutMs = 3500, attempts = 2 } = {}) {
    this.servers = (servers?.length ? servers : null)?.map((s) => (typeof s === 'string' ? parseServer(s) : s))
      ?? systemServers();
    this.timeoutMs = timeoutMs;
    this.attempts = attempts;
    this.cache = new Map();
    this.stats = { queries: 0, errors: 0 };
    // After this many lookups in a row got no reply from any resolver, stop asking.
    this.failureLimit = 4;
    this.failureStreak = 0;
  }

  async exchange(server, name, type, { rd = true, cd = false, edns = true } = {}) {
    const id = randomInt(0, 65536);
    const message = buildQuery({ id, name, type, rd, cd, edns });
    this.stats.queries += 1;
    let reply = parseMessage(await udpExchange(server.address, server.port, message, id, this.timeoutMs));
    if (reply.flags.tc) {
      this.stats.queries += 1;
      reply = parseMessage(await tcpExchange(server.address, server.port, message, this.timeoutMs));
    }
    return reply;
  }

  /** Raw query against the configured resolvers (or explicit `servers`). */
  async query(name, typeName, { cd = false, rd = true, servers } = {}) {
    const type = TYPE[typeName];
    if (!type) throw new DnsError('invalid-type', `Unsupported record type: ${typeName}`);
    const list = servers?.map((s) => (typeof s === 'string' ? parseServer(s) : s)) ?? this.servers;
    if (list.length === 0) throw new DnsError('no-resolver', 'No DNS resolver is configured');
    const ownResolvers = !servers;
    if (ownResolvers && this.failureStreak >= this.failureLimit) {
      throw new DnsError('resolver-unreachable', 'The DNS resolver stopped answering; skipping further lookups');
    }
    let lastError = new DnsError('network', 'DNS query failed');
    let failureReply = null;
    for (let attempt = 0; attempt < this.attempts; attempt++) {
      for (const server of list) {
        try {
          let reply = await this.exchange(server, name, type, { rd, cd });
          // Some forwarders reject EDNS; retry once without it.
          if (reply.rcodeName === 'FORMERR' || reply.rcodeName === 'NOTIMP') {
            reply = await this.exchange(server, name, type, { rd, cd, edns: false });
          }
          reply.server = `${server.address}${server.port === 53 ? '' : `:${server.port}`}`;
          // A resolver that answers SERVFAIL/REFUSED may simply be unhealthy;
          // try the next one before trusting it.
          if (ownResolvers) this.failureStreak = 0;
          if (reply.rcodeName === 'SERVFAIL' || reply.rcodeName === 'REFUSED') {
            failureReply = reply;
            continue;
          }
          return reply;
        } catch (err) {
          lastError = err instanceof DnsError ? err : new DnsError('network', String(err?.message ?? err));
        }
      }
      if (failureReply) return failureReply;
    }
    this.stats.errors += 1;
    if (ownResolvers) this.failureStreak += 1;
    throw lastError;
  }

  /** `fresh: true` repeats the query even if an answer is cached (used to confirm a failure). */
  async lookup(name, typeName, { cd = false, fresh = false } = {}) {
    const qname = normalizeName(name);
    const key = `${qname}|${typeName}|${cd ? 1 : 0}`;
    if (!fresh && this.cache.has(key)) return this.cache.get(key);
    const promise = this.#lookup(qname, typeName, cd);
    this.cache.set(key, promise);
    return promise;
  }

  async #lookup(qname, typeName, cd) {
    const observedAt = new Date().toISOString();
    let reply;
    try {
      reply = await this.query(qname, typeName, { cd });
    } catch (err) {
      return { name: qname, type: typeName, status: 'error', reason: err.code ?? 'error', detail: err.message, records: [], cnames: [], observedAt };
    }
    const base = {
      name: qname,
      type: typeName,
      rcode: reply.rcodeName,
      ad: reply.flags.ad,
      server: reply.server,
      authority: reply.authority,
      observedAt,
    };
    // Follow CNAMEs inside the answer section.
    const cnames = [];
    let owner = qname;
    for (let i = 0; i < 16; i++) {
      const cname = typeName === 'CNAME' ? null : reply.answers.find((r) => r.type === 'CNAME' && r.name === owner);
      if (!cname) break;
      cnames.push({ from: owner, to: cname.target });
      owner = cname.target;
    }
    const records = reply.answers.filter((r) => r.type === typeName && r.name === owner);
    const rrsigs = reply.answers.filter((r) => r.type === 'RRSIG' && r.typeCovered === typeName);
    if (reply.rcodeName === 'NXDOMAIN') return { ...base, status: 'nxdomain', records: [], cnames, rrsigs };
    if (reply.rcodeName !== 'NOERROR') {
      return { ...base, status: 'error', reason: reply.rcodeName.toLowerCase(), records: [], cnames, rrsigs };
    }
    return { ...base, status: records.length ? 'found' : 'nodata', records, cnames, rrsigs };
  }
}
