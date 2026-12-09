// In-process DNS server for tests (UDP + TCP on 127.0.0.1). It answers from a
// plain zone object and plays both the recursive resolver and the
// authoritative name servers of the fixture domains.
//
// zone = {
//   'example.test': {
//     A: ['127.0.0.1'], TXT: ['v=spf1 -all', ['chunk1', 'chunk2']], MX: [[10, 'mail.example.test']],
//     NS: ['ns1.example.test'], SOA: { serial: 1 }, CNAME: 'other.test', CAA: [[0, 'issue', 'ca.test']],
//     DS: [{ keyTag, algorithm, digestType, digest }], DNSKEY: [{ flags, algorithm, key: Buffer }],
//   },
//   '*.wild.test': { TXT: ['wildcard'] },
// }
// options.secure:   names (and their subdomains) answered with the AD flag
// options.bogus:    names that get SERVFAIL unless the query sets CD (simulates broken DNSSEC)
// options.truncate: names answered with TC over UDP, forcing the TCP retry
// options.fail:     names that always get SERVFAIL

import dgram from 'node:dgram';
import net from 'node:net';
import { encodeName, TYPE } from '../../skills/web-security-audit/scripts/lib/net/dns-client.mjs';

const TYPE_NAME = Object.fromEntries(Object.entries(TYPE).map(([k, v]) => [v, k]));
const under = (name, list) => (list ?? []).some((entry) => name === entry || name.endsWith(`.${entry}`));

function readQuestion(buf) {
  const labels = [];
  let offset = 12;
  while (buf[offset] !== 0) {
    const len = buf[offset];
    labels.push(buf.subarray(offset + 1, offset + 1 + len).toString('latin1'));
    offset += 1 + len;
  }
  const flags = buf.readUInt16BE(2);
  return {
    id: buf.readUInt16BE(0),
    name: labels.join('.').toLowerCase(),
    type: TYPE_NAME[buf.readUInt16BE(offset + 1)] ?? 'UNKNOWN',
    question: buf.subarray(12, offset + 5),
    rd: Boolean(flags & 0x0100),
    cd: Boolean(flags & 0x0010),
  };
}

function rdata(type, value) {
  const u16 = (n) => Buffer.from([n >> 8, n & 0xff]);
  const u32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32BE(n);
    return b;
  };
  switch (type) {
    case 'A':
      return Buffer.from(value.split('.').map(Number));
    case 'NS':
    case 'CNAME':
      return encodeName(value);
    case 'MX':
      return Buffer.concat([u16(value[0]), encodeName(value[1])]);
    case 'TXT': {
      const chunks = Array.isArray(value) ? value : value.match(/[\s\S]{1,255}/g) ?? [''];
      return Buffer.concat(chunks.flatMap((c) => [Buffer.from([Buffer.byteLength(c)]), Buffer.from(c)]));
    }
    case 'SOA':
      return Buffer.concat([
        encodeName(value.mname ?? 'ns1.invalid'), encodeName(value.rname ?? 'hostmaster.invalid'),
        u32(value.serial ?? 1), u32(3600), u32(600), u32(604800), u32(300),
      ]);
    case 'CAA':
      return Buffer.concat([Buffer.from([value[0], value[1].length]), Buffer.from(value[1]), Buffer.from(value[2])]);
    case 'DS':
      return Buffer.concat([u16(value.keyTag), Buffer.from([value.algorithm, value.digestType]), Buffer.from(value.digest, 'hex')]);
    case 'DNSKEY':
      return dnskeyRdata(value);
    default:
      throw new Error(`mock-dns: unsupported type ${type}`);
  }
}

export function dnskeyRdata({ flags = 257, algorithm = 13, key }) {
  return Buffer.concat([Buffer.from([flags >> 8, flags & 0xff, 3, algorithm]), key]);
}

function record(name, type, value) {
  const data = rdata(type, value);
  const head = Buffer.alloc(10);
  head.writeUInt16BE(TYPE[type], 0);
  head.writeUInt16BE(1, 2);
  head.writeUInt32BE(300, 4);
  head.writeUInt16BE(data.length, 8);
  return Buffer.concat([encodeName(name), head, data]);
}

export async function startMockDns(zone, options = {}) {
  const queries = [];
  const exists = (name) => Object.keys(zone).some((key) => key === name || key.endsWith(`.${name}`));
  const find = (name) => {
    if (zone[name]) return zone[name];
    const labels = name.split('.');
    for (let i = 1; i < labels.length; i++) {
      const wildcard = zone[`*.${labels.slice(i).join('.')}`];
      if (wildcard) return wildcard;
    }
    return null;
  };

  const answer = (query, viaTcp) => {
    const q = readQuestion(query);
    queries.push({ name: q.name, type: q.type, tcp: viaTcp, rd: q.rd, cd: q.cd });
    const reply = (rcode, answers = [], { tc = false, ad = false } = {}) => {
      const header = Buffer.alloc(12);
      header.writeUInt16BE(q.id, 0);
      let flags = 0x8400 | 0x0080 | rcode; // QR, AA, RA
      if (q.rd) flags |= 0x0100;
      if (tc) flags |= 0x0200;
      if (ad) flags |= 0x0020;
      if (q.cd) flags |= 0x0010;
      header.writeUInt16BE(flags, 2);
      header.writeUInt16BE(1, 4);
      header.writeUInt16BE(answers.length, 6);
      return Buffer.concat([header, q.question, ...answers]);
    };
    if (under(q.name, options.fail)) return reply(2);
    if (under(q.name, options.bogus) && !q.cd) return reply(2);
    if (!viaTcp && under(q.name, options.truncate)) return reply(0, [], { tc: true });
    const ad = under(q.name, options.secure) && !q.cd;

    const answers = [];
    let owner = q.name;
    for (let hops = 0; hops < 8; hops++) {
      const node = find(owner);
      if (!node) return reply(exists(owner) ? 0 : 3, answers, { ad });
      if (node.CNAME && q.type !== 'CNAME') {
        answers.push(record(owner, 'CNAME', node.CNAME));
        owner = node.CNAME.toLowerCase();
        continue;
      }
      const values = node[q.type];
      if (values !== undefined) {
        for (const value of Array.isArray(values) && q.type !== 'SOA' ? values : [values]) answers.push(record(owner, q.type, value));
      }
      break;
    }
    return reply(0, answers, { ad });
  };

  const udp = dgram.createSocket('udp4');
  udp.on('message', (msg, rinfo) => {
    try {
      udp.send(answer(msg, false), rinfo.port, rinfo.address);
    } catch {
      /* ignore malformed test queries */
    }
  });
  await new Promise((resolve) => udp.bind(0, '127.0.0.1', resolve));
  const port = udp.address().port;

  const tcp = net.createServer((socket) => {
    socket.on('error', () => {});
    socket.once('data', (chunk) => {
      const out = answer(chunk.subarray(2), true);
      const len = Buffer.alloc(2);
      len.writeUInt16BE(out.length);
      socket.end(Buffer.concat([len, out]));
    });
  });
  await new Promise((resolve) => tcp.listen(port, '127.0.0.1', resolve));

  return {
    address: '127.0.0.1',
    port,
    server: `127.0.0.1:${port}`,
    queries,
    zone,
    close: () => new Promise((resolve) => udp.close(() => tcp.close(() => resolve()))),
  };
}
