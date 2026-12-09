import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { Resolver, parseMessage, buildQuery, encodeName, dnskeyTag, dsDigest, parseServer, DnsError, TYPE } from '../../skills/web-security-audit/scripts/lib/net/dns-client.mjs';
import { startMockDns, dnskeyRdata } from '../helpers/mock-dns.mjs';

const key = randomBytes(64);
const keyRdata = dnskeyRdata({ flags: 257, algorithm: 13, key });

const zone = {
  'example.test': {
    A: ['192.0.2.1', '192.0.2.2'],
    TXT: ['v=spf1 -all', ['part one, ', 'part two']],
    MX: [[20, 'mx2.example.test'], [10, 'mx1.example.test']],
    NS: ['ns1.example.test'],
    SOA: { serial: 42 },
    CAA: [[0, 'issue', 'letsencrypt.org'], [128, 'issuewild', ';']],
    DS: [{ keyTag: dnskeyTag(keyRdata), algorithm: 13, digestType: 2, digest: dsDigest('example.test', keyRdata, 2) }],
    DNSKEY: [{ flags: 257, algorithm: 13, key }],
  },
  'www.example.test': { CNAME: 'edge.cdn.test' },
  'edge.cdn.test': { A: ['192.0.2.9'] },
  'dangling.example.test': { CNAME: 'gone.cdn.test' },
  'deep.sub.example.test': { A: ['192.0.2.3'] },
  '*.wild.test': { TXT: ['wildcard'] },
  'big.test': { TXT: ['x'.repeat(200)] },
  'bogus.test': { A: ['192.0.2.66'] },
  'down.test': { A: ['192.0.2.77'] },
};

let dns;
let resolver;
before(async () => {
  dns = await startMockDns(zone, { secure: ['example.test'], truncate: ['big.test'], bogus: ['bogus.test'], fail: ['down.test'] });
  resolver = new Resolver({ servers: [dns.server], timeoutMs: 1500, attempts: 1 });
});
after(() => dns.close());

test('resolves common record types', async () => {
  const a = await resolver.lookup('example.test', 'A');
  assert.equal(a.status, 'found');
  assert.deepEqual(a.records.map((r) => r.address), ['192.0.2.1', '192.0.2.2']);
  assert.equal(a.ad, true);

  const txt = await resolver.lookup('EXAMPLE.test.', 'TXT');
  assert.deepEqual(txt.records.map((r) => r.text), ['v=spf1 -all', 'part one, part two']);

  const mx = await resolver.lookup('example.test', 'MX');
  assert.deepEqual(mx.records.map((r) => [r.preference, r.exchange]), [[20, 'mx2.example.test'], [10, 'mx1.example.test']]);

  const caa = await resolver.lookup('example.test', 'CAA');
  assert.deepEqual(caa.records.map((r) => [r.flags, r.tag, r.value]), [[0, 'issue', 'letsencrypt.org'], [128, 'issuewild', ';']]);

  const soa = await resolver.lookup('example.test', 'SOA');
  assert.equal(soa.records[0].serial, 42);
});

test('distinguishes NXDOMAIN, NODATA and server failure', async () => {
  assert.equal((await resolver.lookup('missing.example.test', 'A')).status, 'nxdomain');
  assert.equal((await resolver.lookup('example.test', 'AAAA')).status, 'nodata');
  // An empty non-terminal exists, so it must not be reported as NXDOMAIN.
  assert.equal((await resolver.lookup('sub.example.test', 'A')).status, 'nodata');
  const failed = await resolver.lookup('down.test', 'A');
  assert.equal(failed.status, 'error');
  assert.equal(failed.reason, 'servfail');
});

test('follows CNAME chains and reports dangling targets', async () => {
  const www = await resolver.lookup('www.example.test', 'A');
  assert.equal(www.status, 'found');
  assert.deepEqual(www.cnames, [{ from: 'www.example.test', to: 'edge.cdn.test' }]);
  assert.equal(www.records[0].address, '192.0.2.9');

  const dangling = await resolver.lookup('dangling.example.test', 'A');
  assert.equal(dangling.status, 'nxdomain');
  assert.equal(dangling.cnames[0].to, 'gone.cdn.test');
});

test('retries over TCP when the UDP answer is truncated', async () => {
  const res = await resolver.lookup('big.test', 'TXT');
  assert.equal(res.status, 'found');
  assert.equal(res.records[0].text.length, 200);
  assert.ok(dns.queries.some((q) => q.name === 'big.test' && q.tcp));
});

test('checking-disabled queries bypass validation failures', async () => {
  assert.equal((await resolver.lookup('bogus.test', 'A')).status, 'error');
  assert.equal((await resolver.lookup('bogus.test', 'A', { cd: true })).status, 'found');
});

test('DS digest and key tag match the published DNSKEY', async () => {
  const ds = (await resolver.lookup('example.test', 'DS')).records[0];
  const dnskey = (await resolver.lookup('example.test', 'DNSKEY', { cd: true })).records[0];
  assert.equal(dnskey.keyTag, ds.keyTag);
  assert.equal(dsDigest('example.test', dnskey.rdata, ds.digestType), ds.digest);
  assert.notEqual(dsDigest('other.test', dnskey.rdata, ds.digestType), ds.digest);
  assert.equal(dsDigest('example.test', dnskey.rdata, 99), null);
});

test('wildcards and caching', async () => {
  assert.equal((await resolver.lookup('anything.wild.test', 'TXT')).records[0].text, 'wildcard');
  const before = resolver.stats.queries;
  await resolver.lookup('example.test', 'A');
  assert.equal(resolver.stats.queries, before, 'second lookup is served from cache');
});

test('reports a timeout as an error, not as absence', async () => {
  const silent = new Resolver({ servers: ['127.0.0.1:9'], timeoutMs: 200, attempts: 1 });
  const res = await silent.lookup('example.test', 'A');
  assert.equal(res.status, 'error');
});

test('message parser handles compression and rejects malformed input', () => {
  // Header + question for "a.test" + one A answer whose owner is a compression pointer to offset 12.
  const header = Buffer.from([0x12, 0x34, 0x81, 0xa0, 0, 1, 0, 1, 0, 0, 0, 0]);
  const question = Buffer.concat([encodeName('a.test'), Buffer.from([0, 1, 0, 1])]);
  const answer = Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 5]);
  const msg = parseMessage(Buffer.concat([header, question, answer]));
  assert.equal(msg.answers[0].name, 'a.test');
  assert.equal(msg.answers[0].address, '192.0.2.5');
  assert.equal(msg.flags.ad, true);

  assert.throws(() => parseMessage(Buffer.from([1, 2, 3])), DnsError);
  // Pointer loop: the answer's owner name points at itself.
  const loop = Buffer.concat([header, question, Buffer.from([0xc0, question.length + 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0])]);
  assert.throws(() => parseMessage(loop), DnsError);
  // rdlength runs past the end of the packet.
  const short = Buffer.concat([header, question, Buffer.from([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 200, 1])]);
  assert.throws(() => parseMessage(short), DnsError);
});

test('query builder and name encoding', () => {
  const q = buildQuery({ id: 7, name: 'example.test', type: TYPE.DS, cd: true });
  assert.equal(q.readUInt16BE(0), 7);
  assert.equal(q.readUInt16BE(2) & 0x0110, 0x0110, 'RD and CD set');
  assert.equal(q.readUInt16BE(10), 1, 'carries an OPT record');
  assert.equal(q.at(-4), 0x80, 'DO bit set');
  assert.throws(() => encodeName('bad..name'), DnsError);
  assert.throws(() => encodeName(`${'a'.repeat(64)}.test`), DnsError);
  assert.throws(() => encodeName('spa ce.test'), DnsError);
  assert.deepEqual(parseServer('[2001:db8::1]:5353'), { address: '2001:db8::1', port: 5353 });
  assert.deepEqual(parseServer('192.0.2.1:53'), { address: '192.0.2.1', port: 53 });
  assert.throws(() => parseServer('resolver.example'), DnsError);
});

test('an unreachable resolver trips a circuit breaker instead of timing out on every lookup', async () => {
  const silent = new Resolver({ servers: ['127.0.0.1:9'], timeoutMs: 150, attempts: 1 });
  const started = Date.now();
  const results = await Promise.all(Array.from({ length: 30 }, (_, i) => silent.lookup(`name${i}.example.test`, 'A')));
  const sequential = [];
  for (let i = 0; i < 30; i++) sequential.push(await silent.lookup(`later${i}.example.test`, 'TXT'));
  assert.ok(results.every((r) => r.status === 'error'));
  assert.ok(sequential.every((r) => r.status === 'error' && r.reason === 'resolver-unreachable'));
  assert.ok(Date.now() - started < 3000, 'did not wait for 60 timeouts');
  // Queries to explicitly named servers (authoritative checks) are not affected by the breaker.
  const direct = await resolver.query('example.test', 'SOA', { servers: [dns.server] });
  assert.equal(direct.rcodeName, 'NOERROR');
});
