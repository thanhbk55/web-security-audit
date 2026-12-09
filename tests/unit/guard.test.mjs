import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { classifyIp, NetGuard, toAsciiHost, GuardError } from '../../skills/web-security-audit/scripts/lib/net/guard.mjs';
import { fetchChain, requestOnce } from '../../skills/web-security-audit/scripts/lib/net/http-client.mjs';
import { parseTarget, TargetError } from '../../skills/web-security-audit/scripts/lib/target.mjs';

test('classifyIp: public addresses are allowed', () => {
  for (const ip of ['93.184.216.34', '8.8.8.8', '1.1.1.1', '2606:4700:4700::1111', '2a00:1450:4001:81b::200e']) {
    assert.equal(classifyIp(ip).public, true, ip);
  }
});

test('classifyIp: non-public addresses are rejected', () => {
  const blocked = [
    '127.0.0.1', '127.255.255.254', '10.0.0.1', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254',
    '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255', '192.0.2.10', '198.51.100.7', '203.0.113.9', '198.18.0.1',
    '::1', '::', 'fe80::1', 'fc00::1', 'fd12:3456::1', 'ff02::1', '2001:db8::1', '2002:7f00:1::1',
    '::ffff:127.0.0.1', '::ffff:10.0.0.1', '::ffff:a9fe:a9fe', '64:ff9b::7f00:1', '64:ff9b::a9fe:a9fe', '2001::1',
  ];
  for (const ip of blocked) assert.equal(classifyIp(ip).public, false, ip);
  assert.equal(classifyIp('not-an-ip').public, false);
});

test('classifyIp: boundaries of private ranges', () => {
  assert.equal(classifyIp('172.15.255.255').public, true);
  assert.equal(classifyIp('172.32.0.0').public, true);
  assert.equal(classifyIp('100.63.255.255').public, true);
  assert.equal(classifyIp('100.128.0.0').public, true);
  assert.equal(classifyIp('::ffff:8.8.8.8').public, true);
  assert.equal(classifyIp('64:ff9b::808:808').public, true);
});

test('toAsciiHost normalises and rejects odd input', () => {
  assert.equal(toAsciiHost('Example.COM.'), 'example.com');
  assert.equal(toAsciiHost('日本語.jp'), 'xn--wgv71a119e.jp');
  assert.equal(toAsciiHost('[::1]'), '::1');
  for (const bad of ['', 'a b.com', 'exa/mple.com', 'user@host.com', 'x'.repeat(300), 'bad..dots.com']) assert.equal(toAsciiHost(bad), '', bad);
});

test('parseTarget accepts domains and URLs, rejects unsafe input', () => {
  const t = parseTarget('Example.com');
  assert.equal(t.host, 'example.com');
  assert.equal(t.url, 'https://example.com/');
  assert.equal(t.httpUrl, 'http://example.com/');
  assert.equal(parseTarget('https://www.example.com/shop?x=1').url, 'https://www.example.com/shop?x=1');
  assert.equal(parseTarget('日本語.jp').displayHost, '日本語.jp');
  assert.equal(parseTarget('example.com:8443').httpsPort, 8443);
  for (const bad of ['', 'ftp://example.com', 'file:///etc/passwd', 'https://user:pw@example.com', 'localhost', 'javascript:alert(1)', 'http://']) {
    assert.throws(() => parseTarget(bad), TargetError, bad);
  }
});

const fakeResolver = (table) => ({
  calls: [],
  async lookup(name, type) {
    this.calls.push(`${name}/${type}`);
    const entry = table[name]?.[type];
    if (typeof entry === 'function') return entry();
    return { status: entry?.length ? 'found' : 'nodata', records: (entry ?? []).map((address) => ({ address })), cnames: [] };
  },
});

test('NetGuard refuses hosts that resolve to private addresses', async () => {
  const guard = new NetGuard({ resolver: fakeResolver({ 'intra.example': { A: ['10.1.2.3'] } }), osLookup: false });
  await assert.rejects(guard.resolve('intra.example'), (err) => err instanceof GuardError && err.code === 'blocked-address');
  await assert.rejects(guard.resolve('127.0.0.1'), { code: 'blocked-address' });
  await assert.rejects(guard.resolve('[::1]'), { code: 'blocked-address' });
});

test('NetGuard refuses a host if ANY of its addresses is private', async () => {
  const guard = new NetGuard({ resolver: fakeResolver({ 'mixed.example': { A: ['93.184.216.34', '192.168.0.10'] } }), osLookup: false });
  await assert.rejects(guard.resolve('mixed.example'), { code: 'blocked-address' });
  const v6 = new NetGuard({ resolver: fakeResolver({ 'mixed6.example': { A: ['93.184.216.34'], AAAA: ['fd00::1'] } }), osLookup: false });
  await assert.rejects(v6.resolve('mixed6.example'), { code: 'blocked-address' });
});

test('NetGuard pins the first answer (DNS rebinding)', async () => {
  let n = 0;
  const resolver = fakeResolver({
    'rebind.example': { A: () => ({ status: 'found', records: [{ address: n++ === 0 ? '93.184.216.34' : '127.0.0.1' }], cnames: [] }) },
  });
  const guard = new NetGuard({ resolver, osLookup: false });
  const first = await guard.resolve('rebind.example');
  const second = await guard.resolve('REBIND.example.');
  assert.equal(first.address, '93.184.216.34');
  assert.equal(second.address, '93.184.216.34');
  assert.equal(resolver.calls.filter((c) => c === 'rebind.example/A').length, 1);
});

test('NetGuard allows private addresses only when asked to', async () => {
  const resolver = fakeResolver({ 'staging.example': { A: ['10.1.2.3'] } });
  const guard = new NetGuard({ resolver, allowPrivate: true, osLookup: false });
  assert.equal((await guard.resolve('staging.example')).address, '10.1.2.3');
});

test('NetGuard.checkUrl limits schemes and ports', () => {
  const guard = new NetGuard();
  assert.equal(guard.checkUrl(new URL('https://example.com/')), 443);
  assert.throws(() => guard.checkUrl(new URL('ftp://example.com/')), { code: 'blocked-scheme' });
  assert.throws(() => guard.checkUrl(new URL('http://example.com:22/')), { code: 'blocked-port' });
  assert.throws(() => guard.checkUrl(new URL('http://example.com:6379/')), { code: 'blocked-port' });
  assert.equal(guard.checkUrl(new URL('https://example.com:8443/'), { allowAnyPort: true }), 8443);
});

test('redirects to internal addresses are not followed', async (t) => {
  const hits = [];
  const server = http.createServer((req, res) => {
    hits.push(req.url);
    const targets = {
      '/meta': 'http://169.254.169.254/latest/meta-data/',
      '/loopback': 'http://127.0.0.2/admin',
      '/v6': 'http://[::1]/',
      '/internal-name': 'http://intra.example/',
      '/scheme': 'file:///etc/passwd',
      '/port': 'http://public.example:22/',
      '/gopher': 'gopher://public.example/',
    };
    if (targets[req.url]) res.writeHead(302, { Location: targets[req.url] }).end();
    else res.writeHead(200, { 'Content-Type': 'text/plain' }).end('ok');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const port = server.address().port;
  // Only 127.0.0.1 (the mock) is individually permitted; everything else follows production rules.
  const resolver = fakeResolver({ 'start.example': { A: ['127.0.0.1'] }, 'intra.example': { A: ['10.0.0.8'] }, 'public.example': { A: ['93.184.216.34'] } });
  const newGuard = () => new NetGuard({ resolver, osLookup: false, allowAddresses: ['127.0.0.1'], mapPort: (host, p) => (host === 'start.example' ? port : p) });

  for (const [path, code] of [['/meta', 'blocked-address'], ['/loopback', 'blocked-address'], ['/v6', 'blocked-address'], ['/internal-name', 'blocked-address'], ['/scheme', 'blocked-scheme'], ['/gopher', 'blocked-scheme'], ['/port', 'blocked-port']]) {
    const chain = await fetchChain(`http://start.example${path}`, { guard: newGuard(), timeoutMs: 2000 });
    assert.equal(chain.error?.code, code, path);
    assert.equal(chain.final, null, path);
    assert.equal(chain.hops.length, 2, path);
  }
  assert.deepEqual(hits, ['/meta', '/loopback', '/v6', '/internal-name', '/scheme', '/gopher', '/port']);
});

test('response bodies are capped and redirect loops stop', async (t) => {
  const server = http.createServer((req, res) => {
    if (req.url === '/big') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('x'.repeat(200_000));
    } else if (req.url.startsWith('/loop')) res.writeHead(302, { Location: req.url === '/loop-a' ? '/loop-b' : '/loop-a' }).end();
    else if (req.url.startsWith('/chain')) res.writeHead(302, { Location: `/chain${Number(req.url.slice(6) || 0) + 1}` }).end();
    else res.writeHead(200).end('ok');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const guard = new NetGuard({ allowAddresses: ['127.0.0.1'], allowedPorts: [server.address().port] });
  const base = `http://127.0.0.1:${server.address().port}`;

  const big = await requestOnce(`${base}/big`, { guard, maxBytes: 10_000 });
  assert.equal(big.body.length, 10_000);
  assert.equal(big.truncated, true);

  const loop = await fetchChain(`${base}/loop-a`, { guard });
  assert.equal(loop.error.code, 'redirect-loop');

  const chain = await fetchChain(`${base}/chain0`, { guard, maxRedirects: 3 });
  assert.equal(chain.error.code, 'too-many-redirects');
  assert.equal(chain.hops.length, 4);
});
