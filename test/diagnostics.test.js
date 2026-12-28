'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const dns = require('node:dns/promises');
const {
  DiagnosticError,
  certificateDetails,
  diagnose,
  extractHtml,
  isPublicAddress,
  parseTarget,
  pingHost,
  requestOnce,
  requestWithFallback,
  resolvePublicAddresses,
} = require('../src/diagnostics');

test('allows globally routable IPv4 and IPv6 addresses', () => {
  assert.equal(isPublicAddress('8.8.8.8'), true);
  assert.equal(isPublicAddress('2606:4700:4700::1111'), true);
});

test('blocks local, private, reserved, and mapped private addresses', () => {
  for (const address of [
    '127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1',
    '169.254.1.2', '100.64.0.1', '192.0.2.10', '224.0.0.1',
    '::1', 'fe80::1', 'fc00::1', '2001:1::1', '2002::1', '::ffff:127.0.0.1',
  ]) {
    assert.equal(isPublicAddress(address), false, address);
  }
});

test('accepts only credential-free HTTP(S) targets without local hostnames', () => {
  assert.equal(parseTarget('https://example.com/path').href, 'https://example.com/path');
  for (const input of [
    'file:///etc/passwd',
    'http://user:pass@example.com',
    'http://localhost',
    'http://service.local',
  ]) {
    assert.throws(() => parseTarget(input), DiagnosticError, input);
  }
});

test('blocks literal private targets before making a network request', async () => {
  await assert.rejects(diagnose('http://127.0.0.1/'), { code: 'BLOCKED_TARGET' });
});

test('blocks hostnames when any resolved address is private', async () => {
  const originalLookup = dns.lookup;
  dns.lookup = async () => [
    { address: '8.8.8.8', family: 4 },
    { address: '10.0.0.2', family: 4 },
  ];
  try {
    await assert.rejects(resolvePublicAddresses('mixed.example', 500), { code: 'BLOCKED_TARGET' });
  } finally {
    dns.lookup = originalLookup;
  }
});

test('reports DNS failures and bounds resolver waits', async () => {
  const originalLookup = dns.lookup;
  try {
    dns.lookup = async () => { throw new Error('ENOTFOUND'); };
    await assert.rejects(resolvePublicAddresses('missing.example', 500), { code: 'DNS_FAILED' });
    dns.lookup = () => new Promise(() => {});
    await assert.rejects(resolvePublicAddresses('slow.example', 10), { code: 'TIMEOUT' });
  } finally {
    dns.lookup = originalLookup;
  }
});

test('measures HTTP timings and redacts response cookies', async (context) => {
  const server = http.createServer((_request, response) => {
    response.setHeader('set-cookie', ['session=private', 'csrf=private']);
    response.end('<title>Local test</title>');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  context.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  const port = server.address().port;
  const timing = {};
  const result = await requestOnce(
    new URL(`http://127.0.0.1:${port}/`),
    { address: '127.0.0.1', family: 4 },
    1_000,
    timing,
  );
  assert.equal(result.statusCode, 200);
  assert.match(result.body, /Local test/);
  assert.equal(result.headers['set-cookie'], '[redacted]');
  assert.ok(timing.tcpMs >= 0);
  assert.ok(timing.timeToFirstByteMs >= timing.tcpMs);
});

test('tries another resolved address when the first connection fails', async (context) => {
  const server = http.createServer((_request, response) => response.end('connected'));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  context.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  const port = server.address().port;
  const { result, address } = await requestWithFallback(
    new URL(`http://fallback.example:${port}/`),
    [
      { address: '127.0.0.2', family: 4 },
      { address: '127.0.0.1', family: 4 },
    ],
    Date.now() + 1_000,
  );
  assert.equal(result.statusCode, 200);
  assert.equal(address.address, '127.0.0.1');
});

test('rejects an incomplete HTTP response instead of reporting it as reachable', async (context) => {
  const server = http.createServer((_request, response) => {
    response.writeHead(200);
    response.write('partial');
    setTimeout(() => response.destroy(), 10);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  context.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  const port = server.address().port;
  await assert.rejects(
    requestOnce(
      new URL(`http://127.0.0.1:${port}/`),
      { address: '127.0.0.1', family: 4 },
      1_000,
      {},
    ),
    (error) => ['CONNECTION_FAILED', 'INCOMPLETE_RESPONSE'].includes(error.code),
  );
});

test('caps the response body and marks the result truncated', async (context) => {
  const server = http.createServer((_request, response) => response.end(Buffer.alloc(600 * 1024, 'x')));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  context.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  const port = server.address().port;
  const result = await requestOnce(
    new URL(`http://127.0.0.1:${port}/`),
    { address: '127.0.0.1', family: 4 },
    1_000,
    {},
  );
  assert.equal(result.truncated, true);
  assert.ok(Buffer.byteLength(result.body) <= 512 * 1024);
});

test('validates certificate trust and validity dates', () => {
  const certificate = {
    valid_from: 'Jan 1 00:00:00 2020 GMT',
    valid_to: 'Jan 1 00:00:00 2030 GMT',
    subject: { CN: 'example.test' },
    issuer: { CN: 'test CA' },
  };
  assert.equal(certificateDetails({
    certificate,
    authorized: true,
    tlsProtocol: 'TLSv1.3',
    cipher: 'TLS_AES_256_GCM_SHA384',
  }).valid, true);
  assert.equal(certificateDetails({
    certificate: { ...certificate, valid_to: 'Jan 1 00:00:00 2020 GMT' },
    authorized: true,
  }).valid, false);
  assert.equal(certificateDetails({ certificate, authorized: false }).valid, false);
});

test('enforces a hard deadline even when a server sends no response', async (context) => {
  const server = http.createServer((_request, response) => {
    const timer = setTimeout(() => response.end('late'), 1_000);
    response.on('close', () => clearTimeout(timer));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  context.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  const port = server.address().port;
  await assert.rejects(
    requestOnce(
      new URL(`http://127.0.0.1:${port}/`),
      { address: '127.0.0.1', family: 4 },
      50,
      {},
    ),
    { code: 'TIMEOUT' },
  );
});

test('preserves timeout errors when a response stalls after partial headers', async (context) => {
  const server = http.createServer((_request, response) => {
    response.writeHead(200);
    response.write('partial');
    response.on('close', () => {});
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  context.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
  const port = server.address().port;
  await assert.rejects(
    requestOnce(
      new URL(`http://127.0.0.1:${port}/`),
      { address: '127.0.0.1', family: 4 },
      50,
      {},
    ),
    { code: 'TIMEOUT' },
  );
});

test('reports ICMP independently and marks unavailable or failed measurements', async () => {
  const result = await pingHost('127.0.0.1', 500);
  assert.ok(['success', 'failed', 'unavailable'].includes(result.status));
  if (result.latencyMs !== null) assert.ok(result.latencyMs >= 0);
});

test('extracts basic title and metadata without executing markup', () => {
  const result = extractHtml(
    '<title>Example <b>site</b></title><meta name="description" content="A sample"><meta property="og:title" content="Open Graph">',
  );
  assert.equal(result.title, 'Example site');
  assert.equal(result.metadata.description, 'A sample');
  assert.equal(result.metadata['og:title'], 'Open Graph');
});

test('decodes HTML entities in titles and metadata', () => {
  const result = extractHtml('<title>A &amp; B &#39;C&#x27;</title><meta name="description" content="x &lt; y">');
  assert.equal(result.title, "A & B 'C'");
  assert.equal(result.metadata.description, 'x < y');
});

test('parses hostile unterminated tags quickly', () => {
  const started = performance.now();
  extractHtml('<meta '.repeat(90_000));
  extractHtml('<title>'.repeat(75_000));
  extractHtml(`<meta ${'a'.repeat(4000)}>`.repeat(128));
  assert.ok(performance.now() - started < 8_000);
});
