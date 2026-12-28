'use strict';

const dns = require('node:dns/promises');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const { spawn } = require('node:child_process');

const MAX_BODY_BYTES = 512 * 1024;
const MAX_REDIRECTS = 5;
const TOTAL_TIMEOUT_MS = 15_000;
const REQUEST_TIMEOUT_MS = 7_000;
const DNS_TIMEOUT_MS = 3_000;

class DiagnosticError extends Error {
  constructor(message, statusCode = 400, code = 'INVALID_URL') {
    super(message);
    this.name = 'DiagnosticError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

function parseIPv4(address) {
  const parts = address.split('.');
  if (parts.length !== 4 || parts.some((part) => !/^\d{1,3}$/.test(part))) {
    return null;
  }
  const octets = parts.map(Number);
  if (octets.some((octet) => octet > 255)) return null;
  return octets.reduce((value, octet) => (value << 8n) | BigInt(octet), 0n);
}

function ipv4IsPublic(address) {
  const value = parseIPv4(address);
  if (value === null) return false;
  const ranges = [
    ['0.0.0.0', 8],
    ['10.0.0.0', 8],
    ['100.64.0.0', 10],
    ['127.0.0.0', 8],
    ['169.254.0.0', 16],
    ['172.16.0.0', 12],
    ['192.0.0.0', 24],
    ['192.0.2.0', 24],
    ['192.88.99.0', 24],
    ['192.168.0.0', 16],
    ['198.18.0.0', 15],
    ['198.51.100.0', 24],
    ['203.0.113.0', 24],
    ['224.0.0.0', 4],
    ['240.0.0.0', 4],
  ];
  return !ranges.some(([network, prefix]) => {
    const base = parseIPv4(network);
    const shift = 32n - BigInt(prefix);
    return (value >> shift) === (base >> shift);
  });
}

function parseIPv6(address) {
  let input = address.toLowerCase().split('%')[0];
  if (input.includes('.')) {
    const lastColon = input.lastIndexOf(':');
    const embedded = parseIPv4(input.slice(lastColon + 1));
    if (embedded === null) return null;
    input = `${input.slice(0, lastColon)}:${((embedded >> 16n) & 0xffffn).toString(16)}:${(embedded & 0xffffn).toString(16)}`;
  }

  const halves = input.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - left.length - right.length;
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) return null;
  const groups = [...left, ...Array(missing).fill('0'), ...right];
  if (groups.length !== 8 || groups.some((group) => !/^[\da-f]{1,4}$/.test(group))) return null;
  return groups.reduce((value, group) => (value << 16n) | BigInt(`0x${group}`), 0n);
}

function ipv6IsPublic(address) {
  const value = parseIPv6(address);
  if (value === null) return false;
  if ((value >> 32n) === 0xffffn) {
    const embedded = value & 0xffffffffn;
    const ipv4 = [24n, 16n, 8n, 0n]
      .map((shift) => Number((embedded >> shift) & 0xffn))
      .join('.');
    return ipv4IsPublic(ipv4);
  }
  const globalUnicast = (value >> 125n) === 0b001n;
  const nonPublicAssignment = value >= 0x20010000000000000000000000000000n
    && value < 0x20010200000000000000000000000000n;
  const documentation = (value >> 96n) === 0x20010db8n;
  const sixToFour = (value >> 112n) === 0x2002n;
  return globalUnicast && !nonPublicAssignment && !documentation && !sixToFour;
}

function isPublicAddress(address) {
  const family = net.isIP(address);
  if (family === 4) return ipv4IsPublic(address);
  if (family === 6) return ipv6IsPublic(address);
  return false;
}

function parseTarget(input) {
  if (typeof input !== 'string' || input.length > 2048) {
    throw new DiagnosticError('Enter a URL under 2,048 characters.');
  }
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new DiagnosticError('Enter a valid URL including http:// or https://.');
  }
  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new DiagnosticError('Only HTTP and HTTPS URLs are supported.');
  }
  if (url.username || url.password) {
    throw new DiagnosticError('URLs containing usernames or passwords are not allowed.');
  }
  if (!url.hostname) throw new DiagnosticError('The URL must include a hostname.');
  const hostname = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (hostname === 'localhost' || hostname.endsWith('.localhost') || hostname.endsWith('.local')) {
    throw new DiagnosticError('Local and private network targets are not allowed.', 403, 'BLOCKED_TARGET');
  }
  if (net.isIP(hostname) && !isPublicAddress(hostname)) {
    throw new DiagnosticError('The target IP address is not publicly routable.', 403, 'BLOCKED_TARGET');
  }
  url.hash = '';
  return url;
}

function withTimeout(promise, timeoutMs, message) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new DiagnosticError(message, 504, 'TIMEOUT')), timeoutMs);
    }),
  ]).finally(() => clearTimeout(timer));
}

async function resolvePublicAddresses(hostname, timeoutMs) {
  const literalFamily = net.isIP(hostname);
  if (literalFamily) {
    if (!isPublicAddress(hostname)) {
      throw new DiagnosticError('The target IP address is not publicly routable.', 403, 'BLOCKED_TARGET');
    }
    return [{ address: hostname, family: literalFamily }];
  }

  let records;
  try {
    records = await withTimeout(
      dns.lookup(hostname, { all: true, verbatim: true }),
      timeoutMs,
      'DNS lookup timed out.',
    );
  } catch (error) {
    if (error instanceof DiagnosticError) throw error;
    throw new DiagnosticError(`DNS lookup failed: ${error.message}`, 502, 'DNS_FAILED');
  }
  if (!records.length) throw new DiagnosticError('The hostname did not resolve to an IP address.', 502, 'DNS_FAILED');
  if (records.some(({ address }) => !isPublicAddress(address))) {
    throw new DiagnosticError('The hostname resolves to a non-public IP address and was blocked.', 403, 'BLOCKED_TARGET');
  }
  return records;
}

function sanitizeHeaders(headers) {
  return Object.fromEntries(
    Object.entries(headers).map(([name, value]) => [
      name,
      name.toLowerCase() === 'set-cookie' ? '[redacted]' : value,
    ]),
  );
}

function requestOnce(url, address, timeoutMs, onTiming) {
  const transport = url.protocol === 'https:' ? https : http;
  const started = performance.now();
  return new Promise((resolve, reject) => {
    let settled = false;
    let timedOut = false;
    let connectedAt;
    let hardTimer;
    const request = transport.request(url, {
      method: 'GET',
      headers: {
        'user-agent': 'WebsiteTracker/1.0 (+local diagnostics)',
        accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8',
        connection: 'close',
      },
      lookup: (_hostname, options, callback) => {
        if (options?.all) callback(null, [{ address: address.address, family: address.family }]);
        else callback(null, address.address, address.family);
      },
      rejectUnauthorized: false,
      servername: net.isIP(url.hostname.replace(/^\[|\]$/g, '')) ? undefined : url.hostname,
    });
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(hardTimer);
      if (error) reject(error);
      else resolve(result);
    };

    hardTimer = setTimeout(() => {
      timedOut = true;
      request.destroy(new DiagnosticError('The HTTP request timed out.', 504, 'TIMEOUT'));
    }, timeoutMs);
    request.on('socket', (socket) => {
      const connectEvent = url.protocol === 'https:' ? 'secureConnect' : 'connect';
      socket.once('connect', () => {
        connectedAt = performance.now();
        onTiming.tcpMs = Number((connectedAt - started).toFixed(1));
      });
      if (url.protocol === 'https:') {
        socket.once('secureConnect', () => {
          onTiming.tlsHandshakeMs = Number((performance.now() - (connectedAt ?? started)).toFixed(1));
        });
      }
      socket.once(connectEvent, () => {
        if (url.protocol !== 'https:') onTiming.tlsHandshakeMs = null;
      });
    });
    request.on('response', (response) => {
      const receivedAt = performance.now();
      onTiming.timeToFirstByteMs = Number((receivedAt - started).toFixed(1));
      const chunks = [];
      let bytes = 0;
      let truncated = false;
      const makeResult = () => ({
        statusCode: response.statusCode,
        headers: sanitizeHeaders(response.headers),
        body: Buffer.concat(chunks).toString('utf8'),
        truncated,
        timing: onTiming,
        certificate: url.protocol === 'https:' ? response.socket.getPeerCertificate() : null,
        authorized: url.protocol === 'https:' ? response.socket.authorized : null,
        authorizationError: url.protocol === 'https:' ? response.socket.authorizationError : null,
        tlsProtocol: url.protocol === 'https:' ? response.socket.getProtocol() : null,
        cipher: url.protocol === 'https:' ? response.socket.getCipher()?.name : null,
      });
      response.on('data', (chunk) => {
        if (bytes >= MAX_BODY_BYTES) {
          truncated = true;
          response.destroy();
          return;
        }
        const remaining = MAX_BODY_BYTES - bytes;
        chunks.push(chunk.subarray(0, remaining));
        bytes += Math.min(chunk.length, remaining);
        if (chunk.length > remaining) {
          truncated = true;
          response.destroy();
        }
      });
      response.on('end', () => finish(null, makeResult()));
      response.on('close', () => {
        if (settled) return;
        if (truncated) finish(null, makeResult());
        else if (timedOut) {
          finish(new DiagnosticError('The HTTP request timed out.', 504, 'TIMEOUT'));
        } else if (!response.complete) {
          finish(new DiagnosticError('The connection closed before the HTTP response completed.', 502, 'INCOMPLETE_RESPONSE'));
        }
      });
      response.on('error', (error) => {
        if (!settled && !truncated) {
          finish(timedOut
            ? new DiagnosticError('The HTTP request timed out.', 504, 'TIMEOUT')
            : new DiagnosticError(`Connection failed: ${error.message}`, 502, 'CONNECTION_FAILED'));
        }
      });
    });
    request.on('error', (error) => finish(
      error instanceof DiagnosticError
        ? error
        : new DiagnosticError(`Connection failed: ${error.message}`, 502, 'CONNECTION_FAILED'),
    ));
    request.end();
  });
}

async function requestWithFallback(url, addresses, deadline, onAttempt = () => {}) {
  let lastError;
  for (let index = 0; index < addresses.length; index += 1) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new DiagnosticError('The diagnostic timed out.', 504, 'TIMEOUT');
    const address = addresses[index];
    onAttempt(address);
    const timing = {};
    try {
      const result = await requestOnce(
        url,
        address,
        Math.min(REQUEST_TIMEOUT_MS, Math.floor(remaining / (addresses.length - index))),
        timing,
      );
      return { result, address, timing };
    } catch (error) {
      lastError = error;
    }
  }
  throw lastError ?? new DiagnosticError('No public address was available to connect to.', 502, 'CONNECTION_FAILED');
}

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };

function decodeEntities(text) {
  return text.replace(/&(#x[\da-f]+|#\d+|[a-z]+);/gi, (match, name) => {
    if (name[0] !== '#') return ENTITIES[name.toLowerCase()] ?? match;
    const code = name[1].toLowerCase() === 'x' ? parseInt(name.slice(2), 16) : Number(name.slice(1));
    return code <= 0x10ffff ? String.fromCodePoint(code) : match;
  });
}

function extractHtml(body) {
  // Tag lengths are bounded so a hostile page cannot stall the event loop.
  const rawTitle = body.match(/<title\b[^>]{0,1024}>([\s\S]{0,4096}?)<\/title\s*>/i)?.[1];
  const title = rawTitle === undefined
    ? null
    : decodeEntities(rawTitle.replace(/<[^<>]*>/g, ' ')).replace(/\s+/g, ' ').trim().slice(0, 300);
  const metadata = Object.create(null);
  const tags = body.match(/<meta\b[^>]{0,4096}>/gi) ?? [];
  for (const tag of tags) {
    const attrs = {};
    for (const match of tag.matchAll(/(?<![^\s=/<>"'])([^\s=/<>"']{1,100})\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s/>]+))/g)) {
      attrs[match[1].toLowerCase()] = match[2] ?? match[3] ?? match[4] ?? '';
    }
    const key = (attrs.name || attrs.property || '').toLowerCase();
    if (key && attrs.content && !metadata[key]) metadata[key] = decodeEntities(attrs.content).slice(0, 500);
  }
  return { title, metadata: { ...metadata } };
}

function certificateDetails(result) {
  if (!result.certificate || !Object.keys(result.certificate).length) return null;
  const validFrom = Date.parse(result.certificate.valid_from);
  const validTo = Date.parse(result.certificate.valid_to);
  const now = Date.now();
  const dateValid = Number.isFinite(validFrom) && Number.isFinite(validTo) && validFrom <= now && now <= validTo;
  return {
    valid: result.authorized && dateValid,
    authorized: result.authorized,
    authorizationError: result.authorizationError || null,
    validFrom: result.certificate.valid_from,
    validTo: result.certificate.valid_to,
    subject: result.certificate.subject?.CN ?? null,
    issuer: result.certificate.issuer?.CN ?? null,
    protocol: result.tlsProtocol,
    cipher: result.cipher,
  };
}

function pingHost(address, timeoutMs = 2_500) {
  const platform = process.platform;
  // macOS ping is IPv4-only; IPv6 needs ping6, which has no -W option.
  const macIPv6 = platform === 'darwin' && net.isIPv6(address);
  const command = macIPv6 ? 'ping6' : 'ping';
  const args = platform === 'win32'
    ? ['-n', '1', '-w', String(timeoutMs), address]
    : macIPv6
      ? ['-c', '1', address]
      : platform === 'darwin'
        ? ['-c', '1', '-W', String(timeoutMs), address]
      : ['-c', '1', '-W', String(Math.ceil(timeoutMs / 1000)), address];

  return new Promise((resolve) => {
    let output = '';
    let settled = false;
    let child;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };
    const timer = setTimeout(() => {
      child?.kill('SIGKILL');
      finish({ status: 'failed', latencyMs: null, message: 'Ping timed out.' });
    }, timeoutMs + 250);
    try {
      child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    } catch (error) {
      finish({ status: 'unavailable', latencyMs: null, message: error.message });
      return;
    }
    child.stdout.on('data', (chunk) => { output += chunk.toString(); });
    child.stderr.on('data', (chunk) => { output += chunk.toString(); });
    child.on('error', (error) => finish({
      status: ['ENOENT', 'EACCES'].includes(error.code) ? 'unavailable' : 'failed',
      latencyMs: null,
      message: error.code === 'ENOENT'
        ? 'The system ping utility is unavailable.'
        : error.code === 'EACCES'
          ? 'The system ping utility cannot be executed due to permissions.'
          : error.message,
    }));
    child.on('close', (code) => {
      const latency = output.match(/time[=<]\s*([\d.]+)\s*ms/i)?.[1];
      if (code === 0) {
        finish({ status: 'success', latencyMs: latency ? Number(latency) : null, message: null });
      } else if (/permission denied|operation not permitted|access is denied|must be root|not supported|invalid option|unknown option/i.test(output)) {
        finish({ status: 'unavailable', latencyMs: null, message: output.trim().slice(0, 200) || 'ICMP is unavailable on this system.' });
      } else {
        finish({ status: 'failed', latencyMs: null, message: 'No ICMP reply received.' });
      }
    });
  });
}

async function diagnose(input, onProgress = () => {}) {
  const started = performance.now();
  const deadline = Date.now() + TOTAL_TIMEOUT_MS;
  let url = parseTarget(input);
  const initialUrl = url.href;
  onProgress({ check: 'URL validation', status: 'success', message: 'HTTP(S) URL accepted.' });
  const redirects = [];
  const resolutions = [];
  const tlsConnections = [];
  let dnsMs = 0;
  let dnsLookupCount = 0;
  let resolvedAddresses = [];
  let finalResult;
  let connectedAddress;
  let pingPromise;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw new DiagnosticError('The diagnostic timed out.', 504, 'TIMEOUT');
    const hostname = url.hostname.replace(/^\[|\]$/g, '');
    const isIpLiteral = net.isIP(hostname) !== 0;
    const dnsStarted = performance.now();
    onProgress({
      check: 'DNS lookup',
      status: isIpLiteral ? 'unavailable' : 'running',
      message: isIpLiteral ? 'The URL contains an IP address; DNS lookup is not needed.' : `Resolving ${url.hostname}...`,
    });
    const addresses = await resolvePublicAddresses(hostname, Math.min(DNS_TIMEOUT_MS, remaining));
    if (!isIpLiteral) {
      dnsMs += performance.now() - dnsStarted;
      dnsLookupCount += 1;
    }
    const resolved = addresses.map(({ address, family }) => ({ address, family }));
    resolutions.push({ url: url.href, addresses: resolved });
    onProgress({
      check: 'DNS lookup',
      status: isIpLiteral ? 'unavailable' : 'success',
      message: isIpLiteral
        ? 'No DNS lookup was performed for this IP literal.'
        : `${resolved.length} public address${resolved.length === 1 ? '' : 'es'} resolved for ${url.hostname}.`,
    });
    if (hop === 0) {
      resolvedAddresses = resolved;
      onProgress({ check: 'ICMP ping', status: 'running', message: `Sending an ICMP request to ${resolved[0].address}...` });
      pingPromise = pingHost(resolvedAddresses[0].address);
    }

    let responseAttempt;
    try {
      responseAttempt = await requestWithFallback(
        url,
        addresses,
        deadline,
        (candidate) => onProgress({
          check: 'HTTP response',
          status: 'running',
          message: `Connecting to ${candidate.address}...`,
        }),
      );
    } catch (error) {
      if (url.protocol === 'https:') {
        onProgress({
          check: 'TLS certificate',
          status: 'warning',
          message: `The HTTPS connection failed before a certificate could be inspected: ${error.message}`,
        });
      }
      throw error;
    }
    const { result, address } = responseAttempt;
    if (url.protocol === 'https:') {
      tlsConnections.push({ url: url.href, ...certificateDetails(result) });
    }
    onProgress({
      check: 'HTTP response',
      status: result.statusCode < 400 ? 'success' : 'warning',
      message: `Received HTTP ${result.statusCode}${result.headers['content-type'] ? ` (${result.headers['content-type']})` : ''}.`,
    });
    const location = result.headers.location;
    if ([301, 302, 303, 307, 308].includes(result.statusCode) && location) {
      onProgress({ check: 'Redirects', status: 'running', message: `Validating the HTTP ${result.statusCode} destination...` });
      if (hop === MAX_REDIRECTS) {
        throw new DiagnosticError('The page exceeded the redirect limit.', 502, 'TOO_MANY_REDIRECTS');
      }
      let destination;
      try {
        destination = new URL(location, url);
      } catch {
        throw new DiagnosticError('The server returned an invalid redirect destination.', 502, 'INVALID_REDIRECT');
      }
      parseTarget(destination.href);
      redirects.push({ statusCode: result.statusCode, from: url.href, to: destination.href, address: address.address });
      onProgress({ check: 'Redirects', status: 'running', message: `Following HTTP ${result.statusCode} to ${destination.hostname}...` });
      url = destination;
      continue;
    }
    finalResult = result;
    connectedAddress = address.address;
    break;
  }

  const contentType = finalResult.headers['content-type'] ?? null;
  const isHtml = typeof contentType === 'string' && /(?:text\/html|application\/xhtml\+xml)/i.test(contentType);
  onProgress({
    check: 'Redirects',
    status: redirects.length ? 'warning' : 'success',
    message: redirects.length ? `${redirects.length} redirect${redirects.length === 1 ? '' : 's'} followed.` : 'No redirects.',
  });
  const pingResult = {
    ...await pingPromise,
    address: resolvedAddresses[0].address,
  };
  onProgress({
    check: 'ICMP ping',
    status: pingResult.status === 'success' ? 'success' : pingResult.status === 'unavailable' ? 'unavailable' : 'warning',
    message: pingResult.status === 'success'
      ? pingResult.latencyMs == null ? 'Reply received; latency could not be measured.' : `Reply received in ${pingResult.latencyMs} ms.`
      : pingResult.message,
  });
  const totalMs = Number((performance.now() - started).toFixed(1));
  onProgress({ check: 'TLS certificate', status: 'running', message: 'Inspecting TLS certificate...' });
  const tls = url.protocol === 'https:' ? certificateDetails(finalResult) : null;
  const hasTls = tlsConnections.length > 0;
  const tlsValid = hasTls && tlsConnections.every((connection) => connection.valid);
  onProgress({
    check: 'TLS certificate',
    status: hasTls ? tlsValid ? 'success' : 'warning' : 'unavailable',
    message: hasTls
      ? tlsValid ? 'All HTTPS certificates are trusted and within their validity dates.' : 'One or more HTTPS certificates are invalid or untrusted.'
      : 'No HTTPS connection was made.',
  });
  onProgress({ check: 'HTML analysis', status: 'running', message: 'Inspecting the response body...' });
  onProgress({
    check: 'HTML analysis',
    status: isHtml ? 'success' : 'unavailable',
    message: isHtml ? 'HTML response inspected.' : 'The response did not contain HTML.',
  });
  const timing = {
    dnsMs: dnsLookupCount ? Number(dnsMs.toFixed(1)) : null,
    tcpConnectMs: finalResult.timing.tcpMs ?? null,
    tlsHandshakeMs: finalResult.timing.tlsHandshakeMs ?? null,
    timeToFirstByteMs: finalResult.timing.timeToFirstByteMs ?? null,
    totalMs,
  };
  const logs = [
    {
      check: 'DNS lookup',
      status: dnsLookupCount ? 'success' : 'unavailable',
      message: dnsLookupCount
        ? `${dnsLookupCount} host lookup${dnsLookupCount === 1 ? '' : 's'} completed in ${timing.dnsMs} ms.`
        : 'No DNS lookup was needed for the IP literal.',
    },
    {
      check: 'ICMP ping',
      status: pingResult.status === 'success' ? 'success' : pingResult.status === 'unavailable' ? 'unavailable' : 'warning',
      message: pingResult.status === 'success'
        ? pingResult.latencyMs == null ? 'Reply received; latency could not be measured.' : `Reply received in ${pingResult.latencyMs} ms.`
        : pingResult.message,
    },
    {
      check: 'HTTP response',
      status: finalResult.statusCode < 400 ? 'success' : 'warning',
      message: `Received HTTP ${finalResult.statusCode}${contentType ? ` (${contentType})` : ''}.`,
    },
    {
      check: 'Redirects',
      status: redirects.length ? 'warning' : 'success',
      message: redirects.length ? `${redirects.length} redirect${redirects.length === 1 ? '' : 's'} followed.` : 'No redirects.',
    },
    {
      check: 'TLS certificate',
      status: hasTls ? tlsValid ? 'success' : 'warning' : 'unavailable',
      message: hasTls
        ? tlsValid ? 'All HTTPS certificates are trusted and within their validity dates.' : 'One or more HTTPS certificates are invalid or untrusted.'
        : 'No HTTPS connection was made.',
    },
    {
      check: 'HTML analysis',
      status: isHtml ? 'success' : 'unavailable',
      message: isHtml ? 'HTML response inspected.' : 'The response did not contain HTML.',
    },
  ];

  return {
    requestedUrl: initialUrl,
    finalUrl: url.href,
    status: 'online',
    statusCode: finalResult.statusCode,
    contentType,
    resolvedAddresses,
    resolutions,
    connectedAddress,
    redirects,
    timings: timing,
    ping: pingResult,
    tls,
    tlsConnections,
    headers: finalResult.headers,
    html: isHtml ? { ...extractHtml(finalResult.body), truncated: finalResult.truncated } : null,
    logs,
    checkedAt: new Date().toISOString(),
  };
}

module.exports = {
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
};
