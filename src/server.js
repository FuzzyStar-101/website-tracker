'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const net = require('node:net');
const { DiagnosticError, diagnose, parseTarget } = require('./diagnostics');

const publicDir = path.join(__dirname, '..', 'public');
const host = process.env.HOST || '127.0.0.1';
const port = Number(process.env.PORT || 3000);
const assets = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/styles.css': ['styles.css', 'text/css; charset=utf-8'],
  '/fx.js': ['fx.js', 'text/javascript; charset=utf-8'],
  '/fx.css': ['fx.css', 'text/css; charset=utf-8'],
  '/favicon.svg': ['favicon.svg', 'image/svg+xml'],
};

function sendJson(response, statusCode, body) {
  response.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  response.end(JSON.stringify(body));
}

function sendDiagnosticEvent(response, event) {
  if (!response.destroyed && !response.writableEnded) {
    response.write(`${JSON.stringify(event)}\n`);
  }
}

function isAllowedLocalRequest(request) {
  let hostUrl;
  try {
    hostUrl = new URL(`http://${request.headers.host}`);
  } catch {
    return false;
  }
  const hostname = hostUrl.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const ipv4Loopback = net.isIP(hostname) === 4 && Number(hostname.split('.')[0]) === 127;
  const ipv6Loopback = net.isIP(hostname) === 6 && hostname === '::1';
  const configuredHost = host.toLowerCase();
  const wildcardBind = ['0.0.0.0', '::'].includes(configuredHost);
  const explicitBindHost = !wildcardBind && hostname === configuredHost.replace(/^\[|\]$/g, '');
  const localInterfaceHost = wildcardBind && Object.values(os.networkInterfaces())
    .flat()
    .some((address) => address?.address.toLowerCase().split('%')[0] === hostname);
  if (!(hostname === 'localhost' || ipv4Loopback || ipv6Loopback || explicitBindHost || localInterfaceHost)) return false;

  if (request.headers.origin) {
    try {
      if (new URL(request.headers.origin).host.toLowerCase() !== hostUrl.host.toLowerCase()) return false;
    } catch {
      return false;
    }
  }
  return request.headers['sec-fetch-site'] !== 'cross-site';
}

function readJson(request) {
  return new Promise((resolve, reject) => {
    let body = '';
    let bytes = 0;
    request.setEncoding('utf8');
    request.on('data', (chunk) => {
      if (request.destroyed) return;
      bytes += Buffer.byteLength(chunk);
      if (bytes > 4096) {
        reject(new DiagnosticError('Request body is too large.', 413, 'BODY_TOO_LARGE'));
        request.destroy();
        return;
      }
      body += chunk;
    });
    request.on('end', () => {
      try {
        resolve(JSON.parse(body));
      } catch {
        reject(new DiagnosticError('Request body must be valid JSON.'));
      }
    });
    request.on('error', (error) => reject(error));
  });
}

const server = http.createServer(async (request, response) => {
  // Split by hand: new URL() throws on targets such as "//" and would crash the process.
  const pathname = request.url.split('?')[0];
  if (pathname === '/api/diagnose' && request.method === 'POST') {
    if (!isAllowedLocalRequest(request)) {
      sendJson(response, 403, {
        error: { code: 'ORIGIN_BLOCKED', message: 'Requests must originate from the local application.' },
      });
      return;
    }
    if (request.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json') {
      sendJson(response, 415, {
        error: { code: 'UNSUPPORTED_MEDIA_TYPE', message: 'Requests must use application/json.' },
      });
      return;
    }

    let body;
    try {
      body = await readJson(request);
      parseTarget(body?.url);
    } catch (error) {
      if (error.code === 'BODY_TOO_LARGE') return;
      const status = error instanceof DiagnosticError ? error.statusCode : 500;
      sendJson(response, status, {
        error: {
          code: error.code ?? 'INTERNAL_ERROR',
          message: error instanceof DiagnosticError ? error.message : 'An unexpected diagnostic error occurred.',
        },
      });
      return;
    }

    response.writeHead(200, {
      'content-type': 'application/x-ndjson; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
    });
    try {
      const result = await diagnose(body.url, (entry) => sendDiagnosticEvent(response, { type: 'log', entry }));
      sendDiagnosticEvent(response, { type: 'result', data: result });
    } catch (error) {
      sendDiagnosticEvent(response, {
        type: 'error',
        error: {
          code: error.code ?? 'INTERNAL_ERROR',
          httpStatus: error instanceof DiagnosticError ? error.statusCode : 500,
          message: error instanceof DiagnosticError ? error.message : 'An unexpected diagnostic error occurred.',
        },
      });
    }
    response.end();
    return;
  }

  if (request.method === 'GET' && assets[pathname]) {
    const [filename, contentType] = assets[pathname];
    response.writeHead(200, {
      'content-type': contentType,
      'cache-control': 'no-cache',
      'x-content-type-options': 'nosniff',
      'content-security-policy': "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'",
      'referrer-policy': 'no-referrer',
    });
    fs.createReadStream(path.join(publicDir, filename))
      .on('error', () => response.destroy())
      .pipe(response);
    return;
  }

  response.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
  response.end('Not found');
});

if (require.main === module) {
  server.listen(port, host, () => {
    const shownHost = net.isIP(host) === 6 ? `[${host}]` : host;
    console.log(`Website Tracker listening on http://${shownHost}:${port}`);
  });
}

module.exports = { server };
