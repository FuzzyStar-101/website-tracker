'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { server } = require('../src/server');

function send(port, options, body) {
  return new Promise((resolve, reject) => {
    const request = http.request({ host: '127.0.0.1', port, ...options }, (response) => {
      response.resume();
      response.on('end', () => resolve(response.statusCode));
    });
    request.on('error', reject);
    request.end(body);
  });
}

test('survives malformed request targets and bodies', async (context) => {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  context.after(() => new Promise((resolve) => server.close(resolve)));
  const { port } = server.address();
  const api = { path: '/api/diagnose', method: 'POST', headers: { 'content-type': 'application/json' } };
  assert.equal(await send(port, { path: '//' }), 404);
  assert.equal(await send(port, api, 'null'), 400);
  assert.equal(await send(port, { path: '/?from=bookmark' }), 200);
});
