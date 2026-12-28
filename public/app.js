'use strict';

const form = document.querySelector('#diagnostic-form');
const input = document.querySelector('#url-input');
const button = document.querySelector('#submit-button');
const result = document.querySelector('#result');
const errorPanel = document.querySelector('#error-panel');
const details = document.querySelector('#details');
const statusTitle = document.querySelector('#status-title');
const statusIcon = document.querySelector('#status-icon');
const statusCode = document.querySelector('#status-code');
const resultUrl = document.querySelector('#result-url');
const themeToggle = document.querySelector('#theme-toggle');

function readThemePreference() {
  try {
    return window.localStorage.getItem('website-tracker-theme');
  } catch (error) {
    console.warn('Theme preference could not be read.', error);
    return null;
  }
}

function setTheme(theme, persist = false) {
  const isLight = theme === 'light';
  document.documentElement.dataset.theme = isLight ? 'light' : 'dark';
  themeToggle.setAttribute('aria-pressed', String(isLight));
  themeToggle.setAttribute('aria-label', `Switch to ${isLight ? 'dark' : 'light'} theme`);
  document.querySelector('meta[name="theme-color"]').content = isLight ? '#f3f4f2' : '#191c20';

  if (persist) {
    try {
      window.localStorage.setItem('website-tracker-theme', isLight ? 'light' : 'dark');
    } catch (error) {
      console.warn('Theme preference could not be saved.', error);
    }
  }
}

setTheme(readThemePreference() === 'light' ? 'light' : 'dark');
themeToggle.addEventListener('click', () => {
  setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark', true);
});

function displayTime(value) {
  return value == null ? 'Unavailable' : `${Math.round(value)} ms`;
}

function addItem(container, label, value, wide = false) {
  const item = document.createElement('div');
  item.className = `detail-item${wide ? ' wide' : ''}`;
  const name = document.createElement('span');
  name.textContent = label;
  const content = document.createElement('strong');
  content.textContent = value == null || value === '' ? 'Not available' : String(value);
  item.append(name, content);
  container.append(item);
}

function addPre(container, label, value) {
  const item = document.createElement('div');
  item.className = 'detail-item wide';
  const name = document.createElement('span');
  name.textContent = label;
  const pre = document.createElement('pre');
  pre.textContent = value;
  item.append(name, pre);
  container.append(item);
}

function updateLog(entry) {
  const logDetails = document.querySelector('#log-details');
  let logList = logDetails.querySelector('.log-list');
  if (!logList) {
    logList = document.createElement('ol');
    logList.className = 'log-list';
    logDetails.append(logList);
  }

  let row = [...logList.children].find((item) => item.dataset.check === entry.check);
  if (!row) {
    row = document.createElement('li');
    row.className = 'log-entry';
    row.dataset.check = entry.check;
    row.append(document.createElement('span'), document.createElement('strong'), document.createElement('span'));
    row.firstElementChild.setAttribute('aria-hidden', 'true');
    logList.append(row);
  }
  row.firstElementChild.className = `log-dot ${entry.status}`;
  row.children[1].textContent = entry.check;
  row.children[2].textContent = entry.message;
  document.querySelector('#log-summary').textContent = `${logList.children.length} checks`;
}

function render(data) {
  const httpError = data.statusCode >= 400;
  statusIcon.className = `status-icon${httpError ? ' warning' : ''}`;
  statusTitle.textContent = httpError ? 'Website responded with an error' : 'Website is online';
  statusCode.textContent = `HTTP ${data.statusCode}`;
  statusCode.classList.remove('hidden');
  resultUrl.textContent = data.finalUrl;
  document.querySelector('#metric-http').textContent = `HTTP ${data.statusCode} · ${displayTime(data.timings.timeToFirstByteMs)}`;
  document.querySelector('#metric-ping').textContent = data.ping.status === 'success'
    ? data.ping.latencyMs == null ? 'Reply · RTT unavailable' : displayTime(data.ping.latencyMs)
    : data.ping.status === 'unavailable' ? 'Unavailable' : 'No reply';
  document.querySelector('#metric-time').textContent = displayTime(data.timings.totalMs);

  const connection = document.querySelector('#connection-details');
  connection.replaceChildren();
  document.querySelector('#connection-summary').textContent = `${data.resolvedAddresses.length} address${data.resolvedAddresses.length === 1 ? '' : 'es'}`;
  addItem(connection, 'DNS lookup', data.timings.dnsMs == null ? 'Not applicable' : displayTime(data.timings.dnsMs));
  addItem(connection, 'TCP connection', displayTime(data.timings.tcpConnectMs));
  addItem(connection, 'TLS handshake', displayTime(data.timings.tlsHandshakeMs));
  addItem(connection, 'Time to first byte', displayTime(data.timings.timeToFirstByteMs));
  addItem(connection, 'ICMP ping', data.ping.status === 'success'
    ? data.ping.latencyMs == null ? 'Reply received; latency unavailable' : displayTime(data.ping.latencyMs)
    : `${data.ping.status === 'unavailable' ? 'Unavailable' : 'Failed'} — ${data.ping.message ?? ''}`);
  addItem(connection, 'ICMP target', data.ping.address);
  addItem(connection, 'HTTP connected address', data.connectedAddress);
  addItem(connection, 'Resolved IP addresses', data.resolutions
    .map((item) => `${new URL(item.url).hostname}: ${item.addresses.map((address) => address.address).join(', ')}`)
    .join('\n'), true);
  if (data.redirects.length) {
    addItem(connection, 'Redirects', data.redirects.map((item) => `${item.statusCode} → ${item.to}`).join('\n'), true);
  }

  const httpDetails = document.querySelector('#http-details');
  httpDetails.replaceChildren();
  document.querySelector('#http-summary').textContent = data.contentType || 'Response received';
  addItem(httpDetails, 'Status code', data.statusCode);
  addItem(httpDetails, 'Content type', data.contentType);
  addItem(httpDetails, 'Final URL', data.finalUrl, true);
  addPre(httpDetails, 'Response headers', JSON.stringify(data.headers, null, 2));

  const tlsDetails = document.querySelector('#tls-details');
  tlsDetails.replaceChildren();
  const tlsConnections = data.tlsConnections ?? (data.tls ? [{ url: data.finalUrl, ...data.tls }] : []);
  document.querySelector('#tls-summary').textContent = tlsConnections.length
    ? tlsConnections.every((item) => item.valid) ? 'Certificate valid' : 'Certificate issue'
    : 'Not applicable';
  if (tlsConnections.length) {
    for (const certificate of tlsConnections) {
      addItem(tlsDetails, 'HTTPS URL', certificate.url, true);
      addItem(tlsDetails, 'Certificate status', certificate.valid ? 'Valid and trusted' : 'Invalid or untrusted');
      addItem(tlsDetails, 'TLS protocol', certificate.protocol);
      addItem(tlsDetails, 'Subject', certificate.subject);
      addItem(tlsDetails, 'Issuer', certificate.issuer);
      addItem(tlsDetails, 'Valid from', certificate.validFrom);
      addItem(tlsDetails, 'Expires', certificate.validTo);
      if (certificate.authorizationError) addItem(tlsDetails, 'Validation detail', certificate.authorizationError, true);
    }
  } else {
    addItem(tlsDetails, 'Security', 'No HTTPS connection was made.', true);
  }

  const pageDetails = document.querySelector('#page-details');
  pageDetails.replaceChildren();
  document.querySelector('#page-summary').textContent = data.html?.title || 'No HTML metadata';
  if (data.html) {
    addItem(pageDetails, 'Page title', data.html.title, true);
    for (const [key, value] of Object.entries(data.html.metadata)) addItem(pageDetails, key, value, true);
    if (data.html.truncated) addItem(pageDetails, 'Note', 'HTML preview was truncated at 512 KiB.', true);
  } else {
    addItem(pageDetails, 'Page information', 'No HTML response was available.', true);
  }

  const logDetails = document.querySelector('#log-details');
  logDetails.replaceChildren();
  for (const entry of data.logs) updateLog(entry);

  errorPanel.classList.add('hidden');
  details.classList.remove('hidden');
}

function renderError(message, code) {
  statusIcon.className = 'status-icon offline';
  statusTitle.textContent = ['CONNECTION_FAILED', 'TIMEOUT', 'DNS_FAILED'].includes(code)
    ? 'Website is unreachable'
    : 'Unable to complete check';
  statusCode.textContent = code || 'Check failed';
  statusCode.classList.remove('hidden');
  resultUrl.textContent = input.value;
  errorPanel.textContent = message;
  errorPanel.classList.remove('hidden');
  const hasProgress = document.querySelector('#log-details .log-list')?.children.length > 0;
  details.classList.toggle('hidden', !hasProgress);
  document.querySelector('#metric-http').textContent = 'Unavailable';
  document.querySelector('#metric-ping').textContent = 'Unavailable';
  document.querySelector('#metric-time').textContent = 'Unavailable';
}

async function consumeDiagnostic(response) {
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let pending = '';
  let completed = false;
  const handleLine = (line) => {
    if (!line.trim()) return;
    const event = JSON.parse(line);
    if (event.type === 'log') updateLog(event.entry);
    if (event.type === 'result') {
      render(event.data);
      completed = true;
    }
    if (event.type === 'error') {
      // Settle every unfinished check; the most recent one is the one that failed.
      const unfinished = [...document.querySelectorAll('#log-details .log-entry')]
        .filter((item) => item.firstElementChild.classList.contains('running'));
      const failed = unfinished.find((item) => item.dataset.check === 'HTTP response') ?? unfinished.at(-1);
      for (const row of unfinished) {
        updateLog({
          check: row.dataset.check,
          status: row === failed ? 'warning' : 'unavailable',
          message: row === failed ? event.error.message : 'Stopped before this check finished.',
        });
      }
      renderError(event.error.message, event.error.code);
      completed = true;
    }
  };

  while (true) {
    const { value, done } = await reader.read();
    pending += decoder.decode(value, { stream: !done });
    const lines = pending.split('\n');
    pending = lines.pop();
    for (const line of lines) handleLine(line);
    if (done) break;
  }
  if (pending.trim()) handleLine(pending);
  if (!completed) throw new Error('The diagnostics service ended without a result.');
}

function withScheme(value) {
  const url = value.trim();
  return /^[a-z][a-z\d+.-]*:\/\//i.test(url) ? url : `https://${url}`;
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  input.value = withScheme(input.value);
  result.classList.remove('hidden');
  errorPanel.classList.add('hidden');
  details.classList.add('hidden');
  document.querySelector('#details').querySelectorAll('details').forEach((item) => { item.open = false; });
  document.querySelector('#log-details').replaceChildren();
  document.querySelector('#log-summary').textContent = '0 checks';
  document.querySelector('#log-details').parentElement.open = true;
  statusIcon.className = 'status-icon loading';
  statusTitle.textContent = 'Running diagnostics…';
  statusCode.classList.add('hidden');
  resultUrl.textContent = input.value;
  button.disabled = true;
  button.querySelector('span:first-child').textContent = 'Checking…';

  try {
    const response = await fetch('/api/diagnose', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: input.value.trim() }),
    });
    if (!response.ok) {
      const body = await response.json();
      renderError(body.error?.message || 'The diagnostic request failed.', body.error?.code);
      return;
    }
    await consumeDiagnostic(response);
  } catch (error) {
    renderError(`Could not reach the local diagnostics service: ${error.message}`, 'SERVICE_UNAVAILABLE');
  } finally {
    button.disabled = false;
    button.querySelector('span:first-child').textContent = 'Run check';
  }
});
