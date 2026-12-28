'use strict';
// Visual layer. It wraps app.js functions and only shows data the diagnostics return.
(() => {
  const $ = (s) => document.querySelector(s);
  const el = (tag, cls, text) => Object.assign(document.createElement(tag), { className: cls || '', textContent: text || '' });
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let state = 'idle', report = null, nodes = 0, energy = 0;

  const globe = el('canvas', 'globe'); globe.setAttribute('aria-hidden', 'true'); $('.intro').append(globe);
  const wave = el('canvas', 'wave'); wave.setAttribute('aria-hidden', 'true'); $('.summary-panel').append(wave);
  const path = el('ol', 'path');
  const stages = ['DNS', 'Server', 'TLS', 'HTTP'].map((name) => {
    const li = el('li'); li.append(el('b', '', name), el('small', '', 'Waiting')); path.append(li); return li;
  });
  const graph = el('div', 'graph');
  const term = el('pre', 'terminal hidden');
  $('.summary-panel').after(path, graph, term);

  const setStage = (i, status, text) => { stages[i].dataset.s = status; stages[i].lastChild.textContent = text; };
  const print = (line) => { term.textContent += `${line}\n`; term.scrollTop = term.scrollHeight; };

  const baseLog = window.updateLog;
  window.updateLog = (entry) => {
    baseLog(entry);
    energy = 1;
    print(`[${entry.status.padEnd(11)}] ${entry.check}: ${entry.message}`);
    const i = { 'DNS lookup': 0, 'TLS certificate': 2, 'HTTP response': 3 }[entry.check];
    const word = { success: 'Done', running: 'Running', warning: 'Problem', unavailable: 'Not run' }[entry.status];
    if (i !== undefined) setStage(i, entry.status, word);
    if (i === 3) setStage(1, entry.status, word);
  };

  function drawGraph(t) {
    graph.replaceChildren(el('p', '', 'Response timings'));
    const rows = [['DNS', t.dnsMs], ['TCP', t.tcpConnectMs], ['TLS', t.tlsHandshakeMs], ['First byte', t.timeToFirstByteMs], ['Total', t.totalMs]];
    const max = Math.max(1, ...rows.map((r) => r[1] || 0));
    for (const [name, value] of rows) {
      const row = el('div', 'bar'), track = el('i'), fill = el('u');
      const text = value == null ? 'n/a' : `${value} ms`;
      row.title = `${name}: ${text}`; row.tabIndex = 0;
      track.append(fill); row.append(el('span', '', name), track, el('output', '', text)); graph.append(row);
      requestAnimationFrame(() => requestAnimationFrame(() => { fill.style.width = `${((value || 0) / max) * 100}%`; }));
    }
  }

  const baseRender = window.render;
  window.render = (data) => {
    baseRender(data);
    report = data; nodes = data.resolvedAddresses.length;
    state = data.statusCode >= 400 ? 'warn' : 'online';
    drawGraph(data.timings);
    if (!data.tlsConnections.length) setStage(2, 'unavailable', 'Not used');
    const days = data.tls && Math.floor((Date.parse(data.tls.validTo) - Date.now()) / 864e5);
    if (Number.isFinite(days)) {
      const note = days < 0 ? 'Certificate expired' : `Expires in ${days} days`;
      $('#tls-summary').textContent += ` (${note.toLowerCase()})`;
      if (days < 30) setStage(2, 'warning', note);
    }
    if (data.tlsConnections.some((c) => !c.valid) || (Number.isFinite(days) && days < 30)) $('#tls-details').parentElement.open = true;
    finish();
    try {
      const old = JSON.parse(localStorage.getItem('wt-recent')) || [];
      localStorage.setItem('wt-recent', JSON.stringify([data.requestedUrl, ...old.filter((u) => u !== data.requestedUrl)].slice(0, 5)));
    } catch { /* storage is optional */ }
  };
  const baseError = window.renderError;
  window.renderError = (message, code) => {
    baseError(message, code);
    state = 'error'; print(`error ${code || ''}: ${message}`); finish();
  };
  function finish() {
    document.body.dataset.state = state;
    const r = $('#result'); r.classList.remove('reveal'); void r.offsetWidth; r.classList.add('reveal');
  }

  $('#diagnostic-form').addEventListener('submit', () => {
    state = 'checking'; document.body.dataset.state = state; report = null; nodes = 0;
    graph.replaceChildren(); stages.forEach((_, i) => setStage(i, 'idle', 'Waiting'));
    term.textContent = ''; print(`$ check ${$('#url-input').value}`);
    history.replaceState(null, '', `?url=${encodeURIComponent($('#url-input').value)}`);
  });
  $('#url-input').value = new URLSearchParams(location.search).get('url') || '';

  // Command palette
  const dialog = el('dialog', 'palette'), search = el('input'), list = el('div');
  search.placeholder = 'Type a command'; search.setAttribute('aria-label', 'Search commands');
  dialog.append(search, list); document.body.append(dialog);
  const toggleTerm = () => term.classList.toggle('hidden');
  const commands = () => {
    let recent = [];
    try { recent = JSON.parse(localStorage.getItem('wt-recent')) || []; } catch { /* optional */ }
    const run = () => $('#diagnostic-form').requestSubmit();
    const all = [['Focus URL field', () => $('#url-input').focus()], ['Run check', run], ['Toggle terminal mode', toggleTerm], ['Toggle theme', () => $('#theme-toggle').click()]];
    if (report) all.push(
      ['Copy report', () => navigator.clipboard.writeText(JSON.stringify(report, null, 2))],
      ['Download report (JSON)', () => {
        const a = el('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
        a.download = 'website-report.json'; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
      }]);
    for (const url of recent) all.push([`Check ${url}`, () => { if (!$('#submit-button').disabled) { $('#url-input').value = url; run(); } }]);
    return all;
  };
  const fill = () => {
    list.replaceChildren(...commands().filter(([n]) => n.toLowerCase().includes(search.value.toLowerCase())).map(([name, act]) => {
      const b = el('button', '', name); b.type = 'button'; b.onclick = () => { dialog.close(); act(); }; return b;
    }));
  };
  const open = () => { if (dialog.open) return dialog.close(); search.value = ''; fill(); dialog.showModal(); };
  search.oninput = fill;
  dialog.onkeydown = (e) => {
    const items = [...list.children], i = items.indexOf(document.activeElement);
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const next = i + (e.key === 'ArrowDown' ? 1 : -1);
      (next < 0 ? search : items[Math.min(next, items.length - 1)])?.focus();
    } else if (e.key === 'Enter' && e.target === search) { e.preventDefault(); items[0]?.click(); }
  };
  addEventListener('keydown', (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); open(); } });
  const hint = el('button', 'kbd', 'Ctrl K'); hint.type = 'button'; hint.onclick = open; $('.topbar-tools').prepend(hint);

  // Globe and signal wave
  const points = Array.from({ length: 220 }, (_, i) => {
    const y = 1 - (i / 219) * 2, r = Math.sqrt(1 - y * y), a = i * 2.39996;
    return [Math.cos(a) * r, y, Math.sin(a) * r];
  });
  let spin = 0, drag = null, last = 0;
  globe.onpointerdown = (e) => { drag = e.clientX; globe.setPointerCapture(e.pointerId); };
  globe.onpointermove = (e) => { if (drag !== null) { spin += (e.clientX - drag) / 100; drag = e.clientX; if (still) draw(0); } };
  globe.onpointerup = globe.onpointercancel = () => { drag = null; };
  function fit(c) {
    const w = c.clientWidth, h = c.clientHeight, d = devicePixelRatio || 1;
    if (c.width !== Math.round(w * d)) { c.width = Math.round(w * d); c.height = Math.round(h * d); }
    const g = c.getContext('2d'); g.setTransform(d, 0, 0, d, 0, 0); g.clearRect(0, 0, w, h); return [g, w, h];
  }
  function draw(t) {
    const colour = getComputedStyle(document.body).getPropertyValue('--signal').trim();
    let [g, w, h] = fit(globe);
    const R = Math.min(w, h) / 2 - 4;
    const pos = points.map(([x, y, z]) => [w / 2 + (x * Math.cos(spin) - z * Math.sin(spin)) * R, h / 2 + y * R, x * Math.sin(spin) + z * Math.cos(spin)]);
    g.fillStyle = g.strokeStyle = colour;
    pos.forEach(([x, y, z]) => { g.globalAlpha = 0.15 + (z + 1) * 0.3; g.fillRect(x, y, 1.5, 1.5); });
    // One highlighted node per resolved address (positions are not geographic).
    for (let i = 0; i < Math.min(nodes, 8); i += 1) {
      const [x, y] = pos[30 + i * 23];
      g.globalAlpha = 0.8; g.beginPath(); g.moveTo(w / 2, h / 2); g.quadraticCurveTo(x, h / 2 - R / 2, x, y); g.stroke();
      g.beginPath(); g.arc(x, y, 3.5, 0, 7); g.fill();
    }
    [g, w, h] = fit(wave);
    g.strokeStyle = colour; g.globalAlpha = 0.8; g.beginPath();
    const amp = state === 'checking' ? 5 + energy * 7 : energy * 7;
    for (let x = 0; x <= w; x += 4) g.lineTo(x, h / 2 + Math.sin(x / 18 - t / 120) * amp * Math.sin((Math.PI * x) / w));
    g.stroke();
  }
  function frame(t) {
    const step = Math.min(50, t - last); last = t;
    if (drag === null) spin += step * (state === 'checking' ? 0.0012 : 0.00015);
    energy *= 0.96; draw(t); requestAnimationFrame(frame);
  }
  if (still) { const redraw = () => draw(0); redraw(); new MutationObserver(redraw).observe(document.body, { attributes: true, subtree: true }); }
  else requestAnimationFrame(frame);
})();
