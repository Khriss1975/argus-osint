'use strict';
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtDate = (iso) => iso ? new Date(iso).toLocaleString('it-IT') : '—';
const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

const store = {
  get(key, fallback) { try { return JSON.parse(localStorage.getItem(key)) ?? fallback; } catch { return fallback; } },
  set(key, value) { localStorage.setItem(key, JSON.stringify(value)); },
};
let saved = store.get('osint.saved', []);
let audit = store.get('osint.audit', []);
let lastSearch = null;
let activeFilter = 'all';
let map = null;
let mapLayer = null;

/* ---------- terminale ---------- */
function log(msg) {
  const el = $('#terminal');
  if (!el) return;
  const time = new Date().toLocaleTimeString('it-IT');
  el.textContent += `[${time}] ${msg}\n`;
  el.scrollTop = el.scrollHeight;
}

/* ---------- Matrix rain ---------- */
let matrixTimer = null;
function startMatrix() {
  const canvas = $('#matrix');
  const ctx = canvas.getContext('2d');
  const glyphs = 'アイウエオカキクケコサシスセソタチツテト0123456789ABCDEF<>/\\|#$%&';
  let cols = [];
  function resize() {
    canvas.width = window.innerWidth; canvas.height = window.innerHeight;
    cols = Array.from({ length: Math.floor(canvas.width / 18) }, () => Math.random() * -60);
  }
  resize(); window.addEventListener('resize', resize);
  function frame() {
    ctx.fillStyle = 'rgba(0,4,2,0.08)'; ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.font = '15px ui-monospace, monospace';
    cols.forEach((y, i) => {
      const ch = glyphs[Math.floor(Math.random() * glyphs.length)];
      ctx.fillStyle = Math.random() > 0.97 ? '#c8fff0' : '#00ff9d';
      ctx.fillText(ch, i * 18, y * 18);
      cols[i] = y * 18 > canvas.height && Math.random() > 0.976 ? 0 : y + 1;
    });
  }
  stopMatrix();
  matrixTimer = setInterval(frame, 55);
}
function stopMatrix() { if (matrixTimer) clearInterval(matrixTimer); matrixTimer = null; }

/* ---------- effetti / tilt ---------- */
function applyFx(on) {
  document.body.classList.toggle('fx-off', !on);
  const btn = $('#fxToggle');
  btn.textContent = `EFFETTI: ${on ? 'ON' : 'OFF'}`;
  btn.setAttribute('aria-pressed', String(on));
  store.set('osint.fx', on);
  if (on && !reducedMotion) startMatrix(); else stopMatrix();
}
function initTilt() {
  if (reducedMotion || window.matchMedia('(hover: none)').matches) return;
  $$('.tilt').forEach((el) => {
    el.addEventListener('pointermove', (e) => {
      if (document.body.classList.contains('fx-off')) return;
      const r = el.getBoundingClientRect();
      const x = (e.clientX - r.left) / r.width - 0.5;
      const y = (e.clientY - r.top) / r.height - 0.5;
      el.style.transform = `perspective(1100px) rotateX(${(-y * 3.2).toFixed(2)}deg) rotateY(${(x * 3.2).toFixed(2)}deg)`;
    });
    el.addEventListener('pointerleave', () => { el.style.transform = ''; });
  });
}
function animateCounter(el, target) {
  if (reducedMotion || document.body.classList.contains('fx-off')) { el.textContent = target; return; }
  const start = performance.now(); const dur = 900;
  function tick(t) {
    const p = Math.min(1, (t - start) / dur);
    el.textContent = Math.round(target * (1 - Math.pow(1 - p, 3)));
    if (p < 1) requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}

/* ---------- boot ---------- */
function bootSequence() {
  const lines = ['caricamento moduli…', 'connettori: GDELT · Wikidata · OSM · DNS · RDAP · RIPEstat · USGS', 'perimetro legale: solo fonti pubbliche/ufficiali', 'sessione: verifica in corso…'];
  let i = 0;
  const bar = $('#bootBarFill'); const logEl = $('#bootLog');
  const timer = setInterval(() => {
    i += 1;
    bar.style.width = `${Math.min(100, i * 25)}%`;
    logEl.textContent = lines[Math.min(i - 1, lines.length - 1)];
    if (i >= 4) { clearInterval(timer); setTimeout(() => $('#boot').classList.add('done'), reducedMotion ? 0 : 350); }
  }, reducedMotion ? 10 : 260);
}

/* ---------- API ---------- */
async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

/* ---------- auth ---------- */
async function checkSession() {
  try {
    await api('/api/session');
    showApp();
  } catch {
    $('#loginView').hidden = false;
    $('#appView').hidden = true;
    $('#password').focus();
  }
}
function showApp() {
  $('#loginView').hidden = true;
  $('#appView').hidden = false;
  log('Sessione autenticata. Terminale sbloccato.');
  log('Perimetro attivo: fonti pubbliche/ufficiali, pivot marcati, confidenza dichiarata.');
  loadDashboard();
  renderCase();
  drawGraph();
}
$('#loginForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = $('#loginBtn'); btn.disabled = true; $('#loginError').textContent = '';
  try {
    await api('/api/login', { method: 'POST', body: JSON.stringify({ password: $('#password').value }) });
    $('#password').value = '';
    showApp();
  } catch (err) {
    $('#loginError').textContent = err.message;
  } finally { btn.disabled = false; }
});
$('#logoutBtn').addEventListener('click', async () => {
  await api('/api/logout', { method: 'POST', body: '{}' }).catch(() => {});
  location.reload();
});
$('#fxToggle').addEventListener('click', () => applyFx(document.body.classList.contains('fx-off')));

/* ---------- dashboard ---------- */
function initMap() {
  if (map || typeof L === 'undefined') { if (typeof L === 'undefined') $('#mapFallback').hidden = false; return; }
  map = L.map('map', { worldCopyJump: true }).setView([28, 12], 2);
  L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
    maxZoom: 18, attribution: '&copy; OpenStreetMap contributors',
  }).addTo(map);
  mapLayer = L.layerGroup().addTo(map);
}
function addMarkers(points) {
  initMap();
  if (!mapLayer) return;
  points.forEach((p) => {
    if (typeof p.lat !== 'number' || typeof p.lon !== 'number') return;
    L.circleMarker([p.lat, p.lon], { radius: p.radius || 7, color: p.color || '#00ff9d', weight: 2, fillOpacity: 0.35 })
      .bindPopup(`<strong>${esc(p.title)}</strong><br>${esc(p.detail || '')}`)
      .addTo(mapLayer);
  });
}
async function loadDashboard() {
  log('Briefing: interrogazione GDELT + USGS…');
  try {
    const d = await api('/api/dashboard');
    animateCounter($('#countNews'), d.news.length);
    animateCounter($('#countQuakes'), d.quakes.length);
    animateCounter($('#countConnectors'), d.connectors.filter((c) => c.status !== 'error').length);
    animateCounter($('#countSaved'), saved.length);

    $('#newsList').innerHTML = d.news.length ? d.news.map((n) => `
      <article class="news-item">
        <a href="${esc(n.sourceUrl)}" target="_blank" rel="noopener noreferrer">${esc(n.title)}</a>
        <small>${esc(n.source)} · ${fmtDate(n.publishedAt || n.collectedAt)} · confidenza ${n.confidence}%</small>
      </article>`).join('') : '<p class="muted">Nessuna notizia restituita da GDELT in questo momento.</p>';

    $('#connectorList').innerHTML = d.connectors.map((c) => `
      <li><span><i class="dot ${c.status === 'ok' ? 'ok' : c.status === 'error' ? 'error' : ''}"></i>${esc(c.name)}</span>
      <span class="muted">${esc(c.status)}${c.detail ? ` · ${esc(c.detail)}` : ''}</span></li>`).join('');

    $('#quakeList').innerHTML = d.quakes.length
      ? `<h4>Terremoti M4.5+ · ultime 24h (USGS)</h4>` + d.quakes.slice(0, 8).map((q) => `
        <div class="quake"><span>${esc(q.place)}</span><strong>M ${esc(q.mag)}</strong></div>`).join('')
      : '<p class="muted">Nessun evento sismico M4.5+ nelle ultime 24h (USGS).</p>';

    const timelineItems = [
      ...d.news.map((n) => ({ time: n.publishedAt || n.collectedAt, title: n.title, url: n.sourceUrl, tag: 'NOTIZIA' })),
      ...d.quakes.map((q) => ({ time: q.time, title: `Terremoto M${q.mag} — ${q.place}`, url: q.url, tag: 'USGS' })),
    ].sort((a, b) => new Date(b.time) - new Date(a.time)).slice(0, 16);
    $('#timeline').innerHTML = timelineItems.map((t) => `
      <div class="timeline-item"><time>${fmtDate(t.time)}</time>
      <div><span class="badge pivot">${esc(t.tag)}</span> <a href="${esc(t.url)}" target="_blank" rel="noopener noreferrer">${esc(t.title)}</a></div></div>`).join('')
      || '<p class="muted">Timeline vuota: connettori non raggiungibili.</p>';

    initMap();
    if (mapLayer) mapLayer.clearLayers();
    addMarkers(d.quakes.map((q) => ({ lat: q.lat, lon: q.lon, title: `M${q.mag} — ${q.place}`, detail: fmtDate(q.time), color: '#ffb300', radius: Math.max(5, q.mag * 1.6) })));
    log(`Briefing pronto: ${d.news.length} notizie, ${d.quakes.length} eventi sismici.`);
  } catch (err) {
    $('#newsList').innerHTML = `<p class="form-error">Briefing non disponibile: ${esc(err.message)}</p>`;
    log(`Briefing fallito: ${err.message}`);
  }
}
$('#refreshDash').addEventListener('click', loadDashboard);

/* ---------- ricerca ---------- */
const TYPE_LABELS = { name: 'NOME', company: 'AZIENDA', phone: 'TELEFONO', address: 'INDIRIZZO', plate: 'TARGA', domain: 'DOMINIO', email: 'EMAIL', ip: 'IP', username: 'USERNAME', object: 'OGGETTO', news: 'NOTIZIE' };
$('#exampleChips').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-q]');
  if (!btn) return;
  $('#searchInput').value = btn.dataset.q;
  $('#searchType').value = btn.dataset.t;
  $('#searchForm').requestSubmit();
});
$('#searchForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const query = $('#searchInput').value.trim();
  const type = $('#searchType').value;
  if (!query) return;
  const btn = $('#searchBtn'); btn.disabled = true; btn.textContent = 'SCANSIONE IN CORSO…';
  $('#searchError').textContent = '';
  log(`Scansione avviata: "${query}" (tipo richiesto: ${type})`);
  try {
    const data = await api('/api/search', { method: 'POST', body: JSON.stringify({ query, type }) });
    lastSearch = data;
    audit.unshift({ at: new Date().toISOString(), query, type: data.type, results: data.results.length });
    audit = audit.slice(0, 100); store.set('osint.audit', audit);
    renderResults(data);
    renderCase();
    drawGraph();
    const geo = data.results.filter((r) => r.meta && typeof r.meta.lat === 'number');
    if (geo.length) {
      addMarkers(geo.map((r) => ({ lat: r.meta.lat, lon: r.meta.lon, title: r.title, detail: r.source })));
      if (map) map.flyTo([geo[0].meta.lat, geo[0].meta.lon], 13);
    }
    log(`Scansione completata: tipo ${data.type}, ${data.results.length} schede (${data.results.filter((r) => r.kind === 'fact').length} fatti, ${data.results.filter((r) => r.kind === 'pivot').length} pivot).`);
    $('#resultsSection').scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'start' });
  } catch (err) {
    $('#searchError').textContent = err.message;
    log(`Scansione fallita: ${err.message}`);
  } finally { btn.disabled = false; btn.textContent = 'ESEGUI SCANSIONE'; }
});
$$('.filters button').forEach((b) => b.addEventListener('click', () => {
  activeFilter = b.dataset.filter;
  $$('.filters button').forEach((x) => x.classList.toggle('active', x === b));
  if (lastSearch) renderResults(lastSearch, false);
}));
function renderResults(data, resetFilter = true) {
  if (resetFilter) {
    activeFilter = 'all';
    $$('.filters button').forEach((x) => x.classList.toggle('active', x.dataset.filter === 'all'));
  }
  $('#resultsSection').hidden = false;
  $('#resultsTitle').textContent = `${TYPE_LABELS[data.type] || data.type} · ${data.normalized || data.query}`;
  $('#resultsSummary').textContent = data.summary;
  $('#connectorStrip').innerHTML = data.connectors.map((c) => `
    <span class="connector-chip ${c.status}">${esc(c.name)}: ${esc(c.status)}${c.detail ? ` (${esc(c.detail)})` : ''}</span>`).join('');
  $('#limitsBox').innerHTML = `<strong>LIMITI DICHIARATI</strong><ul>${data.limits.map((l) => `<li>${esc(l)}</li>`).join('')}</ul>`;
  const items = data.results.filter((r) => activeFilter === 'all' || r.kind === activeFilter);
  $('#resultsGrid').innerHTML = items.length ? items.map((r) => `
    <article class="result-card">
      <div class="badges">
        <span class="badge ${r.kind}">${r.kind === 'fact' ? 'FATTO' : r.kind === 'inference' ? 'INFERENZA' : 'PIVOT'}</span>
        <span class="badge">${esc(r.source)}</span>
        <span class="badge">CONFIDENZA ${r.confidence}%</span>
      </div>
      <h4>${esc(r.title)}</h4>
      <div class="confbar" aria-hidden="true"><i style="width:${r.confidence}%"></i></div>
      ${r.description ? `<p>${esc(r.description)}</p>` : ''}
      <p class="meta-line">Perché ${r.confidence}%: ${esc(r.confidenceReason)}</p>
      <p class="meta-line">Raccolto: ${fmtDate(r.collectedAt)}${r.publishedAt ? ` · Pubblicato: ${fmtDate(r.publishedAt)}` : ''}</p>
      <div class="card-actions">
        ${r.sourceUrl ? `<a href="${esc(r.sourceUrl)}" target="_blank" rel="noopener noreferrer">APRI FONTE ↗</a>` : ''}
        <button type="button" class="btn-ghost" data-save="${esc(r.id)}">SALVA NEL CASO</button>
      </div>
    </article>`).join('') : '<p class="muted">Nessuna scheda in questa categoria.</p>';
}
$('#resultsGrid').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-save]');
  if (!btn || !lastSearch) return;
  const item = lastSearch.results.find((r) => r.id === btn.dataset.save);
  if (!item) return;
  if (saved.some((s) => s.id === item.id && s.query === lastSearch.query)) { log('Elemento gia\' presente nel caso.'); return; }
  saved.unshift({ ...item, query: lastSearch.query, queryType: lastSearch.type, savedAt: new Date().toISOString() });
  store.set('osint.saved', saved);
  animateCounter($('#countSaved'), saved.length);
  renderCase(); drawGraph();
  log(`Salvato nel caso: ${item.title}`);
});

/* ---------- caso locale ---------- */
function renderCase() {
  $('#caseName').value = store.get('osint.caseName', '');
  $('#caseNotes').value = store.get('osint.caseNotes', '');
  $('#savedList').innerHTML = saved.length ? saved.map((s, i) => `
    <div class="saved-item">
      <div><strong>${esc(s.title)}</strong>
      <small>${esc(s.kind)} · ${esc(s.source)} · confidenza ${s.confidence}% · da "${esc(s.query)}"</small></div>
      <button type="button" class="btn-ghost danger" data-remove="${i}">RIMUOVI</button>
    </div>`).join('') : '<p class="muted">Nessun elemento salvato. Usa “Salva nel caso” sulle schede risultato.</p>';
  $('#auditList').innerHTML = audit.length ? audit.slice(0, 20).map((a) => `
    <li>${fmtDate(a.at)} — "${esc(a.query)}" (${esc(a.type)}) · ${a.results} schede</li>`).join('')
    : '<li>Nessuna ricerca registrata in questo browser.</li>';
}
$('#savedList').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-remove]');
  if (!btn) return;
  saved.splice(Number(btn.dataset.remove), 1);
  store.set('osint.saved', saved);
  animateCounter($('#countSaved'), saved.length);
  renderCase(); drawGraph();
});
$('#caseName').addEventListener('input', (e) => store.set('osint.caseName', e.target.value));
$('#caseNotes').addEventListener('input', (e) => store.set('osint.caseNotes', e.target.value));
function download(name, content, type) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([content], { type }));
  a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
function casePayload() {
  return {
    caseName: store.get('osint.caseName', ''), notes: store.get('osint.caseNotes', ''),
    exportedAt: new Date().toISOString(), saved, audit,
    disclaimer: 'Solo fonti pubbliche/ufficiali. Pivot = link da verificare, non fatti. Dato pubblico = dato personale (GDPR).',
  };
}
$('#exportJson').addEventListener('click', () => {
  download('osint-report.json', JSON.stringify(casePayload(), null, 2), 'application/json');
  log('Report JSON esportato.');
});
$('#exportMd').addEventListener('click', () => {
  const p = casePayload();
  const lines = [
    `# Report OSINT — ${p.caseName || 'caso senza nome'}`, '',
    `Esportato: ${p.exportedAt}`, '', `> ${p.disclaimer}`, '',
    '## Note dell\'analista', '', p.notes || '(nessuna)', '', '## Elementi salvati', '',
  ];
  for (const s of p.saved) {
    lines.push(`### ${s.title}`, '',
      `- Tipo: ${s.kind} · Fonte: ${s.source} · Confidenza: ${s.confidence}% (${s.confidenceReason})`,
      `- Query: "${s.query}" (${s.queryType}) · Raccolto: ${s.collectedAt}${s.publishedAt ? ` · Pubblicato: ${s.publishedAt}` : ''}`,
      s.sourceUrl ? `- URL: ${s.sourceUrl}` : '',
      s.description ? `- Dettaglio: ${s.description.replace(/\n/g, ' · ')}` : '', '');
  }
  lines.push('## Audit ricerche (locale)', '');
  for (const a of p.audit) lines.push(`- ${a.at} — "${a.query}" (${a.type}) · ${a.results} schede`);
  download('osint-report.md', lines.join('\n'), 'text/markdown');
  log('Report Markdown esportato.');
});
$('#clearLocal').addEventListener('click', () => {
  if (!confirm('Cancellare caso, note e audit salvati in questo browser? Operazione irreversibile.')) return;
  ['osint.saved', 'osint.audit', 'osint.caseName', 'osint.caseNotes'].forEach((k) => localStorage.removeItem(k));
  saved = []; audit = [];
  animateCounter($('#countSaved'), 0);
  renderCase(); drawGraph();
  log('Dati locali cancellati.');
});

/* ---------- grafo ---------- */
function drawGraph() {
  const canvas = $('#graph');
  if (!canvas) return;
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth || 900; const h = 420;
  canvas.width = w * dpr; canvas.height = h * dpr;
  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, w, h);
  const nodes = [];
  const queries = [...new Set(saved.map((s) => s.query))];
  if (lastSearch && !queries.includes(lastSearch.query)) queries.push(lastSearch.query);
  queries.slice(0, 6).forEach((q) => nodes.push({ label: q, kind: 'query' }));
  saved.slice(0, 18).forEach((s) => nodes.push({ label: s.title.slice(0, 34), kind: s.kind, query: s.query }));
  if (lastSearch) lastSearch.results.filter((r) => r.kind !== 'pivot').slice(0, 10)
    .forEach((r) => nodes.push({ label: r.title.slice(0, 34), kind: r.kind, query: lastSearch.query }));
  if (!nodes.length) {
    ctx.fillStyle = '#8fb8a6'; ctx.font = '15px system-ui';
    ctx.fillText('Nessun nodo: esegui una scansione e salva elementi nel caso.', 24, 48);
    return;
  }
  const cx = w / 2; const cy = h / 2;
  const placed = nodes.map((n, i) => {
    if (n.kind === 'query' && queries.length === 1) return { ...n, x: cx, y: cy };
    const angle = (i / nodes.length) * Math.PI * 2;
    const radius = n.kind === 'query' ? Math.min(w, h) * 0.22 : Math.min(w, h) * (0.34 + (i % 3) * 0.055);
    return { ...n, x: cx + Math.cos(angle) * radius * (w / Math.max(w, h)) * 1.35, y: cy + Math.sin(angle) * radius };
  });
  const byQuery = new Map(placed.filter((n) => n.kind === 'query').map((n) => [n.label, n]));
  ctx.lineWidth = 1;
  placed.forEach((n) => {
    const hub = n.query && byQuery.get(n.query);
    if (!hub || hub === n) return;
    ctx.strokeStyle = 'rgba(0,229,255,0.35)';
    ctx.beginPath(); ctx.moveTo(hub.x, hub.y); ctx.lineTo(n.x, n.y); ctx.stroke();
  });
  const colors = { query: '#00e5ff', fact: '#00ff9d', inference: '#ffb300', pivot: '#7dd7ff' };
  placed.forEach((n) => {
    ctx.beginPath();
    ctx.arc(n.x, n.y, n.kind === 'query' ? 13 : 8, 0, Math.PI * 2);
    ctx.fillStyle = colors[n.kind] || '#00ff9d';
    ctx.shadowColor = colors[n.kind]; ctx.shadowBlur = 16;
    ctx.fill(); ctx.shadowBlur = 0;
    ctx.fillStyle = '#d8ffe9'; ctx.font = '11px system-ui'; ctx.textAlign = 'center';
    ctx.fillText(n.label, n.x, n.y - 16, 150);
  });
}
window.addEventListener('resize', () => drawGraph());

/* ---------- orologio / avvio ---------- */
setInterval(() => { $('#clock').textContent = new Date().toLocaleTimeString('it-IT'); }, 1000);
applyFx(store.get('osint.fx', !reducedMotion));
initTilt();
bootSequence();
checkSession();
