'use strict';
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtDate = (iso) => {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString('it-IT');
};
const safeUrl = (value) => {
  try {
    const u = new URL(String(value || ''));
    return (u.protocol === 'http:' || u.protocol === 'https:') ? u.toString() : '#';
  } catch { return '#'; }
};
const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

const store = {
  get(key, fallback) {
    try {
      const value = JSON.parse(localStorage.getItem(key));
      if (Array.isArray(fallback)) return Array.isArray(value) ? value : fallback;
      if (fallback && typeof fallback === 'object') return (value && typeof value === 'object' && !Array.isArray(value)) ? value : fallback;
      return value ?? fallback;
    } catch { return fallback; }
  },
  set(key, value) { try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* quota piena: non bloccare l'app */ } },
};
let saved = store.get('osint.saved', []).filter((s) => s && typeof s === 'object' && s.title);
let audit = store.get('osint.audit', []).filter((a) => a && typeof a === 'object' && a.query);
let lastSearch = null;
let activeFilter = 'all';
let map = null;
let mapLayer = null;
let searchLayer = null;
let pendingMarkers = [];
let mapRetryTimer = null;
let mapRetryCount = 0;

/* ---------- terminale ---------- */
function log(msg) {
  const el = $('#terminal');
  if (!el) return;
  const time = new Date().toLocaleTimeString('it-IT');
  el.textContent += `[${time}] ${msg}\n`;
  el.scrollTop = el.scrollHeight;
}

/* ---------- campo olografico Stark: particelle orbitali + anelli HUD ---------- */
let fieldRaf = null;
let fieldResizeHandler = null;
function startStarkField() {
  const canvas = $('#starkField');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  let w = 0; let h = 0; let particles = [];
  function resize() {
    w = canvas.width = window.innerWidth;
    h = canvas.height = window.innerHeight;
    const count = Math.min(150, Math.floor((w * h) / 16000));
    particles = Array.from({ length: count }, () => ({
      x: Math.random() * w, y: Math.random() * h,
      r: 0.6 + Math.random() * 1.9,
      vx: (Math.random() - 0.5) * 0.22, vy: (Math.random() - 0.5) * 0.22,
      gold: Math.random() > 0.86, phase: Math.random() * Math.PI * 2,
    }));
  }
  resize();
  if (fieldResizeHandler) window.removeEventListener('resize', fieldResizeHandler);
  fieldResizeHandler = resize;
  window.addEventListener('resize', fieldResizeHandler);
  stopStarkField();
  const t0 = performance.now();
  function frame(now) {
    const elapsed = (now - t0) / 1000;
    ctx.clearRect(0, 0, w, h);
    // collegamenti orbitali tra particelle vicine
    ctx.lineWidth = 1;
    for (let i = 0; i < particles.length; i += 1) {
      const a = particles[i];
      for (let j = i + 1; j < particles.length; j += 1) {
        const b = particles[j];
        const dx = a.x - b.x; const dy = a.y - b.y;
        const dist2 = dx * dx + dy * dy;
        if (dist2 < 130 * 130) {
          ctx.strokeStyle = `rgba(0,212,255,${(0.14 * (1 - dist2 / 16900)).toFixed(3)})`;
          ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
        }
      }
    }
    particles.forEach((pt) => {
      pt.x += pt.vx; pt.y += pt.vy;
      if (pt.x < -4) pt.x = w + 4; if (pt.x > w + 4) pt.x = -4;
      if (pt.y < -4) pt.y = h + 4; if (pt.y > h + 4) pt.y = -4;
      const twinkle = 0.55 + 0.45 * Math.sin(elapsed * 1.7 + pt.phase);
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, pt.r, 0, Math.PI * 2);
      ctx.fillStyle = pt.gold ? `rgba(255,184,28,${twinkle})` : `rgba(110,231,255,${twinkle})`;
      ctx.shadowColor = pt.gold ? '#ffb81c' : '#00d4ff';
      ctx.shadowBlur = 9;
      ctx.fill();
      ctx.shadowBlur = 0;
    });
    // anello HUD orbitale in basso a sinistra
    const cx = w * 0.08; const cy = h * 0.92;
    [150, 108, 66].forEach((radius, i) => {
      ctx.beginPath();
      ctx.setLineDash(i === 1 ? [4, 10] : [22, 14]);
      ctx.lineDashOffset = elapsed * (i % 2 ? -14 : 10);
      ctx.strokeStyle = i === 1 ? 'rgba(255,184,28,.35)' : 'rgba(0,212,255,.34)';
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.stroke();
    });
    ctx.setLineDash([]);
    fieldRaf = requestAnimationFrame(frame);
  }
  fieldRaf = requestAnimationFrame(frame);
}
function stopStarkField() {
  if (fieldRaf) cancelAnimationFrame(fieldRaf);
  fieldRaf = null;
  const canvas = $('#starkField');
  if (canvas) canvas.getContext('2d').clearRect(0, 0, canvas.width, canvas.height);
}

/* ---------- effetti / tilt ---------- */
function applyFx(on) {
  document.body.classList.toggle('fx-off', !on);
  const btn = $('#fxToggle');
  btn.textContent = `EFFETTI: ${on ? 'ON' : 'OFF'}`;
  btn.setAttribute('aria-pressed', String(on));
  store.set('osint.fx', on);
  if (on && !reducedMotion) startStarkField(); else stopStarkField();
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
  target = Number.isFinite(Number(target)) ? Number(target) : 0;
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
  const lines = ['interfaccia olografica: calibrazione…', 'connettori: GDELT · Wikidata · OSM · DNS · RDAP · RIPEstat · USGS · Archivi', 'perimetro legale: solo fonti pubbliche/ufficiali', 'sessione: verifica in corso…'];
  let i = 0;
  const bar = $('#bootBarFill'); const logEl = $('#bootLog');
  $('#boot').addEventListener('click', () => { clearInterval(timer); $('#boot').classList.add('done'); }, { once: true });
  // Watchdog: la splash non deve MAI restare bloccata, anche se una CDN
  // (Leaflet) o la verifica sessione si impallano.
  setTimeout(() => { $('#boot').classList.add('done'); }, 4000);
  const timer = setInterval(() => {
    i += 1;
    bar.style.width = `${Math.min(100, i * 25)}%`;
    logEl.textContent = lines[Math.min(i - 1, lines.length - 1)];
    if (i >= 4) { clearInterval(timer); setTimeout(() => $('#boot').classList.add('done'), reducedMotion ? 0 : 350); }
  }, reducedMotion ? 10 : 260);
}

/* ---------- API ---------- */
async function api(path, options = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), options.timeoutMs || 45000);
  let res;
  try {
    res = await fetch(path, {
      headers: { 'Content-Type': 'application/json' },
      ...options,
      signal: options.signal || ctrl.signal,
    });
  } catch (err) {
    if (err && err.name === 'AbortError') throw new Error('Richiesta scaduta: server o fonte lenta, riprova.');
    throw err;
  } finally { clearTimeout(timer); }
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
  loadSystemConfig();
  loadWebcams();
  renderPositions();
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
  if (map) return;
  if (typeof L === 'undefined') {
    // Leaflet arriva async da CDN: app e login non devono dipendere da lui.
    $('#mapFallback').hidden = false;
    if (!mapRetryTimer && mapRetryCount < 40) {
      mapRetryTimer = setInterval(() => {
        mapRetryCount += 1;
        if (typeof L !== 'undefined') {
          clearInterval(mapRetryTimer); mapRetryTimer = null;
          $('#mapFallback').hidden = true;
          initMap();
          const pending = pendingMarkers; pendingMarkers = [];
          pending.forEach(({ points, layerName }) => addMarkers(points, layerName === 'search' ? searchLayer : mapLayer));
          if (typeof renderPositions === 'function') renderPositions();
          log('Mappa Leaflet caricata in ritardo: marker ripristinati.');
        } else if (mapRetryCount >= 40) {
          clearInterval(mapRetryTimer); mapRetryTimer = null;
          log('Leaflet non raggiungibile: mappa in fallback, resto dell app operativo.');
        }
      }, 500);
    }
    return;
  }
  $('#mapFallback').hidden = true;
  map = L.map('map', { worldCopyJump: true }).setView([28, 12], 2);
  L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', {
    maxZoom: 18, attribution: '&copy; OpenStreetMap contributors',
  }).addTo(map);
  mapLayer = L.layerGroup().addTo(map);
  searchLayer = L.layerGroup().addTo(map);
}
function addMarkers(points, layer) {
  initMap();
  const target = layer || mapLayer;
  if (!target) {
    pendingMarkers.push({ points, layerName: layer === searchLayer ? 'search' : 'map' });
    return;
  }
  points.forEach((p) => {
    if (typeof p.lat !== 'number' || typeof p.lon !== 'number'
      || !Number.isFinite(p.lat) || !Number.isFinite(p.lon)) return;
    L.circleMarker([p.lat, p.lon], { radius: p.radius || 7, color: p.color || '#00d4ff', weight: 2, fillOpacity: 0.35 })
      .bindPopup(`<strong>${esc(p.title)}</strong><br>${esc(p.detail || '')}`)
      .addTo(target);
  });
}
async function loadDashboard() {
  log('Briefing: interrogazione GDELT + USGS…');
  try {
    const d = await api('/api/dashboard');
    dashboardData = d;
    animateCounter($('#countNews'), d.news.length);
    animateCounter($('#countQuakes'), d.quakes.length);
    animateCounter($('#countConnectors'), d.connectors.filter((c) => c.status !== 'error').length);
    animateCounter($('#countSaved'), saved.length);

    $('#newsList').innerHTML = d.news.length ? d.news.map((n) => `
      <article class="news-item">
        <a href="${esc(safeUrl(n.sourceUrl))}" target="_blank" rel="noopener noreferrer">${esc(n.title)}</a>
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
      <div><span class="badge pivot">${esc(t.tag)}</span> <a href="${esc(safeUrl(t.url))}" target="_blank" rel="noopener noreferrer">${esc(t.title)}</a></div></div>`).join('')
      || '<p class="muted">Timeline vuota: connettori non raggiungibili.</p>';

    initMap();
    if (mapLayer) mapLayer.clearLayers();
    addMarkers(d.quakes.map((q) => ({ lat: q.lat, lon: q.lon, title: `M${q.mag} — ${q.place}`, detail: fmtDate(q.time), color: '#ffb81c', radius: Math.max(5, q.mag * 1.6) })));
    log(`Briefing pronto: ${d.news.length} notizie, ${d.quakes.length} eventi sismici.`);
    renderPositions();
    suggestNewsWebcams();
  } catch (err) {
    $('#newsList').innerHTML = `<p class="form-error">Briefing non disponibile: ${esc(err.message)}</p>`;
    log(`Briefing fallito: ${err.message}`);
  }
}
$('#refreshDash').addEventListener('click', loadDashboard);

/* ---------- ricerca ---------- */
const TYPE_LABELS = { name: 'NOME', company: 'AZIENDA', phone: 'TELEFONO', address: 'INDIRIZZO', plate: 'TARGA', domain: 'DOMINIO', email: 'EMAIL', ip: 'IP', username: 'USERNAME', object: 'OGGETTO', news: 'NOTIZIE', deep: 'DEEP WEB', dark: 'DARK WEB' };
$('#exampleChips').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-q]');
  if (!btn) return;
  $('#searchInput').value = btn.dataset.q;
  $('#searchType').value = btn.dataset.t;
  $('#searchForm').requestSubmit();
});
async function performSearch(query, type) {
  query = String(query || '').trim();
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
    renderPositions();
    if (geo.length) {
      if (searchLayer) searchLayer.clearLayers();
      addMarkers(geo.map((r) => ({ lat: r.meta.lat, lon: r.meta.lon, title: r.title, detail: r.source })), searchLayer);
      if (map) map.flyTo([geo[0].meta.lat, geo[0].meta.lon], 13);
      setWebcamCenter(geo[0].meta.lat, geo[0].meta.lon, geo[0].title);
      loadWebcams();
      renderWeave({ lat: geo[0].meta.lat, lon: geo[0].meta.lon }, geo[0].title);
    }
    if (data.type === 'ip') {
      const defenseCard = data.results.find((r) => r.meta && r.meta.defense);
      if (defenseCard) { $('#defenseIp').value = data.normalized || query; renderDefense(defenseCard.meta.defense); }
    }
    log(`Scansione completata: tipo ${data.type}, ${data.results.length} schede (${data.results.filter((r) => r.kind === 'fact').length} fatti, ${data.results.filter((r) => r.kind === 'pivot').length} pivot).`);
    $('#resultsSection').scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'start' });
  } catch (err) {
    $('#searchError').textContent = err.message;
    log(`Scansione fallita: ${err.message}`);
  } finally { btn.disabled = false; btn.textContent = 'ESEGUI SCANSIONE'; }
}
$('#searchForm').addEventListener('submit', (e) => {
  e.preventDefault();
  performSearch($('#searchInput').value, $('#searchType').value);
});
$('#deepSearchBtn').addEventListener('click', () => performSearch($('#deepQuery').value, 'deep'));
$('#darkSearchBtn').addEventListener('click', () => performSearch($('#deepQuery').value, 'dark'));
$('#deepQuery').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); performSearch($('#deepQuery').value, 'deep'); }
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
        ${r.sourceUrl ? `<a href="${esc(safeUrl(r.sourceUrl))}" target="_blank" rel="noopener noreferrer">APRI FONTE ↗</a>` : ''}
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
    positions: typeof collectPositions === 'function' ? collectPositions() : [],
    weave: typeof lastWeave !== 'undefined' ? lastWeave : null,
    ipDefense: typeof lastDefense !== 'undefined' ? lastDefense : null,
    ids: typeof lastIds !== 'undefined' ? lastIds : null,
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
  if (p.positions && p.positions.length) {
    lines.push('## Ultime posizioni note', '');
    for (const pos of p.positions) {
      lines.push(`- ${pos.at} — ${pos.title} (${pos.lat}, ${pos.lon}) · ${pos.source} · confidenza ${pos.confidence}%${pos.approx ? ' · approssimativa' : ''}${pos.sourceUrl ? ` · ${pos.sourceUrl}` : ''}`);
    }
    lines.push('');
  }
  if (p.weave) {
    lines.push('## Intreccio (ipotesi da verificare)', '',
      `Centro: ${p.weave.center.label} (${p.weave.center.lat}, ${p.weave.center.lon}) · raggio ${p.weave.radiusKm} km`, '');
    for (const w of p.weave.webcams || []) {
      lines.push(`- Webcam suggerita: ${w.name} — ${w.distanceKm} km · rilevanza ${w.relevance.total}/100 (${w.relevance.explain}) · ${w.url}`);
    }
    lines.push('');
  }
  if (p.ipDefense) {
    lines.push('## Difesa IP preliminare', '',
      `IP ${p.ipDefense.ip} · rischio ${p.ipDefense.risk.score}/100 (${p.ipDefense.risk.level})`, '');
    for (const f of p.ipDefense.risk.factors) lines.push(`- ${f.label}`);
    lines.push('');
  }
  if (p.ids && p.ids.alerts && p.ids.alerts.length) {
    lines.push('## Alert IDS preliminari', '');
    for (const a of p.ids.alerts) lines.push(`- [${a.severity}] ${a.label} · ${a.ip} x${a.count} · ${a.evidence}`);
    lines.push('');
  }
  lines.push('## Audit ricerche (locale)', '');
  for (const a of p.audit) lines.push(`- ${a.at} — "${a.query}" (${a.type}) · ${a.results} schede`);
  download('osint-report.md', lines.join('\n'), 'text/markdown');
  log('Report Markdown esportato.');
});
$('#clearLocal').addEventListener('click', () => {
  if (!confirm('Cancellare caso, note e audit salvati in questo browser? Operazione irreversibile.')) return;
  ['osint.saved', 'osint.audit', 'osint.caseName', 'osint.caseNotes', 'osint.ai', 'osint.newsGeo'].forEach((k) => localStorage.removeItem(k));
  saved = []; audit = []; lastWeave = null; lastDefense = null; lastIds = null;
  animateCounter($('#countSaved'), 0);
  renderCase(); drawGraph(); renderPositions();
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
    ctx.fillStyle = '#9fc6d8'; ctx.font = '15px system-ui';
    ctx.fillText('Nessun nodo: esegui una scansione e salva elementi nel caso.', 24, 48);
    return;
  }
  const cx = w / 2; const cy = h / 2;
  const placed = nodes.map((n, i) => {
    if (n.kind === 'query' && queries.length === 1) return { ...n, x: cx, y: cy };
    const angle = (i / nodes.length) * Math.PI * 2;
    const radius = n.kind === 'query' ? Math.min(w, h) * 0.22 : Math.min(w, h) * (0.34 + (i % 3) * 0.055);
    const x = cx + Math.cos(angle) * radius * (w / Math.max(w, h)) * 1.35;
    const y = cy + Math.sin(angle) * radius;
    return { ...n, x: Math.max(46, Math.min(w - 46, x)), y: Math.max(30, Math.min(h - 24, y)) };
  });
  const byQuery = new Map(placed.filter((n) => n.kind === 'query').map((n) => [n.label, n]));
  ctx.lineWidth = 1;
  placed.forEach((n) => {
    const hub = n.query && byQuery.get(n.query);
    if (!hub || hub === n) return;
    ctx.strokeStyle = 'rgba(0,212,255,0.38)';
    ctx.beginPath(); ctx.moveTo(hub.x, hub.y); ctx.lineTo(n.x, n.y); ctx.stroke();
  });
  const colors = { query: '#ffb81c', fact: '#00d4ff', inference: '#ffb81c', pivot: '#1e7bff' };
  placed.forEach((n) => {
    ctx.beginPath();
    ctx.arc(n.x, n.y, n.kind === 'query' ? 13 : 8, 0, Math.PI * 2);
    ctx.fillStyle = colors[n.kind] || '#00d4ff';
    ctx.shadowColor = colors[n.kind]; ctx.shadowBlur = 16;
    ctx.fill(); ctx.shadowBlur = 0;
    ctx.fillStyle = '#e6f6ff'; ctx.font = '11px system-ui'; ctx.textAlign = 'center';
    ctx.fillText(n.label, n.x, n.y - 16, 150);
  });
}
window.addEventListener('resize', () => drawGraph());

/* ---------- IA locale ---------- */
const AI_PRESETS = ['http://127.0.0.1:1234/v1', 'http://127.0.0.1:8080/v1', 'http://127.0.0.1:11434/v1'];
let aiSettings = store.get('osint.ai', {});
if (!aiSettings || typeof aiSettings !== 'object') aiSettings = {};
let systemConfigCache = null;

function aiSaveSettings() {
  aiSettings = {
    mode: $('#aiMode').value,
    endpoint: $('#aiEndpoint').value.trim(),
    model: $('#aiModel').value.trim(),
    apiKey: $('#aiApiKey').value,
    temperature: Number($('#aiTemp').value),
    maxTokens: Number($('#aiMaxTokens').value),
  };
  store.set('osint.ai', aiSettings);
}
function aiInitSettings() {
  $('#aiMode').value = aiSettings.mode === 'proxy' ? 'proxy' : 'browser';
  $('#aiEndpoint').value = aiSettings.endpoint || AI_PRESETS[0];
  $('#aiPreset').value = AI_PRESETS.includes($('#aiEndpoint').value) ? $('#aiEndpoint').value : 'custom';
  $('#aiModel').value = aiSettings.model || '';
  $('#aiApiKey').value = aiSettings.apiKey || '';
  $('#aiTemp').value = Number.isFinite(aiSettings.temperature) ? aiSettings.temperature : 0.3;
  $('#aiMaxTokens').value = Number.isFinite(aiSettings.maxTokens) ? aiSettings.maxTokens : 1200;
  aiApplyMode();
}
function aiApplyMode() {
  const proxy = $('#aiMode').value === 'proxy';
  $('#aiEndpoint').disabled = proxy;
  $('#aiPreset').disabled = proxy;
  $('#aiApiKey').disabled = proxy;
  if (proxy) {
    const cfg = systemConfigCache && systemConfigCache.localAiProxy;
    $('#aiHelp').textContent = cfg && cfg.configured
      ? `Modalita proxy attiva: il server inoltra al motore configurato via LOCAL_AI_BASE_URL${cfg.model ? ` (modello predefinito: ${cfg.model})` : ''}. La chiave, se serve, sta solo nelle env del server.`
      : 'Modalita proxy: su questa installazione LOCAL_AI_BASE_URL non e configurata. Impostala su un server self-hosted nella stessa rete del motore, oppure usa la modalita browser-diretta.';
  } else {
    $('#aiHelp').textContent = 'Browser-diretta: il motore deve consentire CORS (LM Studio: attiva CORS nelle impostazioni del server locale; Ollama: avvia con OLLAMA_ORIGINS=*). Da un sito HTTPS alcuni browser bloccano gli endpoint HTTP locali (mixed content): in quel caso usa l\u2019app in locale o la modalita proxy su installazione self-hosted.';
  }
}
function aiEndpointBase() {
  const raw = $('#aiEndpoint').value.trim().replace(/\/+$/, '');
  let u;
  try { u = new URL(raw); } catch { throw new Error('Endpoint IA non valido: usa un URL tipo http://127.0.0.1:1234/v1'); }
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('Endpoint IA: protocollo non ammesso (solo http/https).');
  return raw;
}
async function aiBrowserFetch(pathname, options = {}) {
  const base = aiEndpointBase();
  const headers = { 'Content-Type': 'application/json' };
  const key = $('#aiApiKey').value.trim();
  if (key) headers.Authorization = `Bearer ${key}`;
  let res;
  try {
    res = await fetch(`${base}${pathname}`, { ...options, headers });
  } catch {
    throw new Error('Motore IA non raggiungibile dal browser: acceso? Endpoint giusto? CORS attivo? Se sei su HTTPS, il browser puo bloccare HTTP locale (mixed content).');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = (data.error && (data.error.message || data.error)) || `HTTP ${res.status}`;
    throw new Error(`Motore IA: ${String(detail).slice(0, 300)}`);
  }
  return data;
}
async function aiFetchModels() {
  if ($('#aiMode').value === 'proxy') return api('/api/ai/models');
  return aiBrowserFetch('/models');
}
async function aiChat(messages) {
  const payload = {
    messages,
    temperature: Math.min(1.5, Math.max(0, Number($('#aiTemp').value) || 0.3)),
    max_tokens: Math.min(4096, Math.max(64, Math.round(Number($('#aiMaxTokens').value) || 1200))),
  };
  const model = $('#aiModel').value.trim();
  if (model) payload.model = model;
  if ($('#aiMode').value === 'proxy') {
    return api('/api/ai/chat', { method: 'POST', body: JSON.stringify(payload) });
  }
  if (!model) throw new Error('Scegli un modello: aggiorna l\u2019elenco modelli o scrivi l\u2019id esatto.');
  return aiBrowserFetch('/chat/completions', { method: 'POST', body: JSON.stringify(payload) });
}
function modelDisplayName(id) {
  const clean = String(id || '');
  if (clean.includes('/')) {
    const parts = clean.split('/').filter(Boolean);
    return parts[parts.length - 1] || clean;
  }
  return clean;
}
async function aiRefreshModels() {
  aiSaveSettings();
  const btn = $('#aiRefreshModels'); btn.disabled = true;
  $('#aiError').textContent = '';
  try {
    const data = await aiFetchModels();
    const models = (data.data || []).map((m) => m.id).filter(Boolean);
    const list = $('#aiModelList');
    list.innerHTML = models.map((id) => `<option value="${esc(id)}">${esc(modelDisplayName(id))}</option>`).join('');
    list.hidden = !models.length;
    if (models.length && !$('#aiModel').value.trim()) {
      $('#aiModel').value = models[0];
      list.value = models[0];
      aiSaveSettings();
    }
    $('#aiStatus').innerHTML = `<i></i> IA: ${models.length} MODELLI`;
    log(`IA locale: ${models.length} modelli disponibili.`);
    return models;
  } catch (err) {
    $('#aiError').textContent = err.message;
    $('#aiStatus').innerHTML = '<i></i> IA: OFFLINE';
    throw err;
  } finally { btn.disabled = false; }
}
function aiContextText() {
  const parts = [];
  if ($('#aiUseNotes').checked) {
    const notes = store.get('osint.caseNotes', '');
    if (notes) parts.push(`NOTE ANALISTA:\n${notes}`);
  }
  const formatItem = (r) => `- [${r.kind}] ${r.title} | fonte: ${r.source} | confidenza ${r.confidence}% | raccolto ${r.collectedAt}${r.sourceUrl ? ` | URL ${r.sourceUrl}` : ''}${r.description ? `\n  ${String(r.description).replace(/\n/g, ' · ').slice(0, 500)}` : ''}`;
  if ($('#aiUseSaved').checked && saved.length) {
    parts.push(`ELEMENTI SALVATI NEL CASO:\n${saved.slice(0, 40).map(formatItem).join('\n')}`);
  }
  if ($('#aiUseLast').checked && lastSearch) {
    parts.push(`ULTIMA SCANSIONE "${lastSearch.query}" (${lastSearch.type}):\n${lastSearch.results.slice(0, 40).map(formatItem).join('\n')}`);
  }
  if (typeof lastWeave !== 'undefined' && lastWeave) {
    parts.push(`INTRECCIO (ipotesi da verificare): centro ${lastWeave.center.label}, raggio ${lastWeave.radiusKm} km, webcam: ${(lastWeave.webcams || []).map((w) => `${w.name} ${w.distanceKm}km ${w.url}`).join(' · ')}`);
  }
  if (typeof lastDefense !== 'undefined' && lastDefense) {
    parts.push(`DIFESA IP: ${lastDefense.ip} rischio ${lastDefense.risk.score}/100 (${lastDefense.risk.level}); fattori: ${lastDefense.risk.factors.map((f) => f.label).join(' · ')}`);
  }
  if (typeof lastIds !== 'undefined' && lastIds && lastIds.alerts.length) {
    parts.push(`ALERT IDS: ${lastIds.alerts.map((a) => `[${a.severity}] ${a.label} ${a.ip} x${a.count}`).join(' · ')}`);
  }
  return parts.join('\n\n').slice(0, 24000);
}
const AI_SYSTEM_PROMPT = [
  'Sei un analista OSINT che lavora solo sulle schede fornite dall\u2019utente.',
  'Regole inderogabili: cita la fonte e l\u2019URL per ogni affermazione; distingui fatti, inferenze e pivot;',
  'non inventare identita, recapiti privati o collegamenti tra omonimi; se le schede non bastano, dillo;',
  'segnala confidenza bassa, conflitti tra fonti e verifiche ancora necessarie.',
  'Rispondi in italiano, strutturato e conciso.',
].join(' ');
async function aiRun(taskPrompt) {
  aiSaveSettings();
  const context = aiContextText();
  if (!context && !taskPrompt) {
    $('#aiError').textContent = 'Nessun contesto selezionato: salva schede nel caso o esegui una scansione, oppure scrivi una domanda.';
    return;
  }
  const btn = $('#aiAsk'); btn.disabled = true; btn.textContent = 'IA AL LAVORO…';
  $('#aiError').textContent = '';
  $('#aiOutput').textContent = 'Elaborazione locale in corso…';
  try {
    const data = await aiChat([
      { role: 'system', content: AI_SYSTEM_PROMPT },
      { role: 'user', content: `${taskPrompt || 'Analizza il contesto.'}\n\nCONTESTO (schede OSINT con fonti):\n${context || '(nessuna scheda selezionata)'}` },
    ]);
    const text = data.choices && data.choices[0] && data.choices[0].message
      ? data.choices[0].message.content : '';
    if (!text) throw new Error('Il motore IA ha risposto senza testo: controlla modello e max token.');
    $('#aiOutput').textContent = text;
    $('#aiStatus').innerHTML = '<i></i> IA: ONLINE';
    log('Analisi IA locale completata (contesto selezionato dall\u2019utente).');
  } catch (err) {
    $('#aiError').textContent = err.message;
    $('#aiOutput').textContent = 'Nessuna analisi prodotta: il motore locale non ha risposto. Nessun risultato inventato.';
    $('#aiStatus').innerHTML = '<i></i> IA: OFFLINE';
  } finally { btn.disabled = false; btn.textContent = 'CHIEDI ALL\u2019IA LOCALE'; }
}
$('#aiMode').addEventListener('change', () => { aiSaveSettings(); aiApplyMode(); });
$('#aiPreset').addEventListener('change', (e) => {
  if (e.target.value !== 'custom') $('#aiEndpoint').value = e.target.value;
  aiSaveSettings();
});
['aiEndpoint', 'aiModel', 'aiApiKey', 'aiTemp', 'aiMaxTokens'].forEach((id) => {
  document.getElementById(id).addEventListener('change', aiSaveSettings);
});
$('#aiModelList').addEventListener('change', (e) => { $('#aiModel').value = e.target.value; aiSaveSettings(); });
$('#aiRefreshModels').addEventListener('click', () => aiRefreshModels().catch(() => {}));
$('#aiTest').addEventListener('click', async () => {
  try {
    const models = await aiRefreshModels();
    $('#aiOutput').textContent = models.length
      ? `Connessione riuscita. Modelli: ${models.map(modelDisplayName).join(', ')}`
      : 'Connessione riuscita, ma il motore non elenca modelli: carica un modello nel motore locale.';
  } catch { /* errore gia mostrato */ }
});
$('#aiClearKey').addEventListener('click', () => { $('#aiApiKey').value = ''; aiSaveSettings(); log('Chiave IA locale dimenticata.'); });
$('#aiAsk').addEventListener('click', () => aiRun($('#aiPrompt').value.trim()));
$('#aiSummarize').addEventListener('click', () => aiRun('Riassumi il caso: cosa sappiamo con certezza, cosa e inferenza, cosa manca. Cita fonti e URL.'));
$('#aiAnalyze').addEventListener('click', () => aiRun('Analizza le schede: conflitti tra fonti, omonimi da separare, confidenze da rivedere. Cita fonti e URL.'));
$('#aiPivots').addEventListener('click', () => aiRun('Proponi i prossimi pivot di ricerca leciti su fonti pubbliche/ufficiali, in ordine di utilita, spiegando cosa verificherebbe ciascuno.'));
aiInitSettings();

/* ---------- configurazione sistema (proxy IA / Tor) ---------- */
async function loadSystemConfig() {
  try {
    systemConfigCache = await api('/api/config');
    const dark = systemConfigCache.darkweb || {};
    $('#darkStatus').innerHTML = dark.enabled && dark.torConfigured
      ? '<i></i> TOR LOCALE: ATTIVO'
      : '<i></i> TOR: DISATTIVATO (PREDISPOSTO)';
    if (dark.enabled && dark.torConfigured) {
      $('#darkHelp').textContent = 'Connettore Tor locale attivo su questa installazione self-hosted: per gli .onion validi vengono recuperati solo stato HTTP e titolo della home, senza download ne login.';
    }
    const windy = systemConfigCache.webcams || {};
    $('#windyStatus').innerHTML = windy.windyConfigured
      ? '<i></i> WINDY API: CONFIGURATA'
      : '<i></i> WINDY API: CHIAVE DA CONFIGURARE';
    if (!windy.windyConfigured) {
      $('#windyHelp').textContent = 'Per la copertura mondiale crea una chiave gratuita su api.windy.com/keys e impostala come env WINDY_WEBCAMS_API_KEY su Render (Environment). Catalogo curato e pivot funzionano gia.';
    }
    const defense = systemConfigCache.ipDefense || {};
    $('#defenseStatus').innerHTML = `<i></i> INTERNETDB/DNSBL/TOR ATTIVI${defense.abuseIpDbConfigured ? ' · ABUSEIPDB ON' : ''}${defense.greyNoiseConfigured ? ' · GREYNOISE ON' : ''}`;
    aiApplyMode();
  } catch {
    $('#darkStatus').innerHTML = '<i></i> TOR: STATO IGNOTO';
  }
}


/* ---------- Cento Occhi: webcam pubbliche, posizioni, intreccio ---------- */
let webcamCenter = null;
let webcamItems = [];
let dashboardData = null;
let lastWeave = null;
let lastDefense = null;
let lastIds = null;
let lastIps = null;
let positionsLayer = null;
let webcamLayer = null;
const newsGeoCache = store.get('osint.newsGeo', {});

function haversineKm(aLat, aLon, bLat, bLon) {
  const toRad = (d) => (d * Math.PI) / 180;
  const dLat = toRad(bLat - aLat);
  const dLon = toRad(bLon - aLon);
  const h = Math.sin(dLat / 2) ** 2
    + Math.cos(toRad(aLat)) * Math.cos(toRad(bLat)) * Math.sin(dLon / 2) ** 2;
  return 6371 * 2 * Math.atan2(Math.sqrt(h), Math.sqrt(1 - h));
}
function validClientCoords(lat, lon) {
  return Number.isFinite(lat) && Number.isFinite(lon)
    && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180;
}
function relevanceScore({ distanceKm = null, radiusKm = 25, ageHours = null, confidence = 50 }) {
  const distPart = distanceKm === null ? 20
    : Math.max(0, 50 * (1 - Math.min(distanceKm, radiusKm) / Math.max(radiusKm, 1)));
  const timePart = ageHours === null ? 15
    : Math.max(0, 30 * (1 - Math.min(ageHours, 168) / 168));
  const confPart = Math.max(0, Math.min(20, confidence / 5));
  const total = Math.round(distPart + timePart + confPart);
  return {
    total,
    explain: `distanza ${Math.round(distPart)}/50 · recenza ${Math.round(timePart)}/30 · confidenza ${Math.round(confPart)}/20`,
  };
}
function positionFromResult(r, queryLabel) {
  const meta = r.meta || {};
  const lat = Number(meta.lat); const lon = Number(meta.lon);
  if (!validClientCoords(lat, lon)) return null;
  return {
    title: r.title, lat, lon,
    at: r.publishedAt || r.savedAt || r.collectedAt || new Date().toISOString(),
    source: r.source, sourceUrl: r.sourceUrl || null,
    confidence: r.confidence ?? 50, kind: r.kind || 'fact',
    approx: Boolean(meta.geoApprox), query: queryLabel || r.query || '',
  };
}
function collectPositions() {
  const raw = [];
  saved.forEach((s) => { const p = positionFromResult(s, s.query); if (p) raw.push(p); });
  if (lastSearch) {
    lastSearch.results.forEach((r) => {
      const p = positionFromResult(r, lastSearch.query);
      if (p) raw.push(p);
    });
  }
  if (dashboardData && Array.isArray(dashboardData.quakes)) {
    dashboardData.quakes.forEach((q) => {
      if (validClientCoords(q.lat, q.lon)) {
        raw.push({
          title: `Terremoto M${q.mag} — ${q.place}`, lat: q.lat, lon: q.lon,
          at: q.time, source: 'USGS', sourceUrl: q.url, confidence: 92,
          kind: 'event', approx: false, query: 'briefing',
        });
      }
    });
  }
  const seen = new Map();
  for (const p of raw) {
    const key = `${p.lat.toFixed(4)},${p.lon.toFixed(4)}|${p.title.slice(0, 60)}`;
    const prev = seen.get(key);
    if (!prev || new Date(p.at) > new Date(prev.at)) seen.set(key, p);
  }
  return [...seen.values()].sort((a, b) => new Date(b.at) - new Date(a.at)).slice(0, 60);
}
function renderPositions() {
  const positions = collectPositions();
  const box = $('#positionsList');
  if (!box) return positions;
  box.innerHTML = positions.length ? positions.slice(0, 20).map((p, i) => {
    const next = positions[i + 1];
    const dist = next ? haversineKm(p.lat, p.lon, next.lat, next.lon) : null;
    return `<div class="position-item">
      <div><strong>${esc(p.title)}</strong>
      <small>${fmtDate(p.at)} · ${esc(p.source)} · confidenza ${p.confidence}%${p.approx ? ' · posizione IP approssimativa' : ''} · ${p.lat.toFixed(4)}, ${p.lon.toFixed(4)}${dist !== null ? ` · ${dist.toFixed(1)} km dalla posizione precedente in timeline` : ''}</small></div>
      <button type="button" class="btn-ghost" data-position-center="${i}">WEBCAM QUI</button>
    </div>`;
  }).join('') : '<p class="muted">Nessuna posizione nota: salva schede con coordinate o cerca un indirizzo/IP.</p>';
  box.querySelectorAll('button[data-position-center]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const p = positions[Number(btn.dataset.positionCenter)];
      if (!p) return;
      setWebcamCenter(p.lat, p.lon, p.title);
      loadWebcams();
      renderWeave(p, p.title);
      $('#webcamPanel').scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth' });
    });
  });
  initMap();
  if (map && typeof L !== 'undefined') {
    if (positionsLayer) positionsLayer.clearLayers();
    else positionsLayer = L.layerGroup().addTo(map);
    addMarkers(positions.map((p) => ({
      lat: p.lat, lon: p.lon, title: p.title,
      detail: `${fmtDate(p.at)} · ${p.source}${p.approx ? ' · approssimativa' : ''}`,
      color: p.approx ? '#ffb81c' : '#6ee7ff', radius: 6,
    })), positionsLayer);
    if (positions.length > 1) {
      L.polyline(positions.map((p) => [p.lat, p.lon]), {
        color: 'rgba(255,184,28,.65)', weight: 2, dashArray: '6 8',
      }).addTo(positionsLayer);
    }
  }
  return positions;
}
function setWebcamCenter(lat, lon, label) {
  if (!validClientCoords(lat, lon)) return;
  webcamCenter = { lat, lon, label: label || `${lat.toFixed(4)}, ${lon.toFixed(4)}` };
  $('#webcamCenter').textContent = `Centro: ${webcamCenter.label} (${lat.toFixed(4)}, ${lon.toFixed(4)}) · raggio ${$('#webcamRadius').value || 'illimitato'} km`;
}
async function loadWebcams() {
  const btn = $('#webcamSearchBtn');
  btn.disabled = true; btn.textContent = 'RICERCA OCCHI…';
  $('#webcamError').textContent = '';
  const params = new URLSearchParams();
  const q = $('#webcamQuery').value.trim();
  const category = $('#webcamCategory').value;
  const country = $('#webcamCountry').value.trim().toUpperCase();
  const radius = $('#webcamRadius').value;
  if (q) params.set('q', q);
  if (category) params.set('category', category);
  if (/^[A-Z]{2}$/.test(country)) params.set('country', country);
  if (webcamCenter) {
    params.set('lat', String(webcamCenter.lat));
    params.set('lon', String(webcamCenter.lon));
    if (radius) params.set('radius', radius);
  }
  try {
    const data = await api(`/api/webcams?${params.toString()}`);
    const windyItems = (data.windy && data.windy.items) || [];
    webcamItems = [...windyItems, ...data.catalog];
    $('#windyStatus').innerHTML = data.windy && data.windy.status === 'ok'
      ? `<i></i> WINDY API: ${windyItems.length} WEBCAM`
      : '<i></i> WINDY API: CHIAVE DA CONFIGURARE';
    $('#windyHelp').textContent = (data.windy && data.windy.detail) || '';
    $('#webcamGrid').innerHTML = webcamItems.length ? webcamItems.map((w, i) => `
      <article class="webcam-card">
        ${w.imageUrl ? `<img src="${esc(safeUrl(w.imageUrl))}" alt="Anteprima webcam ${esc(w.name)}" loading="lazy" referrerpolicy="no-referrer">` : '<div class="webcam-placeholder" aria-hidden="true"><span>◉</span></div>'}
        <div class="badges"><span class="badge fact">${esc(w.category)}</span><span class="badge">${esc(w.source)}</span>
        ${typeof w.distanceKm === 'number' ? `<span class="badge inference">${w.distanceKm} km</span>` : ''}</div>
        <h4>${esc(w.name)}</h4>
        <p>${esc(w.place || '')}${validClientCoords(w.lat, w.lon) ? ` · ${Number(w.lat).toFixed(4)}, ${Number(w.lon).toFixed(4)}` : ''}</p>
        <div class="card-actions">
          <a href="${esc(safeUrl(w.url))}" target="_blank" rel="noopener noreferrer">APRI VISIONE ↗</a>
          ${w.embedUrl ? `<button type="button" class="btn-ghost" data-webcam-embed="${i}">ANTEPRIMA LIVE</button>` : ''}
          <button type="button" class="btn-ghost" data-save-webcam="${i}">SALVA NEL CASO</button>
        </div>
        <div class="webcam-embed" id="webcamEmbed${i}"></div>
      </article>`).join('')
      : '<p class="muted">Nessuna webcam del catalogo con questi filtri/raggio. Allarga il raggio, azzera il centro o configura la chiave Windy per la copertura mondiale.</p>';
    $('#webcamPivots').innerHTML = (data.pivots || []).map((p) => `
      <a class="pivot-link" href="${esc(safeUrl(p.url))}" target="_blank" rel="noopener noreferrer">${esc(p.name)} ↗</a>`).join('');
    initMap();
    if (map && typeof L !== 'undefined') {
      if (webcamLayer) webcamLayer.clearLayers();
      else webcamLayer = L.layerGroup().addTo(map);
      addMarkers(webcamItems.filter((w) => validClientCoords(w.lat, w.lon)).map((w) => ({
        lat: w.lat, lon: w.lon, title: `Webcam: ${w.name}`,
        detail: `${w.place || ''} · ${w.source}`, color: '#00e5ff', radius: 6,
      })), webcamLayer);
      if (webcamCenter) map.flyTo([webcamCenter.lat, webcamCenter.lon], 11);
    }
    audit.unshift({ at: new Date().toISOString(), query: q || webcamCenter?.label || 'webcam pubbliche', type: 'webcam', results: webcamItems.length });
    audit = audit.slice(0, 100); store.set('osint.audit', audit);
    renderCase();
    log(`Webcam pubbliche: ${webcamItems.length} schede (${windyItems.length} Windy, ${data.catalog.length} catalogo).`);
    return data;
  } catch (err) {
    $('#webcamError').textContent = err.message;
    log(`Ricerca webcam fallita: ${err.message}`);
    return null;
  } finally { btn.disabled = false; btn.textContent = 'CERCA WEBCAM'; }
}
$('#webcamSearchBtn').addEventListener('click', loadWebcams);
$('#webcamQuery').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); loadWebcams(); }
});
$('#webcamClearCenter').addEventListener('click', () => {
  webcamCenter = null;
  $('#webcamCenter').textContent = 'Centro: nessuno. Usa la tua posizione, l\u2019ultimo risultato geolocalizzato o una notizia con badge webcam.';
  loadWebcams();
});
$('#webcamNearMe').addEventListener('click', () => {
  if (!navigator.geolocation) { $('#webcamError').textContent = 'Geolocalizzazione non supportata da questo browser.'; return; }
  $('#webcamError').textContent = '';
  navigator.geolocation.getCurrentPosition(
    (pos) => {
      setWebcamCenter(pos.coords.latitude, pos.coords.longitude, 'La tua posizione (browser)');
      loadWebcams();
      renderWeave(webcamCenter, 'La tua posizione');
    },
    () => { $('#webcamError').textContent = 'Posizione non concessa: cerca un luogo o usa l\u2019ultimo risultato.'; },
    { timeout: 10000, maximumAge: 300000 },
  );
});
$('#webcamNearResult').addEventListener('click', () => {
  const positions = collectPositions();
  if (!positions.length) { $('#webcamError').textContent = 'Nessun risultato geolocalizzato: cerca prima un indirizzo o un IP.'; return; }
  const p = positions[0];
  setWebcamCenter(p.lat, p.lon, p.title);
  loadWebcams();
  renderWeave(p, p.title);
});
$('#webcamGrid').addEventListener('click', (e) => {
  const embedBtn = e.target.closest('button[data-webcam-embed]');
  if (embedBtn) {
    const i = Number(embedBtn.dataset.webcamEmbed);
    const w = webcamItems[i];
    const box = document.getElementById(`webcamEmbed${i}`);
    if (w && box && w.embedUrl) {
      box.innerHTML = `<iframe src="${esc(safeUrl(w.embedUrl))}" title="Anteprima live ${esc(w.name)}" loading="lazy" allowfullscreen referrerpolicy="no-referrer"></iframe>`;
      embedBtn.disabled = true;
    }
    return;
  }
  const saveBtn = e.target.closest('button[data-save-webcam]');
  if (!saveBtn) return;
  const w = webcamItems[Number(saveBtn.dataset.saveWebcam)];
  if (!w) return;
  const item = {
    id: `webcam-${w.id}`, title: `Webcam pubblica: ${w.name}`, kind: 'fact',
    source: w.source, sourceUrl: w.url, confidence: 85,
    confidenceReason: 'Webcam pubblica di aggregatore/servizio ufficiale; visione sul sito del gestore.',
    description: `${w.place || ''} · categoria ${w.category}${typeof w.distanceKm === 'number' ? ` · ${w.distanceKm} km dal centro` : ''}`,
    collectedAt: new Date().toISOString(), publishedAt: w.lastUpdatedOn || null,
    meta: validClientCoords(w.lat, w.lon) ? { lat: w.lat, lon: w.lon } : {},
    query: webcamCenter ? webcamCenter.label : 'webcam pubbliche', queryType: 'webcam',
    savedAt: new Date().toISOString(),
  };
  if (saved.some((s) => s.id === item.id)) { log('Webcam gia presente nel caso.'); return; }
  saved.unshift(item); store.set('osint.saved', saved);
  animateCounter($('#countSaved'), saved.length);
  renderCase(); renderPositions(); drawGraph();
  log(`Webcam salvata nel caso: ${w.name}`);
});

async function renderWeave(center, label) {
  const boxes = [$('#weaveBox'), $('#resultsWeave')].filter(Boolean);
  if (!center || !validClientCoords(center.lat, center.lon)) return null;
  const radiusKm = Number($('#webcamRadius').value) || 25;
  const positions = collectPositions()
    .map((p) => ({ ...p, distanceKm: haversineKm(center.lat, center.lon, p.lat, p.lon) }))
    .filter((p) => p.distanceKm <= Math.max(radiusKm, 25) && p.title !== label)
    .sort((a, b) => a.distanceKm - b.distanceKm).slice(0, 6);
  const news = dashboardData && Array.isArray(dashboardData.news) ? dashboardData.news : [];
  const scoredNews = news.map((n) => {
    const ageHours = n.publishedAt ? (Date.now() - new Date(n.publishedAt).getTime()) / 3600000 : null;
    const rel = relevanceScore({ distanceKm: null, radiusKm, ageHours, confidence: n.confidence || 60 });
    return { ...n, relevance: rel };
  }).sort((a, b) => b.relevance.total - a.relevance.total).slice(0, 4);
  let cams = webcamItems.filter((w) => typeof w.distanceKm === 'number' && w.distanceKm <= radiusKm).slice(0, 6);
  if (!cams.length) {
    const data = await loadWebcams().catch(() => null);
    if (data) cams = webcamItems.filter((w) => typeof w.distanceKm === 'number' && w.distanceKm <= radiusKm).slice(0, 6);
  }
  const scoredCams = cams.map((w) => ({
    ...w,
    relevance: relevanceScore({ distanceKm: w.distanceKm, radiusKm, ageHours: 1, confidence: 85 }),
  })).sort((a, b) => b.relevance.total - a.relevance.total);
  lastWeave = {
    center: { lat: center.lat, lon: center.lon, label }, radiusKm,
    positions, webcams: scoredCams, news: scoredNews,
    note: 'Correlazioni spazio-temporali: ipotesi da verificare, non prova di relazione o presenza.',
    at: new Date().toISOString(),
  };
  const html = `
    <p><strong>Intreccio per ${esc(label || 'centro selezionato')}</strong> · raggio ${radiusKm} km · ipotesi da verificare, non conclusioni su persone.</p>
    <h4>Posizioni note vicine</h4>
    ${positions.length ? `<ul class="weave-list">${positions.map((p) => `<li>${esc(p.title)} — ${p.distanceKm.toFixed(1)} km · ${fmtDate(p.at)} · ${esc(p.source)}${p.approx ? ' · approssimativa' : ''}</li>`).join('')}</ul>` : '<p class="muted">Nessuna posizione nota nel raggio.</p>'}
    <h4>Webcam pubbliche suggerite</h4>
    ${scoredCams.length ? `<ul class="weave-list">${scoredCams.map((w) => `<li><a href="${esc(safeUrl(w.url))}" target="_blank" rel="noopener noreferrer">${esc(w.name)}</a> — ${w.distanceKm} km · rilevanza ${w.relevance.total}/100 (${esc(w.relevance.explain)})</li>`).join('')}</ul>` : '<p class="muted">Nessuna webcam nel raggio: allarga il raggio o configura Windy.</p>'}
    <h4>Notizie recenti da incrociare</h4>
    ${scoredNews.length ? `<ul class="weave-list">${scoredNews.map((n) => `<li><a href="${esc(safeUrl(n.sourceUrl))}" target="_blank" rel="noopener noreferrer">${esc(n.title)}</a> — rilevanza ${n.relevance.total}/100 (${esc(n.relevance.explain)}; distanza non nota finche la notizia non e geocodificata)</li>`).join('')}</ul>` : '<p class="muted">Briefing notizie non ancora caricato.</p>'}`;
  boxes.forEach((b) => { b.innerHTML = html; });
  return lastWeave;
}
$('#positionsRefresh').addEventListener('click', () => {
  renderPositions();
  if (webcamCenter) renderWeave(webcamCenter, webcamCenter.label);
});

/* Suggerimenti webcam sulle notizie rilevanti del briefing. */
const NEWS_CAM_KEYWORDS = /(terremoto|sisma|alluvione|allerta|incendio|esplosione|incidente|traffico|autostrada|meteo|temporale|neve|frana|evacuazione|manifestazione|protesta|attacco|emergenza|blackout|flood|earthquake|fire|storm|traffic|protest|explosion)/i;
const KNOWN_PLACES = ['Roma', 'Milano', 'Napoli', 'Torino', 'Venezia', 'Firenze', 'Bologna', 'Genova', 'Palermo', 'Catania', 'Bari', 'Verona', 'Padova', 'Trieste', 'Brescia', 'Parma', 'Modena', 'Perugia', 'Cagliari', 'Londra', 'Parigi', 'Berlino', 'Madrid', 'New York', 'Kiev', 'Kyiv', 'Mosca', 'Gaza', 'Beirut', 'Tokyo', 'Pechino'];
function guessNewsPlace(news) {
  const text = `${news.title} ${news.description || ''}`;
  const known = KNOWN_PLACES.find((p) => new RegExp(`\\b${p}\\b`, 'i').test(text));
  if (known) return known;
  if (news.meta && news.meta.country) return news.meta.country;
  const caps = text.match(/\b[A-Z][a-zàèéìòù]{2,}(?:\s+[A-Z][a-zàèéìòù]{2,})?\b/g) || [];
  const stop = new Set(['The', 'For', 'And', 'Con', 'Per', 'Una', 'Del', 'Della', 'Notizie']);
  return caps.find((c) => !stop.has(c)) || null;
}
async function suggestNewsWebcams() {
  const toggle = $('#newsCamToggle');
  if (!toggle || !toggle.checked || !dashboardData || !Array.isArray(dashboardData.news)) return;
  const candidates = dashboardData.news
    .map((n, index) => ({ n, index }))
    .filter(({ n }) => NEWS_CAM_KEYWORDS.test(`${n.title} ${n.description || ''}`))
    .slice(0, 6);
  for (const { n, index } of candidates) {
    const place = guessNewsPlace(n);
    if (!place) continue;
    try {
      let geo = newsGeoCache[place.toLowerCase()];
      if (!geo) {
        const res = await api(`/api/geocode?q=${encodeURIComponent(place)}`);
        if (!res.ok) continue;
        geo = { lat: res.lat, lon: res.lon, label: res.label };
        newsGeoCache[place.toLowerCase()] = geo;
        store.set('osint.newsGeo', newsGeoCache);
      }
      const cams = await api(`/api/webcams?lat=${geo.lat}&lon=${geo.lon}&radius=25`);
      const count = ((cams.windy && cams.windy.items.length) || 0) + cams.catalog.length;
      const item = $$('#newsList .news-item')[index];
      if (!item || item.querySelector('.news-cam-badge')) continue;
      const badge = document.createElement('button');
      badge.type = 'button';
      badge.className = 'news-cam-badge';
      badge.textContent = count
        ? `◉ ${count} webcam pubbliche entro 25 km da ${place}`
        : `◉ Cerca webcam vicino a ${place}`;
      badge.addEventListener('click', () => {
        setWebcamCenter(geo.lat, geo.lon, `${place} (notizia: ${n.title.slice(0, 60)})`);
        $('#webcamQuery').value = place;
        loadWebcams();
        renderWeave(geo, place);
        $('#webcamPanel').scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth' });
      });
      item.appendChild(badge);
    } catch { /* suggerimento opzionale: mai bloccare il briefing */ }
  }
}
const newsCamToggleEl = $('#newsCamToggle');
if (newsCamToggleEl) {
  newsCamToggleEl.checked = store.get('osint.newsCam', true) !== false;
  newsCamToggleEl.addEventListener('change', () => {
    store.set('osint.newsCam', newsCamToggleEl.checked);
    if (newsCamToggleEl.checked) suggestNewsWebcams();
    else $$('.news-cam-badge').forEach((b) => b.remove());
  });
}

/* ---------- Difesa IP / IDS / IPS ---------- */
function renderDefense(d) {
  lastDefense = d;
  const ports = d.internetDb.ports || [];
  const vulns = d.internetDb.vulns || [];
  $('#defenseResult').innerHTML = `
    <div class="risk-head">
      <strong class="risk-score risk-${esc(d.risk.level)}">${d.risk.score}/100</strong>
      <div><h4>Rischio preliminare ${esc(d.risk.level)} · ${esc(d.ip)}</h4>
      <p class="muted">Euristico da database pubblici, spiegato voce per voce. Non e un verdetto.</p></div>
    </div>
    <div class="confbar" aria-hidden="true"><i style="width:${d.risk.score}%"></i></div>
    <ul class="weave-list">${d.risk.factors.map((f) => `<li>${esc(f.label)}</li>`).join('')}</ul>
    <p><strong>Porte note (InternetDB):</strong> ${ports.length ? esc(ports.join(', ')) : 'nessuna registrata'}<br>
    <strong>CVE note:</strong> ${vulns.length ? esc(vulns.join(', ')) : 'nessuna registrata'}<br>
    <strong>Hostname:</strong> ${esc((d.internetDb.hostnames || []).join(', ') || '—')} · <strong>Tag:</strong> ${esc((d.internetDb.tags || []).join(', ') || '—')}<br>
    <strong>Reverse DNS:</strong> ${esc((d.reverseDns || []).join(', ') || '—')} · <strong>Tor exit:</strong> ${d.torExit ? 'si' : 'no'}<br>
    <strong>Posizione approssimativa:</strong> ${d.geo ? `${esc([d.geo.city, d.geo.country].filter(Boolean).join(', '))} (${d.geo.lat}, ${d.geo.lon}) — ${esc(d.geo.source)}` : 'non restituita'}</p>
    <h4>DNSBL pubbliche</h4>
    <ul class="weave-list">${(d.dnsbl || []).map((r) => `<li>${esc(r.name)}: <strong>${esc(r.status)}</strong> — ${esc(r.detail)}</li>`).join('') || '<li>Non applicabile (IPv6 o query fallita).</li>'}</ul>
    <h4>Connettori</h4>
    <div class="connector-strip">${(d.connectors || []).map((c) => `<span class="connector-chip ${esc(c.status)}">${esc(c.name)}: ${esc(c.status)}${c.detail ? ` (${esc(c.detail)})` : ''}</span>`).join('')}</div>
    <div class="limits-box"><strong>LIMITI</strong><ul>${(d.limits || []).map((l) => `<li>${esc(l)}</li>`).join('')}</ul></div>
    <div class="case-actions">
      <button type="button" class="btn-ghost" id="defenseToIps">PREPARA REGOLE IPS PER QUESTO IP</button>
      ${d.geo ? '<button type="button" class="btn-ghost" id="defenseWebcams">WEBCAM VICINE (APPROSSIMATIVO)</button>' : ''}
    </div>`;
  $('#hardeningList').innerHTML = (d.hardening || []).map((h) => `<li>${esc(h)}</li>`).join('');
  const toIps = $('#defenseToIps');
  if (toIps) toIps.addEventListener('click', () => {
    $('#ipsIps').value = d.ip;
    $('#idsPanel').scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth' });
  });
  const camsBtn = $('#defenseWebcams');
  if (camsBtn && d.geo) camsBtn.addEventListener('click', () => {
    setWebcamCenter(d.geo.lat, d.geo.lon, `IP ${d.ip} (posizione approssimativa)`);
    loadWebcams();
    renderWeave(d.geo, `IP ${d.ip} approssimativo`);
    $('#webcamPanel').scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth' });
  });
}
async function analyzeDefenseIp(ip) {
  ip = String(ip || '').trim();
  if (!ip) { $('#defenseError').textContent = 'Inserisci un indirizzo IP.'; return; }
  const btn = $('#defenseAnalyzeIp');
  btn.disabled = true; btn.textContent = 'ANALISI…';
  $('#defenseError').textContent = '';
  try {
    const d = await api('/api/defense/ip', { method: 'POST', body: JSON.stringify({ ip }) });
    renderDefense(d);
    audit.unshift({ at: new Date().toISOString(), query: ip, type: 'difesa-ip', results: d.risk.score });
    audit = audit.slice(0, 100); store.set('osint.audit', audit);
    renderCase();
    log(`Difesa IP ${ip}: rischio preliminare ${d.risk.score}/100 (${d.risk.level}).`);
  } catch (err) {
    $('#defenseError').textContent = err.message;
  } finally { btn.disabled = false; btn.textContent = 'ANALIZZA IP'; }
}
$('#defenseAnalyzeIp').addEventListener('click', () => analyzeDefenseIp($('#defenseIp').value));
$('#defenseIp').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); analyzeDefenseIp($('#defenseIp').value); }
});

const IDS_SAMPLE_LOG = [
  'Dec 24 03:12:01 server sshd[812]: Failed password for invalid user admin from 203.0.113.10 port 51234 ssh2',
  'Dec 24 03:12:04 server sshd[813]: Failed password for root from 203.0.113.10 port 51240 ssh2',
  'Dec 24 03:12:07 server sshd[814]: authentication failure; rhost=203.0.113.10 user=root',
  '203.0.113.20 - - [24/Dec/2026:03:13:01 +0100] "GET /wp-login.php HTTP/1.1" 404 512 "-" "Mozilla/5.0"',
  '203.0.113.20 - - [24/Dec/2026:03:13:02 +0100] "GET /.env HTTP/1.1" 404 512 "-" "curl/8.0"',
  '198.51.100.7 - - [24/Dec/2026:03:14:10 +0100] "GET /search?q=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1" 403 512 "-" "sqlmap/1.8"',
  '198.51.100.8 - - [24/Dec/2026:03:15:00 +0100] "GET /../../etc/passwd HTTP/1.1" 403 512 "-" "Mozilla/5.0"',
].join('\n');
function renderIds(d) {
  lastIds = d;
  $('#idsResult').innerHTML = `
    <p><strong>${d.linesAnalyzed} righe analizzate</strong> · ${d.matchedLines} match regole · ${d.uniqueIps} IP unici · severita massima: <strong>${esc(d.maxSeverity)}</strong></p>
    <p class="muted">${esc(d.note)}</p>
    ${d.alerts.length ? `<div class="ids-alerts">${d.alerts.map((a) => `
      <article class="ids-alert sev-${esc(a.severity)}">
        <div class="badges"><span class="badge inference">${esc(a.severity)}</span><span class="badge">${esc(a.rule)}</span><span class="badge">x${a.count}</span></div>
        <h4>${esc(a.label)} · ${esc(a.ip)}</h4>
        <p class="evidence">${esc(a.evidence)}</p>
        <div class="card-actions">
          <button type="button" class="btn-ghost" data-ids-ip="${esc(a.ip)}">ANALIZZA IP</button>
          <button type="button" class="btn-ghost" data-ids-ips="${esc(a.ip)}">REGOLE IPS</button>
        </div>
      </article>`).join('')}</div>` : '<p class="muted">Nessun alert dalle regole preliminari su questo campione. Non significa assenza di attacchi: campione e regole sono limitati.</p>'}
    ${d.topIps.length ? `<h4>IP piu frequenti nel campione</h4><ul class="weave-list">${d.topIps.map((t) => `<li>${esc(t.ip)} — ${t.count} righe</li>`).join('')}</ul>` : ''}`;
  $('#idsResult').querySelectorAll('button[data-ids-ip]').forEach((b) => {
    b.addEventListener('click', () => { $('#defenseIp').value = b.dataset.idsIp; analyzeDefenseIp(b.dataset.idsIp); });
  });
  $('#idsResult').querySelectorAll('button[data-ids-ips]').forEach((b) => {
    b.addEventListener('click', () => { $('#ipsIps').value = b.dataset.idsIps; generateIps(); });
  });
}
async function analyzeIdsLog() {
  const text = $('#idsLogText').value;
  if (!text.trim()) { $('#idsError').textContent = 'Incolla un campione di log o usa il log di esempio.'; return; }
  const btn = $('#idsAnalyze');
  btn.disabled = true; btn.textContent = 'ANALISI IDS…';
  $('#idsError').textContent = '';
  try {
    const d = await api('/api/defense/analyze-log', { method: 'POST', body: JSON.stringify({ text }) });
    renderIds(d);
    audit.unshift({ at: new Date().toISOString(), query: `log ${d.linesAnalyzed} righe`, type: 'ids', results: d.alerts.length });
    audit = audit.slice(0, 100); store.set('osint.audit', audit);
    renderCase();
    log(`IDS preliminare: ${d.alerts.length} alert, severita massima ${d.maxSeverity}.`);
  } catch (err) {
    $('#idsError').textContent = err.message;
  } finally { btn.disabled = false; btn.textContent = 'ANALIZZA LOG (IDS)'; }
}
$('#idsAnalyze').addEventListener('click', analyzeIdsLog);
$('#idsSample').addEventListener('click', () => { $('#idsLogText').value = IDS_SAMPLE_LOG; analyzeIdsLog(); });
$('#idsLogFile').addEventListener('change', async (e) => {
  const file = e.target.files && e.target.files[0];
  if (!file) return;
  if (file.size > 400000) { $('#idsError').textContent = 'File troppo grande: massimo 400 KB per analisi preliminare.'; return; }
  $('#idsLogText').value = await file.text();
  analyzeIdsLog();
});
$('#idsExportRules').addEventListener('click', () => {
  const rules = (lastIds && lastIds.rules) || [];
  const text = [
    '# ARGUS IDS preliminare — regole attive',
    '# Analisi locale a regole: verifica contesto prima di bloccare.',
    ...rules.map((r) => `- ${r.id} [${r.severity}] ${r.label}`),
    '',
    '# Esempio fail2ban (adatta logpath e jail al tuo host):',
    '[argus-ssh]', 'enabled = true', 'port = ssh', 'filter = sshd',
    'logpath = /var/log/auth.log', 'maxretry = 5', 'findtime = 600', 'bantime = 86400',
  ].join('\n');
  download('argus-ids-rules.txt', text, 'text/plain');
  log('Regole IDS esportate.');
});

async function generateIps() {
  const ips = $('#ipsIps').value.split(/\s+/).filter(Boolean);
  const whitelist = $('#ipsWhitelist').value.split(/\s+/).filter(Boolean);
  if (!ips.length) { $('#ipsError').textContent = 'Inserisci almeno un IP.'; return; }
  $('#ipsError').textContent = '';
  try {
    lastIps = await api('/api/defense/rules', {
      method: 'POST',
      body: JSON.stringify({
        ips, whitelist,
        action: $('#ipsAction').value,
        durationHours: Number($('#ipsDuration').value) || 24,
      }),
    });
    showIpsRules();
    if (lastIps.warnings.length) $('#ipsError').textContent = lastIps.warnings.join(' ');
    log(`IPS preliminare: regole ${lastIps.action} per ${lastIps.targets.length} IP (applicazione manuale).`);
  } catch (err) {
    $('#ipsError').textContent = err.message;
  }
}
function showIpsRules() {
  if (!lastIps) return;
  $('#ipsOutput').textContent = lastIps.rules[$('#ipsFormat').value] || '';
}
$('#ipsGenerate').addEventListener('click', generateIps);
$('#ipsFormat').addEventListener('change', showIpsRules);
$('#ipsCopy').addEventListener('click', async () => {
  if (!lastIps) { $('#ipsError').textContent = 'Genera prima le regole.'; return; }
  try {
    await navigator.clipboard.writeText($('#ipsOutput').textContent);
    log('Regole IPS copiate negli appunti.');
  } catch { $('#ipsError').textContent = 'Copia non riuscita: seleziona il testo manualmente.'; }
});
$('#ipsDownload').addEventListener('click', () => {
  if (!lastIps) { $('#ipsError').textContent = 'Genera prima le regole.'; return; }
  download(`argus-ips-${$('#ipsFormat').value}.txt`, $('#ipsOutput').textContent, 'text/plain');
});


/* ---------- orologio / avvio ---------- */
setInterval(() => { $('#clock').textContent = new Date().toLocaleTimeString('it-IT'); }, 1000);
applyFx(store.get('osint.fx', !reducedMotion));
initTilt();
bootSequence();
checkSession();
