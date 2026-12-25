/* A.R.G.U.S. v1.0 — moduli aggiuntivi (cyber, aziende, geo, casi, allerte,
   media, playbook, sicurezza). Vanilla JS, nessun segreto salvato:
   password/TOTP non vengono mai letti ne' persistiti da questo file.
   Usa window.ARGUS_BRIDGE se presente, altrimenti fallback propri.
   Ogni pannello si inizializza in try/catch: un guasto non blocca il boot. */
(function () {
  'use strict';

  /* ---------------- helper base ---------------- */
  const $ = (s, root) => (root || document).querySelector(s);
  const $$ = (s, root) => [...(root || document).querySelectorAll(s)];
  const bridge = () => (window.ARGUS_BRIDGE && typeof window.ARGUS_BRIDGE === 'object'
    ? window.ARGUS_BRIDGE : null);
  const escOwn = (s) => String(s ?? '').replace(/[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const esc = (s) => {
    const b = bridge();
    try { return b && typeof b.esc === 'function' ? String(b.esc(s)) : escOwn(s); }
    catch { return escOwn(s); }
  };
  const safeUrlOwn = (value) => {
    try {
      const u = new URL(String(value || ''));
      return (u.protocol === 'http:' || u.protocol === 'https:') ? u.toString() : '#';
    } catch { return '#'; }
  };
  const safeUrl = (value) => {
    const b = bridge();
    let out = '#';
    try { out = b && typeof b.safeUrl === 'function' ? String(b.safeUrl(value) || '#') : safeUrlOwn(value); }
    catch { out = safeUrlOwn(value); }
    return safeUrlOwn(out); /* doppia verifica: solo http/https, sempre */
  };
  const fmtDate = (iso) => {
    if (!iso) return '—';
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString('it-IT');
  };
  const clampPct = (n) => {
    const v = Number(n);
    return Number.isFinite(v) ? Math.max(0, Math.min(100, Math.round(v))) : 0;
  };
  const cap = (s, n) => String(s ?? '').slice(0, n);
  const uid = (prefix) => `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 9)}`;
  const nowIso = () => new Date().toISOString();
  const reducedMotion = () => {
    try { return window.matchMedia('(prefers-reduced-motion: reduce)').matches; } catch { return false; }
  };
  function log(msg) {
    const b = bridge();
    try { if (b && typeof b.log === 'function') { b.log(cap(msg, 300)); return; } } catch { /* fallback sotto */ }
    const el = $('#terminal');
    if (el) {
      el.textContent += `[${new Date().toLocaleTimeString('it-IT')}] ${cap(msg, 300)}\n`;
      el.scrollTop = el.scrollHeight;
    }
  }
  /* Audit senza segreti: solo etichetta, tipo e conteggio. */
  function audit(label, type, results) {
    const entry = { at: nowIso(), query: cap(label, 160), type: cap(type || 'v1', 40), results: Number(results) || 0 };
    const b = bridge();
    try {
      if (b && typeof b.addAudit === 'function') { b.addAudit(entry); return; }
    } catch { /* fallback localStorage */ }
    try {
      const list = JSON.parse(localStorage.getItem('osint.audit') || '[]');
      const arr = Array.isArray(list) ? list : [];
      arr.unshift(entry);
      localStorage.setItem('osint.audit', JSON.stringify(arr.slice(0, 100)));
    } catch { /* quota/corruzione: l'audit locale non blocca l'app */ }
  }

  /* ---------------- API (bridge o fetch proprio) ---------------- */
  async function api(path, options) {
    const opts = options || {};
    const b = bridge();
    if (b && typeof b.api === 'function') {
      try { return await b.api(path, opts); }
      catch (err) { throw normalizeApiError(err); }
    }
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), opts.timeoutMs || 45000) : null;
    let res;
    try {
      res = await fetch(path, {
        method: opts.method || 'GET',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: opts.body,
        signal: ctrl ? ctrl.signal : undefined,
      });
    } catch (err) {
      if (err && err.name === 'AbortError') throw new Error('Richiesta scaduta: server o fonte lenta, riprova.');
      throw new Error('Rete non raggiungibile: controlla la connessione e riprova.');
    } finally { if (timer) clearTimeout(timer); }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error((data && data.error) || `HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return data;
  }
  function normalizeApiError(err) {
    if (err instanceof Error) return err;
    const e = new Error(cap((err && err.message) || err || 'Errore sconosciuto', 300));
    if (err && err.status) e.status = err.status;
    return e;
  }
  const post = (path, payload) => api(path, { method: 'POST', body: JSON.stringify(payload || {}) });

  /* ---------------- storage locale con errori dichiarati ---------------- */
  const storageIssues = [];
  function loadJSON(key, fallback) {
    let raw = null;
    try { raw = localStorage.getItem(key); } catch { return { value: fallback, present: false, error: 'localStorage non accessibile' }; }
    if (raw === null || raw === undefined) return { value: fallback, present: false, error: null };
    try { return { value: JSON.parse(raw), present: true, error: null }; }
    catch {
      const msg = `Dati locali corrotti in ${key}: uso valori vuoti, originali non cancellati.`;
      storageIssues.push(msg);
      return { value: fallback, present: true, error: msg };
    }
  }
  function saveJSON(key, value, statusEl) {
    try {
      localStorage.setItem(key, JSON.stringify(value));
      return true;
    } catch (err) {
      const quota = err && (err.name === 'QuotaExceededError' || err.code === 22);
      const msg = quota
        ? `Spazio locale esaurito (${key}): esporta un backup JSON e libera spazio. Le modifiche restano in memoria finche' la pagina e' aperta.`
        : `Salvataggio locale fallito (${key}): ${cap(err && err.message, 160)}`;
      storageIssues.push(msg);
      if (statusEl) statusEl.textContent = msg;
      log(msg);
      return false;
    }
  }
  const rawKey = (key) => { try { return localStorage.getItem(key); } catch { return null; } };

  /* ---------------- hash / canonicalizzazione ---------------- */
  function canonical(value) {
    if (value === null || typeof value !== 'object') return JSON.stringify(value);
    if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
    return `{${Object.keys(value).sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  }
  async function sha256Hex(data) {
    if (!window.crypto || !crypto.subtle) return null;
    const buf = typeof data === 'string' ? new TextEncoder().encode(data) : data;
    const digest = await crypto.subtle.digest('SHA-256', buf);
    return [...new Uint8Array(digest)].map((x) => x.toString(16).padStart(2, '0')).join('');
  }

  /* ---------------- normalizzazione risultati generici ---------------- */
  function pickArray(data) {
    if (Array.isArray(data)) return data;
    if (!data || typeof data !== 'object') return [];
    for (const k of ['results', 'items', 'entries', 'data', 'records', 'matches', 'events', 'companies', 'vulns', 'vulnerabilities']) {
      if (Array.isArray(data[k])) return data[k];
    }
    return [];
  }
  function normalizeItem(raw, panelKey, index) {
    const r = (raw && typeof raw === 'object') ? raw : { title: String(raw ?? '') };
    const meta = (r.meta && typeof r.meta === 'object') ? r.meta : {};
    const lat = Number(r.lat ?? r.latitude ?? meta.lat ?? meta.latitude);
    const lon = Number(r.lon ?? r.lng ?? r.longitude ?? meta.lon ?? meta.lng ?? meta.longitude);
    const confRaw = r.confidence ?? r.score ?? r.confidenceScore;
    return {
      id: cap(r.id || `${panelKey}-${index}-${cap(r.title || r.name || 'scheda', 40)}`, 160),
      title: cap(r.title || r.name || r.label || r.summary || 'Scheda senza titolo', 300),
      kind: ['fact', 'inference', 'pivot'].includes(r.kind) ? r.kind
        : (r.kind === 'pivot' || r.type === 'pivot' ? 'pivot' : 'fact'),
      source: cap(r.source || r.provider || r.origin || panelKey, 120),
      sourceUrl: safeUrl(r.sourceUrl || r.url || r.link || r.href || ''),
      description: cap(r.description || r.detail || r.details || r.text || '', 2000),
      confidence: confRaw === undefined || confRaw === null ? null : clampPct(confRaw),
      confidenceReason: cap(r.confidenceReason || r.reason || r.why || '', 600),
      publishedAt: r.publishedAt || r.date || r.published || null,
      collectedAt: r.collectedAt || r.fetchedAt || nowIso(),
      lat: Number.isFinite(lat) ? lat : null,
      lon: Number.isFinite(lon) ? lon : null,
      meta,
      query: cap(r.query || '', 200),
    };
  }
  const lastPanelResults = {}; /* panelKey -> item[] normalizzati (per Salva nel caso) */
  function connectorsLimitsHtml(data) {
    if (!data || typeof data !== 'object') return '';
    let html = '';
    const connectors = Array.isArray(data.connectors) ? data.connectors : [];
    if (connectors.length) {
      html += `<div class="connector-strip">${connectors.map((c) => {
        const name = typeof c === 'string' ? c : (c.name || c.id || 'connettore');
        const status = typeof c === 'string' ? '' : (c.status || '');
        const detail = typeof c === 'string' ? '' : (c.detail || '');
        return `<span class="connector-chip ${esc(cap(status, 20))}">${esc(cap(name, 80))}${status ? `: ${esc(cap(status, 40))}` : ''}${detail ? ` (${esc(cap(detail, 120))})` : ''}</span>`;
      }).join('')}</div>`;
    }
    const limits = Array.isArray(data.limits) ? data.limits : [];
    if (limits.length) {
      html += `<div class="limits-box"><strong>LIMITI DICHIARATI</strong><ul>${limits.slice(0, 12)
        .map((l) => `<li>${esc(cap(typeof l === 'string' ? l : (l.text || l.label || ''), 400))}</li>`).join('')}</ul></div>`;
    }
    if (data.summary && typeof data.summary === 'string') {
      html = `<p class="muted">${esc(cap(data.summary, 800))}</p>${html}`;
    }
    return html;
  }
  function cardHtml(item, panelKey, index) {
    const conf = item.confidence;
    return `<article class="result-card v1-card">
      <div class="badges">
        <span class="badge ${esc(item.kind)}">${item.kind === 'fact' ? 'FATTO' : item.kind === 'inference' ? 'INFERENZA' : 'PIVOT'}</span>
        <span class="badge">${esc(item.source)}</span>
        ${conf !== null ? `<span class="badge ${conf >= 75 ? 'v1-badge-gold' : ''}">CONFIDENZA ${conf}%</span>` : '<span class="badge">CONFIDENZA NON DICHIARATA</span>'}
        ${item.lat !== null && item.lon !== null ? `<span class="badge">${item.lat.toFixed(4)}, ${item.lon.toFixed(4)}</span>` : ''}
      </div>
      <h4>${esc(item.title)}</h4>
      ${conf !== null ? `<div class="confbar" role="img" aria-label="Confidenza ${conf} per cento"><i style="width:${conf}%"></i></div>` : ''}
      ${item.description ? `<p>${esc(item.description)}</p>` : ''}
      ${item.confidenceReason ? `<p class="meta-line">Perche'${conf !== null ? ` ${conf}%` : ''}: ${esc(item.confidenceReason)}</p>` : ''}
      <p class="meta-line">Fonte: ${esc(item.source)} · ${item.publishedAt ? `Pubblicato: ${esc(fmtDate(item.publishedAt))} · ` : ''}Raccolto: ${esc(fmtDate(item.collectedAt))}</p>
      <div class="card-actions">
        ${item.sourceUrl !== '#' ? `<a href="${esc(item.sourceUrl)}" target="_blank" rel="noopener noreferrer">APRI FONTE ↗</a>` : ''}
        <button type="button" class="btn-ghost" data-v1-save="${esc(panelKey)}:${index}" data-v1-write>SALVA NEL CASO</button>
      </div>
    </article>`;
  }
  /* Rende risultati generici; restituisce gli item normalizzati. */
  function renderGenericResults(container, data, panelKey, emptyText) {
    const items = pickArray(data).slice(0, 60).map((r, i) => normalizeItem(r, panelKey, i));
    lastPanelResults[panelKey] = items;
    if (!container) return items;
    container.innerHTML = `${connectorsLimitsHtml(data)}
      ${items.length
        ? `<div class="results-grid v1-results">${items.map((it, i) => cardHtml(it, panelKey, i)).join('')}</div>`
        : `<p class="muted">${esc(emptyText || 'Nessuna scheda restituita dalle fonti. Assenza di risultati non prova assenza del fenomeno.')}</p>`}`;
    applyRolePermissions(container);
    return items;
  }
  function setBusy(btn, busy, busyText) {
    if (!btn) return;
    if (busy) { btn.dataset.v1Label = btn.textContent; btn.disabled = true; btn.textContent = busyText || 'IN CORSO…'; }
    else { btn.disabled = false; if (btn.dataset.v1Label) btn.textContent = btn.dataset.v1Label; }
  }
  function bindEnter(input, fn) {
    if (!input) return;
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); fn(); } });
  }
  function scrollToEl(el) {
    if (el) el.scrollIntoView({ behavior: reducedMotion() ? 'auto' : 'smooth', block: 'start' });
  }
  function setField(id, value) {
    const el = document.getElementById(id);
    if (el && value !== undefined && value !== null && value !== '') el.value = value;
    return el;
  }

  /* ================================================================
     CASI VERI (multi-caso locale, migrazione, custodia con hash)
     ================================================================ */
  const CASES_KEY = 'argus.cases.v1';
  const CASE_STATUSES = ['aperto', 'in-verifica', 'sospeso', 'chiuso'];
  let casesState = null; /* {activeId, cases:[]} */
  let savedSignature = '';
  let auditSnapshotKeys = new Set();
  let custodyQueue = Promise.resolve();

  function sanitizeSavedItem(s) {
    if (!s || typeof s !== 'object' || !s.title) return null;
    const meta = (s.meta && typeof s.meta === 'object') ? s.meta : {};
    const lat = Number(s.lat ?? meta.lat); const lon = Number(s.lon ?? meta.lon);
    return {
      id: cap(s.id || uid('ev'), 160), title: cap(s.title, 300),
      kind: ['fact', 'inference', 'pivot'].includes(s.kind) ? s.kind : 'fact',
      source: cap(s.source || 'fonte non dichiarata', 120),
      sourceUrl: safeUrl(s.sourceUrl || s.url || ''),
      description: cap(s.description || '', 2000),
      confidence: (s.confidence === undefined || s.confidence === null) ? null : clampPct(s.confidence),
      confidenceReason: cap(s.confidenceReason || '', 600),
      publishedAt: s.publishedAt || null, collectedAt: s.collectedAt || null,
      savedAt: s.savedAt || nowIso(), query: cap(s.query || '', 200),
      queryType: cap(s.queryType || '', 40),
      lat: Number.isFinite(lat) ? lat : null, lon: Number.isFinite(lon) ? lon : null,
      meta: { lat: Number.isFinite(lat) ? lat : undefined, lon: Number.isFinite(lon) ? lon : undefined },
    };
  }
  function sanitizeCase(raw) {
    const c = (raw && typeof raw === 'object') ? raw : {};
    const arr = (v, n) => (Array.isArray(v) ? v.slice(0, n) : []);
    return {
      id: cap(c.id || uid('case'), 80),
      name: cap(c.name || 'Caso senza nome', 160),
      description: cap(c.description || '', 2000),
      status: CASE_STATUSES.includes(c.status) ? c.status : 'aperto',
      createdAt: c.createdAt || nowIso(),
      updatedAt: c.updatedAt || nowIso(),
      saved: arr(c.saved, 500).map(sanitizeSavedItem).filter(Boolean),
      notes: cap(c.notes || '', 20000),
      audit: arr(c.audit, 500).filter((a) => a && typeof a === 'object')
        .map((a) => ({ at: a.at || null, query: cap(a.query || '', 200), type: cap(a.type || '', 40), results: Number(a.results) || 0 })),
      entities: arr(c.entities, 500).filter((e) => e && e.value)
        .map((e) => ({ id: cap(e.id || uid('ent'), 80), type: cap(e.type || 'altro', 40), value: cap(e.value, 300), note: cap(e.note || '', 600), addedAt: e.addedAt || nowIso() })),
      attachments: arr(c.attachments, 200).filter((a) => a && a.name)
        .map((a) => ({
          id: cap(a.id || uid('att'), 80), name: cap(a.name, 300),
          size: Math.max(0, Number(a.size) || 0), type: cap(a.type || 'sconosciuto', 120),
          sha256: /^[a-f0-9]{64}$/i.test(a.sha256 || '') ? String(a.sha256).toLowerCase() : null,
          addedAt: a.addedAt || nowIso(),
        })),
      custody: arr(c.custody, 2000).filter((e) => e && typeof e === 'object')
        .map((e) => ({
          id: cap(e.id || uid('cust'), 80), at: e.at || nowIso(),
          type: cap(e.type || 'evento', 60), detail: cap(e.detail || '', 600),
          prevHash: /^[a-f0-9]{64}$/i.test(e.prevHash || '') ? String(e.prevHash).toLowerCase() : 'GENESI',
          hash: /^[a-f0-9]{64}$/i.test(e.hash || '') ? String(e.hash).toLowerCase() : null,
        })),
      playbookProgress: (c.playbookProgress && typeof c.playbookProgress === 'object' && !Array.isArray(c.playbookProgress))
        ? c.playbookProgress : {},
    };
  }
  function migrateLegacyCase() {
    const saved = loadJSON('osint.saved', []).value;
    const auditLegacy = loadJSON('osint.audit', []).value;
    const name = loadJSON('osint.caseName', '').value;
    const notes = loadJSON('osint.caseNotes', '').value;
    /* Originali osint.* NON cancellati: la migrazione copia, non sposta. */
    return sanitizeCase({
      id: uid('case'),
      name: (typeof name === 'string' && name.trim()) ? name : 'Caso principale',
      description: 'Migrato dal caso locale precedente (osint.*) senza cancellare gli originali.',
      status: 'aperto',
      saved: Array.isArray(saved) ? saved : [],
      notes: typeof notes === 'string' ? notes : '',
      audit: Array.isArray(auditLegacy) ? auditLegacy : [],
    });
  }
  function loadCases() {
    if (casesState) return casesState;
    const loaded = loadJSON(CASES_KEY, null);
    if (!loaded.present || !loaded.value || typeof loaded.value !== 'object' || !Array.isArray(loaded.value.cases)) {
      const first = migrateLegacyCase();
      casesState = { activeId: first.id, cases: [first] };
      persistCases();
      if (loaded.error) log(loaded.error);
    } else {
      const cases = loaded.value.cases.slice(0, 50).map(sanitizeCase);
      if (!cases.length) cases.push(migrateLegacyCase());
      const activeId = cases.some((c) => c.id === loaded.value.activeId) ? loaded.value.activeId : cases[0].id;
      casesState = { activeId, cases };
    }
    return casesState;
  }
  function persistCases() {
    if (!casesState) return false;
    const active = getActiveCaseInternal();
    if (active) active.updatedAt = nowIso();
    return saveJSON(CASES_KEY, casesState, $('#casesStatus'));
  }
  function getActiveCaseInternal() {
    const state = loadCases();
    return state.cases.find((c) => c.id === state.activeId) || state.cases[0] || null;
  }
  function getActiveCase() {
    const c = getActiveCaseInternal();
    return c ? JSON.parse(JSON.stringify(c)) : null;
  }
  const auditKey = (a) => `${a.at || ''}|${a.query || ''}|${a.type || ''}`;
  function bridgeSaved() {
    const b = bridge();
    try {
      if (b && typeof b.getSaved === 'function') {
        const v = b.getSaved();
        if (Array.isArray(v)) return v;
      }
    } catch { /* fallback sotto */ }
    const v = loadJSON('osint.saved', []).value;
    return Array.isArray(v) ? v : [];
  }
  function bridgeAudit() {
    const b = bridge();
    try {
      if (b && typeof b.getAudit === 'function') {
        const v = b.getAudit();
        if (Array.isArray(v)) return v;
      }
    } catch { /* fallback sotto */ }
    const v = loadJSON('osint.audit', []).value;
    return Array.isArray(v) ? v : [];
  }
  /* Sincronizza il caso attivo verso app esistente: bridge setSaved,
     campi #caseName/#caseNotes e chiavi legacy osint.*. */
  function syncCaseToApp() {
    const c = getActiveCaseInternal();
    if (!c) return;
    const b = bridge();
    try { if (b && typeof b.setSaved === 'function') b.setSaved(JSON.parse(JSON.stringify(c.saved))); } catch { /* non bloccante */ }
    try { if (b && typeof b.setAudit === 'function') b.setAudit(JSON.parse(JSON.stringify(c.audit))); } catch { /* bridge senza setAudit: resta la chiave legacy */ }
    saveJSON('osint.saved', c.saved);
    saveJSON('osint.audit', c.audit);
    saveJSON('osint.caseName', c.name);
    saveJSON('osint.caseNotes', c.notes);
    setField('caseName', c.name);
    const notesEl = $('#caseNotes');
    if (notesEl) notesEl.value = c.notes;
    savedSignature = canonical(bridgeSaved().map((s) => s && s.id));
    auditSnapshotKeys = new Set(bridgeAudit().map(auditKey));
    try { if (b && typeof b.renderCase === 'function') b.renderCase(); } catch { /* ok */ }
    try { if (b && typeof b.drawGraph === 'function') b.drawGraph(); } catch { /* ok */ }
  }
  /* Se l'utente salva/rimuove schede dalla UI esistente, il caso attivo
     adotta lo stato del bridge; le nuove voci audit vengono assorbite. */
  function syncCaseFromApp() {
    const c = getActiveCaseInternal();
    if (!c) return;
    let changed = false;
    const current = bridgeSaved();
    const sig = canonical(current.map((s) => s && s.id));
    if (savedSignature && sig !== savedSignature) {
      c.saved = current.slice(0, 500).map(sanitizeSavedItem).filter(Boolean);
      savedSignature = sig;
      changed = true;
    }
    const fresh = bridgeAudit().filter((a) => a && !auditSnapshotKeys.has(auditKey(a)));
    if (fresh.length) {
      const known = new Set(c.audit.map(auditKey));
      const add = fresh.filter((a) => !known.has(auditKey(a)))
        .map((a) => ({ at: a.at || nowIso(), query: cap(a.query || '', 200), type: cap(a.type || '', 40), results: Number(a.results) || 0 }));
      if (add.length) { c.audit = [...add, ...c.audit].slice(0, 500); changed = true; }
      auditSnapshotKeys = new Set(bridgeAudit().map(auditKey));
    }
    if (changed) persistCases();
  }
  /* Catena di custodia: hash concatenato SHA-256 (prevHash), serializzata. */
  function recordCaseEvent(type, detail) {
    const run = async () => {
      const c = getActiveCaseInternal();
      if (!c) return null;
      const prev = c.custody[c.custody.length - 1];
      const event = {
        id: uid('cust'), at: nowIso(), type: cap(type || 'evento', 60),
        detail: cap(detail || '', 600),
        prevHash: prev && prev.hash ? prev.hash : 'GENESI',
        hash: null,
      };
      event.hash = await sha256Hex(canonical({
        id: event.id, at: event.at, type: event.type, detail: event.detail, prevHash: event.prevHash,
      }));
      c.custody = [...c.custody, event].slice(-2000);
      persistCases();
      renderCustody();
      return event;
    };
    custodyQueue = custodyQueue.then(run, run);
    return custodyQueue;
  }
  async function verifyCustody() {
    const c = getActiveCaseInternal();
    if (!c) return { ok: false, detail: 'Nessun caso attivo.' };
    if (!window.crypto || !crypto.subtle) {
      return { ok: false, detail: 'Web Crypto non disponibile (serve HTTPS o localhost): verifica impossibile in questo contesto.' };
    }
    let prevHash = 'GENESI';
    for (let i = 0; i < c.custody.length; i += 1) {
      const e = c.custody[i];
      if (e.prevHash !== prevHash) {
        return { ok: false, detail: `Catena interrotta all'evento ${i + 1} (${e.type}, ${fmtDate(e.at)}): prevHash non coincide con l'hash precedente.` };
      }
      const recomputed = await sha256Hex(canonical({
        id: e.id, at: e.at, type: e.type, detail: e.detail, prevHash: e.prevHash,
      }));
      if (!e.hash || recomputed !== e.hash) {
        return { ok: false, detail: `Hash non valido all'evento ${i + 1} (${e.type}, ${fmtDate(e.at)}): contenuto modificato dopo la registrazione.` };
      }
      prevHash = e.hash;
    }
    return { ok: true, detail: `Integrita' verificata: ${c.custody.length} eventi, catena SHA-256 coerente dalla genesi all'ultimo evento.` };
  }
  function addToCase(item) {
    syncCaseFromApp();
    const c = getActiveCaseInternal();
    const clean = sanitizeSavedItem(item);
    if (!c || !clean) return false;
    if (c.saved.some((s) => s.id === clean.id && s.query === clean.query)) {
      log(`Elemento gia' nel caso «${c.name}»: ${clean.title}`);
      return false;
    }
    c.saved.unshift(clean);
    c.saved = c.saved.slice(0, 500);
    persistCases();
    syncCaseToApp();
    recordCaseEvent('evidenza-aggiunta', `${clean.title} · fonte ${clean.source}${clean.confidence !== null ? ` · confidenza ${clean.confidence}%` : ''}`);
    audit(`salva nel caso: ${clean.title}`, 'caso', 1);
    log(`Salvato nel caso «${c.name}»: ${clean.title}`);
    renderCasesPanel();
    return true;
  }
  function activateCase(id, announce) {
    const state = loadCases();
    const target = state.cases.find((c) => c.id === id);
    if (!target) return false;
    syncCaseFromApp();
    state.activeId = target.id;
    persistCases();
    syncCaseToApp();
    renderCasesPanel();
    renderPlaybookProgress();
    if (announce !== false) {
      recordCaseEvent('caso-attivato', `Caso attivo: ${target.name} (${target.status})`);
      log(`Caso attivo: ${target.name} · ${target.saved.length} evidenze · ${target.entities.length} entita'.`);
    }
    return true;
  }

  function downloadBlob(name, content, type) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([content], { type }));
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  }
  const fmtBytes = (n) => {
    const v = Number(n) || 0;
    if (v < 1024) return `${v} B`;
    if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
    return `${(v / (1024 * 1024)).toFixed(2)} MB`;
  };
  function renderCustody() {
    const box = $('#custodyList');
    const c = getActiveCaseInternal();
    if (!box || !c) return;
    box.innerHTML = c.custody.length ? [...c.custody].slice(-30).reverse().map((e) => `
      <li><strong>${esc(e.type)}</strong> · ${esc(fmtDate(e.at))}<br>
      <span>${esc(e.detail)}</span><br>
      <small class="v1-hash">hash ${esc(e.hash ? `${e.hash.slice(0, 16)}…` : 'non calcolato (Web Crypto assente)')} · prev ${esc(e.prevHash === 'GENESI' ? 'GENESI' : `${e.prevHash.slice(0, 16)}…`)}</small></li>`).join('')
      : '<li class="muted">Nessun evento di custodia: aggiungi un\'evidenza o un allegato per aprire la catena.</li>';
  }
  function renderCasesPanel() {
    const panel = $('#casesPanel');
    if (!panel) return;
    const state = loadCases();
    const c = getActiveCaseInternal();
    const select = $('#v1CaseSelect');
    if (select) {
      select.innerHTML = state.cases.map((x) => `<option value="${esc(x.id)}" ${x.id === state.activeId ? 'selected' : ''}>${esc(x.name)} · ${esc(x.status)} · ${x.saved.length} evidenze</option>`).join('');
    }
    if (c) {
      setField('v1CaseName', c.name);
      const desc = $('#v1CaseDescription'); if (desc) desc.value = c.description;
      const status = $('#v1CaseStatus'); if (status) status.value = c.status;
      const meta = $('#v1CaseMeta');
      if (meta) {
        meta.textContent = `Creato ${fmtDate(c.createdAt)} · aggiornato ${fmtDate(c.updatedAt)} · `
          + `${c.saved.length} evidenze · ${c.entities.length} entita' · ${c.attachments.length} allegati (solo hash) · `
          + `${c.custody.length} eventi custodia · ${c.audit.length} voci audit`;
      }
      const entities = $('#v1EntityList');
      if (entities) {
        entities.innerHTML = c.entities.length ? c.entities.map((e) => `
          <div class="position-item"><div><strong>${esc(e.value)}</strong>
          <small>${esc(e.type)}${e.note ? ` · ${esc(e.note)}` : ''} · ${esc(fmtDate(e.addedAt))}</small></div>
          <button type="button" class="btn-ghost danger" data-v1-entity-remove="${esc(e.id)}" data-v1-write aria-label="Rimuovi entita' ${esc(e.value)}">RIMUOVI</button></div>`).join('')
          : '<p class="muted">Nessuna entita\': aggiungi persone pubbliche, aziende, domini, IP, luoghi o oggetti da correlare.</p>';
      }
      const attachments = $('#v1AttachmentList');
      if (attachments) {
        attachments.innerHTML = c.attachments.length ? c.attachments.map((a) => `
          <div class="position-item"><div><strong>${esc(a.name)}</strong>
          <small>${esc(fmtBytes(a.size))} · ${esc(a.type)} · ${esc(fmtDate(a.addedAt))}<br>
          <span class="v1-hash">SHA-256 ${esc(a.sha256 || 'non calcolato (Web Crypto assente)')}</span></small></div>
          <button type="button" class="btn-ghost danger" data-v1-attachment-remove="${esc(a.id)}" data-v1-write aria-label="Rimuovi allegato ${esc(a.name)}">RIMUOVI</button></div>`).join('')
          : '<p class="muted">Nessun allegato registrato: viene salvato solo nome/dimensione/tipo/hash SHA-256, mai il contenuto.</p>';
      }
    }
    renderCustody();
    applyRolePermissions(panel);
  }
  function exportCaseJson() {
    syncCaseFromApp();
    const c = getActiveCase();
    if (!c) return;
    const payload = { format: 'argus-case', version: 1, exportedAt: nowIso(), case: c };
    downloadBlob(`argus-caso-${c.name.replace(/[^\w-]+/g, '-').slice(0, 60) || 'caso'}.json`,
      JSON.stringify(payload, null, 2), 'application/json');
    recordCaseEvent('backup-esportato', `Export JSON del caso «${c.name}» (${c.saved.length} evidenze, ${c.attachments.length} hash allegati)`);
    audit(`export caso ${c.name}`, 'caso', c.saved.length);
    log(`Backup JSON esportato per il caso «${c.name}». Contiene note ed evidenze: conservalo come un documento riservato.`);
  }
  async function importCaseFile(file) {
    const status = $('#casesStatus');
    const fail = (msg) => { if (status) status.textContent = msg; log(msg); };
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) { fail('Import rifiutato: file oltre 2 MB.'); return; }
    let parsed;
    try { parsed = JSON.parse(await file.text()); }
    catch { fail('Import rifiutato: JSON non valido.'); return; }
    const rawCase = (parsed && parsed.format === 'argus-case' && parsed.case) ? parsed.case
      : (parsed && parsed.case && typeof parsed.case === 'object') ? parsed.case : parsed;
    if (!rawCase || typeof rawCase !== 'object' || Array.isArray(rawCase)
      || typeof rawCase.name !== 'string' || !rawCase.name.trim()
      || (rawCase.saved !== undefined && !Array.isArray(rawCase.saved))
      || (rawCase.custody !== undefined && !Array.isArray(rawCase.custody))) {
      fail('Import rifiutato: schema non riconosciuto (serve un export argus-case v1 con nome e array validi).');
      return;
    }
    const counts = ['saved', 'entities', 'attachments', 'custody', 'audit']
      .map((k) => `${k}: ${Array.isArray(rawCase[k]) ? rawCase[k].length : 0}`).join(' · ');
    if (!window.confirm(`Importare il caso «${cap(rawCase.name, 120)}» come NUOVO caso (nessuna sovrascrittura)?\n${counts}`)) {
      fail('Import annullato.');
      return;
    }
    const imported = sanitizeCase({ ...rawCase, id: uid('case') });
    const state = loadCases();
    if (state.cases.length >= 50) { fail('Import rifiutato: limite di 50 casi locali raggiunto.'); return; }
    state.cases.push(imported);
    persistCases();
    activateCase(imported.id, false);
    recordCaseEvent('caso-importato', `Caso «${imported.name}» importato da backup JSON (${counts})`);
    if (status) status.textContent = `Caso «${imported.name}» importato e attivato. Verifica la catena di custodia prima di usarlo come prova.`;
    log(`Caso importato: ${imported.name}.`);
  }
  async function openCaseReport() {
    syncCaseFromApp();
    const c = getActiveCase();
    if (!c) return;
    /* Apri subito la finestra (popup blocker), poi riempila. */
    const win = window.open('', '_blank');
    const canonicalContent = {
      format: 'argus-report', version: 1, name: c.name, description: c.description,
      status: c.status, createdAt: c.createdAt, notes: c.notes, saved: c.saved,
      entities: c.entities, attachments: c.attachments, custody: c.custody, audit: c.audit,
    };
    const reportHash = await sha256Hex(canonical(canonicalContent));
    const conf = (s) => (s.confidence === null || s.confidence === undefined ? 'non dichiarata' : `${s.confidence}%`);
    const list = (items, render, empty) => (items.length
      ? `<ul>${items.map(render).join('')}</ul>` : `<p class="empty">${esc(empty)}</p>`);
    const html = `<!doctype html><html lang="it"><head><meta charset="utf-8">
<title>Report A.R.G.U.S. — ${esc(c.name)}</title>
<style>
  body{font-family:Georgia,'Times New Roman',serif;color:#111;margin:40px auto;max-width:820px;padding:0 24px;line-height:1.55}
  .cover{text-align:center;border-bottom:3px double #111;padding-bottom:22px;margin-bottom:26px}
  .cover h1{letter-spacing:.34em;margin:0;font-size:2rem}
  .cover .acro{letter-spacing:.14em;color:#444;margin:6px 0 0}
  h2{font-size:1.05rem;text-transform:uppercase;letter-spacing:.18em;border-bottom:1px solid #999;padding-bottom:4px;margin-top:30px}
  .meta{color:#444;font-size:.92rem}
  li{margin-bottom:10px;overflow-wrap:anywhere}
  .hash{font-family:ui-monospace,Consolas,monospace;font-size:.78rem;overflow-wrap:anywhere}
  .empty{color:#666;font-style:italic}
  .limits{background:#f6f2e7;border:1px solid #cbbd8f;padding:12px 16px}
  @media print{body{margin:0;max-width:none} a{color:#111;text-decoration:none} h2{break-after:avoid} li{break-inside:avoid}}
</style></head><body>
<header class="cover"><h1>A.R.G.U.S.</h1>
<p class="acro">Advanced Research &amp; Global Understanding System</p>
<p class="meta">Report caso · generato ${esc(fmtDate(nowIso()))} · stato: ${esc(c.status)}</p></header>
<h2>${esc(c.name)}</h2>
${c.description ? `<p>${esc(c.description)}</p>` : ''}
<p class="meta">Creato ${esc(fmtDate(c.createdAt))} · aggiornato ${esc(fmtDate(c.updatedAt))}</p>
<h2>Evidenze salvate (${c.saved.length})</h2>
${list(c.saved, (s) => `<li><strong>${esc(s.title)}</strong> [${esc(s.kind)}]<br>
  Fonte: ${esc(s.source)} · confidenza ${esc(conf(s))}${s.confidenceReason ? ` — ${esc(s.confidenceReason)}` : ''}<br>
  ${s.description ? `${esc(s.description)}<br>` : ''}
  ${s.publishedAt ? `Pubblicato: ${esc(fmtDate(s.publishedAt))} · ` : ''}Raccolto: ${esc(fmtDate(s.collectedAt))} · salvato: ${esc(fmtDate(s.savedAt))}<br>
  ${s.sourceUrl && s.sourceUrl !== '#' ? `URL: <a href="${esc(s.sourceUrl)}">${esc(s.sourceUrl)}</a>` : 'URL fonte: non disponibile'}</li>`,
    'Nessuna evidenza salvata.')}
<h2>Note dell'analista</h2>
${c.notes ? `<p>${esc(c.notes).replace(/\n/g, '<br>')}</p>` : '<p class="empty">Nessuna nota.</p>'}
<h2>Entita' (${c.entities.length})</h2>
${list(c.entities, (e) => `<li><strong>${esc(e.value)}</strong> (${esc(e.type)})${e.note ? ` — ${esc(e.note)}` : ''} · ${esc(fmtDate(e.addedAt))}</li>`, 'Nessuna entita registrata.')}
<h2>Allegati registrati, solo hash (${c.attachments.length})</h2>
${list(c.attachments, (a) => `<li><strong>${esc(a.name)}</strong> · ${esc(fmtBytes(a.size))} · ${esc(a.type)} · ${esc(fmtDate(a.addedAt))}<br>
  <span class="hash">SHA-256: ${esc(a.sha256 || 'non calcolato')}</span></li>`,
    'Nessun allegato: il contenuto dei file non viene mai conservato da ARGUS, solo nome/dimensione/tipo/hash.')}
<h2>Catena di custodia (${c.custody.length} eventi)</h2>
${list(c.custody, (e) => `<li><strong>${esc(e.type)}</strong> · ${esc(fmtDate(e.at))} — ${esc(e.detail)}<br>
  <span class="hash">hash: ${esc(e.hash || 'non calcolato')} · prev: ${esc(e.prevHash)}</span></li>`,
    'Nessun evento di custodia.')}
<h2>Audit ricerche (${c.audit.length})</h2>
${list(c.audit.slice(0, 100), (a) => `<li>${esc(fmtDate(a.at))} — ${esc(a.query)} (${esc(a.type)}) · ${Number(a.results) || 0} schede</li>`, 'Nessuna voce di audit.')}
<h2>Limiti e metodo</h2>
<div class="limits"><ul>
<li>Solo fonti pubbliche e ufficiali; pivot marcati come tali, confidenza dichiarata per scheda.</li>
<li>Correlazione e vicinanza non provano identita', relazione ne' presenza di una persona.</li>
<li>Allegati: conservati solo metadati e hash SHA-256 calcolati nel browser; il contenuto resta a chi lo detiene.</li>
<li>Caso conservato nel localStorage del browser (Render Free, nessun database): il backup JSON e' la copia durevole.</li>
<li>Il dato pubblico resta dato personale: finalita', minimizzazione e conservazione limitata (GDPR).</li>
</ul></div>
<h2>Hash del report</h2>
<p class="hash">SHA-256 del contenuto canonico del caso (esclusa la data di generazione):<br>
${esc(reportHash || 'non calcolato: Web Crypto non disponibile in questo contesto')}</p>
<script>window.addEventListener('load',function(){setTimeout(function(){window.print();},350);});<\/script>
</body></html>`;
    if (win) {
      win.document.open();
      win.document.write(html);
      win.document.close();
    } else {
      downloadBlob(`argus-report-${c.name.replace(/[^\w-]+/g, '-').slice(0, 60) || 'caso'}.html`, html, 'text/html');
      const status = $('#casesStatus');
      if (status) status.textContent = 'Popup bloccato: report scaricato come file HTML stampabile.';
    }
    recordCaseEvent('report-generato', `Report HTML del caso «${c.name}» · hash ${reportHash ? reportHash.slice(0, 16) : 'n/d'}…`);
    audit(`report caso ${c.name}`, 'caso', c.saved.length);
  }
  function bindCasesPanel() {
    const panel = $('#casesPanel');
    if (!panel) return;
    loadCases();
    renderCasesPanel();
    if (storageIssues.length) {
      const status = $('#casesStatus');
      if (status) status.textContent = storageIssues[storageIssues.length - 1];
    }
    $('#v1CaseSelect').addEventListener('change', (e) => activateCase(e.target.value));
    $('#v1CaseCreateBtn').addEventListener('click', () => {
      const nameInput = $('#v1CaseNewName');
      const name = cap(nameInput.value.trim() || `Caso ${new Date().toLocaleDateString('it-IT')}`, 160);
      const state = loadCases();
      if (state.cases.length >= 50) { $('#casesStatus').textContent = 'Limite di 50 casi locali raggiunto.'; return; }
      const created = sanitizeCase({ id: uid('case'), name, status: 'aperto' });
      state.cases.push(created);
      persistCases();
      nameInput.value = '';
      activateCase(created.id, false);
      recordCaseEvent('caso-creato', `Caso «${name}» creato`);
    });
    $('#v1CaseSaveMetaBtn').addEventListener('click', () => {
      const c = getActiveCaseInternal();
      if (!c) return;
      c.name = cap($('#v1CaseName').value.trim() || c.name, 160);
      c.description = cap($('#v1CaseDescription').value, 2000);
      c.status = CASE_STATUSES.includes($('#v1CaseStatus').value) ? $('#v1CaseStatus').value : c.status;
      persistCases();
      syncCaseToApp();
      renderCasesPanel();
      recordCaseEvent('caso-aggiornato', `Metadati aggiornati: «${c.name}» · stato ${c.status}`);
      $('#casesStatus').textContent = 'Caso aggiornato e sincronizzato con il pannello esistente.';
    });
    $('#v1CaseDeleteBtn').addEventListener('click', () => {
      const state = loadCases();
      const c = getActiveCaseInternal();
      if (!c) return;
      if (state.cases.length <= 1) { $('#casesStatus').textContent = 'Non puoi eliminare l\'unico caso: creane un altro prima.'; return; }
      if (!window.confirm(`Eliminare definitivamente il caso «${c.name}» (${c.saved.length} evidenze, ${c.custody.length} eventi custodia) da questo browser? Esporta prima un backup se serve.`)) return;
      state.cases = state.cases.filter((x) => x.id !== c.id);
      state.activeId = state.cases[0].id;
      persistCases();
      syncCaseToApp();
      renderCasesPanel();
      renderPlaybookProgress();
      log(`Caso eliminato: ${c.name}. Attivo ora: ${state.cases[0].name}.`);
    });
    $('#v1EntityAddBtn').addEventListener('click', () => {
      const c = getActiveCaseInternal();
      const value = cap($('#v1EntityValue').value.trim(), 300);
      if (!c || !value) { $('#casesStatus').textContent = 'Inserisci il valore dell\'entita\'.'; return; }
      c.entities.unshift({
        id: uid('ent'), type: cap($('#v1EntityType').value, 40), value,
        note: cap($('#v1EntityNote').value.trim(), 600), addedAt: nowIso(),
      });
      c.entities = c.entities.slice(0, 500);
      $('#v1EntityValue').value = ''; $('#v1EntityNote').value = '';
      persistCases(); renderCasesPanel();
      recordCaseEvent('entita-aggiunta', `${$('#v1EntityType').value}: ${value}`);
    });
    bindEnter($('#v1EntityValue'), () => $('#v1EntityAddBtn').click());
    $('#v1AttachmentInput').addEventListener('change', async (e) => {
      const c = getActiveCaseInternal();
      const files = [...(e.target.files || [])].slice(0, 20);
      e.target.value = '';
      if (!c || !files.length) return;
      const status = $('#casesStatus');
      for (const file of files) {
        if (file.size > 100 * 1024 * 1024) {
          status.textContent = `«${file.name}» oltre 100 MB: hash non calcolato in browser, allegato non registrato.`;
          continue;
        }
        status.textContent = `Calcolo SHA-256 locale di «${file.name}»… (il contenuto non lascia il browser)`;
        let hash = null;
        try { hash = await sha256Hex(await file.arrayBuffer()); }
        catch { hash = null; }
        c.attachments.unshift({
          id: uid('att'), name: cap(file.name, 300), size: file.size,
          type: cap(file.type || 'sconosciuto', 120), sha256: hash, addedAt: nowIso(),
        });
        recordCaseEvent('allegato-registrato', `${file.name} · ${fmtBytes(file.size)} · SHA-256 ${hash ? `${hash.slice(0, 16)}…` : 'non calcolato'}`);
      }
      c.attachments = c.attachments.slice(0, 200);
      persistCases(); renderCasesPanel();
      status.textContent = 'Allegati registrati: salvati solo nome/dimensione/tipo/hash, mai il contenuto.';
    });
    panel.addEventListener('click', (e) => {
      const entBtn = e.target.closest('button[data-v1-entity-remove]');
      const attBtn = e.target.closest('button[data-v1-attachment-remove]');
      const c = getActiveCaseInternal();
      if (!c) return;
      if (entBtn) {
        const removed = c.entities.find((x) => x.id === entBtn.dataset.v1EntityRemove);
        c.entities = c.entities.filter((x) => x.id !== entBtn.dataset.v1EntityRemove);
        persistCases(); renderCasesPanel();
        if (removed) recordCaseEvent('entita-rimossa', `${removed.type}: ${removed.value}`);
      }
      if (attBtn) {
        const removed = c.attachments.find((x) => x.id === attBtn.dataset.v1AttachmentRemove);
        c.attachments = c.attachments.filter((x) => x.id !== attBtn.dataset.v1AttachmentRemove);
        persistCases(); renderCasesPanel();
        if (removed) recordCaseEvent('allegato-rimosso', `${removed.name} · SHA-256 ${removed.sha256 ? `${removed.sha256.slice(0, 16)}…` : 'n/d'}`);
      }
    });
    $('#v1CustodyVerifyBtn').addEventListener('click', async () => {
      const out = $('#v1CustodyResult');
      out.textContent = 'Verifica catena SHA-256 in corso…';
      const result = await verifyCustody();
      out.textContent = result.detail;
      out.className = result.ok ? 'v1-ok' : 'form-error';
      log(`Custodia: ${result.detail}`);
    });
    $('#v1CaseReportBtn').addEventListener('click', () => { openCaseReport(); });
    $('#v1CaseExportBtn').addEventListener('click', exportCaseJson);
    $('#v1CaseImportBtn').addEventListener('click', () => $('#v1CaseImportInput').click());
    $('#v1CaseImportInput').addEventListener('change', (e) => {
      const file = e.target.files && e.target.files[0];
      e.target.value = '';
      importCaseFile(file);
    });
    /* Campi esistenti -> caso attivo (nome/note), senza loop. */
    const legacyName = $('#caseName');
    const legacyNotes = $('#caseNotes');
    if (legacyName) legacyName.addEventListener('input', () => {
      const c = getActiveCaseInternal();
      if (c) { c.name = cap(legacyName.value, 160) || c.name; persistCases(); }
    });
    if (legacyNotes) legacyNotes.addEventListener('input', () => {
      const c = getActiveCaseInternal();
      if (c) { c.notes = cap(legacyNotes.value, 20000); persistCases(); }
    });
    window.addEventListener('focus', () => { try { syncCaseFromApp(); } catch { /* ok */ } });
  }

  /* ================================================================
     CYBER / AZIENDE / GEO
     ================================================================ */
  function lastSearchData() {
    const b = bridge();
    try {
      if (b && typeof b.getLastSearch === 'function') return b.getLastSearch() || null;
    } catch { /* ok */ }
    return null;
  }
  function lastDomainOrIp() {
    const data = lastSearchData();
    const candidates = [];
    if (data) {
      if (data.normalized) candidates.push(String(data.normalized));
      if (data.query) candidates.push(String(data.query));
      (data.results || []).forEach((r) => { if (r && r.title) candidates.push(String(r.title)); });
    }
    bridgeSaved().forEach((s) => { if (s && s.query) candidates.push(String(s.query)); });
    const domainRe = /\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/i;
    const ipRe = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
    for (const text of candidates) {
      const ip = text.match(ipRe);
      if (ip) return { value: ip[0], kind: 'domain' };
      const dom = text.match(domainRe);
      if (dom) return { value: dom[0].toLowerCase(), kind: 'domain' };
    }
    return null;
  }
  function renderCyberShortcuts() {
    const box = $('#cyberShortcuts');
    if (!box) return;
    const found = lastDomainOrIp();
    box.innerHTML = found
      ? `<button type="button" data-v1-cyber-shortcut="${esc(found.value)}">ultimo dominio/IP: ${esc(found.value)}</button>`
      : '<span class="muted">Nessun dominio/IP da ultima ricerca o caso: cerca prima un dominio nella ricerca unificata.</span>';
  }
  async function runCyber() {
    const query = $('#cyberQuery').value.trim();
    const kind = $('#cyberKind').value;
    const out = $('#cyberResults');
    if (!query) { out.innerHTML = '<p class="form-error">Inserisci dominio, CVE, URL o parola chiave.</p>'; return; }
    const btn = $('#cyberSearchBtn');
    setBusy(btn, true, 'SCANSIONE CYBER…');
    out.innerHTML = '<p class="muted">Interrogazione fonti cyber pubbliche (vulnerabilita\', certificati, reputazione dichiarata)…</p>';
    try {
      const data = await post('/api/cyber', { query, kind });
      const items = renderGenericResults(out, data, 'cyber',
        'Nessuna scheda cyber: fonti senza riscontri o connettori non configurati. Non prova che il bersaglio sia sicuro.');
      audit(`cyber ${kind} "${query}"`, 'cyber', items.length);
      log(`Cyber ${kind} "${query}": ${items.length} schede.`);
    } catch (err) {
      out.innerHTML = `<p class="form-error">${esc(err.message)}</p>
        <p class="muted">Se il server non espone ancora /api/cyber, il modulo resta onesto: nessun risultato inventato.</p>`;
    } finally { setBusy(btn, false); }
  }
  function bindCyberPanel() {
    if (!$('#cyberPanel')) return;
    renderCyberShortcuts();
    $('#cyberSearchBtn').addEventListener('click', runCyber);
    bindEnter($('#cyberQuery'), runCyber);
    $('#cyberShortcuts').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-v1-cyber-shortcut]');
      if (!btn) return;
      $('#cyberQuery').value = btn.dataset.v1CyberShortcut;
      $('#cyberKind').value = 'domain';
      runCyber();
    });
    $('#cyberPanel').addEventListener('focusin', renderCyberShortcuts);
  }
  async function runCompanies() {
    const query = $('#companiesQuery').value.trim();
    const kind = $('#companiesKind').value;
    const out = $('#companiesResults');
    if (!query) { out.innerHTML = '<p class="form-error">Inserisci nome azienda, P.IVA, dominio o parola chiave.</p>'; return; }
    const btn = $('#companiesSearchBtn');
    setBusy(btn, true, 'RICERCA AZIENDE…');
    out.innerHTML = '<p class="muted">Interrogazione registri e fonti aziendali pubbliche…</p>';
    try {
      const data = await post('/api/companies', { query, kind });
      const items = renderGenericResults(out, data, 'companies',
        'Nessuna azienda trovata nelle fonti pubbliche interrogate: verifica P.IVA/ragione sociale, omonimi frequenti.');
      audit(`aziende ${kind} "${query}"`, 'aziende', items.length);
      log(`Aziende ${kind} "${query}": ${items.length} schede.`);
    } catch (err) {
      out.innerHTML = `<p class="form-error">${esc(err.message)}</p>
        <p class="muted">Solo dati aziendali pubblici/registrali: niente bilanci riservati, niente dati personali dei dipendenti.</p>`;
    } finally { setBusy(btn, false); }
  }
  function bindCompaniesPanel() {
    if (!$('#companiesPanel')) return;
    $('#companiesSearchBtn').addEventListener('click', runCompanies);
    bindEnter($('#companiesQuery'), runCompanies);
  }
  function lastKnownCoords() {
    const data = lastSearchData();
    const pools = [];
    if (data && Array.isArray(data.results)) pools.push(data.results);
    pools.push(bridgeSaved());
    const c = getActiveCaseInternal();
    if (c) pools.push(c.saved);
    for (const pool of pools) {
      for (const r of pool || []) {
        if (!r) continue;
        const meta = r.meta || {};
        const lat = Number(r.lat ?? meta.lat);
        const lon = Number(r.lon ?? meta.lon);
        if (Number.isFinite(lat) && Number.isFinite(lon)) {
          return { lat, lon, label: cap(r.title || r.query || 'ultima posizione nota', 160) };
        }
      }
    }
    return null;
  }
  function fillGeoFromLast() {
    const found = lastKnownCoords();
    const note = $('#geoNearNote');
    if (!found) {
      if (note) note.textContent = 'Nessuna coordinata da ultima ricerca o caso salvato: cerca prima un indirizzo/IP o inserisci lat/lon a mano.';
      return null;
    }
    $('#geoLat').value = found.lat.toFixed(6);
    $('#geoLon').value = found.lon.toFixed(6);
    if (note) note.textContent = `Centro da ultima posizione nota: ${found.label} (${found.lat.toFixed(4)}, ${found.lon.toFixed(4)}). Coordinate IP = approssimative dichiarate, mai posizione di una persona.`;
    return found;
  }
  async function runGeo() {
    const place = $('#geoPlace').value.trim();
    const latRaw = $('#geoLat').value.trim();
    const lonRaw = $('#geoLon').value.trim();
    const radius = Number($('#geoRadius').value) || 25;
    const out = $('#geoResults');
    const lat = latRaw === '' ? null : Number(latRaw);
    const lon = lonRaw === '' ? null : Number(lonRaw);
    if (!place && (lat === null || lon === null)) {
      out.innerHTML = '<p class="form-error">Inserisci un luogo oppure latitudine e longitudine.</p>';
      return;
    }
    if ((lat !== null && (!Number.isFinite(lat) || lat < -90 || lat > 90))
      || (lon !== null && (!Number.isFinite(lon) || lon < -180 || lon > 180))) {
      out.innerHTML = '<p class="form-error">Coordinate fuori intervallo: lat -90..90, lon -180..180.</p>';
      return;
    }
    const btn = $('#geoSearchBtn');
    setBusy(btn, true, 'SCANSIONE GEO…');
    out.innerHTML = '<p class="muted">Interrogazione fonti geo pubbliche nel raggio scelto…</p>';
    try {
      const data = await post('/api/geo', { place, lat, lon, radius, radiusKm: radius });
      const items = renderGenericResults(out, data, 'geo',
        'Nessun elemento geo nel raggio: allarga il raggio o verifica il luogo. Vuoto non prova assenza sul terreno.');
      const points = items.filter((i) => i.lat !== null && i.lon !== null)
        .map((i) => ({ lat: i.lat, lon: i.lon, title: i.title, detail: i.source }));
      const b = bridge();
      let marked = false;
      if (points.length && b && typeof b.addMapMarkers === 'function') {
        try { b.addMapMarkers(points); marked = true; } catch { marked = false; }
      }
      if (points.length) {
        out.insertAdjacentHTML('beforeend', marked
          ? `<p class="muted">${points.length} marker inviati alla mappa principale.</p>`
          : `<h4>Coordinate risultati</h4><ul class="weave-list">${points.map((p) => `<li>${esc(p.title)} — ${p.lat.toFixed(5)}, ${p.lon.toFixed(5)}</li>`).join('')}</ul>`);
      }
      audit(`geo "${place || `${lat},${lon}`}" r=${radius}km`, 'geo', items.length);
      log(`Geo "${place || `${lat},${lon}`}": ${items.length} schede, ${points.length} con coordinate.`);
    } catch (err) {
      out.innerHTML = `<p class="form-error">${esc(err.message)}</p>`;
    } finally { setBusy(btn, false); }
  }
  function bindGeoPanel() {
    if (!$('#geoPanel')) return;
    const found = lastKnownCoords();
    if (found && !$('#geoLat').value) fillGeoFromLast();
    $('#geoSearchBtn').addEventListener('click', runGeo);
    bindEnter($('#geoPlace'), runGeo);
    $('#geoNearResult').addEventListener('click', () => { if (fillGeoFromLast()) runGeo(); });
  }

  /* ================================================================
     MEDIA: verifica URL/claim, C2PA locale, checklist trasparenza
     ================================================================ */
  const MEDIA_CHECKLIST_KEY = 'argus.mediaChecklist.v1';
  const MEDIA_CHECKS = [
    ['notizia', 'Notizia / articolo', [
      ['fonte-identificata', 'Fonte identificata con nome, editore e contatti verificabili'],
      ['autore-data', 'Autore e data di pubblicazione dichiarati, aggiornamenti segnalati'],
      ['fonti-primarie', 'Citazioni rimandano a fonti primarie consultabili (documenti, dati, dichiarazioni)'],
      ['altre-testate', 'Almeno un\'altra testata indipendente conferma i fatti centrali'],
      ['titolo-coerente', 'Titolo coerente col contenuto, niente esche emotive'],
      ['correzione', 'Politica di correzione/errata corrige visibile'],
    ]],
    ['immagine', 'Immagine', [
      ['origine', 'Origine rintracciata (prima pubblicazione, autore/agenzia)'],
      ['ricerca-inversa', 'Ricerca inversa eseguita: nessun riuso fuori contesto'],
      ['coerenza-visiva', 'Ombre, riflessi, scritte e dettagli coerenti col luogo/data dichiarati'],
      ['metadati', 'Metadati/C2PA controllati e coerenti (o assenza dichiarata)'],
      ['didascalia', 'Didascalia specifica: chi, dove, quando, non generica'],
    ]],
    ['video', 'Video / audio', [
      ['canale-ufficiale', 'Pubblicato da canale ufficiale o fonte primaria identificabile'],
      ['continuita', 'Niente tagli/salti sospetti nei passaggi chiave'],
      ['audio-coerente', 'Audio coerente con labiale, ambiente e lingua del contesto'],
      ['altre-angolazioni', 'Altre angolazioni/registrazioni dello stesso evento concordano'],
      ['data-luogo', 'Data e luogo verificabili da elementi indipendenti (meteo, insegne, eventi noti)'],
    ]],
  ];
  let mediaChecklist = null;
  function loadMediaChecklist() {
    if (mediaChecklist) return mediaChecklist;
    const loaded = loadJSON(MEDIA_CHECKLIST_KEY, {});
    mediaChecklist = (loaded.value && typeof loaded.value === 'object' && !Array.isArray(loaded.value))
      ? loaded.value : {};
    return mediaChecklist;
  }
  function mediaScore() {
    const state = loadMediaChecklist();
    let done = 0; let total = 0;
    MEDIA_CHECKS.forEach(([, , items]) => items.forEach(([id]) => { total += 1; if (state[id]) done += 1; }));
    return { done, total, pct: total ? Math.round((done / total) * 100) : 0 };
  }
  function renderMediaChecklist() {
    const box = $('#mediaChecklist');
    if (!box) return;
    const state = loadMediaChecklist();
    const score = mediaScore();
    const band = score.pct >= 80 ? 'trasparenza alta: verifiche quasi complete, resta il giudizio sul merito'
      : score.pct >= 55 ? 'trasparenza media: mancano verifiche rilevanti prima di condividere'
        : score.pct >= 30 ? 'trasparenza bassa: non condividere come fatto verificato'
          : 'trasparenza minima: trattala come voce non verificata';
    box.innerHTML = `
      <p><strong>Punteggio trasparenza: ${score.pct}/100</strong> (${score.done}/${score.total} verifiche) — ${esc(band)}.
      Il punteggio misura quante verifiche hai fatto, non se la notizia e' vera.</p>
      <div class="confbar" role="img" aria-label="Trasparenza ${score.pct} per cento"><i style="width:${score.pct}%"></i></div>
      ${MEDIA_CHECKS.map(([groupId, groupLabel, items]) => `
        <fieldset class="ai-context v1-check-group"><legend>${esc(groupLabel)}</legend>
        ${items.map(([id, label]) => `<label class="check"><input type="checkbox" data-v1-media-check="${esc(id)}" data-v1-group="${esc(groupId)}" ${state[id] ? 'checked' : ''}> ${esc(label)}</label>`).join('')}
        </fieldset>`).join('')}
      <div class="case-actions">
        <button type="button" class="btn-ghost" id="mediaChecklistReset" data-v1-write>AZZERA CHECKLIST</button>
        <button type="button" class="btn-ghost" id="mediaChecklistSaveCase" data-v1-write>SALVA ESITO NEL CASO</button>
      </div>`;
    box.querySelectorAll('input[data-v1-media-check]').forEach((cb) => {
      cb.addEventListener('change', () => {
        loadMediaChecklist()[cb.dataset.v1MediaCheck] = cb.checked;
        saveJSON(MEDIA_CHECKLIST_KEY, mediaChecklist, $('#mediaStatus'));
        renderMediaChecklist();
      });
    });
    const reset = $('#mediaChecklistReset');
    if (reset) reset.addEventListener('click', () => {
      mediaChecklist = {};
      saveJSON(MEDIA_CHECKLIST_KEY, mediaChecklist, $('#mediaStatus'));
      renderMediaChecklist();
    });
    const saveBtn = $('#mediaChecklistSaveCase');
    if (saveBtn) saveBtn.addEventListener('click', () => {
      const s = mediaScore();
      addToCase({
        id: uid('media-check'), title: `Checklist media: trasparenza ${s.pct}/100 (${s.done}/${s.total})`,
        kind: 'inference', source: 'Checklist manuale ARGUS',
        description: `Verifiche completate: ${MEDIA_CHECKS.flatMap(([, , items]) => items)
          .filter(([id]) => loadMediaChecklist()[id]).map(([, label]) => label).join('; ') || 'nessuna'}. Il punteggio misura le verifiche svolte, non la verita' del contenuto.`,
        confidence: s.pct, confidenceReason: 'Quota di verifiche di trasparenza completate a mano.',
        collectedAt: nowIso(), query: cap($('#mediaClaim') ? $('#mediaClaim').value : '', 200),
      });
    });
    applyRolePermissions(box);
  }
  async function runMediaVerify() {
    const url = $('#mediaUrl').value.trim();
    const claim = $('#mediaClaim').value.trim();
    const out = $('#mediaResults');
    if (!url && !claim) { out.innerHTML = '<p class="form-error">Inserisci un URL o l\'affermazione da verificare.</p>'; return; }
    if (url && safeUrl(url) === '#') { out.innerHTML = '<p class="form-error">URL non valido: servono http:// o https://.</p>'; return; }
    const btn = $('#mediaVerifyBtn');
    setBusy(btn, true, 'VERIFICA…');
    out.innerHTML = '<p class="muted">Verifica su fonti pubbliche e fact-checking noti…</p>';
    try {
      const data = await post('/api/media/verify', { url, claim });
      const items = renderGenericResults(out, data, 'media',
        'Nessun riscontro di verifica: assenza di fact-check non rende vera l\'affermazione.');
      const checks = (data && Array.isArray(data.checklist)) ? data.checklist : [];
      if (checks.length) {
        out.insertAdjacentHTML('beforeend', `<h4>Checklist dal server</h4><ul class="checklist">${
          checks.slice(0, 20).map((c) => `<li>${esc(cap(typeof c === 'string' ? c : (c.label || c.text || ''), 300))}</li>`).join('')}</ul>`);
      }
      const score = data && (data.score ?? data.transparencyScore);
      if (score !== undefined && score !== null) {
        out.insertAdjacentHTML('beforeend',
          `<p><strong>Punteggio server: ${clampPct(score)}/100</strong> — ${esc(cap(data.scoreReason || 'criterio dichiarato dal connettore; non e\' un verdetto di verita\'.', 400))}</p>`);
      }
      audit(`media verify "${cap(claim || url, 80)}"`, 'media', items.length);
      log(`Verifica media: ${items.length} schede.`);
    } catch (err) {
      out.innerHTML = `<p class="form-error">${esc(err.message)}</p>
        <p class="muted">La checklist manuale qui sotto resta utilizzabile anche senza endpoint.</p>`;
    } finally { setBusy(btn, false); }
  }
  /* Parser C2PA minimale e locale: cerca manifest/JUMBF/UUID nei byte.
     Presenza != autenticita': la validazione crittografica spetta al
     verificatore ufficiale. */
  const C2PA_UUID = [0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c, 0x92, 0x97, 0x58, 0x28, 0x87, 0x7e, 0xc4, 0x81];
  function bytesContain(haystack, needle) {
    outer: for (let i = 0; i <= haystack.length - needle.length; i += 1) {
      for (let j = 0; j < needle.length; j += 1) if (haystack[i + j] !== needle[j]) continue outer;
      return i;
    }
    return -1;
  }
  async function checkC2pa(file) {
    const out = $('#c2paResult');
    if (!file) return;
    if (file.size > 25 * 1024 * 1024) {
      out.innerHTML = '<p class="form-error">File oltre 25 MB: parser locale non avviato. Usa il verificatore ufficiale.</p>';
      return;
    }
    out.innerHTML = '<p class="muted">Lettura locale dei byte (il file non viene caricato)…</p>';
    let bytes;
    try { bytes = new Uint8Array(await file.arrayBuffer()); }
    catch { out.innerHTML = '<p class="form-error">File non leggibile in questo browser.</p>'; return; }
    const isJpeg = bytes.length > 3 && bytes[0] === 0xff && bytes[1] === 0xd8;
    const isPng = bytes.length > 8 && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47;
    if (!isJpeg && !isPng) {
      out.innerHTML = `<p><strong>Non verificabile:</strong> «${esc(file.name)}» non e' JPEG/PNG riconoscibile dai byte iniziali. Nessuna conclusione su origine o autenticita'.</p>`;
      return;
    }
    const ascii = (s) => [...s].map((ch) => ch.charCodeAt(0));
    const hits = [];
    if (bytesContain(bytes, C2PA_UUID) >= 0) hits.push('UUID manifest C2PA (d8fec3d6-…)');
    if (bytesContain(bytes, ascii('urn:c2pa')) >= 0) hits.push('urn:c2pa');
    if (bytesContain(bytes, ascii('c2pa')) >= 0) hits.push('marcatore "c2pa"');
    if (bytesContain(bytes, ascii('jumbf')) >= 0 || bytesContain(bytes, ascii('jumb')) >= 0) hits.push('box JUMBF');
    const strong = hits.some((h) => h.startsWith('UUID') || h.startsWith('urn'));
    out.innerHTML = hits.length
      ? `<p><strong>Manifest C2PA ${strong ? 'presente' : 'possibile'}:</strong> trovati ${esc(hits.join(', '))} in «${esc(file.name)}» (${esc(fmtBytes(file.size))}, ${isJpeg ? 'JPEG' : 'PNG'}).</p>
         <p class="muted">Presenza non significa autenticita': firma, certificati e catena vanno validati col verificatore ufficiale. Un manifest puo' essere copiato o non corrispondere al contenuto.</p>`
      : `<p><strong>Manifest C2PA assente</strong> nei byte di «${esc(file.name)}» (${esc(fmtBytes(file.size))}, ${isJpeg ? 'JPEG' : 'PNG'}): nessun marcatore c2pa/JUMBF/UUID trovato.</p>
         <p class="muted">Assenza non prova falsita': molte piattaforme rimuovono i metadati e la maggior parte delle foto legittime non ha C2PA.</p>`;
    audit(`c2pa locale ${cap(file.name, 60)}`, 'media', hits.length);
    log(`C2PA locale «${file.name}»: ${hits.length ? hits.join(', ') : 'nessun marcatore'}.`);
  }
  function bindMediaPanel() {
    if (!$('#mediaPanel')) return;
    renderMediaChecklist();
    $('#mediaVerifyBtn').addEventListener('click', runMediaVerify);
    bindEnter($('#mediaUrl'), runMediaVerify);
    $('#c2paFile').addEventListener('change', (e) => {
      const file = e.target.files && e.target.files[0];
      e.target.value = '';
      checkC2pa(file);
    });
  }

  /* ================================================================
     ALLERTE / WATCHLIST UNIFICATA
     ================================================================ */
  const WATCH_KEY = 'argus.watchlist.v1';
  const ALERTS_KEY = 'argus.alerts.v1';
  const WATCH_AUTO_KEY = 'argus.alerts.autoCheck';
  const WATCH_TYPES = ['mentions', 'domain', 'exposure', 'social', 'geo'];
  let watchItems = null;
  let alertsList = null;
  let autoCheckDone = false;

  function sanitizeWatchItem(w) {
    if (!w || typeof w !== 'object' || !w.term) return null;
    return {
      id: cap(w.id || uid('watch'), 80),
      type: WATCH_TYPES.includes(w.type) ? w.type : 'mentions',
      term: cap(String(w.term).trim(), 200),
      threshold: Math.max(1, Math.min(100, Number(w.threshold) || 1)),
      silenced: w.silenced === true,
      createdAt: w.createdAt || nowIso(),
      lastCheckedAt: w.lastCheckedAt || null,
      snapshotHash: /^[a-f0-9]{64}$/i.test(w.snapshotHash || '') ? String(w.snapshotHash).toLowerCase() : null,
      lastCount: (w.lastCount === null || w.lastCount === undefined) ? null : Math.max(0, Number(w.lastCount) || 0),
      history: (Array.isArray(w.history) ? w.history : []).slice(0, 20)
        .filter((h) => h && typeof h === 'object')
        .map((h) => ({ at: h.at || null, count: Number(h.count) || 0, newCount: Number(h.newCount) || 0, note: cap(h.note || '', 200) })),
    };
  }
  function loadWatchlist() {
    if (watchItems) return watchItems;
    const loaded = loadJSON(WATCH_KEY, null);
    if (!loaded.present || !Array.isArray(loaded.value)) {
      /* Migrazione una tantum da osint.watchlist -> voci mentions, senza duplicare. */
      const legacy = loadJSON('osint.watchlist', []).value;
      const seen = new Set();
      watchItems = (Array.isArray(legacy) ? legacy : [])
        .map((w) => sanitizeWatchItem({
          type: 'mentions', term: w && w.term,
          lastCheckedAt: w && w.lastCheck, lastCount: w && w.total,
        }))
        .filter((w) => {
          if (!w) return false;
          const key = `${w.type}|${w.term.toLowerCase()}`;
          if (seen.has(key)) return false;
          seen.add(key);
          return true;
        }).slice(0, 50);
      persistWatchlist();
      if (watchItems.length) log(`Watchlist: migrate ${watchItems.length} voci da osint.watchlist (originali intatti).`);
    } else {
      watchItems = loaded.value.slice(0, 50).map(sanitizeWatchItem).filter(Boolean);
    }
    return watchItems;
  }
  function persistWatchlist() { saveJSON(WATCH_KEY, loadWatchlist(), $('#alertsStatus')); }
  function loadAlerts() {
    if (alertsList) return alertsList;
    const loaded = loadJSON(ALERTS_KEY, []);
    alertsList = (Array.isArray(loaded.value) ? loaded.value : []).slice(0, 100)
      .filter((a) => a && typeof a === 'object')
      .map((a) => ({
        id: cap(a.id || uid('alert'), 80), at: a.at || nowIso(),
        watchId: cap(a.watchId || '', 80), type: cap(a.type || 'mentions', 20),
        term: cap(a.term || '', 200), detail: cap(a.detail || '', 400),
        seen: a.seen === true,
      }));
    return alertsList;
  }
  function persistAlerts() { saveJSON(ALERTS_KEY, loadAlerts(), $('#alertsStatus')); }
  function unseenAlerts() { return loadAlerts().filter((a) => !a.seen).length; }
  function renderAlertsPanel() {
    const panel = $('#alertsPanel');
    if (!panel) return;
    const items = loadWatchlist();
    const badge = $('#alertsBadge');
    const unseen = unseenAlerts();
    if (badge) {
      badge.hidden = unseen === 0;
      badge.textContent = unseen ? `${unseen} NOVITA'` : '';
    }
    const list = $('#watchUnifiedList');
    if (list) {
      list.innerHTML = items.length ? items.map((w) => `
        <div class="position-item v1-watch-item ${w.silenced ? 'v1-silenced' : ''}">
          <div><strong>${esc(w.term)}</strong> <span class="badge">${esc(w.type)}</span>
          ${w.silenced ? '<span class="badge v1-badge-gold">SILENZIATA</span>' : ''}
          <small>Soglia novita': ${w.threshold} · ultimo controllo: ${esc(w.lastCheckedAt ? fmtDate(w.lastCheckedAt) : 'mai')}
          · conteggio: ${w.lastCount === null ? '—' : w.lastCount}
          ${w.history.length ? `· ultima variazione: ${w.history[0].newCount >= 0 ? '+' : ''}${w.history[0].newCount} (${esc(fmtDate(w.history[0].at))})` : ''}</small></div>
          <div class="case-actions v1-row-actions">
            <button type="button" class="btn-ghost" data-v1-watch-check="${esc(w.id)}">CONTROLLA</button>
            <button type="button" class="btn-ghost" data-v1-watch-silence="${esc(w.id)}" data-v1-write aria-pressed="${w.silenced}">${w.silenced ? 'RIATTIVA' : 'SILENZIA'}</button>
            <button type="button" class="btn-ghost danger" data-v1-watch-remove="${esc(w.id)}" data-v1-write>RIMUOVI</button>
          </div>
        </div>`).join('')
        : '<p class="muted">Watchlist vuota: aggiungi brand, dominio tuo, username pubblico o luogo da ricontrollare.</p>';
    }
    const history = $('#alertsHistory');
    if (history) {
      const alerts = loadAlerts();
      history.innerHTML = alerts.length ? alerts.slice(0, 20).map((a) => `
        <li class="${a.seen ? '' : 'v1-alert-new'}"><strong>${esc(a.type)} · ${esc(a.term)}</strong>
        · ${esc(fmtDate(a.at))}<br><span>${esc(a.detail)}</span></li>`).join('')
        : '<li class="muted">Nessuna allerta registrata. Il primo controllo crea lo snapshot, non un\'allerta.</li>';
    }
    const auto = $('#alertsAutoCheck');
    if (auto) auto.checked = loadJSON(WATCH_AUTO_KEY, false).value === true;
    const notifyBtn = $('#alertsNotifyBtn');
    if (notifyBtn) {
      const perm = ('Notification' in window) ? Notification.permission : 'unsupported';
      notifyBtn.textContent = perm === 'granted' ? 'NOTIFICHE BROWSER: ATTIVE'
        : perm === 'denied' ? 'NOTIFICHE BROWSER: BLOCCATE DAL BROWSER'
          : perm === 'unsupported' ? 'NOTIFICHE BROWSER: NON SUPPORTATE'
            : 'ATTIVA NOTIFICHE BROWSER';
      notifyBtn.disabled = perm === 'granted' || perm === 'denied' || perm === 'unsupported';
    }
    applyRolePermissions(panel);
  }
  async function fetchWatchSnapshot(item) {
    const term = item.term;
    let data;
    if (item.type === 'domain') {
      data = await post('/api/cyber', { query: term, kind: 'domain' });
    } else if (item.type === 'exposure') {
      const looksDomain = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(term);
      data = looksDomain
        ? await post('/api/exposure/domain', { domain: term })
        : await post('/api/exposure/mentions', { term });
    } else if (item.type === 'social') {
      data = await post('/api/social/search', {
        query: term, mode: 'keyword',
        platforms: ['github', 'bluesky', 'mastodon', 'reddit'],
      });
    } else if (item.type === 'geo') {
      const coord = term.match(/^\s*(-?\d+(?:\.\d+)?)\s*[,; ]\s*(-?\d+(?:\.\d+)?)\s*$/);
      data = coord
        ? await post('/api/geo', { place: '', lat: Number(coord[1]), lon: Number(coord[2]), radius: 25, radiusKm: 25 })
        : await post('/api/geo', { place: term, lat: null, lon: null, radius: 25, radiusKm: 25 });
    } else {
      data = await post('/api/exposure/mentions', { term });
    }
    const items = pickArray(data).slice(0, 100)
      .map((r, i) => normalizeItem(r, item.type, i));
    /* Esposizione dominio: niente lista, conta lo stato igiene come snapshot. */
    let count = items.length;
    let basis = items.map((i) => `${i.id}|${i.title}|${i.sourceUrl}`).sort();
    if (!items.length && data && typeof data === 'object' && data.hygiene) {
      count = Number(data.hygiene.score) || 0;
      basis = [`igiene:${count}`, `spf:${data.spf && data.spf.record ? 'si' : 'no'}`,
        `dmarc:${data.dmarc && data.dmarc.record ? 'si' : 'no'}`];
    }
    const hash = await sha256Hex(canonical(basis));
    return { count, hash, titles: items.slice(0, 3).map((i) => i.title) };
  }
  async function checkWatchItem(item, opts) {
    const options = opts || {};
    const snapshot = await fetchWatchSnapshot(item);
    const isFirst = !item.lastCheckedAt || item.lastCount === null;
    const diff = isFirst ? 0 : snapshot.count - item.lastCount;
    const hashChanged = !isFirst && item.snapshotHash && snapshot.hash && item.snapshotHash !== snapshot.hash;
    const newCount = Math.max(0, diff);
    item.history = [{
      at: nowIso(), count: snapshot.count, newCount: diff,
      note: isFirst ? 'snapshot iniziale' : hashChanged ? 'contenuto cambiato (hash)' : 'nessuna variazione di contenuto',
    }, ...item.history].slice(0, 20);
    item.lastCheckedAt = nowIso();
    item.lastCount = snapshot.count;
    item.snapshotHash = snapshot.hash;
    persistWatchlist();
    let alert = null;
    if (!isFirst && !item.silenced && (newCount >= item.threshold || (hashChanged && diff !== 0))) {
      alert = {
        id: uid('alert'), at: nowIso(), watchId: item.id, type: item.type, term: item.term,
        detail: `Conteggio ${snapshot.count - diff} → ${snapshot.count} (${diff >= 0 ? '+' : ''}${diff})`
          + `${hashChanged ? ', contenuto cambiato (hash snapshot diverso)' : ''}`
          + `${snapshot.titles.length ? `. Esempi: ${snapshot.titles.join(' · ')}` : ''}`,
        seen: false,
      };
      alertsList = [alert, ...loadAlerts()].slice(0, 100);
      persistAlerts();
      if ('Notification' in window && Notification.permission === 'granted') {
        try { new Notification(`ARGUS · novita' ${item.type}`, { body: `${item.term}: ${alert.detail}`.slice(0, 220) }); }
        catch { /* notifiche best-effort */ }
      }
      recordCaseEvent('allerta-watchlist', `${item.type} «${item.term}»: ${alert.detail}`);
    }
    audit(`watchlist ${item.type} "${item.term}"`, 'allerte', snapshot.count);
    if (!options.quiet) {
      log(`Watchlist ${item.type} "${item.term}": ${snapshot.count} elementi${isFirst ? ' (snapshot iniziale)' : `, variazione ${diff >= 0 ? '+' : ''}${diff}`}${alert ? ' — ALLERTA registrata' : ''}.`);
    }
    renderAlertsPanel();
    return { snapshot, diff, alert, isFirst };
  }
  async function checkAllWatchlist() {
    const items = loadWatchlist().filter((w) => !w.silenced).slice(0, 10);
    const status = $('#alertsStatus');
    if (!items.length) { if (status) status.textContent = 'Nessuna voce attiva da controllare.'; return; }
    if (status) status.textContent = `Controllo di ${items.length} voci in corso (sequenziale, rispetto dei rate limit)…`;
    let alerts = 0; let errors = 0;
    for (const item of items) {
      try { const r = await checkWatchItem(item, { quiet: true }); if (r.alert) alerts += 1; }
      catch (err) { errors += 1; log(`Watchlist "${item.term}": controllo fallito (${err.message}).`); }
    }
    if (status) {
      status.textContent = `Controllo completato: ${items.length} voci, ${alerts} nuove allerte${errors ? `, ${errors} errori (endpoint/fonte)` : ''}.`;
    }
    renderAlertsPanel();
  }
  async function maybeAutoCheckWatchlist() {
    if (autoCheckDone) return;
    if (loadJSON(WATCH_AUTO_KEY, false).value !== true) return;
    try {
      await api('/api/session');
    } catch { return; /* non loggato: riprovera' quando la dashboard si apre */ }
    autoCheckDone = true;
    log('Controllo watchlist al login avviato (toggle attivo).');
    checkAllWatchlist();
  }
  function bindAlertsPanel() {
    if (!$('#alertsPanel')) return;
    loadWatchlist();
    loadAlerts();
    renderAlertsPanel();
    $('#watchAddBtn').addEventListener('click', async () => {
      const term = cap($('#watchTermV1').value.trim(), 200);
      const type = WATCH_TYPES.includes($('#watchTypeV1').value) ? $('#watchTypeV1').value : 'mentions';
      const threshold = Math.max(1, Math.min(100, Number($('#watchThreshold').value) || 1));
      const status = $('#alertsStatus');
      if (term.length < 2) { status.textContent = 'Inserisci un termine da monitorare (almeno 2 caratteri).'; return; }
      const items = loadWatchlist();
      if (items.some((w) => w.type === type && w.term.toLowerCase() === term.toLowerCase())) {
        status.textContent = 'Voce gia\' presente in watchlist (stesso tipo e termine): non duplicata.';
        return;
      }
      if (items.length >= 50) { status.textContent = 'Limite di 50 voci watchlist raggiunto.'; return; }
      const item = sanitizeWatchItem({ type, term, threshold });
      items.unshift(item);
      persistWatchlist();
      $('#watchTermV1').value = '';
      renderAlertsPanel();
      status.textContent = `Voce aggiunta, snapshot iniziale in corso per «${term}»…`;
      try {
        await checkWatchItem(item);
        status.textContent = `Snapshot iniziale salvato per «${term}»: le prossime variazioni generano allerte.`;
      } catch (err) {
        status.textContent = `Voce aggiunta ma snapshot fallito: ${err.message}. Riprova con CONTROLLA.`;
      }
    });
    bindEnter($('#watchTermV1'), () => $('#watchAddBtn').click());
    $('#alertsCheckAllBtn').addEventListener('click', checkAllWatchlist);
    $('#alertsMarkSeenBtn').addEventListener('click', () => {
      loadAlerts().forEach((a) => { a.seen = true; });
      persistAlerts();
      renderAlertsPanel();
    });
    $('#alertsNotifyBtn').addEventListener('click', async () => {
      if (!('Notification' in window)) return;
      try {
        const perm = await Notification.requestPermission();
        log(`Notifiche browser: consenso ${perm}.`);
      } catch { /* ok */ }
      renderAlertsPanel();
    });
    $('#alertsAutoCheck').addEventListener('change', (e) => {
      saveJSON(WATCH_AUTO_KEY, e.target.checked === true, $('#alertsStatus'));
      if (e.target.checked) maybeAutoCheckWatchlist();
    });
    $('#alertsPanel').addEventListener('click', async (e) => {
      const checkBtn = e.target.closest('button[data-v1-watch-check]');
      const silenceBtn = e.target.closest('button[data-v1-watch-silence]');
      const removeBtn = e.target.closest('button[data-v1-watch-remove]');
      const items = loadWatchlist();
      if (checkBtn) {
        const item = items.find((w) => w.id === checkBtn.dataset.v1WatchCheck);
        if (!item) return;
        setBusy(checkBtn, true, '…');
        try { await checkWatchItem(item); }
        catch (err) { $('#alertsStatus').textContent = `Controllo «${item.term}» fallito: ${err.message}`; }
        finally { renderAlertsPanel(); }
      }
      if (silenceBtn) {
        const item = items.find((w) => w.id === silenceBtn.dataset.v1WatchSilence);
        if (item) { item.silenced = !item.silenced; persistWatchlist(); renderAlertsPanel(); }
      }
      if (removeBtn) {
        const item = items.find((w) => w.id === removeBtn.dataset.v1WatchRemove);
        if (item && window.confirm(`Rimuovere «${item.term}» (${item.type}) dalla watchlist? Lo storico allerte resta.`)) {
          watchItems = items.filter((w) => w.id !== item.id);
          persistWatchlist();
          renderAlertsPanel();
        }
      }
    });
    /* Controllo al login: subito se sessione ok, altrimenti quando
       la dashboard diventa visibile dopo il login. */
    maybeAutoCheckWatchlist();
    const appView = $('#appView');
    if (appView && typeof MutationObserver !== 'undefined') {
      const observer = new MutationObserver(() => {
        if (!appView.hidden) { maybeAutoCheckWatchlist(); refreshSecurity(); }
      });
      observer.observe(appView, { attributes: true, attributeFilter: ['hidden'] });
    }
  }

  /* ================================================================
     PLAYBOOK
     ================================================================ */
  const PLAYBOOKS_KEY = 'argus.playbooks.v1';
  const PLAYBOOKS = [
    {
      id: 'azienda', title: 'Verifica azienda / fornitore',
      objective: 'Stabilire se un\'azienda esiste, e\' attiva e coerente con dominio e contatti dichiarati.',
      input: 'Ragione sociale, P.IVA o dominio',
      steps: [
        'Cerca in Aziende (nome/P.IVA/dominio) e salva la scheda registrate nel caso.',
        'Cerca il dominio in Cyber: certificati, eta\', segnali di abuso dichiarati.',
        'Controlla menzioni pubbliche e notizie recenti sul brand (watchlist mentions).',
        'Verifica coerenza: sede, telefono e email pubblici coincidono tra fonti indipendenti?',
        'Separa omonimi: annota nelle entita\' del caso le aziende scartate e perche\'.',
      ],
      stop: 'Fermati se servono dati non pubblici (bilanci riservati, dipendenti, conti): fuori perimetro.',
      evidence: 'Scheda azienda, scheda dominio, almeno due fonti indipendenti per i dati chiave.',
      warnings: 'P.IVA valida formalmente non prova affidabilita\'; recensioni e siti vetrina sono marketing.',
      prefill: (q) => { setField('companiesQuery', q); setField('searchInput', q); setField('searchType', 'company'); },
      target: '#companiesPanel',
    },
    {
      id: 'dominio-sospetto', title: 'Dominio sospetto / phishing',
      objective: 'Valutare se un dominio e\' probabilmente malevolo senza visitarlo ne\' interagirci.',
      input: 'Dominio o URL sospetto (non aprirlo)',
      steps: [
        'Analizza in Cyber (kind domain/url): eta\', certificati, reputazione dichiarata, URL scan pubblici.',
        'Controlla igiene email del dominio legittimo imitato (Esposizione, se tuo/autorizzato).',
        'Cerca menzioni del dominio in notizie e social pubblici.',
        'Salva schede e screenshot altrui gia\' pubblici; non scaricare allegati, non inserire credenziali.',
        'Se e\' il tuo brand imitato: aggiungi watchlist domain+mentions e prepara segnalazione a registrar/hosting.',
      ],
      stop: 'Mai login, download o pagamenti sul dominio sospetto; niente scansioni attive.',
      evidence: 'Schede cyber con data, confronto col dominio legittimo, timeline di registrazione.',
      warnings: 'Dominio giovane != malevolo; reputazione assente != sicuro. Dichiara l\'incertezza.',
      prefill: (q) => { setField('cyberQuery', q); setField('cyberKind', q.includes('://') ? 'url' : 'domain'); setField('searchInput', q); setField('searchType', 'domain'); },
      target: '#cyberPanel',
    },
    {
      id: 'evento-notizia', title: 'Evento / notizia da verificare',
      objective: 'Capire cosa e\' successo davvero, dove e quando, separando fatti e rilanci.',
      input: 'Parole chiave dell\'evento o claim',
      steps: [
        'Cerca nelle notizie (ricerca unificata, tipo notizie) e individua la fonte primaria.',
        'Verifica media: URL/claim nel pannello Media + checklist trasparenza.',
        'Geo: luogo dell\'evento, raggio, webcam pubbliche vicine e loro timestamp.',
        'Confronta almeno due testate indipendenti su numeri, luogo e orario.',
        'Salva nel caso solo schede con fonte e data; annota cio\' che resta ignoto.',
      ],
      stop: 'Se le uniche fonti sono rilanci social anonimi, dichiara "non verificato" e fermati.',
      evidence: 'Fonte primaria, seconda conferma indipendente, eventuale immagine con origine rintracciata.',
      warnings: 'Foto/video vecchi riciclati sono la frode piu\' comune: ricerca inversa sempre.',
      prefill: (q) => { setField('searchInput', q); setField('searchType', 'news'); setField('mediaClaim', q); setField('geoPlace', q); },
      target: '#mediaPanel',
    },
    {
      id: 'esposizione-personale', title: 'Esposizione personale (propria)',
      objective: 'Ridurre la tua esposizione: violazioni note, igiene dominio, menzioni, broker.',
      input: 'Tua email, tuo dominio o tuo username',
      steps: [
        'Controlla email in HIBP (Esposizione) e password con k-anonymity, senza salvarla.',
        'Analizza igiene DNS del tuo dominio: SPF, DMARC, DKIM, CAA, DNSSEC.',
        'Aggiungi brand/username alla watchlist unificata (mentions + social).',
        'Completa checklist opt-out data broker a mano dai link ufficiali.',
        'Attiva 2FA ovunque manchi e rendi uniche le password riusate.',
      ],
      stop: 'Solo identita\' tue o gestite con autorizzazione scritta: mai terzi.',
      evidence: 'Esiti HIBP/igiene salvati nel caso, date opt-out nelle note.',
      warnings: 'Nessun risultato HIBP non significa "mai violato": significa "non in quel corpus".',
      prefill: (q) => {
        if (q.includes('@')) setField('exposureEmail', q);
        else if (q.includes('.')) setField('exposureDomain', q);
        setField('watchTermV1', q);
      },
      target: '#exposurePanel',
    },
    {
      id: 'profilo-pubblico', title: 'Profilo pubblico / username',
      objective: 'Mappare la presenza pubblica di un username/brand senza invadere la sfera privata.',
      input: 'Username, nome pubblico o brand',
      steps: [
        'Cerca in Social pubblico (API GitHub/Bluesky/Mastodon/Reddit + pivot).',
        'Correlazione con evidenze: conferma/scarta a mano ogni arco proposto.',
        'Menzioni notizie per nome pubblico/brand.',
        'Salva solo profili pubblici con link fonte; separa omonimi esplicitamente.',
        'Annota cosa NON hai verificato: username uguale non prova stessa persona.',
      ],
      stop: 'Profili privati, follower non pubblici, dati di contatto privati: fuori perimetro, fermati.',
      evidence: 'Schede profilo pubbliche, archi di correlazione confermati con evidenze linkate.',
      warnings: 'Niente riconoscimento facciale, niente fughe dati, niente scraping con login.',
      prefill: (q) => { setField('socialQuery', q); setField('searchInput', q); setField('searchType', 'username'); },
      target: '#socialPanel',
    },
    {
      id: 'luogo-webcam', title: 'Luogo / webcam pubbliche',
      objective: 'Osservare un luogo da fonti pubbliche lecite: geo, webcam, notizie locali.',
      input: 'Luogo, indirizzo pubblico o coordinate',
      steps: [
        'Geo: cerca il luogo e gli elementi nel raggio scelto; invia marker alla mappa.',
        'Webcam pubbliche vicine: verifica che siano pensate per visione pubblica e guarda i timestamp.',
        'Notizie recenti nella stessa area (badge webcam sulle notizie rilevanti).',
        'Pivot navi/satellite se pertinenti (porti, coste, eventi meteo).',
        'Salva schede con coordinate e data; dichiara approssimazioni.',
      ],
      stop: 'Niente telecamere private/insicure, niente tracciamento di persone o veicoli privati.',
      evidence: 'Schede geo/webcam con fonte e orario, coordinate dichiarate.',
      warnings: 'Webcam pubbliche possono avere ritardi o fermo-immagine: non sono prova in tempo reale.',
      prefill: (q) => { setField('geoPlace', q); setField('webcamQuery', q); setField('searchInput', q); setField('searchType', 'address'); },
      target: '#geoPanel',
    },
    {
      id: 'ip-difensivo', title: 'IP difensivo / IDS-IPS',
      objective: 'Valutare un IP che colpisce i tuoi sistemi e preparare contromisure manuali.',
      input: 'Indirizzo IP osservato nei tuoi log',
      steps: [
        'Analizza IP in Difesa IP: InternetDB, DNSBL, Tor, RDAP, punteggio spiegato.',
        'Cyber kind keyword/domain per eventuali CVE/porte note associate.',
        'Analisi log IDS: incolla campione senza segreti, cerca pattern e picchi.',
        'Genera regole IPS manuali (blocco/rate-limit/monitor) con whitelist e durata.',
        'Applica a mano dopo test, annota nel caso decisione e scadenza revisione.',
      ],
      stop: 'Nessuna scansione attiva, exploit o "risposta" verso l\'IP: solo difesa passiva.',
      evidence: 'Scheda rischio IP, righe di log pertinenti, regole generate con data.',
      warnings: 'IP condivisi/NAT e VPN: bloccare puo\' colpire innocenti; preferisci rate-limit e scadenze brevi.',
      prefill: (q) => { setField('defenseIp', q); setField('cyberQuery', q); setField('searchInput', q); setField('searchType', 'ip'); },
      target: '#defensePanel',
    },
  ];
  let customPlaybooks = null;
  let activePlaybookId = null;
  function loadCustomPlaybooks() {
    if (customPlaybooks) return customPlaybooks;
    const loaded = loadJSON(PLAYBOOKS_KEY, []);
    customPlaybooks = (Array.isArray(loaded.value) ? loaded.value : []).slice(0, 30)
      .filter((p) => p && p.name && Array.isArray(p.steps))
      .map((p) => ({
        id: cap(p.id || uid('pb'), 80), name: cap(p.name, 160),
        steps: p.steps.slice(0, 40).map((s) => cap(s, 400)).filter(Boolean),
        createdAt: p.createdAt || nowIso(),
      }));
    return customPlaybooks;
  }
  function allPlaybooks() {
    return [...PLAYBOOKS, ...loadCustomPlaybooks().map((p) => ({
      id: `custom:${p.id}`, title: p.name, objective: 'Playbook personalizzato salvato in questo browser.',
      input: 'Input libero (opzionale)', steps: p.steps,
      stop: 'Criteri di stop definiti dall\'analista.', evidence: 'Evidenze definite dall\'analista.',
      warnings: 'Playbook personalizzato: nessun controllo automatico di perimetro.',
      prefill: () => {}, target: '#playbooksPanel', custom: true,
    }))];
  }
  function playbookProgressFor(id) {
    const c = getActiveCaseInternal();
    if (!c) return { checked: [], input: '' };
    const p = c.playbookProgress[id];
    return (p && typeof p === 'object')
      ? { checked: Array.isArray(p.checked) ? p.checked : [], input: cap(p.input || '', 300) }
      : { checked: [], input: '' };
  }
  function renderPlaybookProgress() {
    const box = $('#playbookRun');
    if (!box || !activePlaybookId) return;
    const pb = allPlaybooks().find((p) => p.id === activePlaybookId);
    if (!pb) { box.innerHTML = ''; return; }
    const progress = playbookProgressFor(pb.id);
    const done = pb.steps.filter((_, i) => progress.checked.includes(i)).length;
    box.innerHTML = `
      <h4>${esc(pb.title)} — progresso ${done}/${pb.steps.length} nel caso attivo</h4>
      ${progress.input ? `<p class="muted">Input: ${esc(progress.input)}</p>` : ''}
      <div class="confbar" role="img" aria-label="Progresso playbook ${done} su ${pb.steps.length}"><i style="width:${pb.steps.length ? Math.round((done / pb.steps.length) * 100) : 0}%"></i></div>
      <ol class="v1-playbook-steps">
      ${pb.steps.map((step, i) => `<li><label class="check">
        <input type="checkbox" data-v1-playbook-step="${i}" ${progress.checked.includes(i) ? 'checked' : ''}>
        <span>${esc(step)}</span></label></li>`).join('')}
      </ol>
      <p class="muted"><strong>Stop:</strong> ${esc(pb.stop)}<br>
      <strong>Evidenze attese:</strong> ${esc(pb.evidence)}<br>
      <strong>Avvisi:</strong> ${esc(pb.warnings)}</p>`;
    box.querySelectorAll('input[data-v1-playbook-step]').forEach((cb) => {
      cb.addEventListener('change', () => {
        const c = getActiveCaseInternal();
        if (!c) return;
        const current = playbookProgressFor(pb.id);
        const idx = Number(cb.dataset.v1PlaybookStep);
        const checked = cb.checked
          ? [...new Set([...current.checked, idx])].sort((a, b) => a - b)
          : current.checked.filter((x) => x !== idx);
        c.playbookProgress[pb.id] = { checked, input: current.input, updatedAt: nowIso() };
        persistCases();
        renderPlaybookProgress();
        if (checked.length === pb.steps.length && pb.steps.length) {
          recordCaseEvent('playbook-completato', `${pb.title}: ${checked.length}/${pb.steps.length} passi`);
          log(`Playbook completato: ${pb.title}.`);
        }
      });
    });
  }
  function renderPlaybooksPanel() {
    const list = $('#playbookList');
    if (!list) return;
    list.innerHTML = allPlaybooks().map((pb) => {
      const progress = playbookProgressFor(pb.id);
      const done = pb.steps.filter((_, i) => progress.checked.includes(i)).length;
      return `<article class="result-card v1-card">
        <div class="badges"><span class="badge ${pb.custom ? 'inference' : 'fact'}">${pb.custom ? 'PERSONALIZZATO' : 'STANDARD'}</span>
        <span class="badge">${done}/${pb.steps.length} PASSI</span></div>
        <h4>${esc(pb.title)}</h4>
        <p>${esc(pb.objective)}</p>
        <p class="meta-line">Input: ${esc(pb.input)} · Stop: ${esc(pb.stop)}</p>
        <div class="card-actions">
          <button type="button" class="btn-ghost" data-v1-playbook-run="${esc(pb.id)}">AVVIA PLAYBOOK</button>
          ${pb.custom ? `<button type="button" class="btn-ghost danger" data-v1-playbook-delete="${esc(pb.id)}" data-v1-write>ELIMINA</button>` : ''}
        </div>
      </article>`;
    }).join('');
    applyRolePermissions($('#playbooksPanel'));
  }
  function runPlaybook(id) {
    const pb = allPlaybooks().find((p) => p.id === id);
    if (!pb) return;
    const input = cap(($('#playbookInput') ? $('#playbookInput').value : '').trim(), 300);
    activePlaybookId = pb.id;
    const c = getActiveCaseInternal();
    if (c) {
      const current = playbookProgressFor(pb.id);
      c.playbookProgress[pb.id] = { checked: current.checked, input: input || current.input, updatedAt: nowIso() };
      persistCases();
    }
    try { pb.prefill(input); } catch { /* campi assenti: il playbook resta leggibile */ }
    renderPlaybooksPanel();
    renderPlaybookProgress();
    recordCaseEvent('playbook-avviato', `${pb.title}${input ? ` · input "${input}"` : ''}`);
    audit(`playbook ${pb.title}`, 'playbook', pb.steps.length);
    log(`Playbook avviato: ${pb.title}. Campi pertinenti precompilati, checklist nel pannello Playbook.`);
    const target = $(pb.target);
    scrollToEl(target || $('#playbooksPanel'));
  }
  function bindPlaybooksPanel() {
    if (!$('#playbooksPanel')) return;
    loadCustomPlaybooks();
    renderPlaybooksPanel();
    $('#playbooksPanel').addEventListener('click', (e) => {
      const runBtn = e.target.closest('button[data-v1-playbook-run]');
      const delBtn = e.target.closest('button[data-v1-playbook-delete]');
      if (runBtn) runPlaybook(runBtn.dataset.v1PlaybookRun);
      if (delBtn) {
        const rawId = delBtn.dataset.v1PlaybookDelete.replace(/^custom:/, '');
        const target = loadCustomPlaybooks().find((p) => p.id === rawId);
        if (target && window.confirm(`Eliminare il playbook personalizzato «${target.name}»?`)) {
          customPlaybooks = customPlaybooks.filter((p) => p.id !== rawId);
          saveJSON(PLAYBOOKS_KEY, customPlaybooks, $('#playbooksStatus'));
          if (activePlaybookId === delBtn.dataset.v1PlaybookDelete) activePlaybookId = null;
          renderPlaybooksPanel();
          renderPlaybookProgress();
        }
      }
    });
    $('#customPlaybookSaveBtn').addEventListener('click', () => {
      const name = cap($('#customPlaybookName').value.trim(), 160);
      const steps = $('#customPlaybookSteps').value.split('\n')
        .map((s) => cap(s.trim(), 400)).filter(Boolean).slice(0, 40);
      const status = $('#playbooksStatus');
      if (!name || !steps.length) { status.textContent = 'Serve nome e almeno un passo (uno per riga).'; return; }
      const items = loadCustomPlaybooks();
      if (items.length >= 30) { status.textContent = 'Limite di 30 playbook personalizzati raggiunto.'; return; }
      items.unshift({ id: uid('pb'), name, steps, createdAt: nowIso() });
      saveJSON(PLAYBOOKS_KEY, items, status);
      $('#customPlaybookName').value = '';
      $('#customPlaybookSteps').value = '';
      status.textContent = `Playbook «${name}» salvato in questo browser (${steps.length} passi).`;
      renderPlaybooksPanel();
    });
  }

  /* ================================================================
     SICUREZZA / RUOLI
     ================================================================ */
  let currentRole = null;
  const OBSERVER_DISABLED_IDS = [
    'aiAsk', 'aiSummarize', 'aiAnalyze', 'aiPivots',
    'ipsGenerate', 'ipsCopy', 'ipsDownload', 'idsExportRules',
    'clearLocal',
  ];
  function applyRolePermissions(root) {
    const scope = root || document;
    const observer = currentRole === 'observer';
    const targets = new Set();
    $$('[data-v1-write]', scope).forEach((el) => targets.add(el));
    if (scope === document || scope === document.body) {
      OBSERVER_DISABLED_IDS.forEach((id) => {
        const el = document.getElementById(id);
        if (el) targets.add(el);
      });
      $$('button[data-save], button[data-social-save], button[data-remove]').forEach((el) => targets.add(el));
    }
    targets.forEach((el) => {
      if (observer) {
        if (!el.dataset.v1ObserverDisabled) {
          el.dataset.v1ObserverDisabled = '1';
          el.dataset.v1PrevTitle = el.title || '';
        }
        el.disabled = true;
        el.title = 'Ruolo observer: sola lettura. Modifiche, IA e regole richiedono analyst/admin.';
        el.setAttribute('aria-disabled', 'true');
      } else if (el.dataset.v1ObserverDisabled) {
        delete el.dataset.v1ObserverDisabled;
        el.disabled = false;
        el.title = el.dataset.v1PrevTitle || '';
        delete el.dataset.v1PrevTitle;
        el.removeAttribute('aria-disabled');
      }
    });
    if (document.body) document.body.dataset.role = currentRole || 'unknown';
  }
  async function refreshSecurity() {
    const box = $('#securityResult');
    let data;
    try {
      data = await api('/api/security/status');
    } catch (err) {
      currentRole = null;
      if (box) {
        box.innerHTML = err.status === 404
          ? `<p><strong>Stato sicurezza non disponibile:</strong> il server non espone ancora /api/security/status (404). Nessun dato inventato; permessi UI non applicati.</p>
             <p class="muted">Finche' l'endpoint non esiste, valgono le protezioni gia' attive: login a password, sessione, tentativi limitati lato server.</p>`
          : `<p class="form-error">Stato sicurezza non leggibile: ${esc(err.message)}</p>
             <p class="muted">Se non sei loggato, accedi e ricontrolla. Permessi UI non applicati finche' il ruolo e' ignoto.</p>`;
      }
      applyRolePermissions(document);
      return null;
    }
    const d = (data && typeof data === 'object') ? data : {};
    const user = d.user && typeof d.user === 'object' ? d.user : d;
    const role = cap(user.role || d.role || '', 30).toLowerCase();
    currentRole = ['observer', 'analyst', 'admin'].includes(role) ? role : (role || null);
    const username = cap(user.username || user.name || d.username || 'utente principale', 80);
    const totp = user.totpConfigured ?? user.twoFactorConfigured ?? d.totpConfigured ?? d.twoFactor;
    const extraUsers = d.additionalUsers ?? d.extraUsers ?? d.usersCount ?? (Array.isArray(d.users) ? d.users.length : null);
    const rate = (d.rateLimit && typeof d.rateLimit === 'object') ? d.rateLimit : null;
    const session = (d.session && typeof d.session === 'object') ? d.session : null;
    const hardening = Array.isArray(d.hardening) ? d.hardening
      : Array.isArray(d.checklist) ? d.checklist : [];
    const yesNo = (v) => (v === true ? 'si\'' : v === false ? 'no' : 'non dichiarato');
    if (box) {
      box.innerHTML = `
        <div class="v1-kv-grid">
          <div><span>Utente</span><strong>${esc(username)}</strong></div>
          <div><span>Ruolo</span><strong>${esc(currentRole || 'non dichiarato')}</strong></div>
          <div><span>2FA (TOTP) configurata</span><strong>${esc(yesNo(totp))}</strong></div>
          <div><span>Utenti aggiuntivi</span><strong>${extraUsers === null || extraUsers === undefined ? 'non dichiarato' : esc(String(extraUsers))}</strong></div>
          <div><span>Rate limit</span><strong>${rate ? esc(cap(rate.detail || `${rate.max ?? '?'} richieste / ${rate.windowMinutes ?? rate.window ?? '?'} min`, 160)) : 'non dichiarato'}</strong></div>
          <div><span>Sessione</span><strong>${session ? esc(cap(session.detail || (session.expiresAt ? `scade ${fmtDate(session.expiresAt)}` : 'attiva'), 160)) : 'attiva (cookie di sessione)'}</strong></div>
        </div>
        ${currentRole === 'observer'
          ? '<p class="limits-box"><strong>RUOLO OBSERVER:</strong> sola lettura. Bottoni di modifica, IA e generazione regole disabilitati con spiegazione al passaggio del mouse.</p>'
          : currentRole ? `<p class="muted">Ruolo ${esc(currentRole)}: permessi completi di analisi e modifica.</p>` : ''}
        <h4>Checklist hardening</h4>
        ${hardening.length
          ? `<ul class="checklist">${hardening.slice(0, 20).map((h) => {
              const label = typeof h === 'string' ? h : (h.label || h.text || h.name || '');
              const done = typeof h === 'object' && (h.done === true || h.ok === true || h.status === 'ok');
              return `<li>${done ? '✓' : '○'} ${esc(cap(label, 300))}</li>`;
            }).join('')}</ul>`
          : `<ul class="checklist">
              <li>Password lunga e unica per ARGUS, mai riusata altrove.</li>
              <li>2FA TOTP attiva per admin/analyst se il server la supporta.</li>
              <li>Utenti aggiuntivi solo con ruolo minimo necessario (observer per sola lettura).</li>
              <li>Rate limit login attivo e sessioni con scadenza ragionevole.</li>
              <li>Backup JSON dei casi conservati fuori dal browser; localStorage non e' un archivio.</li>
              <li>Chiavi API solo in variabili d'ambiente server, mai nel browser o nei report.</li>
            </ul>
            <p class="muted">Checklist locale di promemoria: il server non ha fornito la sua.</p>`}
        <p class="muted">Nessun segreto viene mostrato o salvato da questo pannello: solo stato e ruoli.</p>`;
    }
    applyRolePermissions(document);
    log(`Sicurezza: utente ${username}, ruolo ${currentRole || 'ignoto'}, 2FA ${yesNo(totp)}.`);
    return data;
  }
  function bindSecurityPanel() {
    if (!$('#securityPanel')) return;
    $('#securityRefreshBtn').addEventListener('click', () => refreshSecurity());
    refreshSecurity();
    if (typeof MutationObserver !== 'undefined' && document.body) {
      let scheduled = false;
      const observer = new MutationObserver(() => {
        if (currentRole !== 'observer' || scheduled) return;
        scheduled = true;
        setTimeout(() => { scheduled = false; applyRolePermissions(document); }, 250);
      });
      observer.observe(document.body, { childList: true, subtree: true });
    }
  }

  /* ================================================================
     INIEZIONE PANNELLI + BOOT
     ================================================================ */
  function panelsHtml() {
    return `
  <section class="panel v1-panel" id="cyberPanel" aria-labelledby="cyberTitle">
    <div class="section-head"><div><p class="eyebrow">// CYBER INTELLIGENCE</p><h3 id="cyberTitle">Vulnerabilita', certificati, reputazione</h3></div>
    <span class="status-pill"><i></i> SOLO FONTI PUBBLICHE</span></div>
    <p class="muted">CVE, domini, URL e parole chiave da fonti pubbliche (NVD/KEV, certificati, scan gia' pubblici). Nessuna scansione attiva, nessun exploit, nessuna credenziale.</p>
    <div class="v1-controls">
      <div><label for="cyberQuery">Dominio, CVE, URL o parola chiave</label>
      <input id="cyberQuery" type="search" placeholder="Es. example.com · CVE-2024-3094 · https://sito-sospetto.example" autocomplete="off"></div>
      <div><label for="cyberKind">Tipo</label>
      <select id="cyberKind">
        <option value="auto">Auto-rileva</option><option value="domain">Dominio / IP</option>
        <option value="cve">CVE</option><option value="url">URL</option><option value="keyword">Parola chiave</option>
      </select></div>
      <div class="v1-control-action"><button id="cyberSearchBtn" class="btn-primary btn-small" type="button">ANALIZZA CYBER</button></div>
    </div>
    <div id="cyberShortcuts" class="chips" aria-label="Scorciatoie da ultima ricerca"></div>
    <div id="cyberResults" class="defense-result" aria-live="polite"><p class="muted">Nessuna analisi cyber ancora. Connettori e limiti vengono dichiarati a ogni esito.</p></div>
  </section>

  <section class="panel v1-panel" id="companiesPanel" aria-labelledby="companiesTitle">
    <div class="section-head"><div><p class="eyebrow">// AZIENDE</p><h3 id="companiesTitle">Registri e profili aziendali pubblici</h3></div>
    <span class="status-pill"><i></i> DATI PUBBLICI</span></div>
    <p class="muted">Ragione sociale, P.IVA, dominio: solo registri e fonti aziendali pubbliche. Omonimi frequenti: la confidenza dichiara quanto l'abbinamento e' solido.</p>
    <div class="v1-controls">
      <div><label for="companiesQuery">Azienda, P.IVA o dominio</label>
      <input id="companiesQuery" type="search" placeholder="Es. ragione sociale · 01234567890 · azienda.it" autocomplete="off"></div>
      <div><label for="companiesKind">Tipo</label>
      <select id="companiesKind">
        <option value="auto">Completa (registri + sanzioni pivot + appalti)</option><option value="entity">Entita / LEI / registri</option>
        <option value="sanctions">Sanzioni UE/OFAC (pivot ufficiali)</option><option value="tenders">Appalti TED/ANAC</option>
      </select></div>
      <div class="v1-control-action"><button id="companiesSearchBtn" class="btn-primary btn-small" type="button">CERCA AZIENDE</button></div>
    </div>
    <div id="companiesResults" class="defense-result" aria-live="polite"><p class="muted">Nessuna ricerca aziende ancora.</p></div>
  </section>

  <section class="panel v1-panel" id="geoPanel" aria-labelledby="geoTitle">
    <div class="section-head"><div><p class="eyebrow">// GEOINT PUBBLICA</p><h3 id="geoTitle">Luoghi, eventi e dintorni</h3></div>
    <span class="status-pill"><i></i> FONTI APERTE</span></div>
    <p class="muted">Elementi pubblici intorno a un luogo o a coordinate: eventi, infrastrutture, webcam, notizie locali. Coordinate IP = approssimative, mai posizione di una persona.</p>
    <div class="v1-controls v1-controls-geo">
      <div><label for="geoPlace">Luogo</label>
      <input id="geoPlace" type="search" placeholder="Es. Porto di Taranto · Piazza del Colosseo, Roma" autocomplete="off"></div>
      <div><label for="geoLat">Latitudine</label>
      <input id="geoLat" type="number" step="any" min="-90" max="90" placeholder="41.89"></div>
      <div><label for="geoLon">Longitudine</label>
      <input id="geoLon" type="number" step="any" min="-180" max="180" placeholder="12.49"></div>
      <div><label for="geoRadius">Raggio (km)</label>
      <select id="geoRadius"><option value="1">1</option><option value="5">5</option>
      <option value="25" selected>25</option><option value="100">100</option><option value="250">250</option></select></div>
    </div>
    <div class="case-actions">
      <button id="geoSearchBtn" class="btn-primary btn-small" type="button">SCANSIONA AREA</button>
      <button id="geoNearResult" class="btn-ghost" type="button">USA ULTIMA POSIZIONE NOTA</button>
    </div>
    <p class="muted" id="geoNearNote">Centro: inserisci luogo o coordinate, oppure usa l'ultima posizione nota da ricerca/caso.</p>
    <div id="geoResults" class="defense-result" aria-live="polite"><p class="muted">Nessuna scansione geo ancora.</p></div>
    <h4>Pivot navi e satellite (apri e cerca a mano)</h4>
    <p class="muted">Traffico navale e immagini satellitari pubbliche restano pivot esterni: ARGUS non traccia navi, veicoli o persone in tempo reale.</p>
    <div class="chips">
      <a class="chip-link" href="https://www.marinetraffic.com/" target="_blank" rel="noopener noreferrer">MarineTraffic (pivot AIS pubblico)</a>
      <a class="chip-link" href="https://www.vesselfinder.com/" target="_blank" rel="noopener noreferrer">VesselFinder (pivot AIS pubblico)</a>
      <a class="chip-link" href="https://dataspace.copernicus.eu/" target="_blank" rel="noopener noreferrer">Copernicus Data Space (Sentinel)</a>
      <a class="chip-link" href="https://worldview.earthdata.nasa.gov/" target="_blank" rel="noopener noreferrer">NASA Worldview (satellite)</a>
    </div>
  </section>

  <section class="panel v1-panel v1-wide" id="casesPanel" aria-labelledby="casesTitle">
    <div class="section-head"><div><p class="eyebrow">// CASI VERI</p><h3 id="casesTitle">Multi-caso, custodia, backup</h3></div>
    <span class="status-pill"><i></i> LOCALSTORAGE · HASH SHA-256</span></div>
    <p class="muted">Piu' casi in questo browser (Render Free, nessun database): evidenze, entita', allegati registrati solo per hash, catena di custodia con hash concatenato, backup JSON e report stampabile. Il primo caso migra dal caso locale precedente senza cancellare gli originali.</p>
    <div class="v1-controls">
      <div><label for="v1CaseSelect">Caso attivo</label><select id="v1CaseSelect"></select></div>
      <div><label for="v1CaseNewName">Nuovo caso</label>
      <input id="v1CaseNewName" type="text" placeholder="Es. Verifica fornitore X" autocomplete="off"></div>
      <div class="v1-control-action"><button id="v1CaseCreateBtn" class="btn-primary btn-small" type="button" data-v1-write>CREA E ATTIVA</button></div>
    </div>
    <p class="muted" id="v1CaseMeta"></p>
    <div class="v1-controls">
      <div><label for="v1CaseName">Nome caso</label><input id="v1CaseName" type="text" autocomplete="off"></div>
      <div><label for="v1CaseStatus">Stato</label>
      <select id="v1CaseStatus"><option value="aperto">Aperto</option><option value="in-verifica">In verifica</option>
      <option value="sospeso">Sospeso</option><option value="chiuso">Chiuso</option></select></div>
      <div class="v1-control-action"><button id="v1CaseSaveMetaBtn" class="btn-ghost" type="button" data-v1-write>SALVA METADATI</button></div>
    </div>
    <label for="v1CaseDescription">Descrizione / finalita'</label>
    <textarea id="v1CaseDescription" rows="2" placeholder="Finalita', base giuridica, perimetro, cosa NON cercare…"></textarea>
    <div class="case-actions">
      <button id="v1CaseReportBtn" class="btn-primary btn-small" type="button">REPORT HTML STAMPABILE</button>
      <button id="v1CaseExportBtn" class="btn-ghost" type="button">BACKUP EXPORT JSON</button>
      <button id="v1CaseImportBtn" class="btn-ghost" type="button" data-v1-write>IMPORT JSON</button>
      <input id="v1CaseImportInput" type="file" accept="application/json,.json" hidden>
      <button id="v1CaseDeleteBtn" class="btn-ghost danger" type="button" data-v1-write>ELIMINA CASO</button>
    </div>
    <p class="muted" id="casesStatus" role="status"></p>
    <div class="v1-two-col">
      <div>
        <h4>Entita' del caso</h4>
        <div class="v1-controls v1-controls-entity">
          <div><label for="v1EntityType">Tipo</label>
          <select id="v1EntityType"><option value="persona-pubblica">Persona pubblica</option>
          <option value="azienda">Azienda</option><option value="dominio">Dominio</option>
          <option value="ip">IP</option><option value="luogo">Luogo</option>
          <option value="oggetto">Oggetto</option><option value="altro">Altro</option></select></div>
          <div><label for="v1EntityValue">Valore</label>
          <input id="v1EntityValue" type="text" placeholder="Es. example.com" autocomplete="off"></div>
          <div><label for="v1EntityNote">Nota</label>
          <input id="v1EntityNote" type="text" placeholder="Ruolo nel caso" autocomplete="off"></div>
          <div class="v1-control-action"><button id="v1EntityAddBtn" class="btn-ghost" type="button" data-v1-write>AGGIUNGI</button></div>
        </div>
        <div id="v1EntityList" class="positions-list"></div>
      </div>
      <div>
        <h4>Allegati (solo hash, mai contenuto)</h4>
        <p class="muted">SHA-256 calcolato in locale con Web Crypto: salviamo nome, dimensione, tipo, hash e data. Il file non viene caricato ne' conservato.</p>
        <label class="btn-ghost file-label" for="v1AttachmentInput">REGISTRA ALLEGATO (HASH)</label>
        <input id="v1AttachmentInput" type="file" multiple hidden>
        <div id="v1AttachmentList" class="positions-list"></div>
      </div>
    </div>
    <h4>Catena di custodia</h4>
    <div class="case-actions">
      <button id="v1CustodyVerifyBtn" class="btn-ghost" type="button">VERIFICA INTEGRITA' CATENA</button>
      <span id="v1CustodyResult" role="status"></span>
    </div>
    <ul id="custodyList" class="audit-list v1-custody"></ul>
  </section>

  <section class="panel v1-panel v1-wide" id="alertsPanel" aria-labelledby="alertsTitle">
    <div class="section-head"><div><p class="eyebrow">// ALLERTE</p><h3 id="alertsTitle">Watchlist unificata</h3></div>
    <span class="status-pill"><i></i> ON-DEMAND <span id="alertsBadge" class="v1-alert-badge" hidden></span></span></div>
    <p class="muted">Menzioni, domini, esposizione, social pubblici e luoghi: snapshot con hash, diff di conteggio/contenuto, storico allerte. Solo termini tuoi o pubblici da monitorare lecitamente.</p>
    <div class="limits-box"><strong>LIMITE RENDER FREE</strong>
      <ul><li>Nessun monitoraggio continuo lato server: il servizio si addormenta e i controlli avvengono quando apri ARGUS (o al login, se attivi il toggle).</li>
      <li>Per controlli periodici veri: self-host con cron che chiama gli stessi endpoint autenticati, oppure servizio di uptime/cron esterno verso un endpoint dedicato protetto da token lato server. Mai password in URL o in cron pubblici.</li></ul>
    </div>
    <div class="v1-controls v1-controls-watch">
      <div><label for="watchTypeV1">Tipo</label>
      <select id="watchTypeV1"><option value="mentions">Menzioni</option><option value="domain">Dominio (cyber)</option>
      <option value="exposure">Esposizione</option><option value="social">Social pubblico</option><option value="geo">Geo / luogo</option></select></div>
      <div><label for="watchTermV1">Termine</label>
      <input id="watchTermV1" type="text" placeholder="Es. tuo brand · tuodominio.it · @username · Roma" autocomplete="off"></div>
      <div><label for="watchThreshold">Soglia novita'</label>
      <input id="watchThreshold" type="number" min="1" max="100" value="1"></div>
      <div class="v1-control-action"><button id="watchAddBtn" class="btn-primary btn-small" type="button" data-v1-write>AGGIUNGI E SNAPSHOT</button></div>
    </div>
    <div class="case-actions">
      <button id="alertsCheckAllBtn" class="btn-ghost" type="button">CONTROLLA ORA TUTTE</button>
      <button id="alertsMarkSeenBtn" class="btn-ghost" type="button" data-v1-write>SEGNA ALLERTE COME LETTE</button>
      <button id="alertsNotifyBtn" class="btn-ghost" type="button">ATTIVA NOTIFICHE BROWSER</button>
      <label class="check v1-inline-check"><input type="checkbox" id="alertsAutoCheck"> Controllo al login</label>
    </div>
    <p class="muted" id="alertsStatus" role="status"></p>
    <div id="watchUnifiedList" class="positions-list v1-watch-list"></div>
    <h4>Storico allerte</h4>
    <ul id="alertsHistory" class="audit-list"></ul>
  </section>

  <section class="panel v1-panel" id="mediaPanel" aria-labelledby="mediaTitle">
    <div class="section-head"><div><p class="eyebrow">// VERIFICA MEDIA</p><h3 id="mediaTitle">Claim, C2PA, trasparenza</h3></div>
    <span class="status-pill"><i></i> NIENTE VERDETTI MAGICI</span></div>
    <div class="v1-controls v1-controls-media">
      <div><label for="mediaUrl">URL da verificare</label>
      <input id="mediaUrl" type="url" placeholder="https://…" autocomplete="off"></div>
      <div><label for="mediaClaim">Affermazione / claim</label>
      <input id="mediaClaim" type="text" placeholder="Es. «Il video mostra X a Y ieri»" autocomplete="off"></div>
      <div class="v1-control-action"><button id="mediaVerifyBtn" class="btn-primary btn-small" type="button">VERIFICA</button></div>
    </div>
    <div id="mediaResults" class="defense-result" aria-live="polite"><p class="muted">Nessuna verifica media ancora.</p></div>
    <h4>C2PA locale (JPEG/PNG, max 25 MB)</h4>
    <p class="muted">Parser minimale nei byte: cerca manifest C2PA/JUMBF/UUID senza caricare il file. Presenza non prova autenticita', assenza non prova falsita': validazione vera solo col verificatore ufficiale.</p>
    <label class="btn-ghost file-label" for="c2paFile">CONTROLLA FILE LOCALE</label>
    <input id="c2paFile" type="file" accept="image/jpeg,image/png,.jpg,.jpeg,.png" hidden>
    <div class="chips">
      <a class="chip-link" href="https://verify.contentauthenticity.org/" target="_blank" rel="noopener noreferrer">Verificatore ufficiale CAI (pivot)</a>
      <a class="chip-link" href="https://contentcredentials.org/verify" target="_blank" rel="noopener noreferrer">Content Credentials Verify (pivot)</a>
    </div>
    <div id="c2paResult" class="defense-result" aria-live="polite"></div>
    <h4>Checklist manuale notizia / immagine / video</h4>
    <p class="muted" id="mediaStatus" role="status"></p>
    <div id="mediaChecklist"></div>
  </section>

  <section class="panel v1-panel" id="playbooksPanel" aria-labelledby="playbooksTitle">
    <div class="section-head"><div><p class="eyebrow">// PLAYBOOK</p><h3 id="playbooksTitle">Procedure guidate con stop dichiarati</h3></div>
    <span class="status-pill"><i></i> PROGRESSO NEL CASO</span></div>
    <p class="muted">Sette procedure standard piu' le tue: obiettivo, input, passi, criteri di stop, evidenze attese. Avviare precompila i moduli pertinenti e salva il progresso nel caso attivo.</p>
    <label for="playbookInput">Input unico per il playbook</label>
    <input id="playbookInput" type="text" placeholder="Es. azienda.it · CVE-2024-3094 · @username · 8.8.8.8 · luogo" autocomplete="off">
    <div id="playbookList" class="results-grid v1-playbook-grid"></div>
    <div id="playbookRun" aria-live="polite"></div>
    <h4>Playbook personalizzato</h4>
    <label for="customPlaybookName">Nome</label>
    <input id="customPlaybookName" type="text" placeholder="Es. Due diligence cliente" autocomplete="off">
    <label for="customPlaybookSteps">Passi (uno per riga)</label>
    <textarea id="customPlaybookSteps" rows="4" placeholder="Verifica registro imprese&#10;Controlla dominio&#10;Salva evidenze nel caso"></textarea>
    <div class="case-actions">
      <button id="customPlaybookSaveBtn" class="btn-ghost" type="button" data-v1-write>SALVA PLAYBOOK</button>
    </div>
    <p class="muted" id="playbooksStatus" role="status"></p>
  </section>

  <section class="panel v1-panel v1-wide" id="securityPanel" aria-labelledby="securityTitle">
    <div class="section-head"><div><p class="eyebrow">// SICUREZZA</p><h3 id="securityTitle">Utente, ruolo, hardening</h3></div>
    <button id="securityRefreshBtn" class="btn-ghost" type="button">RICONTROLLA</button></div>
    <div id="securityResult" class="defense-result" aria-live="polite"><p class="muted">Lettura stato sicurezza…</p></div>
  </section>`;
  }
  function injectPanels() {
    if ($('#cyberPanel')) return true; /* gia' iniettati: init idempotente */
    const main = $('main') || document.body;
    if (!main) return false;
    const wrapper = document.createElement('div');
    wrapper.id = 'v1Panels';
    wrapper.className = 'v1-panels';
    wrapper.innerHTML = panelsHtml();
    const casePanel = $('.case-panel');
    if (casePanel) {
      const anchor = casePanel.closest('.layout') || casePanel;
      anchor.parentNode.insertBefore(wrapper, anchor);
    } else {
      main.appendChild(wrapper);
    }
    return true;
  }
  /* Login: mostra/nascondi riga TOTP se il coordinatore l'ha aggiunta.
     Non leggiamo mai il valore del codice. */
  function bindTotpToggle() {
    const toggle = $('#totpToggle');
    const totp = $('#totp');
    if (!toggle || !totp) return;
    const row = $('#totpRow') || totp.closest('[data-totp-row]') || totp.parentElement;
    if (!row) return;
    const isCheckbox = toggle.type === 'checkbox';
    const apply = (show) => {
      row.hidden = !show;
      toggle.setAttribute('aria-expanded', String(show));
      if (isCheckbox) toggle.checked = show;
    };
    apply(Boolean(totp.value) || (isCheckbox && toggle.checked));
    toggle.addEventListener(isCheckbox ? 'change' : 'click', () => {
      apply(isCheckbox ? toggle.checked : row.hidden);
      if (!row.hidden) totp.focus();
    });
  }
  function bindSaveDelegation() {
    document.addEventListener('click', (e) => {
      const btn = e.target.closest ? e.target.closest('button[data-v1-save]') : null;
      if (!btn || btn.disabled) return;
      const [panelKey, indexRaw] = String(btn.dataset.v1Save).split(':');
      const item = (lastPanelResults[panelKey] || [])[Number(indexRaw)];
      if (item) addToCase(item);
    });
  }
  let initialized = false;
  function init() {
    if (initialized) {
      try { refreshSecurity(); } catch { /* pannello sicurezza assente */ }
      try { maybeAutoCheckWatchlist(); } catch { /* watchlist assente */ }
      try { loadCases(); syncCaseToApp(); renderCasesPanel(); } catch { /* casi assenti */ }
      return;
    }
    initialized = true;
    const steps = [
      ['pannelli', injectPanels],
      ['login TOTP', bindTotpToggle],
      ['salva nel caso', bindSaveDelegation],
      ['casi', bindCasesPanel],
      ['cyber', bindCyberPanel],
      ['aziende', bindCompaniesPanel],
      ['geo', bindGeoPanel],
      ['allerte', bindAlertsPanel],
      ['media', bindMediaPanel],
      ['playbook', bindPlaybooksPanel],
      ['sicurezza', bindSecurityPanel],
    ];
    steps.forEach(([name, fn]) => {
      try { fn(); } catch (err) { log(`Modulo v1 «${name}» non inizializzato: ${cap(err && err.message, 200)}`); }
    });
    try {
      loadCases();
      syncCaseToApp();
      renderCasesPanel();
    } catch (err) { log(`Sincronizzazione caso v1 fallita: ${cap(err && err.message, 200)}`); }
    log('Moduli v1.0 pronti: cyber, aziende, geo, casi, allerte, media, playbook, sicurezza.');
  }
  window.addEventListener('argus:external-state', () => {
    try {
      casesState = null; alertsList = null; savedSignature = '';
      loadCases(); syncCaseToApp(); renderCasesPanel(); renderAlertsPanel();
    } catch { /* pannelli assenti */ }
  });
  window.ARGUS_V1 = {
    init,
    refreshSecurity: () => refreshSecurity(),
    addToCase: (item) => addToCase(item),
    recordCaseEvent: (type, detail) => recordCaseEvent(type, detail),
    getActiveCase: () => getActiveCase(),
  };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init, { once: true });
  } else {
    init();
  }
})();
