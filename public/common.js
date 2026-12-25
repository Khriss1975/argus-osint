/* ARGUS v1.3 — pagina Parti comuni (/common).
   Legge/scrive le STESSE chiavi localStorage di dashboard e moduli v1
   (argus.cases.v1, osint.*, argus.watchlist.v1, argus.alerts.v1,
   osint.correlations): nessuna copia parallela, nessuna migrazione nuova.
   Sincronizzazione: eventi storage + BroadcastChannel via layout.js. */
(function () {
  'use strict';
  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s ?? '').replace(/[&<>\"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const cap = (s, n) => String(s ?? '').slice(0, n);
  const fmtDate = (iso) => {
    if (!iso) return '—';
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString('it-IT');
  };
  const safeUrl = (v) => {
    try { const u = new URL(String(v || '')); return (u.protocol === 'http:' || u.protocol === 'https:') ? u.toString() : '#'; }
    catch { return '#'; }
  };
  const uid = (p) => `${p}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 9)}`;
  const load = (key, fallback) => {
    try { const v = JSON.parse(localStorage.getItem(key)); return v ?? fallback; } catch { return fallback; }
  };
  const save = (key, value) => {
    try { localStorage.setItem(key, JSON.stringify(value)); return true; }
    catch (err) { setError(`Salvataggio locale fallito (${key}): spazio esaurito? Esporta un backup JSON.`); return false; }
  };
  function setError(msg) { const el = $('#commonError'); if (el) el.textContent = msg || ''; }
  function setStatus(msg) { const el = $('#commonStatus'); if (el) el.textContent = msg || ''; }
  function notify() { if (window.ARGUS_LAYOUT) window.ARGUS_LAYOUT.notifyStateChanged(); }

  /* Stato casi: stessa forma di v1.js {activeId, cases[]}. Se assente
     (mai aperta la dashboard), si costruisce dal legacy osint.* senza
     cancellare gli originali, come la migrazione v1. */
  function loadState() {
    const raw = load('argus.cases.v1', null);
    if (raw && typeof raw === 'object' && Array.isArray(raw.cases) && raw.cases.length) {
      const activeId = raw.cases.some((c) => c && c.id === raw.activeId) ? raw.activeId : raw.cases[0].id;
      return { activeId, cases: raw.cases };
    }
    const legacy = {
      id: uid('case'),
      name: cap(load('osint.caseName', '') || 'Caso principale', 160),
      description: 'Migrato dal caso locale precedente (osint.*) senza cancellare gli originali.',
      status: 'aperto', createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
      saved: Array.isArray(load('osint.saved', [])) ? load('osint.saved', []) : [],
      notes: cap(load('osint.caseNotes', '') || '', 20000),
      audit: Array.isArray(load('osint.audit', [])) ? load('osint.audit', []) : [],
      entities: [], attachments: [], custody: [], playbookProgress: {},
    };
    const state = { activeId: legacy.id, cases: [legacy] };
    save('argus.cases.v1', state);
    return state;
  }
  let state = loadState();
  const activeCase = () => state.cases.find((c) => c.id === state.activeId) || state.cases[0];
  function persist(syncLegacy) {
    const c = activeCase();
    if (c) c.updatedAt = new Date().toISOString();
    const ok = save('argus.cases.v1', state);
    if (ok && syncLegacy !== false && c) {
      /* Specchio legacy letto da app.js in dashboard. */
      save('osint.saved', Array.isArray(c.saved) ? c.saved : []);
      save('osint.audit', Array.isArray(c.audit) ? c.audit : []);
      save('osint.caseName', c.name || '');
      save('osint.caseNotes', c.notes || '');
    }
    notify();
    return ok;
  }
  function canonical(value) {
    if (value === null || typeof value !== 'object') return JSON.stringify(value);
    if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  }
  async function sha256Hex(text) {
    if (!window.crypto || !crypto.subtle) return null;
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return [...new Uint8Array(digest)].map((x) => x.toString(16).padStart(2, '0')).join('');
  }
  async function recordCustody(type, detail) {
    const c = activeCase(); if (!c) return;
    c.custody = Array.isArray(c.custody) ? c.custody : [];
    const prev = c.custody[c.custody.length - 1];
    const event = {
      id: uid('cust'), at: new Date().toISOString(), type: cap(type, 60),
      detail: cap(detail, 600), prevHash: prev && prev.hash ? prev.hash : 'GENESI', hash: null,
    };
    event.hash = await sha256Hex(canonical({
      id: event.id, at: event.at, type: event.type, detail: event.detail, prevHash: event.prevHash,
    }));
    c.custody = [...c.custody, event].slice(-2000);
    persist();
  }
  async function verifyCustody() {
    const c = activeCase();
    const out = $('#commonCustodyResult');
    if (!window.crypto || !crypto.subtle) { out.textContent = 'Web Crypto non disponibile (serve HTTPS o localhost).'; return; }
    let prevHash = 'GENESI';
    const custody = Array.isArray(c.custody) ? c.custody : [];
    for (let i = 0; i < custody.length; i += 1) {
      const e = custody[i];
      if (e.prevHash !== prevHash) { out.textContent = `Catena interrotta all'evento ${i + 1} (${e.type}).`; return; }
      const recomputed = await sha256Hex(canonical({
        id: e.id, at: e.at, type: e.type, detail: e.detail, prevHash: e.prevHash,
      }));
      if (!e.hash || recomputed !== e.hash) { out.textContent = `Hash non valido all'evento ${i + 1} (${e.type}).`; return; }
      prevHash = e.hash;
    }
    out.textContent = `Integrita' verificata: ${custody.length} eventi, catena SHA-256 coerente.`;
  }

  function download(name, content, type) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([content], { type }));
    a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  }
  const slug = (s) => cap(String(s || 'caso').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, ''), 60) || 'caso';

  function render() {
    state = loadState();
    const c = activeCase();
    if (!c) return;
    const saved = Array.isArray(c.saved) ? c.saved : [];
    const entities = Array.isArray(c.entities) ? c.entities : [];
    const attachments = Array.isArray(c.attachments) ? c.attachments : [];
    const custody = Array.isArray(c.custody) ? c.custody : [];
    const audit = Array.isArray(c.audit) ? c.audit : [];
    const watch = load('argus.watchlist.v1', []);
    const alerts = load('argus.alerts.v1', []);
    const watchArr = Array.isArray(watch) ? watch : [];
    const alertsArr = Array.isArray(alerts) ? alerts : [];

    $('#commonCaseTitle').textContent = `Caso attivo: ${c.name || 'senza nome'}`;
    $('#commonCaseSelect').innerHTML = state.cases.map((x) =>
      `<option value="${esc(x.id)}" ${x.id === state.activeId ? 'selected' : ''}>${esc(x.name)} · ${esc(x.status)} · ${(x.saved || []).length} evidenze</option>`).join('');
    $('#commonCaseStatus').value = ['aperto', 'in-verifica', 'sospeso', 'chiuso'].includes(c.status) ? c.status : 'aperto';
    $('#commonCaseMeta').textContent = `Creato ${fmtDate(c.createdAt)} · aggiornato ${fmtDate(c.updatedAt)} · ${saved.length} evidenze · ${entities.length} entita' · ${attachments.length} allegati (solo hash) · ${custody.length} eventi custodia · ${audit.length} voci audit`;
    if (document.activeElement !== $('#commonNotes')) $('#commonNotes').value = c.notes || '';
    if (document.activeElement !== $('#commonDescription')) $('#commonDescription').value = c.description || '';
    $('#cEvidence').textContent = saved.length;
    $('#cEntities').textContent = entities.length;
    $('#cAttachments').textContent = attachments.length;
    $('#cAlerts').textContent = alertsArr.filter((a) => a && !a.seen).length;

    $('#commonEvidence').innerHTML = saved.length ? saved.map((s, i) => `
      <article class="common-item">
        <div class="badges"><span class="badge ${esc(s.kind || 'fact')}">${esc(String(s.kind || 'fact').toUpperCase())}</span>
        <span class="badge">${esc(s.source || 'fonte non dichiarata')}</span>
        ${s.confidence !== null && s.confidence !== undefined ? `<span class="badge">CONFIDENZA ${esc(s.confidence)}%</span>` : ''}</div>
        <h4>${esc(s.title)}</h4>
        ${s.description ? `<p>${esc(cap(s.description, 600))}</p>` : ''}
        <small>Query: ${esc(s.query || '—')} · salvato ${esc(fmtDate(s.savedAt))}${s.publishedAt ? ` · pubblicato ${esc(fmtDate(s.publishedAt))}` : ''}</small>
        <div class="case-actions">
          ${safeUrl(s.sourceUrl || s.url) !== '#' ? `<a class="btn-ghost" href="${esc(safeUrl(s.sourceUrl || s.url))}" target="_blank" rel="noopener noreferrer">APRI FONTE ↗</a>` : ''}
          <button type="button" class="btn-ghost danger" data-remove-evidence="${i}">RIMUOVI DAL CASO</button>
        </div>
      </article>`).join('')
      : '<p class="muted">Nessuna evidenza: salva schede dai moduli in dashboard con «Salva nel caso».</p>';

    $('#commonEntities').innerHTML = entities.length ? entities.map((e, i) => `
      <article class="common-item"><h4>${esc(e.value)}</h4>
      <small>${esc(e.type)}${e.note ? ` · ${esc(e.note)}` : ''} · aggiunta ${esc(fmtDate(e.addedAt))}</small>
      <div class="case-actions"><button type="button" class="btn-ghost danger" data-remove-entity="${i}">RIMUOVI</button></div></article>`).join('')
      : '<p class="muted">Nessuna entita\' registrata.</p>';

    $('#commonAttachments').innerHTML = attachments.length ? attachments.map((a) => `
      <article class="common-item"><h4>${esc(a.name)}</h4>
      <small>${esc(a.type || '')} · ${esc(a.size || 0)} byte · ${esc(fmtDate(a.addedAt))}<br>SHA-256 ${esc(a.sha256 || 'non calcolato')}</small></article>`).join('')
      : '<p class="muted">Nessun allegato registrato (solo hash, mai contenuto).</p>';

    const timeline = [
      ...saved.map((s) => ({ at: s.savedAt || s.collectedAt, label: `Evidenza: ${s.title}`, detail: s.source || '' })),
      ...custody.map((e) => ({ at: e.at, label: `Custodia: ${e.type}`, detail: e.detail || '' })),
      ...audit.map((a) => ({ at: a.at, label: `Audit: ${a.query}`, detail: `${a.type || ''} · ${a.results ?? 0} risultati` })),
      ...alertsArr.map((a) => ({ at: a.at, label: `Allerta ${a.type || ''}: ${a.term || ''}`, detail: a.detail || '' })),
    ].filter((t) => t.at).sort((a, b) => String(b.at).localeCompare(String(a.at))).slice(0, 120);
    $('#commonTimeline').innerHTML = timeline.length ? timeline.map((t) => `
      <div class="timeline-item"><time>${esc(fmtDate(t.at))}</time><div><strong>${esc(t.label)}</strong><br><small>${esc(cap(t.detail, 300))}</small></div></div>`).join('')
      : '<p class="muted">Timeline vuota.</p>';

    $('#commonCustody').innerHTML = custody.length ? [...custody].slice(-40).reverse().map((e) => `
      <li><strong>${esc(e.type)}</strong> · ${esc(fmtDate(e.at))}<br><span>${esc(e.detail)}</span><br>
      <small class="v1-hash">hash ${esc(e.hash ? `${e.hash.slice(0, 16)}…` : 'non calcolato')} · prev ${esc(e.prevHash === 'GENESI' ? 'GENESI' : `${String(e.prevHash).slice(0, 16)}…`)}</small></li>`).join('')
      : '<li class="muted">Nessun evento di custodia.</li>';
    $('#commonAudit').innerHTML = audit.length ? audit.slice(0, 40).map((a) =>
      `<li><strong>${esc(a.query)}</strong> · ${esc(a.type || '')} · ${esc(a.results ?? 0)} · ${esc(fmtDate(a.at))}</li>`).join('')
      : '<li class="muted">Nessuna voce audit.</li>';

    $('#commonWatch').innerHTML = watchArr.length ? watchArr.map((w) => `
      <article class="common-item"><h4>${esc(w.term)}</h4>
      <small>${esc(w.type)} · ultimo controllo ${esc(fmtDate(w.lastCheck || w.checkedAt))} · ${esc(w.total ?? w.count ?? '—')} elementi</small></article>`).join('')
      : '<p class="muted">Watchlist vuota: aggiungi termini dal pannello Allerte in dashboard.</p>';
    $('#commonAlerts').innerHTML = alertsArr.length ? alertsArr.slice(0, 30).map((a) => `
      <li class="${a.seen ? '' : 'v1-alert-new'}"><strong>${esc(a.type)} · ${esc(a.term)}</strong> · ${esc(fmtDate(a.at))}<br><span>${esc(a.detail || '')}</span></li>`).join('')
      : '<li class="muted">Nessuna allerta registrata.</li>';

    const corr = load('osint.correlations', {});
    const corrEntries = (corr && typeof corr === 'object' && !Array.isArray(corr))
      ? Object.entries(corr).filter(([, v]) => v && (v.status || v.note)) : [];
    $('#commonCorrelations').innerHTML = corrEntries.length ? corrEntries.map(([id, v]) => `
      <article class="common-item"><h4>${esc(v.status === 'confirmed' ? 'Confermata a mano' : v.status === 'discarded' ? 'Scartata' : 'Nota')}</h4>
      <small>${esc(id)}</small>${v.note ? `<p>${esc(cap(v.note, 800))}</p>` : ''}</article>`).join('')
      : '<p class="muted">Nessuna decisione manuale salvata: calcolale e confermale dal pannello Correlazione in dashboard.</p>';

    drawGraph(c, saved, entities);
  }

  function drawGraph(c, saved, entities) {
    const canvas = $('#commonGraph'); if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    const w = Math.max(320, Math.floor(rect.width)); const h = Math.max(300, Math.floor(rect.height || 460));
    canvas.width = w * dpr; canvas.height = h * dpr;
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const nodes = [{ label: cap(c.name || 'Caso', 28), kind: 'case', x: w / 2, y: h / 2 }];
    entities.slice(0, 14).forEach((e, i, arr) => {
      const a = (i / Math.max(1, arr.length)) * Math.PI * 2;
      nodes.push({ label: cap(e.value, 24), kind: 'entity', x: w / 2 + Math.cos(a) * w * 0.30, y: h / 2 + Math.sin(a) * h * 0.34 });
    });
    saved.slice(0, 24).forEach((s, i, arr) => {
      const a = (i / Math.max(1, arr.length)) * Math.PI * 2 + 0.35;
      nodes.push({ label: cap(s.title, 24), kind: s.kind || 'fact', query: s.query, x: w / 2 + Math.cos(a) * w * 0.44, y: h / 2 + Math.sin(a) * h * 0.42 });
    });
    ctx.lineWidth = 1;
    nodes.slice(1).forEach((n) => {
      ctx.strokeStyle = n.kind === 'entity' ? 'rgba(255,184,28,.55)' : 'rgba(0,212,255,.38)';
      ctx.beginPath(); ctx.moveTo(nodes[0].x, nodes[0].y); ctx.lineTo(n.x, n.y); ctx.stroke();
    });
    nodes.forEach((n) => {
      const r = n.kind === 'case' ? 17 : n.kind === 'entity' ? 11 : 8;
      ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
      ctx.fillStyle = n.kind === 'case' ? '#ffb81c' : n.kind === 'entity' ? '#ffd36b' : '#00d4ff';
      ctx.shadowColor = ctx.fillStyle; ctx.shadowBlur = 14; ctx.fill(); ctx.shadowBlur = 0;
      ctx.fillStyle = '#e6f6ff'; ctx.font = '12px system-ui,sans-serif'; ctx.textAlign = 'center';
      ctx.fillText(n.label, n.x, n.y + r + 15, Math.max(90, w / 7));
    });
    if (nodes.length === 1) {
      ctx.fillStyle = '#9fc6d8'; ctx.font = '14px system-ui,sans-serif'; ctx.textAlign = 'center';
      ctx.fillText('Aggiungi entita\' o salva evidenze per popolare il grafo.', w / 2, h / 2 + 44);
    }
  }

  function bind() {
    $('#commonCaseSelect').addEventListener('change', (e) => {
      state.activeId = e.target.value;
      persist();
      recordCustody('caso-attivato', `Caso attivo da Parti comuni: ${activeCase().name}`).then(render);
      setStatus('Caso attivo cambiato e sincronizzato con la dashboard.');
      render();
    });
    $('#commonCaseSave').addEventListener('click', () => {
      activeCase().status = $('#commonCaseStatus').value;
      persist(); setStatus('Stato caso salvato.'); render();
    });
    $('#commonNotesSave').addEventListener('click', () => {
      const c = activeCase();
      c.description = cap($('#commonDescription').value, 2000);
      c.notes = cap($('#commonNotes').value, 20000);
      persist(); setStatus('Note salvate e sincronizzate.'); render();
    });
    $('#commonEntityAdd').addEventListener('click', () => {
      const value = $('#commonEntityValue').value.trim();
      if (!value) { setError('Inserisci un valore per l\'entita\'.'); return; }
      setError('');
      const c = activeCase();
      c.entities = Array.isArray(c.entities) ? c.entities : [];
      c.entities.unshift({
        id: uid('ent'), type: $('#commonEntityType').value, value: cap(value, 300),
        note: cap($('#commonEntityNote').value, 600), addedAt: new Date().toISOString(),
      });
      $('#commonEntityValue').value = ''; $('#commonEntityNote').value = '';
      persist();
      recordCustody('entita-aggiunta', `${value} (${$('#commonEntityType').value})`).then(render);
      render();
    });
    document.addEventListener('click', (e) => {
      const evBtn = e.target.closest ? e.target.closest('[data-remove-evidence]') : null;
      const enBtn = e.target.closest ? e.target.closest('[data-remove-entity]') : null;
      const c = activeCase();
      if (evBtn) {
        const removed = (c.saved || []).splice(Number(evBtn.dataset.removeEvidence), 1)[0];
        persist();
        if (removed) recordCustody('evidenza-rimossa', removed.title).then(render);
        render();
      }
      if (enBtn) {
        (c.entities || []).splice(Number(enBtn.dataset.removeEntity), 1);
        persist(); render();
      }
    });
    $('#commonCustodyVerify').addEventListener('click', verifyCustody);
    $('#commonAlertsSeen').addEventListener('click', () => {
      const alerts = load('argus.alerts.v1', []);
      if (Array.isArray(alerts)) save('argus.alerts.v1', alerts.map((a) => ({ ...a, seen: true })));
      notify(); render();
    });
    $('#commonExportJson').addEventListener('click', () => {
      const c = activeCase();
      download(`argus-caso-${slug(c.name)}.json`,
        JSON.stringify({ format: 'argus-case', version: 1, exportedAt: new Date().toISOString(), case: c }, null, 2),
        'application/json');
      recordCustody('backup-esportato', `Export JSON da Parti comuni (${(c.saved || []).length} evidenze)`).then(render);
    });
    $('#commonExportMd').addEventListener('click', () => {
      const c = activeCase();
      const lines = [`# Caso ARGUS: ${c.name}`, '', `Stato: ${c.status} · Esportato: ${new Date().toISOString()}`, '',
        c.description || '', '', '## Note', c.notes || '(nessuna)', '', `## Evidenze (${(c.saved || []).length})`];
      (c.saved || []).forEach((s) => {
        lines.push(`- **${s.title}** [${s.kind || 'fact'}] · ${s.source || ''}${s.confidence !== null && s.confidence !== undefined ? ` · confidenza ${s.confidence}%` : ''}`);
        if (s.sourceUrl) lines.push(`  Fonte: ${s.sourceUrl}`);
        if (s.description) lines.push(`  ${cap(s.description, 600)}`);
      });
      lines.push('', `## Entita' (${(c.entities || []).length})`);
      (c.entities || []).forEach((e) => lines.push(`- ${e.type}: ${e.value}${e.note ? ` — ${e.note}` : ''}`));
      lines.push('', `## Catena di custodia (${(c.custody || []).length} eventi)`);
      (c.custody || []).forEach((e) => lines.push(`- ${e.at} · ${e.type}: ${e.detail} · hash ${e.hash || 'n/d'}`));
      lines.push('', '> Solo fonti pubbliche/ufficiali. Correlazioni e collegamenti non sono prove di relazione reale.');
      download(`argus-report-${slug(c.name)}.md`, lines.join('\n'), 'text/markdown');
    });
    $('#commonPrint').addEventListener('click', () => window.print());
    $('#commonLogout').addEventListener('click', async () => {
      await fetch('/api/logout', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }).catch(() => {});
      window.location.href = '/';
    });
    let timer = null;
    window.addEventListener('argus:external-state', () => {
      clearTimeout(timer);
      timer = setTimeout(() => { render(); setStatus('Stato aggiornato da un\'altra finestra ARGUS.'); }, 120);
    });
    window.addEventListener('resize', () => { clearTimeout(timer); timer = setTimeout(render, 200); });
  }
  bind();
  render();
  fetch('/api/session').then((r) => r.json()).then((session) => {
    if (session && session.demo) {
      document.body.classList.add('demo-mode');
      const banner = $('#demoBanner'); if (banner) banner.hidden = false;
      const logout = $('#commonLogout'); if (logout) logout.hidden = true;
    }
  }).catch(() => {});
})();
