/* A.R.G.U.S. v1.2.1 — Barra Omni: linguaggio naturale -> piano validato ->
   esecuzione sicura. L'IA locale propone solo azioni da allowlist;
   le mutazioni richiedono conferma esplicita. */
(function () {
  'use strict';
  const $ = (sel) => document.querySelector(sel);
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
  const HISTORY_KEY = 'osint.omni.history';
  const PANEL_IDS = {
    ai: 'aiPanel', deep: 'deepPanel', webcam: 'webcamPanel', positions: 'positionsPanel',
    defense: 'defensePanel', exposure: 'exposurePanel', social: 'socialPanel',
    images: 'imagePanel', omni: 'omniPanel',
  };

  async function api(path, body) {
    const csrf = window.ARGUS_BACKOFFICE && window.ARGUS_BACKOFFICE.getCsrf();
    const res = await fetch(path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(csrf ? { 'X-ARGUS-CSRF': csrf } : {}),
      },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || `HTTP ${res.status}`);
      err.data = data;
      throw err;
    }
    return data;
  }
  function setStatus(msg, isError) {
    const el = $('#omniStatus');
    if (el) { el.textContent = msg; el.classList.toggle('form-error', Boolean(isError)); }
  }
  function loadHistory() {
    try {
      const raw = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
      return Array.isArray(raw) ? raw.filter((x) => typeof x === 'string').slice(0, 20) : [];
    } catch { return []; }
  }
  function saveHistory(command) {
    // Mai cronologia con segreti: comandi con password/chiavi non si salvano.
    if (/password|chiave|api[_ -]?key|secret|token/i.test(command)) return;
    const history = [command, ...loadHistory().filter((x) => x !== command)].slice(0, 20);
    try { localStorage.setItem(HISTORY_KEY, JSON.stringify(history)); } catch { /* quota */ }
    renderHistory();
  }
  function renderHistory() {
    const wrap = $('#omniHistory');
    if (!wrap) return;
    const history = loadHistory();
    wrap.innerHTML = history.length
      ? history.map((h) => `<button type="button" class="chip" data-omni-history="${esc(h)}">${esc(h)}</button>`).join('')
      : '<span class="muted">Nessun comando recente.</span>';
    wrap.querySelectorAll('[data-omni-history]').forEach((btn) => {
      btn.addEventListener('click', () => { $('#omniInput').value = btn.dataset.omniHistory; $('#omniInput').focus(); });
    });
  }
  function summarizeData(data) {
    if (!data || typeof data !== 'object') return esc(String(data ?? ''));
    if (data.temporaryPassword) {
      return `Utente creato. Password temporanea (una sola volta): <code>${esc(data.temporaryPassword)}</code>`;
    }
    if (Array.isArray(data.results)) {
      const items = data.results.slice(0, 8).map((r) => {
        const link = r.sourceUrl ? ` <a href="${esc(r.sourceUrl)}" target="_blank" rel="noopener noreferrer">fonte</a>` : '';
        return `<li><strong>${esc(r.title || '')}</strong> <span class="muted">${esc(r.source || '')} · confidenza ${esc(r.confidence ?? 0)}%</span>${link}<br><span class="muted">${esc(String(r.description || '').slice(0, 220))}</span></li>`;
      }).join('');
      return `<ul class="omni-results">${items || '<li>Nessun risultato.</li>'}</ul>`
        + (data.results.length > 8 ? `<p class="muted">+${data.results.length - 8} schede nei pannelli/moduli.</p>` : '');
    }
    if (Array.isArray(data.items)) {
      return `<ul class="omni-results">${data.items.slice(0, 8).map((i) => `<li><strong>${esc(i.name || i.title || '')}</strong> <span class="muted">${esc(i.place || i.source || '')}</span>${i.url ? ` <a href="${esc(i.url)}" target="_blank" rel="noopener noreferrer">apri</a>` : ''}</li>`).join('')}</ul>`;
    }
    if (data.rules) return `<pre class="omni-pre">${esc(JSON.stringify(data.rules, null, 2).slice(0, 2000))}</pre>`;
    if (data.detail) return esc(data.detail);
    if (data.note) return esc(data.note);
    return `<pre class="omni-pre">${esc(JSON.stringify(data, null, 2).slice(0, 2000))}</pre>`;
  }
  function renderResults(plan, results) {
    const wrap = $('#omniResults');
    if (!wrap) return;
    wrap.innerHTML = `<p><strong>Piano eseguito:</strong> ${esc(plan.summary)}</p>` + results.map((r) => `
      <article class="omni-result">
        <div class="bo-key-head"><strong>${esc(r.action)}</strong>
        <span class="status-pill">${r.ok ? 'OK' : 'ERRORE'}</span></div>
        ${r.ok ? summarizeData(r.data) : `<p class="form-error">${esc(r.error)}</p>`}
      </article>`).join('');
    for (const r of results) {
      if (r.ok && r.data && r.data.clientAction) handleClientAction(r.data);
    }
  }
  function handleClientAction(data) {
    const action = data.clientAction;
    const params = data.params || {};
    if (action === 'open_panel' || data.panel) {
      if ((data.panel || params.panel) === 'backoffice') {
        window.location.href = '/backoffice';
        return;
      }
      if ((data.panel || params.panel) === 'common') { window.location.href = '/common'; return; }
      if ((data.panel || params.panel) === 'ultrawide') {
        if (window.ARGUS_LAYOUT) window.ARGUS_LAYOUT.toggleUltrawide();
        return;
      }
      if ((data.panel || params.panel) === 'multiscreen') {
        if (window.ARGUS_LAYOUT) window.ARGUS_LAYOUT.openMultiScreen();
        return;
      }
      const id = PANEL_IDS[data.panel || params.panel];
      const el = id && document.getElementById(id);
      if (el) { el.hidden = false; el.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
      return;
    }
    if (action === 'download_manual') { window.location.href = '/api/manual.pdf'; return; }
    if (action === 'create_case') {
      const input = $('#caseName');
      if (input) { input.value = params.name || ''; input.dispatchEvent(new Event('input', { bubbles: true })); }
      const panel = document.querySelector('.case-panel');
      if (panel) panel.scrollIntoView({ behavior: 'smooth' });
      setStatus(`Caso "${params.name || ''}" impostato nel pannello caso locale.`);
      return;
    }
    if (action === 'add_watchlist') {
      try {
        const key = 'osint.watchlist';
        const list = JSON.parse(localStorage.getItem(key) || '[]');
        const arr = Array.isArray(list) ? list : [];
        arr.unshift({ term: params.term, kind: params.kind || 'mentions', addedAt: new Date().toISOString() });
        localStorage.setItem(key, JSON.stringify(arr.slice(0, 100)));
      } catch { /* quota */ }
      setStatus(`"${params.term}" aggiunto alla watchlist locale.`);
      return;
    }
    if (action === 'export_report') {
      const btn = params.format === 'json' ? $('#exportJson') : $('#exportMd');
      if (btn) btn.click();
      return;
    }
    if (action === 'clear_local_data') {
      const btn = $('#clearLocal');
      if (btn) btn.click();
    }
  }
  async function aiPlan(command, systemPrompt) {
    let settings = {};
    try { settings = JSON.parse(localStorage.getItem('osint.ai') || '{}'); } catch { settings = {}; }
    const payload = {
      messages: [
        { role: 'system', content: systemPrompt },
        { role: 'user', content: `Comando utente: ${command}` },
      ],
      temperature: 0.1, max_tokens: 700,
      ...(settings.model ? { model: settings.model } : {}),
    };
    let data;
    if (settings.mode === 'proxy') {
      data = await api('/api/ai/chat', payload);
    } else {
      const endpoint = String(settings.endpoint || 'http://127.0.0.1:1234/v1').replace(/\/+$/, '');
      const res = await fetch(`${endpoint}/chat/completions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(settings.apiKey ? { Authorization: `Bearer ${settings.apiKey}` } : {}),
        },
        body: JSON.stringify(payload),
      });
      data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(`Motore IA locale: HTTP ${res.status}`);
    }
    const content = data && data.choices && data.choices[0] && data.choices[0].message
      ? String(data.choices[0].message.content || '') : '';
    const jsonText = content.replace(/^```(?:json)?/i, '').replace(/```$/, '').trim();
    return JSON.parse(jsonText);
  }
  async function run(command) {
    setStatus('Interpretazione comando…');
    $('#omniResults').innerHTML = '';
    const planned = await api('/api/omni/plan', { command });
    let plan = planned.plan;
    if (!plan) {
      setStatus('Parser locale: comando libero, chiedo il piano all IA locale configurata…');
      let aiJson;
      try {
        aiJson = await aiPlan(command, planned.systemPrompt);
      } catch (err) {
        throw new Error(`IA locale non raggiungibile (${err.message}). Collega LM Studio/MLX/Ollama nel pannello IA locale, oppure usa comandi diretti: "cerca example.com", "apri webcam", "crea caso Nome", "scarica manuale".`);
      }
      if (!aiJson.actions || !aiJson.actions.length) {
        throw new Error(aiJson.summary || 'Richiesta non eseguibile in ARGUS.');
      }
      plan = aiJson;
    }
    let confirmed = false;
    try {
      const executed = await api('/api/omni/execute', { plan, confirmed });
      renderResults(executed.plan, executed.results);
      setStatus('Comando eseguito. Evidenze e schede qui sotto, dettagli nei moduli.');
      return;
    } catch (err) {
      if (!err.data || err.data.code !== 'confirmation_required') throw err;
      const summary = err.data.plan.actions.map((a) =>
        `- ${a.action} ${JSON.stringify(a.params)}`).join('\n');
      if (!window.confirm(`Azioni mutative/sensibili da confermare:\n${summary}\n\nEseguire davvero?`)) {
        setStatus('Esecuzione annullata: nessuna azione mutativa eseguita.');
        return;
      }
      confirmed = true;
    }
    const executed = await api('/api/omni/execute', { plan, confirmed });
    renderResults(executed.plan, executed.results);
    setStatus('Comando eseguito dopo conferma.');
  }
  function init() {
    const form = $('#omniForm');
    if (!form || form.dataset.bound) return;
    form.dataset.bound = '1';
    renderHistory();
    document.querySelectorAll('[data-omni-example]').forEach((btn) => {
      btn.addEventListener('click', () => { $('#omniInput').value = btn.dataset.omniExample; $('#omniInput').focus(); });
    });
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const command = $('#omniInput').value.trim();
      if (!command) return;
      const btn = $('#omniBtn');
      btn.disabled = true;
      try {
        await run(command);
        saveHistory(command);
      } catch (err) {
        setStatus(err.message, true);
      } finally { btn.disabled = false; }
    });
  }
  window.ARGUS_OMNI = { init };
  document.addEventListener('DOMContentLoaded', init);
  const timer = setInterval(() => {
    const app = $('#appView');
    if (app && !app.hidden) { init(); clearInterval(timer); }
  }, 1000);
  setTimeout(() => clearInterval(timer), 60000);
})();
