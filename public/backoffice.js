/* A.R.G.U.S. v1.2.1 — pagina separata back office (ruota dentata) + cambio password obbligatorio.
   Chiavi e password non vengono mai salvate in localStorage. */
(function () {
  'use strict';
  const $ = (sel) => document.querySelector(sel);
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
  let csrfToken = null;
  let currentUser = null;
  let state = null;

  async function api(path, options = {}) {
    const res = await fetch(path, {
      headers: {
        'Content-Type': 'application/json',
        ...(csrfToken ? { 'X-ARGUS-CSRF': csrfToken } : {}),
      },
      ...options,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }
  function setStatus(msg, isError) {
    const el = $('#backofficeStatus');
    if (el) { el.textContent = msg; el.classList.toggle('form-error', Boolean(isError)); }
  }
  function showSecretOnce(title, text) {
    const box = $('#backofficeSecretOnce');
    if (!box) return;
    box.hidden = false;
    box.innerHTML = `<strong>${esc(title)}</strong><p class="muted">Mostrato una sola volta. Copialo ora in un luogo sicuro: ARGUS non lo mostrera di nuovo.</p>`
      + `<textarea readonly rows="4" autocomplete="off">${esc(text)}</textarea>`
      + '<div class="case-actions"><button type="button" class="btn-ghost" id="boCopySecret">COPIA</button>'
      + '<button type="button" class="btn-ghost" id="boHideSecret">NASCONDI</button></div>';
    $('#boCopySecret').addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(text); setStatus('Copiato negli appunti.'); }
      catch { setStatus('Copia non riuscita: seleziona il testo manualmente.', true); }
    });
    $('#boHideSecret').addEventListener('click', () => { box.hidden = true; box.innerHTML = ''; });
  }

  function renderKeys() {
    const wrap = $('#backofficeKeys');
    if (!wrap || !state) return;
    wrap.innerHTML = state.keys.map((k) => `
      <article class="bo-key" data-name="${esc(k.name)}">
        <div class="bo-key-head">
          <strong>${esc(k.service)}</strong>
          <span class="status-pill">${k.configured ? `CONFIGURATA · ${esc(k.origin === 'env' ? 'ENV RENDER' : 'BACK OFFICE')}` : 'NON CONFIGURATA'}</span>
        </div>
        <p class="muted"><code>${esc(k.name)}</code> — ${esc(k.purpose)}. Costo: ${esc(k.cost)}.
        ${k.masked ? `Valore: <code>${esc(k.masked)}</code>.` : ''}
        <a href="${esc(k.url)}" target="_blank" rel="noopener noreferrer">Ottieni la chiave</a></p>
        <div class="bo-row">
          <input type="${k.secret ? 'password' : 'text'}" autocomplete="off" spellcheck="false"
            placeholder="${k.configured ? 'Nuovo valore per sostituire' : 'Incolla il valore'}" aria-label="Valore ${esc(k.name)}">
          <button type="button" class="btn-ghost" data-action="set">SALVA</button>
          <button type="button" class="btn-ghost" data-action="test" ${k.configured ? '' : 'disabled'}>TEST</button>
          <button type="button" class="btn-ghost danger" data-action="delete" ${k.runtime ? '' : 'disabled'}>ELIMINA RUNTIME</button>
        </div>
      </article>`).join('');
    wrap.querySelectorAll('.bo-key').forEach((card) => {
      const name = card.dataset.name;
      const input = card.querySelector('input');
      card.querySelector('[data-action="set"]').addEventListener('click', async () => {
        try {
          await api('/api/backoffice/keys/set', { method: 'POST', body: JSON.stringify({ name, value: input.value }) });
          input.value = '';
          setStatus(`${name} salvata nel back office e gia attiva per i connettori.`);
          await loadState();
        } catch (err) { setStatus(err.message, true); }
      });
      card.querySelector('[data-action="test"]').addEventListener('click', async () => {
        try {
          const r = await api('/api/backoffice/keys/test', { method: 'POST', body: JSON.stringify({ name }) });
          setStatus(`${name}: ${r.detail}`, !r.ok);
        } catch (err) { setStatus(err.message, true); }
      });
      card.querySelector('[data-action="delete"]').addEventListener('click', async () => {
        if (!window.confirm(`Eliminare il valore runtime di ${name}? Se esiste un valore env Render, tornera attivo quello.`)) return;
        try {
          const r = await api('/api/backoffice/keys/delete', { method: 'POST', body: JSON.stringify({ name, confirm: true }) });
          setStatus(r.fallbackEnv ? `${name}: runtime eliminato, attivo il valore env.` : `${name}: eliminata.`);
          await loadState();
        } catch (err) { setStatus(err.message, true); }
      });
    });
  }

  function renderUsers() {
    const wrap = $('#backofficeUsers');
    if (!wrap || !state) return;
    wrap.innerHTML = state.users.map((u) => `
      <article class="bo-user" data-username="${esc(u.username)}">
        <div class="bo-key-head">
          <strong>${esc(u.username)}</strong>
          <span class="status-pill">${esc(u.role.toUpperCase())} · ${esc(u.origin === 'env' ? 'ENV' : 'BACK OFFICE')}${u.disabled ? ' · DISABILITATO' : ''}${u.mustChangePassword ? ' · CAMBIO PW' : ''}${u.totp ? ' · 2FA' : ''}</span>
        </div>
        ${u.origin === 'env'
          ? '<p class="muted">Utente da variabile d ambiente: modificabile solo su Render Environment.</p>'
          : `<div class="bo-row">
              <select aria-label="Ruolo ${esc(u.username)}">
                ${['admin', 'analyst', 'observer'].map((r) => `<option value="${r}" ${r === u.role ? 'selected' : ''}>${r}</option>`).join('')}
              </select>
              <button type="button" class="btn-ghost" data-action="role">APPLICA RUOLO</button>
              <button type="button" class="btn-ghost" data-action="toggle">${u.disabled ? 'RIABILITA' : 'DISABILITA'}</button>
              <button type="button" class="btn-ghost" data-action="reset">RESET PASSWORD</button>
              <button type="button" class="btn-ghost" data-action="totp">${u.totp ? 'RIGENERA 2FA' : 'ATTIVA 2FA'}</button>
              ${u.totp ? '<button type="button" class="btn-ghost danger" data-action="totp-off">DISATTIVA 2FA</button>' : ''}
              <button type="button" class="btn-ghost danger" data-action="delete">ELIMINA</button>
            </div>
            <div class="bo-row bo-totp-verify" hidden>
              <input type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="Codice 2FA di verifica" aria-label="Codice 2FA">
              <button type="button" class="btn-ghost" data-action="totp-verify">VERIFICA E ATTIVA 2FA</button>
            </div>`}
      </article>`).join('');
    wrap.querySelectorAll('.bo-user').forEach((card) => {
      const username = card.dataset.username;
      const on = (action, fn) => {
        const btn = card.querySelector(`[data-action="${action}"]`);
        if (btn) btn.addEventListener('click', fn);
      };
      on('role', async () => {
        try {
          await api('/api/backoffice/users/update', {
            method: 'POST',
            body: JSON.stringify({ username, role: card.querySelector('select').value }),
          });
          setStatus(`Ruolo di ${username} aggiornato; sessioni revocate.`);
          await loadState();
        } catch (err) { setStatus(err.message, true); }
      });
      on('toggle', async () => {
        const u = state.users.find((x) => x.username === username);
        try {
          await api('/api/backoffice/users/update', {
            method: 'POST', body: JSON.stringify({ username, disabled: !u.disabled }),
          });
          setStatus(`${username} ${u.disabled ? 'riabilitato' : 'disabilitato'}; sessioni revocate.`);
          await loadState();
        } catch (err) { setStatus(err.message, true); }
      });
      on('reset', async () => {
        if (!window.confirm(`Reset password di ${username}? Le sue sessioni verranno revocate.`)) return;
        try {
          const r = await api('/api/backoffice/users/reset-password', {
            method: 'POST', body: JSON.stringify({ username }),
          });
          showSecretOnce(`Password temporanea di ${username}`, r.temporaryPassword);
          await loadState();
        } catch (err) { setStatus(err.message, true); }
      });
      on('totp', async () => {
        try {
          const r = await api('/api/backoffice/users/totp/setup', {
            method: 'POST', body: JSON.stringify({ username }),
          });
          showSecretOnce(`Setup 2FA di ${username}: secret e URI otpauth`,
            `Secret: ${r.secret}\nURI: ${r.otpauthUrl}\nInseriscili nell app authenticator, poi verifica con un codice qui sotto.`);
          card.querySelector('.bo-totp-verify').hidden = false;
        } catch (err) { setStatus(err.message, true); }
      });
      on('totp-verify', async () => {
        try {
          const code = card.querySelector('.bo-totp-verify input').value.trim();
          await api('/api/backoffice/users/totp/verify', {
            method: 'POST', body: JSON.stringify({ username, code }),
          });
          setStatus(`2FA attiva per ${username}.`);
          await loadState();
        } catch (err) { setStatus(err.message, true); }
      });
      on('totp-off', async () => {
        if (!window.confirm(`Disattivare la 2FA di ${username}?`)) return;
        try {
          await api('/api/backoffice/users/totp/disable', {
            method: 'POST', body: JSON.stringify({ username, confirm: true }),
          });
          setStatus(`2FA disattivata per ${username}; sessioni revocate.`);
          await loadState();
        } catch (err) { setStatus(err.message, true); }
      });
      on('delete', async () => {
        if (!window.confirm(`Eliminare definitivamente l utente ${username}?`)) return;
        try {
          await api('/api/backoffice/users/delete', {
            method: 'POST', body: JSON.stringify({ username, confirm: true }),
          });
          setStatus(`Utente ${username} eliminato; sessioni revocate.`);
          await loadState();
        } catch (err) { setStatus(err.message, true); }
      });
    });
  }

  function renderState() {
    if (!state) return;
    const sys = $('#backofficeSystem');
    if (sys) {
      sys.innerHTML = `<p><strong>Versione ${esc(state.version)}</strong> · uptime processo ${esc(state.uptimeSeconds)}s · `
        + `chiavi configurate ${esc(state.counts.keysConfigured)} (runtime ${esc(state.counts.keysRuntime)}) · `
        + `utenti ${esc(state.counts.users)} (runtime ${esc(state.counts.usersRuntime)})</p>`
        + `<p class="bo-warning">${esc(state.persistence.warning)}</p>`
        + `<p class="muted">Precedenza: ${esc(state.precedence)}</p>`
        + (state.persistence.error ? `<p class="form-error">${esc(state.persistence.error)}</p>` : '');
    }
    const audit = $('#backofficeAudit');
    if (audit) {
      audit.innerHTML = state.audit.length
        ? state.audit.map((a) => `<li>${esc(a.at)} · ${esc(a.event)} · ${esc(a.actor || '-')} · ${esc(a.detail || '')}</li>`).join('')
        : '<li class="muted">Nessun evento back office in questo processo.</li>';
    }
    const db = $('#backofficeDatabase');
    if (db && state.database) {
      const d = state.database;
      db.innerHTML = `<p><strong>Database:</strong> ${d.connected ? 'COLLEGATO' : 'non collegato'}`
        + `${d.config ? ` · ${esc(d.config.type)} ${esc(d.config.host)}:${esc(d.config.port)}/${esc(d.config.database)} utente ${esc(d.config.user)} SSL ${esc(d.config.ssl)} origine ${esc(d.config.origin || d.origin || '-')}` : ''}</p>`
        + `<p class="muted">${esc(d.note || '')} Chiave cifratura dedicata (ARGUS_ENCRYPTION_KEY): ${d.encryptionKeyConfigured ? 'configurata' : 'non configurata, derivata dal segreto server'}.</p>`
        + (d.lastError ? `<p class="form-error">Ultimo errore DB: ${esc(d.lastError)}</p>` : '')
        + (d.connected ? '' : '<p class="bo-warning">Senza database collegato, su Render Free utenti e chiavi runtime si perdono al riavvio.</p>');
    }
    renderKeys();
    renderUsers();
  }
  async function loadState() {
    state = await api('/api/backoffice/state');
    renderState();
  }

  function bindCreateUser() {
    const form = $('#backofficeCreateUser');
    if (!form || form.dataset.bound) return;
    form.dataset.bound = '1';
    const pw = $('#boNewPassword');
    const strength = $('#boPasswordStrength');
    const updateStrength = () => {
      const v = pw.value;
      let score = 0;
      if (v.length >= 12) score += 1;
      if (v.length >= 16) score += 1;
      if (/[a-z]/.test(v) && /[A-Z]/.test(v)) score += 1;
      if (/\d/.test(v) && /[^A-Za-z0-9]/.test(v)) score += 1;
      strength.textContent = v
        ? `Forza password: ${['debole', 'sufficiente', 'buona', 'forte', 'eccellente'][score]} (minimo 12 caratteri; cambio obbligatorio al primo accesso)`
        : '';
    };
    pw.addEventListener('input', updateStrength);
    $('#boGeneratePassword').addEventListener('click', () => {
      const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#%*-_';
      const bytes = new Uint8Array(20);
      crypto.getRandomValues(bytes);
      pw.value = [...bytes].map((b) => alphabet[b % alphabet.length]).join('');
      pw.type = 'text';
      updateStrength();
      setStatus('Password generata localmente: comunicala all utente fuori da ARGUS, dovra cambiarla al primo accesso.');
    });
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const r = await api('/api/backoffice/users/create', {
          method: 'POST',
          body: JSON.stringify({
            username: $('#boNewUsername').value.trim(),
            password: pw.value,
            role: $('#boNewRole').value,
          }),
        });
        setStatus(`Utente ${r.user.username} creato (${r.user.role}). Al primo accesso dovra cambiare password.`);
        form.reset(); pw.type = 'password'; updateStrength();
        await loadState();
      } catch (err) { setStatus(err.message, true); }
    });
  }
  function bindExportImport() {
    const exp = $('#boExport');
    if (exp && !exp.dataset.bound) {
      exp.dataset.bound = '1';
      exp.addEventListener('click', async () => {
        if (!window.confirm('L export contiene chiavi API in chiaro e hash utenti. Generarlo solo per incollarlo in Render Environment. Continuare?')) return;
        try {
          const r = await api('/api/backoffice/export', { method: 'POST', body: JSON.stringify({ confirm: true }) });
          showSecretOnce('Configurazione per Render Environment (contiene segreti)',
            `${r.envText}\n\n# Nota: ${r.note}`);
          const blob = new Blob([r.envText], { type: 'text/plain' });
          const a = document.createElement('a');
          a.href = URL.createObjectURL(blob);
          a.download = 'argus-render-env.txt';
          a.click();
          URL.revokeObjectURL(a.href);
          setStatus('Export generato e scaricato localmente. Incollalo in Render Environment e cancella il file.');
        } catch (err) { setStatus(err.message, true); }
      });
    }
    const imp = $('#boImportFile');
    if (imp && !imp.dataset.bound) {
      imp.dataset.bound = '1';
      imp.addEventListener('change', async () => {
        const file = imp.files && imp.files[0];
        if (!file) return;
        try {
          const text = await file.text();
          const keys = {}; let users = [];
          for (const line of text.split(/\r?\n/)) {
            const m = line.match(/^([A-Z][A-Z0-9_]*)=(.*)$/);
            if (!m) continue;
            if (m[1] === 'ARGUS_USERS_JSON') {
              try { users = JSON.parse(m[2]); } catch { throw new Error('ARGUS_USERS_JSON nel file non e JSON valido.'); }
            } else keys[m[1]] = m[2];
          }
          if (!window.confirm(`Importare ${Object.keys(keys).length} chiavi e ${Array.isArray(users) ? users.length : 0} utenti nel back office runtime?`)) return;
          const r = await api('/api/backoffice/import', {
            method: 'POST', body: JSON.stringify({ confirm: true, keys, users }),
          });
          setStatus(`Import completato: ${r.importedKeys} chiavi, ${r.importedUsers} utenti${r.skipped.length ? `; scartati: ${r.skipped.join(', ')}` : ''}.`);
          await loadState();
        } catch (err) { setStatus(err.message, true); }
        imp.value = '';
      });
    }
  }

  function dbPayload() {
    const conn = $('#boDbConn').value.trim();
    if (conn) return { connectionString: conn };
    return {
      type: $('#boDbType').value, host: $('#boDbHost').value.trim(),
      port: Number($('#boDbPort').value) || undefined,
      database: $('#boDbName').value.trim(), user: $('#boDbUser').value.trim(),
      password: $('#boDbPassword').value, ssl: $('#boDbSsl').value,
    };
  }
  function bindDatabase() {
    const form = $('#backofficeDbForm');
    if (!form || form.dataset.bound) return;
    form.dataset.bound = '1';
    $('#boDbTest').addEventListener('click', async () => {
      try {
        const r = await api('/api/backoffice/database/test', { method: 'POST', body: JSON.stringify(dbPayload()) });
        setStatus(r.detail);
      } catch (err) { setStatus(err.message, true); }
    });
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const r = await api('/api/backoffice/database/save', { method: 'POST', body: JSON.stringify(dbPayload()) });
        $('#boDbPassword').value = ''; $('#boDbConn').value = '';
        setStatus(r.detail + (r.envPrecedence ? ' Nota: env DATABASE_URL ha precedenza sul runtime.' : ''));
        await loadState();
      } catch (err) { setStatus(err.message, true); }
    });
    $('#boDbInit').addEventListener('click', async () => {
      try {
        const r = await api('/api/backoffice/database/init', { method: 'POST', body: '{}' });
        setStatus(r.detail);
        await loadState();
      } catch (err) { setStatus(err.message, true); }
    });
    $('#boDbDisconnect').addEventListener('click', async () => {
      if (!window.confirm('Disconnettere il database ed eliminare la configurazione runtime? I dati gia nel DB restano li.')) return;
      try {
        const r = await api('/api/backoffice/database/disconnect', {
          method: 'POST', body: JSON.stringify({ confirm: true }),
        });
        setStatus(r.detail);
        await loadState();
      } catch (err) { setStatus(err.message, true); }
    });
  }
  function showMustChange() {
    let overlay = $('#mustChangeOverlay');
    if (!overlay) {
      overlay = document.createElement('section');
      overlay.id = 'mustChangeOverlay';
      overlay.className = 'login-view must-change';
      overlay.innerHTML = `<form id="mustChangeForm" class="login-card panel">
        <h2>Cambio password obbligatorio</h2>
        <p class="muted">Primo accesso con password temporanea: imposta la tua password definitiva (minimo 12 caratteri) per sbloccare ARGUS.</p>
        <label for="mcCurrent">Password temporanea attuale</label>
        <input id="mcCurrent" type="password" autocomplete="current-password" required>
        <label for="mcNew">Nuova password</label>
        <input id="mcNew" type="password" autocomplete="new-password" required minlength="12">
        <label for="mcConfirm">Ripeti nuova password</label>
        <input id="mcConfirm" type="password" autocomplete="new-password" required minlength="12">
        <button type="submit" class="btn-primary">IMPOSTA NUOVA PASSWORD</button>
        <p class="form-error" id="mcError" role="alert"></p>
      </form>`;
      document.body.appendChild(overlay);
      $('#mustChangeForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const err = $('#mcError');
        if ($('#mcNew').value !== $('#mcConfirm').value) {
          err.textContent = 'Le due nuove password non coincidono.';
          return;
        }
        try {
          await api('/api/account/change-password', {
            method: 'POST',
            body: JSON.stringify({
              currentPassword: $('#mcCurrent').value,
              newPassword: $('#mcNew').value,
            }),
          });
          overlay.remove();
          window.location.reload();
        } catch (ex) { err.textContent = ex.message; }
      });
    }
    overlay.hidden = false;
  }

  async function init() {
    try {
      const session = await api('/api/session');
      currentUser = session.user || null;
      csrfToken = session.csrfToken || null;
    } catch { return; }
    if (currentUser && currentUser.mustChangePassword) showMustChange();
    const isAdmin = Boolean(currentUser && currentUser.role === 'admin');
    const gear = $('#backofficeGear');
    if (gear) gear.hidden = !isAdmin;
    const logout = $('#boLogoutBtn');
    if (logout && !logout.dataset.bound) {
      logout.dataset.bound = '1';
      logout.addEventListener('click', async () => {
        await api('/api/logout', { method: 'POST', body: '{}' }).catch(() => {});
        window.location.href = '/';
      });
    }
    const panel = $('#backofficePanel');
    if (!panel) return; // dashboard: qui servono solo CSRF, gear e cambio password
    if (!isAdmin) {
      panel.hidden = true;
      const denied = $('#backofficeDenied');
      if (denied) {
        denied.hidden = false;
        denied.textContent = 'Back office riservato agli admin: il tuo ruolo non consente l accesso.';
      }
      return;
    }
    panel.hidden = false;
    bindCreateUser();
    bindExportImport();
    bindDatabase();
    try { await loadState(); } catch (err) { setStatus(err.message, true); }
  }
  window.ARGUS_BACKOFFICE = { init, getCsrf: () => csrfToken };
  document.addEventListener('DOMContentLoaded', () => { init(); });
  // app.js chiama init dopo il login tramite showApp se disponibile.
  const timer = setInterval(() => {
    const app = $('#appView');
    if (app && !app.hidden && !state && currentUser === null) init();
    if (state) clearInterval(timer);
  }, 1500);
  setTimeout(() => clearInterval(timer), 60000);
})();
