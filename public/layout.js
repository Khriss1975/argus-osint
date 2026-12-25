/* ARGUS v1.3 — layout ultrawide 49" + multi-schermo + sincronizzazione
   tra finestre (dashboard <-> pagina parti comuni /common).
   Nessun dato sensibile: solo preferenza layout e notifiche di cambio
   stato locale; i dati del caso restano nelle chiavi localStorage note. */
(function () {
  'use strict';
  var PREF_KEY = 'argus.layout.v1';
  var STATE_KEYS = ['argus.cases.v1', 'osint.saved', 'osint.audit', 'osint.caseName',
    'osint.caseNotes', 'argus.watchlist.v1', 'argus.alerts.v1', 'osint.correlations'];
  var sourceId = 'w-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
  var companion = null;
  var channel = null;
  try { if ('BroadcastChannel' in window) channel = new BroadcastChannel('argus-sync'); } catch (e) { channel = null; }

  function loadPrefs() {
    try {
      var p = JSON.parse(localStorage.getItem(PREF_KEY) || '{}');
      return { ultrawide: ['auto', 'on', 'off'].includes(p.ultrawide) ? p.ultrawide : 'auto', multi: p.multi === true };
    } catch (e) { return { ultrawide: 'auto', multi: false }; }
  }
  function savePrefs(p) { try { localStorage.setItem(PREF_KEY, JSON.stringify(p)); } catch (e) { /* quota */ } }
  function isUltrawideScreen() {
    var w = window.innerWidth || 0; var h = window.innerHeight || 1;
    return w >= 2560 && (w / h) >= 2.2; /* 32:9 = 3.56, 21:9 = 2.33 */
  }
  function ultrawideActive(prefs) {
    if (prefs.ultrawide === 'on') return true;
    if (prefs.ultrawide === 'off') return false;
    return isUltrawideScreen();
  }
  function setStatus(msg) {
    document.querySelectorAll('#layoutStatus').forEach(function (el) { el.textContent = msg || ''; });
  }
  function applyLayout() {
    var prefs = loadPrefs();
    var active = ultrawideActive(prefs);
    document.documentElement.classList.toggle('layout-ultrawide', active);
    document.querySelectorAll('[data-layout-ultrawide]').forEach(function (btn) {
      btn.setAttribute('aria-pressed', String(active));
      btn.textContent = active ? 'ULTRAWIDE 49″: ON' : 'ULTRAWIDE 49″';
      btn.title = prefs.ultrawide === 'auto'
        ? 'Layout ultrawide 49 pollici (32:9): automatico su schermi molto larghi, clicca per forzare'
        : 'Layout ultrawide 49 pollici (32:9) ' + (active ? 'forzato attivo' : 'disattivato') + ': clicca per cambiare';
    });
    document.querySelectorAll('[data-layout-multi]').forEach(function (btn) {
      var open = Boolean(companion && !companion.closed);
      btn.setAttribute('aria-pressed', String(open || prefs.multi));
      btn.textContent = open ? 'MULTI-SCHERMO: CHIUDI COMPAGNA' : 'MULTI-SCHERMO';
    });
    /* Leaflet/grafi devono ricalcolare le dimensioni dopo il cambio griglia. */
    setTimeout(function () { window.dispatchEvent(new Event('resize')); }, 60);
    return active;
  }
  function toggleUltrawide() {
    var prefs = loadPrefs();
    var active = ultrawideActive(prefs);
    prefs.ultrawide = active ? 'off' : 'on';
    savePrefs(prefs);
    applyLayout();
    setStatus(active
      ? 'Layout ultrawide disattivato (scelta salvata). Su un 49″ 32:9 puoi riattivarlo da questo pulsante.'
      : 'Layout ultrawide 49″ attivo: griglia multi-colonna, scelta salvata in questo browser.');
    broadcast({ type: 'layout' });
  }
  function companionUrl() {
    return window.location.pathname.indexOf('/common') === 0 ? '/' : '/common';
  }
  async function openMultiScreen() {
    if (companion && !companion.closed) {
      companion.close(); companion = null;
      var p0 = loadPrefs(); p0.multi = false; savePrefs(p0);
      applyLayout(); setStatus('Finestra compagna chiusa.');
      return;
    }
    var url = companionUrl();
    var features = 'popup=yes,width=1400,height=950';
    var note = '';
    /* Window Management API: posizionamento vero sul secondo monitor. */
    if (typeof window.getScreenDetails === 'function') {
      try {
        var details = await window.getScreenDetails();
        var screens = details.screens || [];
        var current = details.currentScreen;
        var target = screens.find(function (s) { return s !== current; }) || screens[1] || null;
        if (target) {
          features = 'popup=yes,left=' + Math.round(target.availLeft) + ',top=' + Math.round(target.availTop)
            + ',width=' + Math.round(target.availWidth) + ',height=' + Math.round(target.availHeight);
          note = 'Finestra compagna aperta sul secondo schermo rilevato (' + screens.length + ' schermi). Stato caso sincronizzato tra le finestre.';
        } else {
          note = 'Window Management API attiva ma rileva un solo schermo: apro la compagna come popup da trascinare sul secondo monitor.';
        }
      } catch (err) {
        note = 'Permesso multi-schermo negato o API non disponibile: apro la compagna come popup da trascinare sul secondo monitor (consenti "Gestione finestre" nel browser per il posizionamento automatico).';
      }
    } else {
      note = 'Questo browser non espone la Window Management API: apro la compagna come popup da trascinare sul secondo monitor. Stato sincronizzato via localStorage/BroadcastChannel.';
    }
    companion = window.open(url, 'argus-companion', features);
    if (!companion) {
      setStatus('Popup bloccato dal browser: consenti i popup per questo sito e riprova con MULTI-SCHERMO.');
      return;
    }
    var prefs = loadPrefs(); prefs.multi = true; savePrefs(prefs);
    applyLayout();
    setStatus(note + (url === '/common' ? ' Compagna: parti comuni; qui resta la dashboard.' : ' Compagna: dashboard; qui restano le parti comuni.'));
    broadcast({ type: 'layout' });
  }
  function broadcast(msg) {
    if (!channel) return;
    try { channel.postMessage(Object.assign({ source: sourceId, at: Date.now() }, msg || {})); } catch (e) { /* canale chiuso */ }
  }
  function notifyStateChanged() { broadcast({ type: 'state' }); }
  function onExternal(msg) {
    if (!msg || msg.source === sourceId) return;
    if (msg.type === 'layout') { applyLayout(); return; }
    if (msg.type === 'state') {
      window.dispatchEvent(new CustomEvent('argus:external-state'));
    }
  }
  if (channel) channel.addEventListener('message', function (e) { onExternal(e.data); });
  window.addEventListener('storage', function (e) {
    if (e.key === PREF_KEY) { applyLayout(); return; }
    if (STATE_KEYS.includes(e.key)) window.dispatchEvent(new CustomEvent('argus:external-state'));
  });
  var resizeTimer = null;
  window.addEventListener('resize', function () {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(function () {
      if (loadPrefs().ultrawide === 'auto') applyLayout();
    }, 180);
  });
  function bind() {
    document.querySelectorAll('[data-layout-ultrawide]').forEach(function (btn) {
      if (!btn.dataset.layoutBound) { btn.dataset.layoutBound = '1'; btn.addEventListener('click', toggleUltrawide); }
    });
    document.querySelectorAll('[data-layout-multi]').forEach(function (btn) {
      if (!btn.dataset.layoutBound) { btn.dataset.layoutBound = '1'; btn.addEventListener('click', openMultiScreen); }
    });
    applyLayout();
  }
  window.ARGUS_LAYOUT = {
    apply: applyLayout, toggleUltrawide: toggleUltrawide, openMultiScreen: openMultiScreen,
    notifyStateChanged: notifyStateChanged, isUltrawideScreen: isUltrawideScreen,
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bind, { once: true });
  else bind();
})();
