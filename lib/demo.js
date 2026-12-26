'use strict';
/* Modalita DEMO pubblica sola lettura (v1.3).
   Attiva solo con ARGUS_DEMO=1 su un servizio separato: nessun login,
   ruolo observer demo, mutazioni bloccate server-side, chiavi reali mai
   usate (cfg() restituisce vuoto), ricerche pubbliche con rate limit. */

const DEMO_USER = Object.freeze({
  username: 'demo', role: 'observer', demo: true, mustChangePassword: false,
});

/* Ricerche guidate consentite in demo: query pubbliche e innocue. */
const DEMO_SEARCHES = Object.freeze([
  { query: 'example.com', type: 'domain', label: 'Dominio example.com' },
  { query: 'wikipedia.org', type: 'domain', label: 'Dominio wikipedia.org' },
  { query: '8.8.8.8', type: 'ip', label: 'IP pubblico 8.8.8.8' },
  { query: 'Piazza del Colosseo, Roma', type: 'address', label: 'Indirizzo Colosseo' },
  { query: '+39 06 12345678', type: 'phone', label: 'Telefono: analisi formale' },
  { query: 'AB123CD', type: 'plate', label: 'Targa: validazione formato' },
  { query: 'intelligenza artificiale Italia', type: 'news', label: 'Notizie IA in Italia' },
  { query: 'example.com', type: 'deep', label: 'Deep web: archivi example.com' },
  { query: 'Roma', type: 'news', label: 'Notizie Roma' },
]);

const DEMO_SEARCH_TYPES = new Set(['auto','name','company','phone','address','plate','domain','email','ip','username','object','news','deep','dark','exposure','social']);
function demoSearchAllowed(query, type) {
  // v1.3.1: ricerche pubbliche libere in demo (rate limit server, chiavi reali
  // mai usate, mutazioni bloccate). Prima solo esempi guidati: chi provava una
  // query propria riceveva un rifiuto e concludeva "non trova nulla".
  const q = String(query || '').trim();
  const t = String(type || 'auto').trim().toLowerCase();
  return q.length >= 2 && q.length <= 200 && DEMO_SEARCH_TYPES.has(t);
}

/* Endpoint consentiti in demo. Tutto il resto: 403.
   POST ammessi sono solo lettura/ricerca su fonti pubbliche. */
const DEMO_GET = new Set([
  '/api/session', '/api/config', '/api/dashboard', '/api/webcams',
  '/api/geocode', '/api/manual.pdf', '/api/exposure/optout',
  '/api/demo/examples',
]);
const DEMO_POST = new Set([
  '/api/search', '/api/cyber', '/api/companies', '/api/geo',
  '/api/media/verify', '/api/social/search', '/api/social/correlate',
  '/api/defense/ip', '/api/defense/analyze-log',
  '/api/exposure/email', '/api/exposure/domain',
  '/api/exposure/password-range', '/api/exposure/mentions',
  '/api/omni/plan', '/api/omni/execute', '/api/logout',
]);
function demoApiAllowed(method, pathname) {
  if (method === 'GET') return DEMO_GET.has(pathname);
  if (method === 'POST') return DEMO_POST.has(pathname);
  return false;
}

/* Azioni Omni eseguibili in demo: solo lettura/navigazione client.
   Mutazioni (casi, watchlist, utenti, chiavi, regole, cancellazioni): no. */
const DEMO_OMNI_ACTIONS = new Set([
  'search', 'cyber', 'companies', 'geo', 'social_search', 'defense_ip',
  'webcams', 'exposure_domain', 'exposure_mentions',
  'open_panel', 'download_manual',
]);
function demoOmniAllowed(plan) {
  if (!plan || !Array.isArray(plan.actions)) return false;
  if (plan.requiresConfirmation) return false;
  return plan.actions.every((a) => DEMO_OMNI_ACTIONS.has(a.action)
    && !(a.action === 'open_panel' && a.params && a.params.panel === 'backoffice')
    && !(a.action === 'search' && !demoSearchAllowed(a.params && a.params.query, a.params && a.params.type)));
}

/* Caso di esempio interamente fittizio: nessun dato personale reale. */
function demoExamples(nowIso) {
  const at = nowIso || new Date().toISOString();
  const saved = [
    {
      id: 'demo-1', query: 'example.com', title: 'example.com — dominio di esempio IANA',
      kind: 'fact', source: 'RDAP / DNS pubblico', sourceUrl: 'https://example.com',
      confidence: 95, confidenceReason: 'Dominio riservato alla documentazione (RFC 2606).',
      description: 'Scheda demo: in una ricerca vera qui trovi registrante redatto, nameserver e record DNS con fonte e data.',
      collectedAt: at, meta: { lat: 41.8902, lon: 12.4922, place: 'Roma (demo)' },
    },
    {
      id: 'demo-2', query: 'example.com', title: 'Certificati pubblici per example.com',
      kind: 'fact', source: 'Certificate Transparency (crt.sh)', sourceUrl: 'https://crt.sh',
      confidence: 90, confidenceReason: 'Log pubblici di trasparenza certificati.',
      description: 'Scheda demo cyber intelligence: sottodomini e certificati scoperti dai log CT.',
      collectedAt: at, meta: {},
    },
    {
      id: 'demo-3', query: 'Roma', title: 'Webcam pubblica: Colosseo',
      kind: 'fact', source: 'Catalogo webcam pubbliche', sourceUrl: null,
      confidence: 85, confidenceReason: 'Stream destinato alla visione pubblica.',
      description: 'Scheda demo geo: webcam pubblica intrecciata con posizioni note e notizie vicine.',
      collectedAt: at, meta: { lat: 41.8902, lon: 12.4922, place: 'Colosseo, Roma' },
    },
    {
      id: 'demo-4', query: 'example.com', title: 'Correlazione demo: dominio e certificato condividono il nome',
      kind: 'inference', source: 'Motore correlazioni ARGUS', sourceUrl: null,
      confidence: 72, confidenceReason: 'Segnale: stesso dominio nelle evidenze. Correlazione, non prova.',
      description: 'Scheda demo: ogni arco di correlazione mostra evidenze linkate, punti e spiegazione.',
      collectedAt: at, meta: {},
    },
  ];
  return {
    demo: true,
    banner: 'DEMO — dati di esempio, sola lettura',
    searches: DEMO_SEARCHES,
    caseName: 'Caso demo — verifica dominio di esempio',
    caseNotes: 'Caso interamente fittizio per provare ARGUS. Nessun dato personale reale. '
      + 'In demo le ricerche pubbliche sono libere con rate limit e le modifiche sono bloccate.',
    saved,
    audit: [{ at, query: 'example.com', type: 'domain', results: saved.length }],
    positions: [
      { label: 'Colosseo, Roma (demo)', lat: 41.8902, lon: 12.4922, at, source: 'Demo', confidence: 85 },
      { label: 'Piazza Venezia, Roma (demo)', lat: 41.8955, lon: 12.4823, at, source: 'Demo', confidence: 80 },
    ],
    timeline: [
      { at, title: 'Caso demo creato', detail: 'Dati fittizi caricati per la vetrina pubblica.' },
      { at, title: 'Schede di esempio salvate', detail: 'Dominio, certificati, webcam e correlazione.' },
    ],
    limits: [
      'Demo sola lettura: back office, utenti, chiavi API e database non sono accessibili.',
      'Ricerche pubbliche libere in demo, con rate limit anti-abuso.',
      'Nessuna chiave API reale viene usata in demo.',
    ],
  };
}

module.exports = {
  DEMO_USER, DEMO_SEARCHES, demoSearchAllowed,
  demoApiAllowed, demoOmniAllowed, DEMO_OMNI_ACTIONS, demoExamples,
};
