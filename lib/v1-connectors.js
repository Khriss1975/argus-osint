'use strict';
/**
 * ARGUS v1.2 — connettori OSINT leciti (solo fonti pubbliche/ufficiali).
 *
 * Regole applicate in questo modulo:
 * - niente scraping, doxxing, fughe di dati, profili privati o scansioni intrusive;
 * - fetch server-side SOLO verso host fissi in allowlist (oppure base override da
 *   variabile d'ambiente, solo HTTPS o HTTP su loopback, pensata per i test);
 * - l'URL fornito dall'utente non viene mai fetchato direttamente (anti-SSRF):
 *   viene solo passato come parametro a host fissi (es. Wayback CDX);
 * - timeout, limite risposta 6 MB letto in streaming, redirect manuali con
 *   validazione dell'host di destinazione, cache con TTL e potatura;
 * - chiavi API solo da variabili d'ambiente, mai registrate né restituite;
 * - i "pivot" sono semplici link di approfondimento: confidence 0, non sono
 *   evidenze. Errori e limiti sono dichiarati, i risultati non sono mai inventati.
 *
 * Formato risultato compatibile con il resto di ARGUS:
 * {id,title,kind,source,sourceUrl,collectedAt,publishedAt,confidence,
 *  confidenceReason,description,meta}
 */

const crypto = require('node:crypto');
const net = require('node:net');

const USER_AGENT = 'ARGUS-OSINT/1.2';
const MAX_RESPONSE_BYTES = 6 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 12000;
const MAX_REDIRECTS = 3;
const CACHE_MAX_ENTRIES = 300;
const DEFAULT_CACHE_TTL_MS = 5 * 60 * 1000;

/** Host fissi verso cui è consentito il fetch server-side. */
const ALLOWED_HOSTS = new Set([
  'crt.sh',
  'api.mnemonic.no',
  'www.cisa.gov',
  'services.nvd.nist.gov',
  'api.gleif.org',
  'api.opencorporates.com',
  'api.ted.europa.eu',
  'api.open-meteo.com',
  'opensky-network.org',
  'nominatim.openstreetmap.org',
  'web.archive.org',
  'factchecktools.googleapis.com',
  'urlhaus-api.abuse.ch',
  'threatfox-api.abuse.ch',
  'checkurl.phishtank.com',
  'safebrowsing.googleapis.com',
]);

/** Basi di default e rispettiva variabile d'ambiente di override (per i test). */
const BASES = {
  crtSh: { env: 'CRT_SH_BASE_URL', fallback: 'https://crt.sh' },
  mnemonic: { env: 'MNEMONIC_PDNS_BASE_URL', fallback: 'https://api.mnemonic.no' },
  nvd: { env: 'NVD_BASE_URL', fallback: 'https://services.nvd.nist.gov' },
  gleif: { env: 'GLEIF_BASE_URL', fallback: 'https://api.gleif.org' },
  ted: { env: 'TED_BASE_URL', fallback: 'https://api.ted.europa.eu' },
  openMeteo: { env: 'OPEN_METEO_BASE_URL', fallback: 'https://api.open-meteo.com' },
  openSky: { env: 'OPENSKY_BASE_URL', fallback: 'https://opensky-network.org' },
  wayback: { env: 'WAYBACK_BASE_URL', fallback: 'https://web.archive.org' },
  nominatim: { env: 'NOMINATIM_BASE_URL', fallback: 'https://nominatim.openstreetmap.org' },
  factCheck: { env: 'FACTCHECK_BASE_URL', fallback: 'https://factchecktools.googleapis.com' },
};
const KEV_DEFAULT_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

/** Chiavi opzionali lette solo dall'ambiente. */
const KEY_ENVS = [
  'NVD_API_KEY',
  'URLHAUS_AUTH_KEY',
  'THREATFOX_AUTH_KEY',
  'PHISHTANK_APP_KEY',
  'GOOGLE_SAFE_BROWSING_API_KEY',
  'OPENCORPORATES_API_KEY',
  'FACTCHECK_API_KEY',
  'OPENSKY_USERNAME',
  'OPENSKY_PASSWORD',
];

function nowIso() {
  return new Date().toISOString();
}

let keyProvider = null;
function setKeyProvider(fn) { keyProvider = typeof fn === 'function' ? fn : null; }
function envValue(name) {
  if (keyProvider && KEY_ENVS.includes(name)) {
    const provided = keyProvider(name);
    if (typeof provided === 'string' && provided.trim() !== '') return provided.trim();
    if (provided === '') return null;
  }
  const v = process.env[name];
  return typeof v === 'string' && v.trim() !== '' ? v.trim() : null;
}

function isLoopbackHostname(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  return h === 'localhost' || h === '::1' || h === '127.0.0.1' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h);
}

/**
 * True se hostname/IP è privato, riservato, loopback, link-local o comunque
 * non pubblico. Accetta hostname nudo, IP (v4/v6, anche con parentesi) o URL.
 * Blocca anche codifiche numeriche alternative (decimale, esadecimale, ottale).
 */
function isPrivateHostnameOrIp(input) {
  if (input == null) return true;
  let host = String(input).trim().toLowerCase();
  if (!host) return true;
  if (host.includes('://')) {
    try { host = new URL(host).hostname.toLowerCase(); } catch { return true; }
  }
  host = host.replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!host) return true;
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  if (/\.(local|internal|home|lan|intranet|corp|invalid|test|example|onion)$/.test(host)) return true;
  if (!host.includes('.') && !host.includes(':')) return true; // nome singolo: non pubblico

  // Codifiche numeriche alternative di IPv4: 2130706433, 0x7f000001, 0177.0.0.1
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/.test(host)) return true;
  if (/^0\d+(\.\d+){0,3}$/.test(host)) return true;

  const ipVersion = net.isIP(host);
  if (ipVersion === 4) {
    const [a, b] = host.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // link-local
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0) return true; // 192.0.0.0/24 riservato (incl. TEST-NET-1 192.0.2.0)
    if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
    if (a === 198 && b === 51) return true; // TEST-NET-2
    if (a === 203 && b === 0) return true; // TEST-NET-3
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast / riservato / broadcast
    return false;
  }
  if (ipVersion === 6) {
    const h = host;
    if (h === '::' || h === '::1') return true;
    if (h.startsWith('::ffff:')) {
      const mapped = h.slice('::ffff:'.length);
      if (net.isIP(mapped) === 4) return isPrivateHostnameOrIp(mapped);
      return true;
    }
    const first = parseInt(h.split(':')[0] || '0', 16);
    if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
    if ((first & 0xff00) === 0xff00) return true; // multicast
    if (h.startsWith('2001:db8')) return true; // documentazione
    return false;
  }
  // Hostname DNS: pubblico in linea di principio (la risoluzione non viene forzata qui).
  return false;
}

/** Valida una base override: solo HTTPS, oppure HTTP su loopback (test locali). */
function validateOverrideUrl(raw, envName) {
  let url;
  try { url = new URL(raw); } catch {
    throw new Error(`Base override ${envName} non valida: URL non interpretabile.`);
  }
  if (url.username || url.password) {
    throw new Error(`Base override ${envName} non valida: credenziali nell'URL non ammesse.`);
  }
  const okHttps = url.protocol === 'https:';
  const okLoopbackHttp = url.protocol === 'http:' && isLoopbackHostname(url.hostname);
  if (!okHttps && !okLoopbackHttp) {
    throw new Error(`Base override ${envName} rifiutata: ammesso solo HTTPS oppure HTTP su loopback.`);
  }
  return url;
}

/** Base effettiva per un connettore (letta a ogni chiamata: test e deploy la impostano via env). */
function getBase(name) {
  const cfg = BASES[name];
  const override = envValue(cfg.env);
  if (!override) return cfg.fallback;
  const url = validateOverrideUrl(override, cfg.env);
  return url.toString().replace(/\/+$/, '');
}

function getKevUrl() {
  const override = envValue('CISA_KEV_URL');
  if (!override) return KEV_DEFAULT_URL;
  return validateOverrideUrl(override, 'CISA_KEV_URL').toString();
}

/** Host aggiuntivi ammessi perché configurati dall'operatore via base override. */
function overrideHosts() {
  const hosts = new Set();
  for (const cfg of Object.values(BASES)) {
    const raw = envValue(cfg.env);
    if (!raw) continue;
    try { hosts.add(validateOverrideUrl(raw, cfg.env).hostname.toLowerCase()); } catch { /* segnalato all'uso */ }
  }
  const kev = envValue('CISA_KEV_URL');
  if (kev) {
    try { hosts.add(validateOverrideUrl(kev, 'CISA_KEV_URL').hostname.toLowerCase()); } catch { /* idem */ }
  }
  return hosts;
}

function hostAllowed(hostname) {
  const h = String(hostname || '').toLowerCase();
  if (!h) return false;
  if (ALLOWED_HOSTS.has(h)) return true;
  for (const allowed of ALLOWED_HOSTS) {
    if (h.endsWith('.' + allowed)) return true; // sottodominio di host in allowlist
  }
  return overrideHosts().has(h);
}

/**
 * Valida un URL destinato al fetch server-side: protocollo HTTPS (HTTP solo
 * loopback per i mock di test) e host in allowlist/override. Altrimenti errore.
 */
function assertFetchable(url, initialUrl) {
  const okHttps = url.protocol === 'https:';
  const okLoopbackHttp = url.protocol === 'http:' && isLoopbackHostname(url.hostname);
  if (!okHttps && !okLoopbackHttp) {
    throw new Error(`Fetch bloccato: protocollo non ammesso (${url.protocol}) verso ${url.hostname}.`);
  }
  if (url.username || url.password) throw new Error('Fetch bloccato: credenziali nell\'URL non ammesse.');
  const sameOriginAsInitial = initialUrl && url.origin === initialUrl.origin;
  if (!sameOriginAsInitial && !hostAllowed(url.hostname)) {
    throw new Error(`Fetch bloccato: host ${url.hostname} non è nella allowlist ARGUS.`);
  }
  return url;
}

/* ---------------- Cache con TTL e potatura ---------------- */

const cache = new Map(); // chiave = hash (mai URL con chiavi in chiaro) -> {expiresAt, value}

function pruneCache(now = Date.now()) {
  for (const [key, entry] of cache) {
    if (entry.expiresAt <= now) cache.delete(key);
  }
  while (cache.size > CACHE_MAX_ENTRIES) {
    const oldest = cache.keys().next().value;
    if (oldest === undefined) break;
    cache.delete(oldest);
  }
}

function cacheKey(method, url, body, headers) {
  const h = crypto.createHash('sha256');
  h.update(method + '\n' + url + '\n' + (body || ''));
  // Le intestazioni di autenticazione partecipano solo come hash.
  const authBits = Object.entries(headers || {})
    .filter(([k]) => /auth|api|key|token/i.test(k))
    .map(([k, v]) => k.toLowerCase() + '=' + v)
    .sort()
    .join('\n');
  if (authBits) h.update('\n' + authBits);
  return h.digest('hex');
}

/* ---------------- Fetch sicuro ---------------- */

async function readBodyLimited(response, maxBytes) {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new Error(`Risposta troppo grande: content-length ${declared} byte oltre il limite di ${maxBytes} byte.`);
  }
  if (response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch { /* già chiusa */ }
        throw new Error(`Risposta troppo grande: superato il limite di ${maxBytes} byte in streaming.`);
      }
      chunks.push(Buffer.from(value));
    }
    return Buffer.concat(chunks).toString('utf8');
  }
  const buf = Buffer.from(await response.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    throw new Error(`Risposta troppo grande: ${buf.byteLength} byte oltre il limite di ${maxBytes} byte.`);
  }
  return buf.toString('utf8');
}

function sanitizeSnippet(text) {
  let out = String(text || '').replace(/\s+/g, ' ').trim().slice(0, 200);
  for (const name of KEY_ENVS) {
    const v = envValue(name);
    if (v && out.includes(v)) out = out.split(v).join('[chiave rimossa]');
  }
  return out;
}

/**
 * GET/POST JSON verso host allowlist, con timeout, redirect manuali validati,
 * limite 6 MB in streaming e cache TTL. Restituisce {data,status,finalUrl,fromCache}.
 */
async function fetchJson(rawUrl, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const headers = Object.assign(
    { 'User-Agent': USER_AGENT, Accept: 'application/json' },
    options.headers || {}
  );
  let body = null;
  if (options.body !== undefined && options.body !== null) {
    if (typeof options.body === 'string') {
      body = options.body;
    } else if (options.form) {
      body = new URLSearchParams(options.body).toString();
      headers['Content-Type'] = headers['Content-Type'] || 'application/x-www-form-urlencoded';
    } else {
      body = JSON.stringify(options.body);
      headers['Content-Type'] = headers['Content-Type'] || 'application/json';
    }
  }
  const ttlMs = options.ttlMs == null ? DEFAULT_CACHE_TTL_MS : options.ttlMs;
  const timeoutMs = options.timeoutMs || DEFAULT_TIMEOUT_MS;

  let url;
  try { url = new URL(rawUrl); } catch { throw new Error('URL di fetch non valido.'); }
  assertFetchable(url, null);

  const key = cacheKey(method, url.toString(), body, headers);
  if (ttlMs > 0) {
    pruneCache();
    const hit = cache.get(key);
    if (hit && hit.expiresAt > Date.now()) {
      return { data: hit.value.data, status: hit.value.status, finalUrl: hit.value.finalUrl, fromCache: true };
    }
    if (hit) cache.delete(key);
  }

  let current = url;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let response;
    try {
      response = await fetch(current.toString(), {
        method,
        headers,
        body: method === 'GET' || method === 'HEAD' ? undefined : body,
        redirect: 'manual',
        signal: controller.signal,
      });
    } catch (err) {
      if (err && err.name === 'AbortError') {
        throw new Error(`Timeout dopo ${timeoutMs} ms contattando ${current.hostname}.`);
      }
      throw new Error(`Errore di rete contattando ${current.hostname}: ${sanitizeSnippet(err && err.message)}`);
    } finally {
      clearTimeout(timer);
    }

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      if (!location) throw new Error(`Redirect HTTP ${response.status} senza intestazione Location da ${current.hostname}.`);
      if (hop === MAX_REDIRECTS) throw new Error(`Troppi redirect (oltre ${MAX_REDIRECTS}) partendo da ${url.hostname}.`);
      let next;
      try { next = new URL(location, current); } catch { throw new Error('Redirect con Location non valida: bloccato.'); }
      assertFetchable(next, url); // host finale deve restare in allowlist/override
      current = next;
      continue;
    }

    const text = await readBodyLimited(response, MAX_RESPONSE_BYTES);
    if (!response.ok) {
      const snippet = sanitizeSnippet(text);
      throw new Error(`HTTP ${response.status} da ${current.hostname}${snippet ? ': ' + snippet : ''}`);
    }
    let data;
    try { data = JSON.parse(text); } catch {
      throw new Error(`Risposta non JSON da ${current.hostname} (HTTP ${response.status}).`);
    }
    const result = { data, status: response.status, finalUrl: current.toString(), fromCache: false };
    if (ttlMs > 0) {
      pruneCache();
      cache.set(key, { expiresAt: Date.now() + ttlMs, value: result });
      pruneCache();
    }
    return result;
  }
  throw new Error('Fetch interrotto: redirect non risolti.');
}

/* ---------------- Formato risultato ---------------- */

function stableId(prefix, seed) {
  const hash = crypto.createHash('sha256').update(String(seed)).digest('hex').slice(0, 16);
  return `${prefix}-${hash}`;
}

function makeResult(fields) {
  const specificKind = fields.kind || 'risultato';
  const rawConfidence = typeof fields.confidence === 'number' && Number.isFinite(fields.confidence)
    ? fields.confidence : 0;
  // Modello ARGUS esistente: confidenza percentuale 0-100, tipo fact/inference/pivot.
  const confidence = Math.max(0, Math.min(100,
    Math.round(rawConfidence <= 1 ? rawConfidence * 100 : rawConfidence)));
  const kind = specificKind === 'pivot' ? 'pivot'
    : (specificKind === 'inference' || confidence < 60 ? 'inference' : 'fact');
  return {
    id: fields.id || stableId(specificKind, (fields.source || '') + '|' + (fields.title || '') + '|' + (fields.sourceUrl || '')),
    title: fields.title || '(senza titolo)',
    kind,
    source: fields.source || 'Fonte non indicata',
    sourceUrl: fields.sourceUrl || null,
    collectedAt: fields.collectedAt || nowIso(),
    publishedAt: fields.publishedAt && !Number.isNaN(Date.parse(fields.publishedAt)) ? fields.publishedAt : null,
    confidence,
    confidenceReason: fields.confidenceReason || '',
    description: fields.description || '',
    meta: Object.assign({ typeSpecific: specificKind }, fields.meta || {}),
  };
}

/** Pivot: link di approfondimento manuale. Confidence sempre 0, non è un'evidenza. */
function pivotResult({ title, source, sourceUrl, description, meta }) {
  return makeResult({
    title,
    kind: 'pivot',
    source,
    sourceUrl,
    publishedAt: null,
    confidence: 0,
    confidenceReason: 'Pivot: link da aprire e verificare manualmente, nessuna evidenza raccolta dal server.',
    description,
    meta: Object.assign({ pivot: true }, meta || {}),
  });
}

function connectorStatus(name, status, detail) {
  return { name, status, detail };
}

function baseReturn({ query, kind, results, connectors, limits, ok = true, extra = {} }) {
  const pivots = results.filter((r) => r.kind === 'pivot').length;
  const evidenze = results.length - pivots;
  return Object.assign({
    ok,
    query,
    kind,
    collectedAt: nowIso(),
    results,
    connectors,
    limits,
    summary: ok
      ? `Raccolte ${evidenze} evidenze da fonti pubbliche/ufficiali e ${pivots} pivot di approfondimento (confidence 0). Verificare sempre alla fonte prima di trarre conclusioni.`
      : 'Richiesta non valida o non eseguibile: nessun risultato inventato, controllare i limiti dichiarati.',
  }, extra);
}

function normalizeText(value) {
  return String(value || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

function truncate(text, max = 600) {
  const s = String(text || '').replace(/\s+/g, ' ').trim();
  return s.length > max ? s.slice(0, max - 1) + '…' : s;
}

/* ---------------- Mapper puri (testabili senza rete) ---------------- */

/**
 * crt.sh: aggrega i certificati per hostname (dedupe sottodomini e certificati).
 * data: array JSON di crt.sh. Restituisce un risultato per hostname, max 50.
 */
function mapCrtSh(data, domain) {
  if (!Array.isArray(data)) return [];
  const collectedAt = nowIso();
  const byHost = new Map();
  const certIds = new Set();
  for (const cert of data) {
    if (!cert || typeof cert !== 'object') continue;
    if (cert.id != null) {
      if (certIds.has(cert.id)) continue; // certificato duplicato
      certIds.add(cert.id);
    }
    const names = String(cert.name_value || cert.common_name || '')
      .split(/\r?\n/)
      .map((n) => n.trim().toLowerCase())
      .filter(Boolean);
    for (const rawName of names) {
      const wildcard = rawName.startsWith('*.');
      const host = rawName.replace(/^\*\./, '').replace(/\.$/, '');
      if (!host || host.includes(' ')) continue;
      let entry = byHost.get(host);
      if (!entry) {
        entry = { host, wildcard: false, certificati: 0, issuers: new Set(), notBefore: null, notAfter: null, ultimoCertificatoId: null };
        byHost.set(host, entry);
      }
      entry.wildcard = entry.wildcard || wildcard;
      entry.certificati += 1;
      if (cert.issuer_name) entry.issuers.add(String(cert.issuer_name));
      if (cert.not_before && (!entry.notBefore || cert.not_before < entry.notBefore)) entry.notBefore = cert.not_before;
      if (cert.not_after && (!entry.notAfter || cert.not_after > entry.notAfter)) entry.notAfter = cert.not_after;
      if (cert.id != null) entry.ultimoCertificatoId = cert.id;
    }
  }
  const entries = Array.from(byHost.values())
    .sort((a, b) => (a.host === domain ? -1 : b.host === domain ? 1 : a.host.localeCompare(b.host)))
    .slice(0, 50);
  return entries.map((e) => makeResult({
    id: stableId('crtsh', e.host),
    title: (e.wildcard ? '*.' : '') + e.host,
    kind: 'sottodominio',
    source: 'crt.sh (Certificate Transparency)',
    sourceUrl: 'https://crt.sh/?q=' + encodeURIComponent(e.host),
    collectedAt,
    publishedAt: e.notBefore || null,
    confidence: 0.85,
    confidenceReason: 'Certificato presente nei log pubblici Certificate Transparency; attesta l\'emissione, non che l\'host sia attivo o sicuro.',
    description: `${e.certificati} certificati distinti osservati per questo hostname${e.issuers.size ? `; emittenti: ${Array.from(e.issuers).slice(0, 3).join('; ')}` : ''}${e.notAfter ? `; scadenza più lontana: ${e.notAfter}` : ''}.`,
    meta: {
      hostname: e.host,
      wildcard: e.wildcard,
      certificati: e.certificati,
      issuers: Array.from(e.issuers).slice(0, 5),
      notBefore: e.notBefore,
      notAfter: e.notAfter,
      ultimoCertificatoId: e.ultimoCertificatoId,
      dominioRichiesto: domain || null,
      totaleHostnameOsservati: byHost.size,
    },
  }));
}

/** Ricerca nel feed CISA KEV (dati già scaricati): per CVE, vendor, prodotto o parole chiave. */
function searchKev(data, query, limit = 25) {
  const list = Array.isArray(data) ? data : (data && Array.isArray(data.vulnerabilities) ? data.vulnerabilities : []);
  const q = String(query || '').trim();
  if (!q) return [];
  const qNorm = normalizeText(q);
  const tokens = qNorm.split(' ').filter((t) => t.length > 1);
  const exactCve = /^CVE-\d{4}-\d{4,}$/i.test(q);
  const collectedAt = nowIso();
  const scored = [];
  for (const v of list) {
    if (!v || typeof v !== 'object') continue;
    const haystack = normalizeText([v.cveID, v.vendorProject, v.product, v.vulnerabilityName, v.shortDescription].join(' '));
    let score = 0;
    if (String(v.cveID || '').toUpperCase() === q.toUpperCase()) score = 100;
    else if (exactCve) score = 0;
    else if (haystack.includes(qNorm)) score = 50;
    else if (tokens.length && tokens.every((t) => haystack.includes(t))) score = 30;
    else if (tokens.some((t) => t.length > 3 && haystack.includes(t))) score = 10;
    if (score > 0) scored.push({ v, score });
  }
  scored.sort((a, b) => b.score - a.score || String(b.v.dateAdded || '').localeCompare(String(a.v.dateAdded || '')));
  return scored.slice(0, limit).map(({ v }) => makeResult({
    id: stableId('cisa-kev', v.cveID),
    title: `${v.cveID} — ${v.vendorProject || ''} ${v.product || ''}`.trim(),
    kind: 'vulnerabilita-sfruttata',
    source: 'CISA Known Exploited Vulnerabilities (KEV)',
    sourceUrl: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
    collectedAt,
    publishedAt: v.dateAdded || null,
    confidence: 0.95,
    confidenceReason: 'Catalogo ufficiale CISA delle vulnerabilità con sfruttamento noto in natura.',
    description: truncate([v.vulnerabilityName, v.shortDescription, v.requiredAction ? `Azione richiesta: ${v.requiredAction}` : '', v.dueDate ? `Scadenza federale: ${v.dueDate}` : ''].filter(Boolean).join(' — ')),
    meta: {
      cveId: v.cveID || null,
      vendor: v.vendorProject || null,
      prodotto: v.product || null,
      dateAdded: v.dateAdded || null,
      dueDate: v.dueDate || null,
      ransomwareNoto: v.knownRansomwareCampaignUse || null,
    },
  }));
}

/** NVD API 2.0: data.vulnerabilities[].cve */
function mapNvd(data) {
  const list = data && Array.isArray(data.vulnerabilities) ? data.vulnerabilities : [];
  const collectedAt = nowIso();
  return list.slice(0, 25).map((item) => {
    const cve = (item && item.cve) || {};
    const desc = (Array.isArray(cve.descriptions) ? cve.descriptions : [])
      .find((d) => d.lang === 'en') || (cve.descriptions || [])[0] || {};
    let cvss = null;
    const metrics = cve.metrics || {};
    for (const key of ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']) {
      if (Array.isArray(metrics[key]) && metrics[key][0] && metrics[key][0].cvssData) {
        const d = metrics[key][0].cvssData;
        cvss = { versione: d.version || null, punteggio: d.baseScore ?? null, severita: d.baseSeverity || metrics[key][0].baseSeverity || null, vettore: d.vectorString || null };
        break;
      }
    }
    return makeResult({
      id: stableId('nvd', cve.id),
      title: cve.id || 'CVE senza identificativo',
      kind: 'vulnerabilita',
      source: 'NVD (National Vulnerability Database, NIST)',
      sourceUrl: cve.id ? 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(cve.id) : 'https://nvd.nist.gov/',
      collectedAt,
      publishedAt: cve.published || null,
      confidence: 0.95,
      confidenceReason: 'Record ufficiale NVD/NIST; la descrizione resta quella del CNA assegnatario.',
      description: truncate(desc.value || 'Nessuna descrizione fornita da NVD.'),
      meta: {
        cveId: cve.id || null,
        stato: cve.vulnStatus || null,
        ultimoAggiornamento: cve.lastModified || null,
        cvss,
        debolezze: (Array.isArray(cve.weaknesses) ? cve.weaknesses : [])
          .flatMap((w) => (w.description || []).map((d) => d.value))
          .filter(Boolean)
          .slice(0, 5),
      },
    });
  });
}

/** GLEIF LEI: data.data[] in formato JSON:API. */
function mapGleif(data) {
  const list = data && Array.isArray(data.data) ? data.data : [];
  const collectedAt = nowIso();
  return list.slice(0, 25).map((item) => {
    const attr = (item && item.attributes) || {};
    const entity = attr.entity || {};
    const legalName = (entity.legalName && entity.legalName.name) || attr.lei || 'Entità senza nome';
    const addr = entity.legalAddress || {};
    const reg = attr.registration || {};
    return makeResult({
      id: stableId('gleif', attr.lei || legalName),
      title: legalName,
      kind: 'entita-legale',
      source: 'GLEIF LEI (Global Legal Entity Identifier Foundation)',
      sourceUrl: attr.lei ? 'https://search.gleif.org/#/record/' + encodeURIComponent(attr.lei) : 'https://search.gleif.org/',
      collectedAt,
      publishedAt: reg.initialRegistrationDate || null,
      confidence: 0.95,
      confidenceReason: 'Registro ufficiale LEI GLEIF; verifica comunque l\'omonimia con paese e indirizzo legale.',
      description: truncate([
        attr.lei ? `LEI ${attr.lei}` : '',
        entity.status ? `stato entità: ${entity.status}` : '',
        [addr.city, addr.country].filter(Boolean).join(', '),
        reg.status ? `registrazione: ${reg.status}` : '',
      ].filter(Boolean).join(' — ')),
      meta: {
        lei: attr.lei || null,
        statoEntita: entity.status || null,
        paese: addr.country || null,
        citta: addr.city || null,
        categoria: entity.category || null,
        statoRegistrazione: reg.status || null,
        ultimoAggiornamento: reg.lastUpdateDate || null,
      },
    });
  });
}

function tedText(value) {
  if (!value) return null;
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return tedText(value[0]);
  if (typeof value === 'object') {
    for (const lang of ['ita', 'ITA', 'eng', 'ENG', 'en', 'it']) {
      if (value[lang]) return tedText(value[lang]);
    }
    const first = Object.values(value)[0];
    return tedText(first);
  }
  return String(value);
}

/** TED EU API v3 notices search: tollerante sulle varianti di campo. */
function mapTed(data) {
  const list = data && (Array.isArray(data.notices) ? data.notices : Array.isArray(data.results) ? data.results : []);
  const collectedAt = nowIso();
  return list.slice(0, 25).map((n) => {
    const pubNumber = n['publication-number'] || n.publicationNumber || n.id || null;
    const title = tedText(n['notice-title'] || n.title) || (pubNumber ? `Avviso TED ${pubNumber}` : 'Avviso TED senza titolo');
    const buyer = tedText(n['buyer-name'] || n.buyerName);
    let link = null;
    const links = n.links || {};
    if (links.html && typeof links.html === 'object') link = links.html.ITA || links.html.ENG || Object.values(links.html)[0] || null;
    if (!link && pubNumber) link = 'https://ted.europa.eu/en/notice/-/detail/' + encodeURIComponent(pubNumber);
    return makeResult({
      id: stableId('ted', pubNumber || title),
      title: truncate(title, 220),
      kind: 'gara-appalto',
      source: 'TED (Tenders Electronic Daily, Unione Europea)',
      sourceUrl: link,
      collectedAt,
      publishedAt: tedText(n['publication-date'] || n.publicationDate) || null,
      confidence: 0.9,
      confidenceReason: 'Avviso ufficiale pubblicato su TED, supplemento alla Gazzetta ufficiale UE.',
      description: truncate([buyer ? `Acquirente: ${buyer}` : '', pubNumber ? `Numero pubblicazione: ${pubNumber}` : ''].filter(Boolean).join(' — ') || 'Dettagli completi nella scheda TED collegata.'),
      meta: { publicationNumber: pubNumber, buyer: buyer || null, totaleAvvisi: data.totalNoticeCount ?? data.total ?? null },
    });
  });
}

/** Open-Meteo forecast: risultato condizioni attuali + riepilogo orario. */
function mapOpenMeteo(data, context = {}) {
  if (!data || typeof data !== 'object' || !data.current) return [];
  const collectedAt = nowIso();
  const lat = typeof data.latitude === 'number' ? data.latitude : context.lat ?? null;
  const lon = typeof data.longitude === 'number' ? data.longitude : context.lon ?? null;
  const c = data.current;
  const results = [makeResult({
    id: stableId('open-meteo', `${lat},${lon},${c.time || ''}`),
    title: `Meteo attuale${context.place ? ' — ' + context.place : ''}`,
    kind: 'meteo',
    source: 'Open-Meteo',
    sourceUrl: 'https://open-meteo.com/',
    collectedAt,
    publishedAt: c.time || null,
    confidence: 0.85,
    confidenceReason: 'Previsione/analisi da modello Open-Meteo: utile come contesto, non è un\'allerta ufficiale.',
    description: [
      c.temperature_2m != null ? `temperatura ${c.temperature_2m} °C` : '',
      c.apparent_temperature != null ? `percepita ${c.apparent_temperature} °C` : '',
      c.relative_humidity_2m != null ? `umidità ${c.relative_humidity_2m}%` : '',
      c.wind_speed_10m != null ? `vento ${c.wind_speed_10m} km/h` : '',
      c.pressure_msl != null ? `pressione ${c.pressure_msl} hPa` : '',
      c.weather_code != null ? `codice meteo WMO ${c.weather_code}` : '',
    ].filter(Boolean).join(', ') + '.',
    meta: { lat, lon, timezone: data.timezone || null, current: c },
  })];
  const hourly = data.hourly || {};
  if (Array.isArray(hourly.time) && Array.isArray(hourly.temperature_2m) && hourly.temperature_2m.length) {
    const temps = hourly.temperature_2m.filter((t) => typeof t === 'number');
    const precip = Array.isArray(hourly.precipitation_probability)
      ? hourly.precipitation_probability.filter((p) => typeof p === 'number') : [];
    if (temps.length) {
      results.push(makeResult({
        id: stableId('open-meteo-hourly', `${lat},${lon},${hourly.time[0]}`),
        title: `Previsione oraria${context.place ? ' — ' + context.place : ''} (${temps.length} ore)`,
        kind: 'meteo-previsione',
        source: 'Open-Meteo',
        sourceUrl: 'https://open-meteo.com/',
        collectedAt,
        publishedAt: hourly.time[0] || null,
        confidence: 0.8,
        confidenceReason: 'Riepilogo calcolato dai valori orari Open-Meteo restituiti dall\'API.',
        description: `Temperatura prevista tra ${Math.min(...temps)} °C e ${Math.max(...temps)} °C${precip.length ? `; probabilità massima di precipitazione ${Math.max(...precip)}%` : ''}.`,
        meta: {
          lat, lon,
          ore: temps.length,
          temperaturaMin: Math.min(...temps),
          temperaturaMax: Math.max(...temps),
          probabilitaPrecipitazioneMax: precip.length ? Math.max(...precip) : null,
        },
      }));
    }
  }
  return results;
}

/** OpenSky states/all: array posizionali; cap 50 voli, meta con lat/lon per la mappa. */
function mapOpenSky(data, context = {}) {
  const states = data && Array.isArray(data.states) ? data.states : [];
  const collectedAt = nowIso();
  const cap = context.cap || 50;
  return states
    .filter((s) => Array.isArray(s) && typeof s[6] === 'number' && typeof s[5] === 'number')
    .slice(0, cap)
    .map((s) => {
      const callsign = String(s[1] || '').trim() || s[0] || 'sconosciuto';
      return makeResult({
        id: stableId('opensky', s[0] || callsign),
        title: `Volo ${callsign}`,
        kind: 'volo',
        source: 'OpenSky Network',
        sourceUrl: 'https://opensky-network.org/',
        collectedAt,
        publishedAt: s[3] ? new Date(s[3] * 1000).toISOString() : null,
        confidence: 0.8,
        confidenceReason: 'Posizione ADS-B crowdsourced OpenSky: può mancare, ritardare o essere filtrata.',
        description: [
          s[2] ? `paese di origine: ${s[2]}` : '',
          s[8] ? 'a terra' : (s[7] != null ? `quota barometrica ${Math.round(s[7])} m` : ''),
          s[9] != null ? `velocità ${Math.round(s[9] * 3.6)} km/h` : '',
          s[10] != null ? `rotta ${Math.round(s[10])}°` : '',
        ].filter(Boolean).join(', ') + '.',
        meta: {
          lat: s[6],
          lon: s[5],
          icao24: s[0] || null,
          callsign,
          paeseOrigine: s[2] || null,
          quotaBarometricaM: s[7] ?? null,
          aTerra: Boolean(s[8]),
          velocitaMs: s[9] ?? null,
          rottaGradi: s[10] ?? null,
          totaleStatiRicevuti: states.length,
        },
      });
    });
}

/**
 * Wayback CDX (output=json): prima riga intestazioni, poi snapshot.
 * Restituisce riepilogo con conteggio + prima e ultima snapshot distinte.
 */
function mapWaybackCdx(data, targetUrl) {
  const collectedAt = nowIso();
  const rows = Array.isArray(data) ? data.filter(Array.isArray) : [];
  let header = ['timestamp', 'original', 'statuscode', 'mimetype', 'digest'];
  let snapshots = rows;
  if (rows.length && rows[0].includes('timestamp')) {
    header = rows[0];
    snapshots = rows.slice(1);
  }
  const idx = (name) => header.indexOf(name);
  const parsed = snapshots
    .map((row) => ({
      timestamp: row[idx('timestamp')] || null,
      original: row[idx('original')] || targetUrl || null,
      statuscode: row[idx('statuscode')] || null,
      mimetype: row[idx('mimetype')] || null,
      digest: row[idx('digest')] || null,
    }))
    .filter((s) => s.timestamp)
    .sort((a, b) => String(a.timestamp).localeCompare(String(b.timestamp)));

  const toIso = (ts) => {
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})/.exec(String(ts || ''));
    return m ? `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z` : null;
  };
  const archiveUrl = (s) => `https://web.archive.org/web/${s.timestamp}/${s.original || targetUrl}`;

  if (!parsed.length) {
    return [makeResult({
      id: stableId('wayback-vuoto', targetUrl),
      title: 'Nessuna snapshot Wayback trovata',
      kind: 'archivio-web',
      source: 'Internet Archive — Wayback Machine (CDX)',
      sourceUrl: 'https://web.archive.org/',
      collectedAt,
      publishedAt: null,
      confidence: 0.7,
      confidenceReason: 'L\'indice CDX non restituisce snapshot per questo URL esatto; varianti con parametri o schema diverso potrebbero esistere.',
      description: `Nessuna snapshot archiviata risulta per ${targetUrl || 'l\'URL richiesto'}. L'assenza dall'archivio non prova che la pagina non sia mai esistita.`,
      meta: { conteggioSnapshot: 0, primaSnapshot: null, ultimaSnapshot: null, urlRichiesto: targetUrl || null },
    })];
  }

  const first = parsed[0];
  const last = parsed[parsed.length - 1];
  const results = [makeResult({
    id: stableId('wayback-riepilogo', targetUrl),
    title: `Storico Wayback: ${parsed.length} snapshot`,
    kind: 'archivio-web',
    source: 'Internet Archive — Wayback Machine (CDX)',
    sourceUrl: `https://web.archive.org/web/*/${targetUrl || ''}`,
    collectedAt,
    publishedAt: toIso(last.timestamp),
    confidence: 0.9,
    confidenceReason: 'Indice CDX ufficiale Internet Archive per l\'URL esatto richiesto.',
    description: `${parsed.length} snapshot (deduplicate per digest) dal ${toIso(first.timestamp) || first.timestamp} al ${toIso(last.timestamp) || last.timestamp}. Confrontare i contenuti archiviati prima di citare la pagina attuale.`,
    meta: {
      conteggioSnapshot: parsed.length,
      primaSnapshot: toIso(first.timestamp),
      ultimaSnapshot: toIso(last.timestamp),
      urlRichiesto: targetUrl || null,
    },
  })];
  const pushSnapshot = (s, etichetta) => {
    results.push(makeResult({
      id: stableId('wayback-snapshot', s.timestamp + '|' + (s.original || '')),
      title: `${etichetta} snapshot Wayback — ${toIso(s.timestamp) || s.timestamp}`,
      kind: 'snapshot-archivio',
      source: 'Internet Archive — Wayback Machine (CDX)',
      sourceUrl: archiveUrl(s),
      collectedAt,
      publishedAt: toIso(s.timestamp),
      confidence: 0.9,
      confidenceReason: 'Snapshot presente nell\'indice CDX; il contenuto va letto nella copia archiviata collegata.',
      description: `Copia archiviata${s.statuscode ? `, stato HTTP ${s.statuscode}` : ''}${s.mimetype ? `, tipo ${s.mimetype}` : ''}.`,
      meta: { timestamp: s.timestamp, original: s.original, statuscode: s.statuscode, mimetype: s.mimetype, digest: s.digest },
    }));
  };
  pushSnapshot(first, 'Prima');
  if (last !== first) pushSnapshot(last, 'Ultima');
  return results;
}

/**
 * Matching puro su liste sanzioni fornite dal chiamante (nessun dataset scaricato
 * qui: le liste UE/OFAC sono pesanti e vanno aggiornate da fonte ufficiale).
 * entries: stringhe oppure {name, aliases[], source, id}.
 * Restituisce match ordinati per punteggio, con avviso omonimia sempre presente.
 */
function matchSanctionsName(name, entries, options = {}) {
  const target = normalizeText(name);
  if (!target || !Array.isArray(entries)) return [];
  const targetTokens = new Set(target.split(' ').filter(Boolean));
  const minScore = typeof options.minScore === 'number' ? options.minScore : 0.6;
  const matches = [];
  for (const entry of entries) {
    const isObj = entry && typeof entry === 'object';
    const primary = isObj ? entry.name : entry;
    if (!primary) continue;
    const candidates = [primary, ...(isObj && Array.isArray(entry.aliases) ? entry.aliases : [])];
    let best = null;
    for (const candidate of candidates) {
      const norm = normalizeText(candidate);
      if (!norm) continue;
      let score = 0;
      let matchType = null;
      if (norm === target) { score = 1; matchType = 'esatto'; }
      else {
        const candTokens = new Set(norm.split(' ').filter(Boolean));
        const intersection = [...targetTokens].filter((t) => candTokens.has(t)).length;
        const union = new Set([...targetTokens, ...candTokens]).size;
        const jaccard = union ? intersection / union : 0;
        const containment = intersection === Math.min(targetTokens.size, candTokens.size) && intersection > 0;
        if (containment && Math.min(targetTokens.size, candTokens.size) >= 2) {
          score = Math.max(0.85, jaccard); matchType = 'contenimento-token';
        } else if (jaccard >= minScore) {
          score = jaccard; matchType = 'similarita-token';
        }
      }
      if (score >= minScore && (!best || score > best.score)) {
        best = { matchedName: candidate, score: Math.round(score * 1000) / 1000, matchType };
      }
    }
    if (best) {
      matches.push({
        name: primary,
        matchedName: best.matchedName,
        score: best.score,
        matchType: best.matchType,
        source: isObj ? (entry.source || null) : null,
        id: isObj ? (entry.id || null) : null,
        avviso: 'Possibile omonimia: un match sul nome non identifica la persona/entità; servono identificativi aggiuntivi (data di nascita, documento, LEI, indirizzo) e verifica sulla lista ufficiale aggiornata.',
      });
    }
  }
  return matches.sort((a, b) => b.score - a.score).slice(0, options.limit || 25);
}

/* ---------------- Stato configurazione (solo booleani) ---------------- */

function v1ConnectorStatus() {
  const keys = {};
  for (const name of KEY_ENVS) keys[name] = Boolean(envValue(name));
  const bases = {};
  for (const cfg of Object.values(BASES)) bases[cfg.env] = Boolean(envValue(cfg.env));
  bases.CISA_KEV_URL = Boolean(envValue('CISA_KEV_URL'));
  return {
    collectedAt: nowIso(),
    userAgent: USER_AGENT,
    keys,
    basesOverride: bases,
    connectors: [
      { name: 'crt.sh', configurato: true, dettaglio: 'API pubblica Certificate Transparency, nessuna chiave.' },
      { name: 'Mnemonic passive DNS', configurato: true, dettaglio: 'Endpoint pubblico tentato; in caso di errore pivot dichiarato.' },
      { name: 'CISA KEV', configurato: true, dettaglio: 'Feed ufficiale pubblico, nessuna chiave.' },
      { name: 'NVD', configurato: true, chiavePresente: keys.NVD_API_KEY, dettaglio: keys.NVD_API_KEY ? 'Chiave NVD presente in ambiente.' : 'Senza chiave: tentativo pubblico con rate-limit più severo dichiarato.' },
      { name: 'URLhaus', configurato: keys.URLHAUS_AUTH_KEY, dettaglio: keys.URLHAUS_AUTH_KEY ? 'Chiave presente in ambiente.' : 'Senza chiave: stato onesto e pivot, nessuna valutazione.' },
      { name: 'ThreatFox', configurato: keys.THREATFOX_AUTH_KEY, dettaglio: keys.THREATFOX_AUTH_KEY ? 'Chiave presente in ambiente.' : 'Senza chiave: stato onesto e pivot, nessuna valutazione.' },
      { name: 'PhishTank', configurato: keys.PHISHTANK_APP_KEY, dettaglio: keys.PHISHTANK_APP_KEY ? 'Chiave presente in ambiente.' : 'Senza chiave: stato onesto e pivot, nessuna valutazione.' },
      { name: 'Google Safe Browsing', configurato: keys.GOOGLE_SAFE_BROWSING_API_KEY, dettaglio: keys.GOOGLE_SAFE_BROWSING_API_KEY ? 'Chiave presente in ambiente.' : 'Senza chiave: stato onesto e pivot, nessuna valutazione.' },
      { name: 'GLEIF LEI', configurato: true, dettaglio: 'API pubblica, nessuna chiave.' },
      { name: 'OpenCorporates', configurato: keys.OPENCORPORATES_API_KEY, dettaglio: keys.OPENCORPORATES_API_KEY ? 'Chiave presente in ambiente.' : 'Senza chiave: pivot di ricerca.' },
      { name: 'Sanzioni UE/OFAC', configurato: false, dettaglio: 'Nessun dataset scaricato: matching puro esportato + pivot ufficiali, esiti mai inventati.' },
      { name: 'TED EU', configurato: true, dettaglio: 'API v3 pubblica per la ricerca avvisi.' },
      { name: 'Open-Meteo', configurato: true, dettaglio: 'API gratuita, nessuna chiave.' },
      { name: 'OpenSky', configurato: true, credenzialiPresenti: keys.OPENSKY_USERNAME && keys.OPENSKY_PASSWORD, dettaglio: 'Anonimo con limiti severi; credenziali opzionali da ambiente.' },
      { name: 'Nominatim', configurato: true, dettaglio: 'Geocodifica pubblica con limit=1; rispettare la policy d\'uso OSM.' },
      { name: 'Wayback CDX', configurato: true, dettaglio: 'Indice pubblico Internet Archive, nessuna chiave.' },
      { name: 'Fact Check Tools', configurato: keys.FACTCHECK_API_KEY, dettaglio: keys.FACTCHECK_API_KEY ? 'Chiave presente in ambiente.' : 'Senza chiave: pivot Fact Check Explorer.' },
    ],
    nota: 'Sono esposti solo booleani di configurazione: i valori delle chiavi non lasciano mai il server.',
  };
}

/* ---------------- Validazione input ---------------- */

const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;
const DOMAIN_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

function extractDomain(input) {
  let s = String(input || '').trim().toLowerCase();
  s = s.replace(/^https?:\/\//, '').split(/[/?#]/)[0].split('@').pop().split(':')[0].replace(/^\*\./, '').replace(/\.$/, '');
  return DOMAIN_RE.test(s) ? s : null;
}

/** URL pubblico http/https, senza credenziali e senza host privati (anti-SSRF). */
function parsePublicUrl(input) {
  let url;
  try { url = new URL(String(input || '').trim()); } catch { return { error: 'URL non interpretabile.' }; }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { error: `Protocollo ${url.protocol} non ammesso: solo http/https.` };
  }
  if (url.username || url.password) return { error: 'URL con credenziali incorporate non ammesso.' };
  if (isPrivateHostnameOrIp(url.hostname)) {
    return { error: `Host ${url.hostname} privato/riservato/loopback: bloccato per protezione SSRF, nessuna richiesta inviata.` };
  }
  return { url };
}

/* ---------------- CYBER ---------------- */

async function cyberDomain(domain, results, connectors, limits) {
  // crt.sh
  try {
    const url = `${getBase('crtSh')}/?q=${encodeURIComponent('%.' + domain)}&output=json`;
    const { data, fromCache } = await fetchJson(url, { ttlMs: 15 * 60 * 1000 });
    const mapped = mapCrtSh(data, domain);
    results.push(...mapped);
    connectors.push(connectorStatus('crt.sh', 'ok',
      `${Array.isArray(data) ? data.length : 0} certificati letti, ${mapped.length} hostname deduplicati mostrati (max 50)${fromCache ? ' (cache)' : ''}.`));
    if (mapped.length && mapped[0].meta.totaleHostnameOsservati > mapped.length) {
      limits.push(`crt.sh: osservati ${mapped[0].meta.totaleHostnameOsservati} hostname, mostrati i primi ${mapped.length} in ordine alfabetico.`);
    }
  } catch (err) {
    connectors.push(connectorStatus('crt.sh', 'errore', sanitizeSnippet(err.message)));
    limits.push('crt.sh non ha risposto: nessun sottodominio dedotto da altre fonti.');
  }

  // Mnemonic passive DNS (endpoint pubblico; se non funziona, pivot dichiarato)
  try {
    const url = `${getBase('mnemonic')}/pdns/v3/${encodeURIComponent(domain)}`;
    const { data } = await fetchJson(url, { ttlMs: 15 * 60 * 1000 });
    const rows = data && Array.isArray(data.data) ? data.data : [];
    const collectedAt = nowIso();
    for (const row of rows.slice(0, 25)) {
      const answers = Array.isArray(row.answer) ? row.answer.join(', ') : String(row.answer || '');
      results.push(makeResult({
        id: stableId('mnemonic-pdns', `${row.query || domain}|${row.rrtype || ''}|${answers}`),
        title: `${row.query || domain} ${row.rrtype || ''} → ${truncate(answers, 120)}`.trim(),
        kind: 'passive-dns',
        source: 'Mnemonic passive DNS',
        sourceUrl: 'https://passivedns.mnemonic.no/',
        collectedAt,
        publishedAt: row.lastSeenTimestamp ? new Date(row.lastSeenTimestamp).toISOString() : null,
        confidence: 0.7,
        confidenceReason: 'Osservazione passive DNS storica: può essere datata e non riflettere la configurazione attuale.',
        description: `Record ${row.rrtype || '?'} osservato${row.firstSeenTimestamp ? ` dal ${new Date(row.firstSeenTimestamp).toISOString()}` : ''}${row.lastSeenTimestamp ? ` al ${new Date(row.lastSeenTimestamp).toISOString()}` : ''}.`,
        meta: { query: row.query || domain, rrtype: row.rrtype || null, answer: row.answer || null },
      }));
    }
    connectors.push(connectorStatus('Mnemonic passive DNS', 'ok', `${rows.length} osservazioni ricevute, ${Math.min(rows.length, 25)} mostrate.`));
  } catch (err) {
    connectors.push(connectorStatus('Mnemonic passive DNS', 'pivot',
      `Endpoint pubblico non utilizzabile (${sanitizeSnippet(err.message)}): fornito solo pivot, nessun dato DNS inventato.`));
    results.push(pivotResult({
      title: `Passive DNS per ${domain} (verifica manuale)`,
      source: 'Mnemonic passive DNS',
      sourceUrl: 'https://passivedns.mnemonic.no/',
      description: 'L\'endpoint pubblico non ha fornito dati in questa chiamata: aprire il servizio e cercare il dominio manualmente.',
      meta: { dominio: domain },
    }));
  }

  // Pivot reputazione dominio (mai un giudizio senza chiave/dato)
  results.push(pivotResult({
    title: `URLhaus: ricerca dominio ${domain}`,
    source: 'URLhaus (abuse.ch)',
    sourceUrl: 'https://urlhaus.abuse.ch/browse.php?search=' + encodeURIComponent(domain),
    description: 'Verifica manuale di URL malevoli noti associati al dominio. Nessuna conclusione automatica.',
    meta: { dominio: domain },
  }));
  results.push(pivotResult({
    title: `ThreatFox: ricerca indicatori per ${domain}`,
    source: 'ThreatFox (abuse.ch)',
    sourceUrl: 'https://threatfox.abuse.ch/browse.php?search=' + encodeURIComponent(domain),
    description: 'Verifica manuale di indicatori di compromissione pubblici. Nessuna conclusione automatica.',
    meta: { dominio: domain },
  }));
  results.push(pivotResult({
    title: `Safe Browsing Transparency Report per ${domain}`,
    source: 'Google Safe Browsing',
    sourceUrl: 'https://transparencyreport.google.com/safe-browsing/search?url=' + encodeURIComponent(domain),
    description: 'Stato Safe Browsing da leggere manualmente sul report ufficiale Google.',
    meta: { dominio: domain },
  }));
  connectors.push(connectorStatus('Reputazione dominio (URLhaus/ThreatFox/Safe Browsing)', 'pivot',
    'Solo pivot manuali per il dominio: nessun giudizio di sicurezza espresso dal server.'));
  limits.push('Certificate Transparency e passive DNS descrivono storia pubblica del dominio: non provano proprietà, attività attuale né sicurezza.');
}

async function cyberCveOrKeyword(query, isCve, results, connectors, limits) {
  // CISA KEV
  try {
    const { data, fromCache } = await fetchJson(getKevUrl(), { ttlMs: 60 * 60 * 1000, timeoutMs: 20000 });
    const found = searchKev(data, query);
    results.push(...found);
    connectors.push(connectorStatus('CISA KEV', 'ok',
      `Feed ufficiale letto${fromCache ? ' (cache)' : ''}: ${found.length} corrispondenze per "${query}". L'assenza dal KEV non significa che una vulnerabilità non sia sfruttata.`));
  } catch (err) {
    connectors.push(connectorStatus('CISA KEV', 'errore', sanitizeSnippet(err.message)));
    limits.push('Feed CISA KEV non raggiungibile in questa chiamata: nessun esito KEV dichiarato.');
  }

  // NVD API 2.0 (chiave opzionale)
  const nvdKey = envValue('NVD_API_KEY');
  try {
    const param = isCve ? `cveId=${encodeURIComponent(query.toUpperCase())}` : `keywordSearch=${encodeURIComponent(query)}&resultsPerPage=10`;
    const url = `${getBase('nvd')}/rest/json/cves/2.0?${param}`;
    const { data } = await fetchJson(url, {
      ttlMs: 30 * 60 * 1000,
      headers: nvdKey ? { apiKey: nvdKey } : {},
    });
    const mapped = mapNvd(data);
    results.push(...mapped);
    connectors.push(connectorStatus('NVD', 'ok',
      `${mapped.length} record NVD restituiti${nvdKey ? ' (con chiave API)' : ' (senza chiave: rate-limit pubblico più severo)'}.`));
  } catch (err) {
    connectors.push(connectorStatus('NVD', 'errore',
      `${sanitizeSnippet(err.message)}${nvdKey ? '' : ' Senza NVD_API_KEY il rate-limit pubblico è severo: possibile rifiuto temporaneo.'}`));
    results.push(pivotResult({
      title: `NVD: ricerca manuale "${query}"`,
      source: 'NVD (NIST)',
      sourceUrl: isCve
        ? 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(query.toUpperCase())
        : 'https://nvd.nist.gov/vuln/search/results?query=' + encodeURIComponent(query),
      description: 'L\'API NVD non ha risposto in questa chiamata: verificare manualmente sul sito ufficiale.',
      meta: { query },
    }));
    limits.push('NVD non interrogato con successo: fornito solo pivot, nessun dettaglio CVE inventato.');
  }
}

async function threatIntelUrl(url, results, connectors, limits) {
  const target = url.toString();
  const collectedAt = nowIso();
  const jobs = [];

  // URLhaus
  const urlhausKey = envValue('URLHAUS_AUTH_KEY');
  if (urlhausKey) {
    jobs.push((async () => {
      try {
        const { data } = await fetchJson('https://urlhaus-api.abuse.ch/v1/url/', {
          method: 'POST', form: true, body: { url: target },
          headers: { 'Auth-Key': urlhausKey }, ttlMs: 5 * 60 * 1000,
        });
        const found = data && data.query_status === 'ok';
        results.push(makeResult({
          id: stableId('urlhaus', target),
          title: found ? 'URL presente in URLhaus' : 'URL non presente in URLhaus',
          kind: 'reputazione-url',
          source: 'URLhaus (abuse.ch)',
          sourceUrl: 'https://urlhaus.abuse.ch/',
          collectedAt, publishedAt: found ? (data.date_added || null) : null,
          confidence: found ? 0.85 : 0.4,
          confidenceReason: found
            ? 'URL segnalato nel database pubblico URLhaus di malware noti.'
            : 'Assenza da un singolo database: non dimostra che l\'URL sia sicuro.',
          description: found
            ? truncate(`Stato: ${data.url_status || 'n/d'}; minaccia: ${data.threat || 'n/d'}; tag: ${(data.tags || []).join(', ') || 'nessuno'}.`)
            : `query_status=${data && data.query_status ? data.query_status : 'sconosciuto'}: nessuna segnalazione URLhaus per questo URL esatto. Questo NON significa che l'URL sia sicuro.`,
          meta: { presente: Boolean(found), queryStatus: data && data.query_status || null },
        }));
        connectors.push(connectorStatus('URLhaus', 'ok', found ? 'URL segnalato.' : 'Nessuna segnalazione per l\'URL esatto (non è un giudizio di sicurezza).'));
      } catch (err) {
        connectors.push(connectorStatus('URLhaus', 'errore', sanitizeSnippet(err.message)));
      }
    })());
  } else {
    connectors.push(connectorStatus('URLhaus', 'non_configurato', 'URLHAUS_AUTH_KEY assente: nessuna interrogazione, solo pivot. Nessun giudizio di sicurezza.'));
    results.push(pivotResult({
      title: 'URLhaus: verifica manuale URL', source: 'URLhaus (abuse.ch)',
      sourceUrl: 'https://urlhaus.abuse.ch/browse.php?search=' + encodeURIComponent(target),
      description: 'Chiave URLhaus non configurata sul server: controllare manualmente. Finché non verificato, l\'URL non va considerato sicuro.',
      meta: { url: target },
    }));
  }

  // ThreatFox
  const threatfoxKey = envValue('THREATFOX_AUTH_KEY');
  if (threatfoxKey) {
    jobs.push((async () => {
      try {
        const { data } = await fetchJson('https://threatfox-api.abuse.ch/api/v1/', {
          method: 'POST', body: { query: 'search_ioc', search_term: target },
          headers: { 'Auth-Key': threatfoxKey }, ttlMs: 5 * 60 * 1000,
        });
        const rows = data && Array.isArray(data.data) ? data.data : [];
        results.push(makeResult({
          id: stableId('threatfox', target),
          title: rows.length ? `ThreatFox: ${rows.length} indicatori collegati` : 'ThreatFox: nessun indicatore per questo URL',
          kind: 'reputazione-url',
          source: 'ThreatFox (abuse.ch)',
          sourceUrl: 'https://threatfox.abuse.ch/',
          collectedAt, publishedAt: rows[0] && rows[0].first_seen || null,
          confidence: rows.length ? 0.8 : 0.4,
          confidenceReason: rows.length
            ? 'Indicatori pubblici ThreatFox associati all\'URL.'
            : 'Assenza da un singolo database: non dimostra che l\'URL sia sicuro.',
          description: rows.length
            ? truncate(rows.slice(0, 5).map((r) => `${r.ioc || ''} (${r.threat_type || 'minaccia n/d'}, confidenza ${r.confidence_level ?? 'n/d'})`).join('; '))
            : 'Nessun indicatore ThreatFox per questo URL esatto. Questo NON significa che l\'URL sia sicuro.',
          meta: { indicatori: rows.length },
        }));
        connectors.push(connectorStatus('ThreatFox', 'ok', `${rows.length} indicatori.`));
      } catch (err) {
        connectors.push(connectorStatus('ThreatFox', 'errore', sanitizeSnippet(err.message)));
      }
    })());
  } else {
    connectors.push(connectorStatus('ThreatFox', 'non_configurato', 'THREATFOX_AUTH_KEY assente: nessuna interrogazione, solo pivot. Nessun giudizio di sicurezza.'));
    results.push(pivotResult({
      title: 'ThreatFox: verifica manuale indicatori', source: 'ThreatFox (abuse.ch)',
      sourceUrl: 'https://threatfox.abuse.ch/browse.php?search=' + encodeURIComponent(target),
      description: 'Chiave ThreatFox non configurata sul server: controllare manualmente. Finché non verificato, l\'URL non va considerato sicuro.',
      meta: { url: target },
    }));
  }

  // PhishTank
  const phishtankKey = envValue('PHISHTANK_APP_KEY');
  if (phishtankKey) {
    jobs.push((async () => {
      try {
        const { data } = await fetchJson('https://checkurl.phishtank.com/checkurl/', {
          method: 'POST', form: true,
          body: { url: target, format: 'json', app_key: phishtankKey },
          ttlMs: 5 * 60 * 1000,
        });
        const r = (data && data.results) || {};
        const inDb = Boolean(r.in_database);
        results.push(makeResult({
          id: stableId('phishtank', target),
          title: inDb ? 'URL presente in PhishTank' : 'URL non presente in PhishTank',
          kind: 'reputazione-url',
          source: 'PhishTank',
          sourceUrl: r.phish_detail_page || 'https://phishtank.org/',
          collectedAt, publishedAt: null,
          confidence: inDb && r.verified ? 0.85 : 0.4,
          confidenceReason: inDb
            ? `Segnalazione PhishTank (verificata: ${r.verified ? 'sì' : 'no'}, attiva: ${r.valid ? 'sì' : 'no'}).`
            : 'Assenza da un singolo database: non dimostra che l\'URL sia sicuro.',
          description: inDb
            ? `Phish ID ${r.phish_id ?? 'n/d'}, verificato=${Boolean(r.verified)}, attivo=${Boolean(r.valid)}.`
            : 'Nessuna segnalazione PhishTank per questo URL esatto. Questo NON significa che l\'URL sia sicuro.',
          meta: { presente: inDb, verificato: Boolean(r.verified), attivo: Boolean(r.valid) },
        }));
        connectors.push(connectorStatus('PhishTank', 'ok', inDb ? 'URL segnalato.' : 'Nessuna segnalazione (non è un giudizio di sicurezza).'));
      } catch (err) {
        connectors.push(connectorStatus('PhishTank', 'errore', sanitizeSnippet(err.message)));
      }
    })());
  } else {
    connectors.push(connectorStatus('PhishTank', 'non_configurato', 'PHISHTANK_APP_KEY assente: nessuna interrogazione, solo pivot. Nessun giudizio di sicurezza.'));
    results.push(pivotResult({
      title: 'PhishTank: verifica manuale URL', source: 'PhishTank',
      sourceUrl: 'https://phishtank.org/',
      description: 'Chiave PhishTank non configurata sul server: controllare manualmente. Finché non verificato, l\'URL non va considerato sicuro.',
      meta: { url: target },
    }));
  }

  // Google Safe Browsing
  const sbKey = envValue('GOOGLE_SAFE_BROWSING_API_KEY');
  if (sbKey) {
    jobs.push((async () => {
      try {
        const { data } = await fetchJson(
          'https://safebrowsing.googleapis.com/v4/threatMatches:find?key=' + encodeURIComponent(sbKey),
          {
            method: 'POST', ttlMs: 5 * 60 * 1000,
            body: {
              client: { clientId: 'argus-osint', clientVersion: '1.0' },
              threatInfo: {
                threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
                platformTypes: ['ANY_PLATFORM'],
                threatEntryTypes: ['URL'],
                threatEntries: [{ url: target }],
              },
            },
          }
        );
        const matches = data && Array.isArray(data.matches) ? data.matches : [];
        results.push(makeResult({
          id: stableId('safebrowsing', target),
          title: matches.length ? `Safe Browsing: ${matches.length} corrispondenze di minaccia` : 'Safe Browsing: nessuna corrispondenza',
          kind: 'reputazione-url',
          source: 'Google Safe Browsing',
          sourceUrl: 'https://transparencyreport.google.com/safe-browsing/search?url=' + encodeURIComponent(target),
          collectedAt, publishedAt: null,
          confidence: matches.length ? 0.9 : 0.5,
          confidenceReason: matches.length
            ? 'Corrispondenza nelle liste Safe Browsing di Google.'
            : 'Nessuna corrispondenza nelle liste Google al momento del controllo: non è una garanzia di sicurezza.',
          description: matches.length
            ? truncate(matches.map((m) => `${m.threatType || 'minaccia'} (${m.platformType || 'piattaforma n/d'})`).join('; '))
            : 'Google Safe Browsing non elenca questo URL tra le minacce note al momento del controllo. Questo NON significa che l\'URL sia sicuro.',
          meta: { corrispondenze: matches.length, tipi: matches.map((m) => m.threatType).filter(Boolean) },
        }));
        connectors.push(connectorStatus('Google Safe Browsing', 'ok', `${matches.length} corrispondenze.`));
      } catch (err) {
        connectors.push(connectorStatus('Google Safe Browsing', 'errore', sanitizeSnippet(err.message)));
      }
    })());
  } else {
    connectors.push(connectorStatus('Google Safe Browsing', 'non_configurato', 'GOOGLE_SAFE_BROWSING_API_KEY assente: nessuna interrogazione, solo pivot. Nessun giudizio di sicurezza.'));
    results.push(pivotResult({
      title: 'Safe Browsing Transparency Report (verifica manuale)', source: 'Google Safe Browsing',
      sourceUrl: 'https://transparencyreport.google.com/safe-browsing/search?url=' + encodeURIComponent(target),
      description: 'Chiave Safe Browsing non configurata sul server: controllare manualmente il report Google. Finché non verificato, l\'URL non va considerato sicuro.',
      meta: { url: target },
    }));
  }

  await Promise.all(jobs);
  limits.push('Le liste di reputazione coprono solo minacce già note e segnalate: l\'assenza da una o più liste non rende un URL sicuro e non sostituisce l\'analisi del contenuto.');
}

async function cyberSearch(input = {}) {
  const query = String(input.query || '').trim();
  let kind = String(input.kind || 'auto').toLowerCase();
  const results = [];
  const connectors = [];
  const limits = [
    'Solo fonti pubbliche/ufficiali: nessuna scansione attiva, nessun accesso a dati privati o fughe di dati.',
  ];
  if (!query) {
    return baseReturn({ query, kind, results, connectors, limits: [...limits, 'Query vuota: indicare dominio, CVE, URL o parola chiave.'], ok: false });
  }
  if (!['auto', 'domain', 'cve', 'url', 'keyword'].includes(kind)) {
    return baseReturn({ query, kind, results, connectors, limits: [...limits, `Tipo "${kind}" non supportato: usare auto, domain, cve, url o keyword.`], ok: false });
  }
  if (kind === 'auto') {
    if (CVE_RE.test(query)) kind = 'cve';
    else if (/^https?:\/\//i.test(query)) kind = 'url';
    else if (extractDomain(query)) kind = 'domain';
    else kind = 'keyword';
  }

  if (kind === 'domain') {
    const domain = extractDomain(query);
    if (!domain) {
      return baseReturn({ query, kind, results, connectors, limits: [...limits, 'Dominio non valido: atteso un nome come esempio.it (senza percorso).'], ok: false });
    }
    if (isPrivateHostnameOrIp(domain)) {
      connectors.push(connectorStatus('Validazione dominio', 'bloccato', `Dominio ${domain} privato/riservato: nessuna richiesta inviata.`));
      return baseReturn({ query, kind, results, connectors, limits: [...limits, 'Dominio privato o riservato bloccato.'], ok: false });
    }
    await cyberDomain(domain, results, connectors, limits);
    return baseReturn({ query: domain, kind, results, connectors, limits });
  }

  if (kind === 'cve') {
    if (!CVE_RE.test(query)) {
      return baseReturn({ query, kind, results, connectors, limits: [...limits, 'Identificativo CVE non valido: formato atteso CVE-AAAA-NNNN.'], ok: false });
    }
    await cyberCveOrKeyword(query.toUpperCase(), true, results, connectors, limits);
    return baseReturn({ query: query.toUpperCase(), kind, results, connectors, limits });
  }

  if (kind === 'keyword') {
    await cyberCveOrKeyword(query, false, results, connectors, limits);
    limits.push('Ricerca per parola chiave su KEV (locale sul feed) e NVD: i risultati dipendono dai termini usati nei record ufficiali.');
    return baseReturn({ query, kind, results, connectors, limits });
  }

  // kind === 'url'
  const parsed = parsePublicUrl(query);
  if (parsed.error) {
    connectors.push(connectorStatus('Validazione URL', 'bloccato', parsed.error));
    return baseReturn({ query, kind, results, connectors, limits: [...limits, parsed.error], ok: false });
  }
  limits.push('L\'URL fornito non viene fetchato dal server: viene solo confrontato con le liste di reputazione configurate.');
  await threatIntelUrl(parsed.url, results, connectors, limits);
  return baseReturn({ query: parsed.url.toString(), kind, results, connectors, limits });
}

/* ---------------- AZIENDE / SANZIONI / GARE ---------------- */

async function companiesEntity(query, results, connectors, limits) {
  try {
    const url = `${getBase('gleif')}/api/v1/lei-records?filter[entity.legalName]=${encodeURIComponent(query)}&page[size]=10`;
    const { data } = await fetchJson(url, { ttlMs: 30 * 60 * 1000 });
    const mapped = mapGleif(data);
    results.push(...mapped);
    connectors.push(connectorStatus('GLEIF LEI', 'ok',
      `${mapped.length} entità con nome legale corrispondente. Controllare paese/indirizzo: gli omonimi sono frequenti.`));
    if (!mapped.length) limits.push('GLEIF: nessuna entità LEI con quel nome legale esatto; provare la ragione sociale completa o il pivot OpenCorporates.');
  } catch (err) {
    connectors.push(connectorStatus('GLEIF LEI', 'errore', sanitizeSnippet(err.message)));
    results.push(pivotResult({
      title: `GLEIF: ricerca manuale "${query}"`, source: 'GLEIF LEI',
      sourceUrl: 'https://search.gleif.org/',
      description: 'L\'API GLEIF non ha risposto in questa chiamata: cercare manualmente nel registro LEI.',
      meta: { query },
    }));
  }

  const ocKey = envValue('OPENCORPORATES_API_KEY');
  if (ocKey) {
    try {
      const url = 'https://api.opencorporates.com/v0.4/companies/search?q=' + encodeURIComponent(query) +
        '&per_page=10&api_token=' + encodeURIComponent(ocKey);
      const { data } = await fetchJson(url, { ttlMs: 30 * 60 * 1000 });
      const companies = data && data.results && Array.isArray(data.results.companies) ? data.results.companies : [];
      const collectedAt = nowIso();
      for (const item of companies.slice(0, 10)) {
        const c = item.company || item;
        results.push(makeResult({
          id: stableId('opencorporates', `${c.jurisdiction_code || ''}/${c.company_number || c.name || ''}`),
          title: c.name || 'Società senza nome',
          kind: 'societa',
          source: 'OpenCorporates',
          sourceUrl: c.opencorporates_url || 'https://opencorporates.com/',
          collectedAt,
          publishedAt: c.incorporation_date || null,
          confidence: 0.75,
          confidenceReason: 'Aggregatore di registri societari ufficiali: verificare sempre nel registro della giurisdizione indicata.',
          description: truncate([
            c.jurisdiction_code ? `giurisdizione: ${c.jurisdiction_code}` : '',
            c.company_number ? `numero: ${c.company_number}` : '',
            c.current_status ? `stato: ${c.current_status}` : '',
            c.registered_address_in_full || '',
          ].filter(Boolean).join(' — ')),
          meta: {
            giurisdizione: c.jurisdiction_code || null,
            numeroSocieta: c.company_number || null,
            stato: c.current_status || null,
          },
        }));
      }
      connectors.push(connectorStatus('OpenCorporates', 'ok', `${companies.length} società restituite.`));
    } catch (err) {
      connectors.push(connectorStatus('OpenCorporates', 'errore', sanitizeSnippet(err.message)));
    }
  } else {
    connectors.push(connectorStatus('OpenCorporates', 'non_configurato',
      'OPENCORPORATES_API_KEY assente: nessuna interrogazione API, solo pivot di ricerca.'));
    results.push(pivotResult({
      title: `OpenCorporates: ricerca manuale "${query}"`, source: 'OpenCorporates',
      sourceUrl: 'https://opencorporates.com/companies?utf8=%E2%9C%93&q=' + encodeURIComponent(query),
      description: 'Chiave OpenCorporates non configurata: cercare manualmente e verificare poi nel registro ufficiale della giurisdizione.',
      meta: { query },
    }));
  }
  limits.push('I registri societari pubblici non provano titolarità effettiva né affidabilità: servono visure e documenti ufficiali per conclusioni legali o creditizie.');
}

function companiesSanctions(query, results, connectors, limits) {
  // Dataset UE/OFAC pesanti e senza API stabile gratuita: nessun download,
  // nessun esito inventato. Matching puro esportato (matchSanctionsName) per
  // chi fornisce liste ufficiali aggiornate; qui solo pivot ufficiali.
  connectors.push(connectorStatus('Sanzioni UE/OFAC', 'pivot',
    'Nessun dataset sanzioni scaricato dal server (liste pesanti, aggiornamenti frequenti, nessuna API ufficiale stabile gratuita): forniti solo pivot ufficiali e avviso omonimia. Nessun esito dichiarato.'));
  results.push(pivotResult({
    title: `EU Sanctions Map: verifica manuale "${query}"`,
    source: 'Unione Europea — EU Sanctions Map',
    sourceUrl: 'https://www.sanctionsmap.eu/',
    description: 'Controllare manualmente nome e identificativi aggiuntivi nella mappa ufficiale delle sanzioni UE.',
    meta: { query, avvisoOmonimia: true },
  }));
  results.push(pivotResult({
    title: `OFAC Sanctions List Search: verifica manuale "${query}"`,
    source: 'U.S. Treasury OFAC',
    sourceUrl: 'https://sanctionssearch.ofac.treas.gov/',
    description: 'Controllare manualmente nome e identificativi aggiuntivi nella ricerca ufficiale OFAC (SDN e liste collegate).',
    meta: { query, avvisoOmonimia: true },
  }));
  limits.push('AVVISO OMONIMIA: un nome uguale o simile in una lista sanzioni NON identifica la persona/entità cercata. Servono data di nascita, documento, LEI o altri identificativi e verifica sulla lista ufficiale aggiornata alla data della decisione.');
  limits.push('Per il matching automatico su liste fornite dall\'operatore è esportata la funzione pura matchSanctionsName(nome, voci): il server non scarica né conserva dataset sanzioni.');
}

async function companiesTenders(query, results, connectors, limits) {
  try {
    const url = `${getBase('ted')}/v3/notices/search`;
    const safeQuery = query.replace(/["\\]/g, ' ').trim();
    const { data } = await fetchJson(url, {
      method: 'POST',
      ttlMs: 15 * 60 * 1000,
      body: {
        query: `FT ~ "${safeQuery}"`,
        fields: ['publication-number', 'notice-title', 'publication-date', 'buyer-name', 'links'],
        page: 1,
        limit: 10,
      },
    });
    const mapped = mapTed(data);
    results.push(...mapped);
    connectors.push(connectorStatus('TED EU', 'ok',
      `${mapped.length} avvisi mostrati${data && (data.totalNoticeCount ?? data.total) != null ? ` su ${data.totalNoticeCount ?? data.total} totali` : ''} per la parola chiave indicata.`));
  } catch (err) {
    connectors.push(connectorStatus('TED EU', 'errore', sanitizeSnippet(err.message)));
    results.push(pivotResult({
      title: `TED: ricerca manuale "${query}"`, source: 'TED (Unione Europea)',
      sourceUrl: 'https://ted.europa.eu/en/search/result?query=' + encodeURIComponent(query),
      description: 'L\'API TED non ha risposto in questa chiamata: cercare manualmente sul portale ufficiale.',
      meta: { query },
    }));
    limits.push('TED non interrogato con successo: nessun avviso di gara dichiarato.');
  }
  results.push(pivotResult({
    title: `ANAC / Banca Dati Nazionale dei Contratti Pubblici: verifica manuale "${query}"`,
    source: 'ANAC',
    sourceUrl: 'https://www.anticorruzione.it/',
    description: 'Per appalti italiani sotto soglia UE e dati nazionali consultare manualmente ANAC/BDNCP: nessuna API pubblica stabile integrata qui.',
    meta: { query },
  }));
  connectors.push(connectorStatus('ANAC', 'pivot', 'Solo pivot ufficiale: nessuna API ANAC stabile integrata, nessun dato inventato.'));
  limits.push('TED copre gli avvisi pubblicati a livello UE: gare nazionali/sotto soglia possono mancare e vanno cercate su ANAC e portali delle stazioni appaltanti.');
}

async function companiesSearch(input = {}) {
  const query = String(input.query || '').trim();
  let kind = String(input.kind || 'auto').toLowerCase();
  const results = [];
  const connectors = [];
  const limits = ['Solo registri e fonti ufficiali pubbliche: nessun dato privato su persone fisiche.'];
  if (!query) {
    return baseReturn({ query, kind, results, connectors, limits: [...limits, 'Query vuota: indicare ragione sociale o parola chiave.'], ok: false });
  }
  if (!['auto', 'entity', 'sanctions', 'tenders'].includes(kind)) {
    return baseReturn({ query, kind, results, connectors, limits: [...limits, `Tipo "${kind}" non supportato: usare auto, entity, sanctions o tenders.`], ok: false });
  }
  if (kind === 'auto' || kind === 'entity') await companiesEntity(query, results, connectors, limits);
  if (kind === 'auto' || kind === 'sanctions') companiesSanctions(query, results, connectors, limits);
  if (kind === 'auto' || kind === 'tenders') await companiesTenders(query, results, connectors, limits);
  return baseReturn({ query, kind, results, connectors, limits });
}

/* ---------------- GEO ---------------- */

function bboxFromRadius(lat, lon, radiusKm) {
  const deltaLat = radiusKm / 111.32;
  const cosLat = Math.max(0.01, Math.cos((lat * Math.PI) / 180));
  const deltaLon = radiusKm / (111.32 * cosLat);
  return {
    lamin: Math.max(-90, lat - deltaLat),
    lamax: Math.min(90, lat + deltaLat),
    lomin: Math.max(-180, lon - deltaLon),
    lomax: Math.min(180, lon + deltaLon),
  };
}

async function geoSearch(input = {}) {
  const place = typeof input.place === 'string' ? input.place.trim() : '';
  let lat = input.lat == null || input.lat === '' ? null : Number(input.lat);
  let lon = input.lon == null || input.lon === '' ? null : Number(input.lon);
  let radiusKm = input.radiusKm == null || input.radiusKm === '' ? 50 : Number(input.radiusKm);
  const results = [];
  const connectors = [];
  const limits = [
    'Dati geografici da fonti pubbliche: meteo da modello, voli ADS-B crowdsourced; non sono allerte ufficiali né sorveglianza in tempo reale garantita.',
  ];
  const queryLabel = place || (lat != null && lon != null ? `${lat},${lon}` : '');

  if (!Number.isFinite(radiusKm) || radiusKm <= 0 || radiusKm > 1000) {
    return baseReturn({ query: queryLabel, kind: 'geo', results, connectors, limits: [...limits, 'Raggio non valido: atteso un numero di km tra 0 (escluso) e 1000.'], ok: false });
  }
  if ((lat == null) !== (lon == null)) {
    return baseReturn({ query: queryLabel, kind: 'geo', results, connectors, limits: [...limits, 'Coordinate incomplete: servono sia lat sia lon, oppure un nome di luogo.'], ok: false });
  }
  if (lat != null && (!Number.isFinite(lat) || lat < -90 || lat > 90 || !Number.isFinite(lon) || lon < -180 || lon > 180)) {
    return baseReturn({ query: queryLabel, kind: 'geo', results, connectors, limits: [...limits, 'Coordinate fuori intervallo: lat tra -90 e 90, lon tra -180 e 180.'], ok: false });
  }

  // Geocodifica Nominatim (host fisso, limit=1) solo se mancano le coordinate.
  let resolvedPlace = place || null;
  if (lat == null) {
    if (!place) {
      return baseReturn({ query: queryLabel, kind: 'geo', results, connectors, limits: [...limits, 'Indicare coordinate lat/lon oppure un nome di luogo da geocodificare.'], ok: false });
    }
    try {
      const url = `${getBase('nominatim')}/search?q=${encodeURIComponent(place)}&format=jsonv2&limit=1`;
      const { data } = await fetchJson(url, { ttlMs: 24 * 60 * 60 * 1000 });
      const first = Array.isArray(data) ? data[0] : null;
      if (!first || first.lat == null || first.lon == null) {
        connectors.push(connectorStatus('Nominatim', 'errore', `Nessun risultato di geocodifica per "${place}".`));
        return baseReturn({ query: place, kind: 'geo', results, connectors, limits: [...limits, 'Luogo non trovato da Nominatim: nessuna coordinata inventata.'], ok: false });
      }
      lat = Number(first.lat);
      lon = Number(first.lon);
      resolvedPlace = first.display_name || place;
      connectors.push(connectorStatus('Nominatim', 'ok', `"${place}" geocodificato in ${lat}, ${lon} (${resolvedPlace}).`));
      results.push(makeResult({
        id: stableId('nominatim', `${lat},${lon}`),
        title: resolvedPlace,
        kind: 'luogo',
        source: 'Nominatim (OpenStreetMap)',
        sourceUrl: 'https://www.openstreetmap.org/?mlat=' + lat + '&mlon=' + lon,
        collectedAt: nowIso(), publishedAt: null,
        confidence: 0.8,
        confidenceReason: 'Primo risultato Nominatim (limit=1): omonimi possibili, verificare il nome completo restituito.',
        description: `Coordinate ${lat}, ${lon}${first.type ? `; tipo OSM: ${first.type}` : ''}.`,
        meta: { lat, lon, place: resolvedPlace, osmType: first.osm_type || null, osmId: first.osm_id || null },
      }));
    } catch (err) {
      connectors.push(connectorStatus('Nominatim', 'errore', sanitizeSnippet(err.message)));
      return baseReturn({ query: place, kind: 'geo', results, connectors, limits: [...limits, 'Geocodifica fallita: nessuna coordinata inventata.'], ok: false });
    }
  }

  const bbox = bboxFromRadius(lat, lon, radiusKm);

  const meteoJob = (async () => {
    try {
      const url = `${getBase('openMeteo')}/v1/forecast?latitude=${lat}&longitude=${lon}` +
        '&current=temperature_2m,relative_humidity_2m,apparent_temperature,weather_code,wind_speed_10m,wind_direction_10m,pressure_msl' +
        '&hourly=temperature_2m,precipitation_probability,weather_code&forecast_days=2&timezone=auto';
      const { data } = await fetchJson(url, { ttlMs: 15 * 60 * 1000 });
      const mapped = mapOpenMeteo(data, { lat, lon, place: resolvedPlace });
      results.push(...mapped);
      connectors.push(connectorStatus('Open-Meteo', 'ok', `${mapped.length} risultati meteo per ${lat}, ${lon}.`));
    } catch (err) {
      connectors.push(connectorStatus('Open-Meteo', 'errore', sanitizeSnippet(err.message)));
    }
  })();

  const openSkyJob = (async () => {
    try {
      const url = `${getBase('openSky')}/api/states/all?lamin=${bbox.lamin.toFixed(4)}&lomin=${bbox.lomin.toFixed(4)}&lamax=${bbox.lamax.toFixed(4)}&lomax=${bbox.lomax.toFixed(4)}`;
      const user = envValue('OPENSKY_USERNAME');
      const pass = envValue('OPENSKY_PASSWORD');
      const headers = user && pass
        ? { Authorization: 'Basic ' + Buffer.from(`${user}:${pass}`).toString('base64') }
        : {};
      const { data } = await fetchJson(url, { ttlMs: 60 * 1000, headers });
      const mapped = mapOpenSky(data, { lat, lon, radiusKm, cap: 50 });
      results.push(...mapped);
      const total = data && Array.isArray(data.states) ? data.states.length : 0;
      connectors.push(connectorStatus('OpenSky', 'ok',
        `${total} stati ADS-B nel riquadro di ~${radiusKm} km, ${mapped.length} voli mostrati (cap 50)${user && pass ? ' con credenziali' : ' in anonimo (limiti di frequenza severi)'}.`));
      if (total > mapped.length) limits.push(`OpenSky: ${total} voli nel riquadro, mostrati i primi ${mapped.length}.`);
    } catch (err) {
      connectors.push(connectorStatus('OpenSky', 'errore',
        `${sanitizeSnippet(err.message)} In anonimo OpenSky applica limiti severi: riprovare più tardi o configurare OPENSKY_USERNAME/PASSWORD.`));
      limits.push('OpenSky non ha fornito voli in questa chiamata: nessun traffico aereo dichiarato.');
    }
  })();

  await Promise.all([meteoJob, openSkyJob]);

  // Pivot dichiarati: nessuna API gratuita affidabile integrata per navi/satelliti/allerte.
  results.push(pivotResult({
    title: 'Navi AIS nell\'area (verifica manuale)',
    source: 'MarineTraffic / VesselFinder',
    sourceUrl: `https://www.marinetraffic.com/en/ais/home/centerx:${lon}/centery:${lat}/zoom:9`,
    description: 'Nessuna API AIS gratuita affidabile integrata in ARGUS: aprire MarineTraffic o VesselFinder (https://www.vesselfinder.com/) centrati sulle coordinate e verificare manualmente. Nessuna posizione nave dichiarata dal server.',
    meta: { lat, lon, radiusKm },
  }));
  results.push(pivotResult({
    title: 'Immagini satellitari dell\'area (verifica manuale)',
    source: 'Copernicus Data Space / NASA Worldview',
    sourceUrl: 'https://browser.dataspace.copernicus.eu/',
    description: `Sentinel/Copernicus Browser e NASA Worldview (https://worldview.earthdata.nasa.gov/) permettono di ispezionare l'area ${lat}, ${lon}: nessuna immagine scaricata o interpretata dal server.`,
    meta: { lat, lon, radiusKm },
  }));
  results.push(pivotResult({
    title: 'Allerte meteo ufficiali (verifica manuale)',
    source: 'MeteoAM / Protezione Civile',
    sourceUrl: 'https://www.meteoam.it/',
    description: 'Le allerte ufficiali vanno lette su MeteoAM e Dipartimento della Protezione Civile (https://www.protezionecivile.gov.it/): il meteo Open-Meteo qui sopra non è un\'allerta.',
    meta: { lat, lon, radiusKm },
  }));
  connectors.push(connectorStatus('Navi AIS / Satelliti / Allerte', 'pivot',
    'Solo pivot ufficiali/manuali dichiarati: nessuna API gratuita affidabile integrata per AIS, immagini satellitari o allerte.'));
  limits.push('Copertura ADS-B e AIS non è totale: assenza di voli/navi in mappa non prova assenza reale di traffico.');

  return baseReturn({
    query: queryLabel || `${lat},${lon}`,
    kind: 'geo',
    results, connectors, limits,
    extra: { centro: { lat, lon, place: resolvedPlace, radiusKm, bbox } },
  });
}

/* ---------------- VERIFICA MEDIA / NOTIZIE ---------------- */

async function mediaVerify(input = {}) {
  const rawUrl = String(input.url || '').trim();
  const claim = typeof input.claim === 'string' ? input.claim.trim() : '';
  const results = [];
  const connectors = [];
  const limits = [
    'Verifica di trasparenza su segnali pubblici: non stabilisce se una notizia è vera o falsa.',
    'L\'URL fornito non viene mai fetchato dal server (anti-SSRF): è passato solo come parametro a host fissi in allowlist.',
  ];
  const checklist = [];

  const parsed = parsePublicUrl(rawUrl);
  if (parsed.error) {
    connectors.push(connectorStatus('Validazione URL', 'bloccato', parsed.error));
    checklist.push({
      id: 'url-pubblico', label: 'URL pubblico http/https valido', status: 'non_verificato',
      points: 0, maxPoints: 10, detail: parsed.error,
    });
    return baseReturn({
      query: rawUrl, kind: 'media-verify', results, connectors,
      limits: [...limits, parsed.error], ok: false,
      extra: { checklist, checklistScore: scoreChecklist(checklist) },
    });
  }
  const target = parsed.url.toString();
  checklist.push({
    id: 'url-pubblico', label: 'URL pubblico http/https valido', status: 'verificato',
    points: 10, maxPoints: 10,
    detail: `Host pubblico ${parsed.url.hostname}; nessuna richiesta diretta inviata a questo host.`,
  });

  // Wayback CDX (host fisso, URL come parametro)
  let waybackCount = 0;
  try {
    const cdxUrl = `${getBase('wayback')}/cdx/search/cdx?url=${encodeURIComponent(target)}` +
      '&output=json&fl=timestamp,original,statuscode,mimetype,digest&collapse=digest&limit=5000';
    const { data } = await fetchJson(cdxUrl, { ttlMs: 30 * 60 * 1000, timeoutMs: 20000 });
    const mapped = mapWaybackCdx(data, target);
    results.push(...mapped);
    waybackCount = mapped[0] && mapped[0].meta ? (mapped[0].meta.conteggioSnapshot || 0) : 0;
    connectors.push(connectorStatus('Wayback CDX', 'ok',
      `${waybackCount} snapshot (deduplicate per digest, limite lettura 5000) per l'URL esatto.`));
    if (waybackCount >= 5000) limits.push('Wayback CDX: raggiunto il limite di lettura di 5000 snapshot; il conteggio reale può essere superiore.');
  } catch (err) {
    connectors.push(connectorStatus('Wayback CDX', 'errore', sanitizeSnippet(err.message)));
    limits.push('Indice Wayback non interrogato con successo: storico non dichiarato.');
  }
  checklist.push({
    id: 'snapshot-wayback', label: 'Snapshot Wayback presente', status: waybackCount > 0 ? 'verificato' : 'non_verificato',
    points: waybackCount > 0 ? 30 : 0, maxPoints: 30,
    detail: waybackCount > 0
      ? `${waybackCount} snapshot archiviate: confrontare prima/ultima copia con la pagina attuale.`
      : 'Nessuna snapshot per l\'URL esatto (o indice non raggiungibile): la storia della pagina non è verificabile in archivio.',
  });
  checklist.push({
    id: 'continuita-archivio', label: 'Continuità d\'archivio (almeno 3 snapshot)', status: waybackCount >= 3 ? 'verificato' : 'non_verificato',
    points: waybackCount >= 3 ? 10 : 0, maxPoints: 10,
    detail: waybackCount >= 3
      ? 'Più snapshot nel tempo: possibile osservare modifiche successive della pagina.'
      : 'Meno di 3 snapshot: confronto storico limitato o impossibile.',
  });

  // Save Page Now: solo pivot, il server non innesca alcun salvataggio.
  results.push(pivotResult({
    title: 'Save Page Now (solo pivot manuale)',
    source: 'Internet Archive — Wayback Machine',
    sourceUrl: 'https://web.archive.org/save/' + target,
    description: 'Link da aprire manualmente solo se si vuole chiedere ad Archive di salvare ora la pagina: ARGUS non innesca alcun salvataggio dal server.',
    meta: { url: target },
  }));
  connectors.push(connectorStatus('Save Page Now', 'pivot', 'Solo pivot: nessun salvataggio innescato dal server.'));

  checklist.push({
    id: 'claim-fornita', label: 'Affermazione (claim) fornita per il confronto', status: claim ? 'verificato' : 'non_verificato',
    points: claim ? 15 : 0, maxPoints: 15,
    detail: claim
      ? 'Claim presente: può essere cercata nelle verifiche dei fact-checker.'
      : 'Nessuna claim fornita: la ricerca fact-check usa l\'URL e resta generica.',
  });

  // Fact Check Tools API (chiave opzionale) altrimenti pivot
  const factKey = envValue('FACTCHECK_API_KEY');
  const factQuery = claim || target;
  let factCheckConsulted = false;
  if (factKey) {
    try {
      const url = `${getBase('factCheck')}/v1alpha1/claims:search?query=${encodeURIComponent(factQuery)}&key=${encodeURIComponent(factKey)}`;
      const { data } = await fetchJson(url, { ttlMs: 30 * 60 * 1000 });
      const claims = data && Array.isArray(data.claims) ? data.claims : [];
      const collectedAt = nowIso();
      for (const c of claims.slice(0, 10)) {
        const review = Array.isArray(c.claimReview) ? c.claimReview[0] : null;
        results.push(makeResult({
          id: stableId('factcheck', (review && review.url) || c.text || factQuery),
          title: truncate((review && review.title) || c.text || 'Verifica fact-check', 220),
          kind: 'fact-check',
          source: (review && review.publisher && review.publisher.name) || 'Fact Check Tools (Google)',
          sourceUrl: (review && review.url) || 'https://toolbox.google.com/factcheck/explorer',
          collectedAt,
          publishedAt: (review && review.reviewDate) || c.claimDate || null,
          confidence: 0.85,
          confidenceReason: 'Verifica pubblicata da un fact-checker indicizzato da Google Fact Check Tools: leggere la scheda originale e il suo giudizio testuale.',
          description: truncate([
            c.text ? `Claim: ${c.text}` : '',
            review && review.textualRating ? `Giudizio: ${review.textualRating}` : '',
            c.claimant ? `Attribuita a: ${c.claimant}` : '',
          ].filter(Boolean).join(' — ')),
          meta: {
            claim: c.text || null,
            claimant: c.claimant || null,
            giudizioTestuale: review ? (review.textualRating || null) : null,
            editore: review && review.publisher ? (review.publisher.name || null) : null,
          },
        }));
      }
      factCheckConsulted = true;
      connectors.push(connectorStatus('Fact Check Tools', 'ok',
        `${claims.length} verifiche trovate per "${truncate(factQuery, 80)}". L'assenza di verifiche non rende vera un'affermazione.`));
    } catch (err) {
      connectors.push(connectorStatus('Fact Check Tools', 'errore', sanitizeSnippet(err.message)));
      limits.push('Fact Check Tools non interrogato con successo: nessuna verifica dichiarata.');
    }
  } else {
    connectors.push(connectorStatus('Fact Check Tools', 'non_configurato',
      'FACTCHECK_API_KEY assente: nessuna interrogazione API, solo pivot Fact Check Explorer.'));
    results.push(pivotResult({
      title: 'Fact Check Explorer: ricerca manuale',
      source: 'Google Fact Check Explorer',
      sourceUrl: 'https://toolbox.google.com/factcheck/explorer/search/' + encodeURIComponent(factQuery),
      description: 'Chiave Fact Check Tools non configurata: cercare manualmente la claim tra le verifiche pubblicate dai fact-checker.',
      meta: { query: factQuery },
    }));
  }
  checklist.push({
    id: 'factcheck', label: 'Fact-check consultato via API', status: factCheckConsulted ? 'verificato' : (factKey ? 'non_verificato' : 'non_configurato'),
    points: factCheckConsulted ? 25 : 0, maxPoints: 25,
    detail: factCheckConsulted
      ? 'API Fact Check Tools interrogata: eventuali verifiche sono elencate tra i risultati (anche zero verifiche è un esito dichiarato, non una prova di verità).'
      : (factKey
        ? 'Chiave presente ma API non ha risposto: verifica non eseguita.'
        : 'FACTCHECK_API_KEY non configurata: disponibile solo il pivot manuale.'),
  });

  // C2PA: verifica credenziali contenuto lato client/verificatore, non sul server.
  results.push(pivotResult({
    title: 'Credenziali contenuto C2PA (verifica lato client)',
    source: 'Content Authenticity Initiative — Verify',
    sourceUrl: 'https://verify.contentauthenticity.org/',
    description: 'Le credenziali C2PA di foto/video vanno verificate caricando il file nel verificatore ufficiale o con strumenti locali: ARGUS non scarica né analizza il media dal server.',
    meta: { url: target },
  }));
  connectors.push(connectorStatus('C2PA', 'pivot', 'Dichiarato lato client: pivot al verificatore ufficiale, nessuna analisi media sul server.'));
  checklist.push({
    id: 'c2pa', label: 'Credenziali C2PA verificate', status: 'pivot',
    points: 0, maxPoints: 10,
    detail: 'Non verificabile dal server senza scaricare il media: usare il verificatore C2PA ufficiale lato client. Punti non assegnati.',
  });

  limits.push('Il punteggio checklist misura solo segnali di trasparenza verificati (archivio, claim, fact-check consultato): non è un giudizio di verità e un punteggio alto non rende vera una notizia.');

  return baseReturn({
    query: target, kind: 'media-verify', results, connectors, limits,
    extra: { claim: claim || null, checklist, checklistScore: scoreChecklist(checklist) },
  });
}

function scoreChecklist(checklist) {
  const points = checklist.reduce((sum, item) => sum + (item.points || 0), 0);
  const maxPoints = checklist.reduce((sum, item) => sum + (item.maxPoints || 0), 0);
  return {
    points,
    maxPoints,
    percent: maxPoints ? Math.round((points / maxPoints) * 100) : 0,
    explanation: `Punteggio di trasparenza ${points}/${maxPoints}: somma dei soli segnali verificati in questa chiamata (URL pubblico, snapshot Wayback e continuità, claim fornita, fact-check consultato; C2PA resta lato client). Non è un giudizio di verità.`,
  };
}

module.exports = {
  cyberSearch,
  companiesSearch,
  geoSearch,
  mediaVerify,
  mapCrtSh,
  searchKev,
  mapNvd,
  mapGleif,
  mapTed,
  mapOpenMeteo,
  mapOpenSky,
  mapWaybackCdx,
  matchSanctionsName,
  isPrivateHostnameOrIp,
  v1ConnectorStatus,
  setKeyProvider,
};
