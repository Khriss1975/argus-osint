'use strict';
/*
 * ARGUS — Advanced Research & Global Understanding System. OSINT lecito e verificabile.
 * Solo fonti pubbliche/ufficiali/autorizzate. Niente fughe dati, profili
 * privati, aggiramento di login/paywall/CAPTCHA, riconoscimento facciale
 * o identificazione di titolari privati da telefono/targa.
 * Zero dipendenze: solo moduli nativi Node >= 20.
 */
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const dns = require('node:dns').promises;
const net = require('node:net');
const tls = require('node:tls');
const authLib = require('./lib/auth');
const v1 = require('./lib/v1-connectors');
const backofficeLib = require('./lib/backoffice');
const omniLib = require('./lib/omni');
const databaseLib = require('./lib/database');
const demoLib = require('./lib/demo');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const APP_PASSWORD = process.env.APP_PASSWORD || '';
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_MS = authLib.sessionTtlMs(process.env);
const PUBLIC_DIR = path.join(__dirname, 'public');
const VERSION = '1.3.1';
const DEMO_MODE = process.env.ARGUS_DEMO === '1';
const USER_AGENT = 'ARGUS-OSINT/1.2 (uso personale; fonti pubbliche; contatto: amministratore del servizio)';
const TRUST_PROXY = process.env.TRUST_PROXY === '1' || Boolean(process.env.RENDER);
/* Configurazione runtime back office (precedenza su env, vedi lib/backoffice.js).
   Lo store viene creato dopo EFFECTIVE_SESSION_SECRET; cfg() lo legge a runtime. */
let backoffice = null;
function cfg(name) { if (DEMO_MODE) return ''; return backoffice ? backoffice.getConfig(name) : (process.env[name] || ''); }
const LOCAL_AI_BASE_URL = () => cfg('LOCAL_AI_BASE_URL').replace(/\/+$/, '');
const LOCAL_AI_MODEL = () => cfg('LOCAL_AI_MODEL');
const LOCAL_AI_API_KEY = () => cfg('LOCAL_AI_API_KEY');
const ENABLE_DARKWEB = !DEMO_MODE && process.env.ENABLE_DARKWEB === 'true';
const TOR_SOCKS_PROXY = process.env.TOR_SOCKS_PROXY || '';
const OPENALEX_API_KEY = () => cfg('OPENALEX_API_KEY');
const HIBP_API_KEY = () => cfg('HIBP_API_KEY');
/* Override base URL solo per test/self-hosted: HTTPS o loopback, mai arbitrario da client. */
function safeServiceBase(raw, fallback) {
  const v = String(raw || '').trim().replace(/\/+$/, '');
  if (!v) return fallback;
  try {
    const u = new URL(v);
    const loop = ['127.0.0.1', 'localhost', '::1'].includes(u.hostname);
    if (u.protocol === 'https:' || (u.protocol === 'http:' && loop)) return v;
  } catch { /* fallback */ }
  return fallback;
}
const HIBP_BASE_URL = safeServiceBase(process.env.HIBP_BASE_URL, 'https://haveibeenpwned.com/api/v3');
const PWNED_PASSWORDS_BASE_URL = safeServiceBase(process.env.PWNED_PASSWORDS_BASE_URL, 'https://api.pwnedpasswords.com');

/* ---------------- util ---------------- */
const nowIso = () => new Date().toISOString();
const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest();
function timingSafeEqualStr(a, b) {
  return crypto.timingSafeEqual(sha256(a), sha256(b));
}
const b64url = (buf) => Buffer.from(buf).toString('base64url');
const fromB64url = (s) => Buffer.from(String(s), 'base64url').toString('utf8');

const EFFECTIVE_SESSION_SECRET = String(SESSION_SECRET || '').length >= 16
  ? String(SESSION_SECRET)
  : crypto.createHash('sha256').update(String(SESSION_SECRET || APP_PASSWORD || 'argus-local-session')).digest('hex');
backoffice = backofficeLib.createBackoffice({
  env: process.env, secret: EFFECTIVE_SESSION_SECRET,
  dataDir: process.env.ARGUS_DATA_DIR ? String(process.env.ARGUS_DATA_DIR) : null,
});
if (typeof v1.setKeyProvider === 'function') v1.setKeyProvider((name) => cfg(name));
const DB_ENCRYPTION_SECRET = process.env.ARGUS_ENCRYPTION_KEY || EFFECTIVE_SESSION_SECRET;
const database = databaseLib.createDatabase({ secret: DB_ENCRYPTION_SECRET });
let databaseState = { connected: false, config: null, lastError: null, origin: null };
let dbSyncTimer = null;
function effectiveDbConfig() {
  if (DEMO_MODE) return null;
  const envCfg = databaseLib.configFromEnv(process.env);
  if (envCfg) return envCfg;
  const saved = backoffice.getSetting('dbConfig');
  return saved ? { ...saved, origin: 'backoffice' } : null;
}
async function syncDatabaseSnapshot() {
  if (!database.status().connected) return;
  try {
    await database.saveSnapshot(backoffice.snapshot());
    databaseState = { ...database.status(), origin: effectiveDbConfig()?.origin || null };
  } catch (err) {
    databaseState = { ...database.status(), lastError: databaseLib.sanitizeDbError(err), origin: effectiveDbConfig()?.origin || null };
    console.warn('[ARGUS db] sync fallita:', databaseState.lastError);
  }
}
function scheduleDbSync() {
  if (!database.status().connected) return;
  clearTimeout(dbSyncTimer);
  dbSyncTimer = setTimeout(() => { syncDatabaseSnapshot(); }, 400);
}
backoffice.onChange(scheduleDbSync);
async function initDatabaseFromConfig() {
  const cfg = effectiveDbConfig();
  if (!cfg) { databaseState = { connected: false, config: null, lastError: null, origin: null }; return databaseState; }
  try {
    await database.connect(cfg);
    await database.initSchema();
    const snap = await database.loadSnapshot();
    backoffice.restoreSnapshot(snap, 'database');
    await database.saveSnapshot(backoffice.snapshot());
    databaseState = { ...database.status(), origin: cfg.origin };
  } catch (err) {
    databaseState = { connected: false, config: databaseLib.publicDbConfig(cfg), lastError: databaseLib.sanitizeDbError(err), origin: cfg.origin };
    console.warn('[ARGUS db] collegamento fallito:', databaseState.lastError);
  }
  return databaseState;
}
initDatabaseFromConfig().catch(() => {});
const PROCESS_STARTED_AT = nowIso();
const totpReplayGuard = authLib.createTotpReplayGuard();
const sessionRevocations = authLib.createSessionRevocations();
const accessAudit = [];
function recordAccess(event, user, ip) {
  accessAudit.unshift({
    at: nowIso(), event,
    username: user && user.username ? String(user.username).slice(0, 80) : null,
    role: user && user.role ? String(user.role).slice(0, 20) : null,
    ip: String(ip || 'unknown').slice(0, 80),
  });
  if (accessAudit.length > 100) accessAudit.length = 100;
}
const issuedSessions = new Map(); // username -> Set(n)
function makeSession(user) {
  const token = authLib.makeSession(user, EFFECTIVE_SESSION_SECRET, SESSION_TTL_MS,
    { mustChangePassword: Boolean(user && user.mustChangePassword) });
  try {
    const payload = JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString('utf8'));
    if (!issuedSessions.has(user.username)) issuedSessions.set(user.username, new Set());
    issuedSessions.get(user.username).add(payload.n);
  } catch { /* tracking best effort */ }
  return token;
}
function revokeUserSessions(username, exceptN = null) {
  const set = issuedSessions.get(username);
  if (!set) return 0;
  let n = 0;
  for (const jti of [...set]) {
    if (jti === exceptN) continue;
    sessionRevocations.add(jti); set.delete(jti); n += 1;
  }
  return n;
}
function csrfTokenFor(sessionPayload) {
  if (!sessionPayload || !sessionPayload.n) return null;
  return crypto.createHmac('sha256', EFFECTIVE_SESSION_SECRET)
    .update(`csrf:${sessionPayload.n}`).digest('base64url');
}
function sessionPayload(req) {
  return authLib.verifySession(parseCookies(req).osint_session, EFFECTIVE_SESSION_SECRET, { revocations: sessionRevocations });
}
function sessionUser(req) {
  if (DEMO_MODE) return { ...demoLib.DEMO_USER, expiresAt: null };
  const payload = sessionPayload(req);
  if (!payload) return null;
  const runtime = backoffice ? backoffice.runtimeUser(payload.sub) : null;
  if (runtime) {
    if (runtime.disabled) return null;
    return {
      username: payload.sub, role: runtime.role,
      mustChangePassword: Boolean(runtime.mustChangePassword),
      expiresAt: new Date(payload.exp).toISOString(),
    };
  }
  return {
    username: payload.sub, role: payload.role,
    mustChangePassword: Boolean(payload.mustChangePassword),
    expiresAt: new Date(payload.exp).toISOString(),
  };
}
function isAuthed(req) {
  return Boolean(sessionUser(req));
}
function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) {
      const raw = part.slice(i + 1).trim();
      try { out[part.slice(0, i).trim()] = decodeURIComponent(raw); }
      catch { out[part.slice(0, i).trim()] = raw; }
    }
  }
  return out;
}
function clientIp(req) {
  // X-Forwarded-For e' falsificabile: fidati solo dietro un proxy noto (Render).
  if (TRUST_PROXY) {
    const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (xff) return xff;
  }
  return req.socket.remoteAddress || 'unknown';
}

/* Rate limit login: max 8 tentativi falliti / 10 minuti per IP. */
const loginAttempts = new Map();
function loginBlocked(ip) {
  const rec = loginAttempts.get(ip);
  if (!rec) return false;
  if (Date.now() - rec.first > 10 * 60 * 1000) { loginAttempts.delete(ip); return false; }
  return rec.count >= 8;
}
function pruneLoginAttempts() {
  if (loginAttempts.size < 500) return;
  const cutoff = Date.now() - 10 * 60 * 1000;
  for (const [k, v] of loginAttempts) if (v.first < cutoff) loginAttempts.delete(k);
}
function loginFailed(ip) {
  pruneLoginAttempts();
  const rec = loginAttempts.get(ip);
  if (!rec || Date.now() - rec.first > 10 * 60 * 1000) loginAttempts.set(ip, { first: Date.now(), count: 1 });
  else rec.count += 1;
}

/* Rate limit API autenticate: protegge connettori e proxy IA da abusi. */
const apiHits = new Map();
function apiRateLimited(ip, bucket, max, windowMs) {
  const key = `${bucket}:${ip}`;
  const now = Date.now();
  const rec = apiHits.get(key);
  if (!rec || now - rec.first > windowMs) { apiHits.set(key, { first: now, count: 1 }); return false; }
  rec.count += 1;
  if (apiHits.size > 1000) {
    for (const [k, v] of apiHits) if (now - v.first > windowMs) apiHits.delete(k);
  }
  return rec.count > max;
}

/* Cache breve per le risposte dei connettori (rispetto dei rate limit). */
const cache = new Map();
const CACHE_TTL_MS = 5 * 60 * 1000;
const MAX_SOURCE_BYTES = 6 * 1024 * 1024;
async function readLimitedText(res) {
  const declared = Number(res.headers.get('content-length') || 0);
  if (declared > MAX_SOURCE_BYTES) throw new Error('risposta della fonte troppo grande');
  if (!res.body || typeof res.body.getReader !== 'function') {
    const text = await res.text();
    if (Buffer.byteLength(text, 'utf8') > MAX_SOURCE_BYTES) throw new Error('risposta della fonte troppo grande');
    return text;
  }
  const reader = res.body.getReader();
  const chunks = []; let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_SOURCE_BYTES) {
      try { await reader.cancel(); } catch { /* gia chiuso */ }
      throw new Error('risposta della fonte troppo grande');
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks).toString('utf8');
}
/* Fetch verso fonti pubbliche: redirect manuali validati, niente SSRF verso
   loopback/reti private, niente downgrade HTTPS->HTTP (loopback di test a
   parte), header sensibili rimossi su redirect cross-origin. */
function isLoopbackHost(host) {
  return ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(String(host || '').toLowerCase());
}
function isPrivateHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) return true;
  const ipVersion = net.isIP(host);
  if (!ipVersion) return false;
  if (ipVersion === 4) {
    const [a, b] = host.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254)
      || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
      || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  return host === '::1' || host.startsWith('fe80:') || host.startsWith('fc') || host.startsWith('fd') || host === '::';
}
async function fetchPublic(url, { headers = {}, timeoutMs = 12000, signal = null } = {}) {
  let current = new URL(String(url));
  const initialLoopback = isLoopbackHost(current.hostname);
  const ctrl = signal ? null : new AbortController();
  const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
  let currentHeaders = { ...headers };
  try {
    for (let hop = 0; hop <= 5; hop += 1) {
      const loopback = isLoopbackHost(current.hostname);
      if (current.protocol !== 'https:' && !(current.protocol === 'http:' && loopback && initialLoopback)) {
        throw new Error('URL fonte non sicuro: solo HTTPS (HTTP solo loopback di test)');
      }
      if (!loopback && isPrivateHost(current.hostname)) throw new Error('URL fonte verso host privato bloccato');
      if (current.username || current.password) throw new Error('URL fonte con credenziali bloccato');
      const res = await fetch(current.toString(), {
        signal: signal || ctrl.signal, redirect: 'manual', headers: currentHeaders,
      });
      if (![301, 302, 303, 307, 308].includes(res.status)) return res;
      const location = res.headers.get('location');
      if (!location || hop === 5) throw new Error(`redirect fonte non valido (HTTP ${res.status})`);
      const next = new URL(location, current);
      if (next.origin !== current.origin) {
        currentHeaders = Object.fromEntries(Object.entries(currentHeaders)
          .filter(([k]) => !/authorization|api[-_]?key|hibp|x-windy/i.test(k)));
      }
      try { if (res.body) await res.body.cancel(); } catch { /* ignorato */ }
      current = next;
    }
    throw new Error('troppi redirect dalla fonte');
  } finally { if (timer) clearTimeout(timer); }
}
function cacheSet(url, data) {
  const now = Date.now();
  cache.set(url, { at: now, data });
  if (cache.size > 300) {
    for (const [k, v] of cache) if (now - v.at > CACHE_TTL_MS) cache.delete(k);
    while (cache.size > 300) cache.delete(cache.keys().next().value);
  }
}
async function cachedJson(url, { timeoutMs = 9000 } = {}) {
  const hit = cache.get(url);
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.data;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchPublic(url, {
      signal: ctrl.signal,
      headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} dalla fonte`);
    const data = JSON.parse(await readLimitedText(res));
    cacheSet(url, data);
    return data;
  } catch (err) {
    if (err && err.name === 'AbortError') throw new Error(`timeout dopo ${Math.round(timeoutMs / 1000)}s: fonte lenta, riprova`);
    throw err;
  } finally { clearTimeout(timer); }
}

/* ---------------- modello risultato ---------------- */
function safeHttpUrl(value) {
  if (!value) return null;
  try {
    const u = new URL(String(value));
    return (u.protocol === 'http:' || u.protocol === 'https:') ? u.toString() : null;
  } catch { return null; }
}
function result({ title, kind, source, sourceUrl, confidence, confidenceReason, description, meta, publishedAt }) {
  sourceUrl = safeHttpUrl(sourceUrl);
  const cleanTitle = String(title || '(senza titolo)').slice(0, 300);
  const cleanKind = ['fact', 'inference', 'pivot'].includes(kind) ? kind : 'inference';
  const cleanConfidence = Number.isFinite(Number(confidence))
    ? Math.max(0, Math.min(100, Math.round(Number(confidence)))) : 0;
  const cleanPublished = publishedAt && !Number.isNaN(Date.parse(publishedAt))
    ? String(publishedAt) : null;
  return {
    id: crypto.createHash('sha1').update(`${cleanKind}|${source}|${cleanTitle}|${sourceUrl || ''}`).digest('hex').slice(0, 16),
    title: cleanTitle, kind: cleanKind, source: String(source || 'Fonte').slice(0, 160),
    sourceUrl: sourceUrl || null,
    collectedAt: nowIso(), publishedAt: cleanPublished,
    confidence: cleanConfidence,
    confidenceReason: String(confidenceReason || '').slice(0, 600),
    description: String(description || '').slice(0, 2000),
    meta: meta && typeof meta === 'object' && !Array.isArray(meta) ? meta : {},
  };
}
const enc = encodeURIComponent;
function searchPivots(query, extra = []) {
  const q = enc(query);
  const base = [
    ['Ricerca web (Google)', `https://www.google.com/search?q=${q}`],
    ['Ricerca web (Bing)', `https://www.bing.com/search?q=${q}`],
    ['Ricerca web (DuckDuckGo)', `https://duckduckgo.com/?q=${q}`],
  ];
  return [...extra, ...base].map(([label, url]) => result({
    title: label, kind: 'pivot', source: 'Pivot di ricerca (da verificare)',
    sourceUrl: url, confidence: 0,
    confidenceReason: 'Link di approfondimento: non e\' un fatto finche\' non apri e verifichi la fonte.',
    description: `Apri la ricerca per: ${query}`,
  }));
}

/* ---------------- connettori ---------------- */
async function gdeltNews(query, max = 12) {
  const url = `https://api.gdeltproject.org/api/v2/doc/doc?query=${enc(query)}&mode=ArtList&maxrecords=${max}&format=json&sort=datedesc&timespan=7d`;
  // Niente retry sui 429: GDELT limita per IP e va rispettato (cache 5 min).
  const data = await cachedJson(url, { timeoutMs: 8000 });
  const articles = Array.isArray(data.articles) ? data.articles : [];
  return articles.map((a) => result({
    title: a.title || '(senza titolo)', kind: 'fact', source: `GDELT / ${a.domain || 'fonte sconosciuta'}`,
    sourceUrl: a.url, confidence: 70,
    confidenceReason: 'Articolo indicizzato da GDELT: il contenuto va letto e incrociato con altre fonti.',
    description: [a.language, a.sourcecountry].filter(Boolean).join(' · '),
    publishedAt: parseGdeltDate(a.seendate),
    meta: { domain: a.domain || null, language: a.language || null, country: a.sourcecountry || null },
  }));
}
function parseGdeltDate(s) {
  const m = String(s || '').match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/);
  if (!m) return null;
  const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`;
  const d = new Date(iso);
  return !Number.isNaN(d.getTime()) && d.toISOString().startsWith(`${m[1]}-${m[2]}-${m[3]}`) ? iso : null;
}

/* Fallback notizie: feed RSS pubblici quando GDELT limita (429) o e' lento. */
const RSS_FEEDS = [
  ['Google News Italia', 'https://news.google.com/rss?hl=it&gl=IT&ceid=IT:it'],
  ['ANSA', 'https://www.ansa.it/sito/ansait_rss.xml'],
  ['BBC World', 'https://feeds.bbci.co.uk/news/world/rss.xml'],
  ['BBC Technology', 'https://feeds.bbci.co.uk/news/technology/rss.xml'],
];
async function cachedText(url, { timeoutMs = 12000 } = {}) {
  const hit = cache.get(url);
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.data;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchPublic(url, { signal: ctrl.signal, headers: { 'User-Agent': USER_AGENT, Accept: 'application/rss+xml, application/xml, text/xml' } });
    if (!res.ok) throw new Error(`HTTP ${res.status} dalla fonte`);
    const text = await readLimitedText(res);
    cacheSet(url, text);
    return text;
  } catch (err) {
    if (err && err.name === 'AbortError') throw new Error(`timeout dopo ${Math.round(timeoutMs / 1000)}s: fonte lenta, riprova`);
    throw err;
  } finally { clearTimeout(timer); }
}
function xmlField(block, tag) {
  const m = block.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)</${tag}>`, 'i'));
  if (!m) return '';
  return stripHtml(m[1].replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1'));
}
async function rssNews(keywords = '', max = 14) {
  const terms = keywords.toLowerCase().split(/\s+/).filter((t) => t.length > 2);
  const items = [];
  const feeds = keywords.trim()
    ? [['Google News', `https://news.google.com/rss/search?q=${enc(keywords)}&hl=it&gl=IT&ceid=IT:it`], ...RSS_FEEDS]
    : RSS_FEEDS;
  await Promise.all(feeds.map(async ([name, url]) => {
    try {
      const xml = await cachedText(url);
      for (const block of xml.split(/<item[\s>]/i).slice(1)) {
        const title = xmlField(block, 'title');
        const link = xmlField(block, 'link');
        if (!title || !link) continue;
        const hay = `${title} ${xmlField(block, 'description')}`.toLowerCase();
        if (name !== 'Google News' && terms.length && !terms.some((t) => hay.includes(t))) continue;
        const pub = xmlField(block, 'pubDate');
        items.push(result({
          title, kind: 'fact', source: `RSS ${name}`, sourceUrl: link,
          confidence: 60,
          confidenceReason: 'Titolo da feed RSS ufficiale della testata: il contenuto va letto alla fonte.',
          description: xmlField(block, 'description').slice(0, 280),
          publishedAt: pub && !Number.isNaN(Date.parse(pub)) ? new Date(pub).toISOString() : null,
        }));
      }
    } catch { /* un feed giu' non blocca gli altri */ }
  }));
  items.sort((a, b) => new Date(b.publishedAt || 0) - new Date(a.publishedAt || 0));
  return items.slice(0, max);
}

async function wikipediaSearch(query) {
  const url = `https://it.wikipedia.org/w/api.php?action=query&list=search&srsearch=${enc(query)}&srlimit=6&format=json&utf8=1`;
  const data = await cachedJson(url);
  const hits = (data.query && data.query.search) || [];
  return hits.map((h) => result({
    title: h.title, kind: 'fact', source: 'Wikipedia (IT)',
    sourceUrl: `https://it.wikipedia.org/wiki/${enc(h.title.replace(/ /g, '_'))}`,
    confidence: 65,
    confidenceReason: 'Voce enciclopedica pubblica: utile per entita\' note, da incrociare; possibile omonimo.',
    description: stripHtml(h.snippet || ''),
    meta: { wordcount: h.wordcount || null },
  }));
}
async function wikidataSearch(query) {
  const url = `https://www.wikidata.org/w/api.php?action=wbsearchentities&search=${enc(query)}&language=it&uselang=it&limit=6&format=json`;
  const data = await cachedJson(url);
  const hits = data.search || [];
  return hits.map((h) => result({
    title: h.label || h.id, kind: 'fact', source: 'Wikidata',
    sourceUrl: h.concepturi || `https://www.wikidata.org/wiki/${h.id}`,
    confidence: 65,
    confidenceReason: 'Entita\' strutturata pubblica: verifica che sia la stessa persona/azienda cercata.',
    description: h.description || '',
    meta: { qid: h.id },
  }));
}
function stripHtml(s) {
  // Decodifica entita (Google News RSS: descrizione con HTML escapato) e poi rimuove tag.
  return String(s)
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
    .replace(/&#0?39;|&apos;/g, "'").replace(/&amp;/g, '&').replace(/&nbsp;/g, ' ')
    .replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
}

async function nominatimSearch(query) {
  const url = `https://nominatim.openstreetmap.org/search?q=${enc(query)}&format=jsonv2&limit=5&addressdetails=1`;
  const data = await cachedJson(url);
  const seen = new Set();
  const places = (Array.isArray(data) ? data : []).filter((p) => {
    const key = p.display_name;
    if (seen.has(key)) return false;
    seen.add(key); return true;
  });
  return places.map((p) => result({
    title: p.display_name, kind: 'fact', source: 'OpenStreetMap / Nominatim',
    sourceUrl: `https://www.openstreetmap.org/?mlat=${p.lat}&mlon=${p.lon}#map=17/${p.lat}/${p.lon}`,
    confidence: Math.round(Math.min(92, 55 + (p.importance || 0.3) * 45)),
    confidenceReason: 'Geocodifica da dati cartografici aperti: indica il luogo, non chi ci abita.',
    description: `${p.class || ''} / ${p.type || ''} · ${p.lat}, ${p.lon}`,
    meta: { lat: Number(p.lat), lon: Number(p.lon), address: p.address || {} },
  }));
}

async function dnsRecords(domain) {
  const out = [];
  const jobs = [
    ['A', () => dns.resolve4(domain)], ['AAAA', () => dns.resolve6(domain)],
    ['MX', () => dns.resolveMx(domain)], ['NS', () => dns.resolveNs(domain)],
    ['TXT', () => dns.resolveTxt(domain)], ['CNAME', () => dns.resolveCname(domain)],
  ];
  for (const [type, fn] of jobs) {
    try {
      const records = await fn();
      const flat = records.map((r) => (typeof r === 'string' ? r : Array.isArray(r) ? r.join('') : `${r.priority} ${r.exchange}`));
      if (flat.length) out.push(result({
        title: `DNS ${type}: ${flat.slice(0, 6).join(' · ')}`, kind: 'fact', source: 'DNS pubblico',
        sourceUrl: `https://dns.google/resolve?name=${enc(domain)}&type=${type}`,
        confidence: 95, confidenceReason: 'Record DNS interrogato in tempo reale dal resolver.',
        description: flat.join('\n'), meta: { type, records: flat },
      }));
    } catch { /* tipo assente: normale */ }
  }
  return out;
}

async function rdap(kind, value) {
  // rdap.org redirige al registro competente; alcuni registri rispondono 403
  // al redirect: in quel caso si prova l'endpoint RDAP ufficiale del TLD.
  const candidates = [`https://rdap.org/${kind}/${enc(value)}`];
  if (kind === 'domain') {
    const tld = value.split('.').pop();
    if (tld === 'org') candidates.push(
      `https://rdap.publicinterestregistry.org/rdap/domain/${enc(value)}`,
      `https://rdap.identitydigital.services/rdap/domain/${enc(value)}`,
    );
    else if (tld === 'it') candidates.push(`https://rdap.nic.it/domain/${enc(value)}`);
    else if (tld === 'com' || tld === 'net') candidates.push(`https://rdap.verisign.com/${tld}/v1/domain/${enc(value)}`);
    candidates.push(`https://rdap.db.ripe.net/domain/${enc(value)}`);
  }
  let data = null; let lastErr = null; let usedUrl = candidates[0];
  for (const url of candidates) {
    try { data = await cachedJson(url); usedUrl = url; break; } catch (err) { lastErr = err; }
  }
  if (!data) throw lastErr || new Error('RDAP non raggiungibile');
  const events = {};
  for (const e of data.events || []) events[e.eventAction] = e.eventDate;
  const entities = (data.entities || []).map((en) => {
    const vcard = (en.vcardArray && en.vcardArray[1]) || [];
    const fn = vcard.find((v) => v[0] === 'fn');
    return { roles: en.roles || [], name: fn ? fn[3] : null, handle: en.handle || null };
  });
  const title = kind === 'domain'
    ? `RDAP dominio ${data.ldhName || value}`
    : `RDAP rete ${data.name || value} (${data.startAddress || ''} – ${data.endAddress || ''})`;
  return result({
    title, kind: 'fact', source: 'RDAP (registro ufficiale)',
    sourceUrl: usedUrl,
    confidence: 90, confidenceReason: 'Dati del registro di assegnazione; i contatti personali possono essere redatti per privacy.',
    description: [
      data.status ? `Stato: ${data.status.join(', ')}` : '',
      events.registration ? `Registrazione: ${events.registration}` : '',
      events.expiration ? `Scadenza: ${events.expiration}` : '',
      data.country ? `Paese: ${data.country}` : '',
      entities.length ? `Entita': ${entities.map((e) => `${(e.roles || []).join('/')}: ${e.name || e.handle || 'redatto'}`).join(' · ')}` : '',
    ].filter(Boolean).join('\n'),
    meta: { status: data.status || [], events, entities, country: data.country || null },
  });
}

async function ripeStat(ip) {
  const out = [];
  const netInfo = await cachedJson(`https://stat.ripe.net/data/network-info/data.json?resource=${enc(ip)}`);
  const d = netInfo.data || {};
  if (d.prefix || (d.asns && d.asns.length)) {
    out.push(result({
      title: `Prefisso ${d.prefix || '?'} · ASN ${(d.asns || []).join(', ') || '?'}`,
      kind: 'fact', source: 'RIPEstat', sourceUrl: `https://stat.ripe.net/${enc(ip)}`,
      confidence: 90, confidenceReason: 'Annuncio BGP osservato da RIPE NCC.',
      description: 'Rete che annuncia questo indirizzo IP.', meta: d,
    }));
    for (const asn of (d.asns || []).slice(0, 2)) {
      try {
        const ov = await cachedJson(`https://stat.ripe.net/data/as-overview/data.json?resource=AS${enc(asn)}`);
        const holder = ov.data && ov.data.holder;
        if (holder) out.push(result({
          title: `AS${asn}: ${holder}`, kind: 'fact', source: 'RIPEstat (AS overview)',
          sourceUrl: `https://stat.ripe.net/AS${enc(asn)}`, confidence: 90,
          confidenceReason: 'Intestatario dell\'Autonomous System secondo il registro regionale.',
          description: '', meta: { asn, holder },
        }));
      } catch { /* opzionale */ }
    }
  }
  return out;
}

/* ---------------- analisi formali ---------------- */
const COUNTRY_CODES = {
  39: 'Italia', 1: 'USA/Canada', 44: 'Regno Unito', 33: 'Francia', 49: 'Germania',
  34: 'Spagna', 41: 'Svizzera', 43: 'Austria', 31: 'Paesi Bassi', 32: 'Belgio',
  351: 'Portogallo', 30: 'Grecia', 48: 'Polonia', 40: 'Romania', 380: 'Ucraina',
  7: 'Russia/Kazakistan', 86: 'Cina', 91: 'India', 81: 'Giappone', 61: 'Australia',
  55: 'Brasile', 52: 'Messico', 90: 'Turchia', 971: 'Emirati Arabi', 972: 'Israele',
};
function analyzePhone(raw) {
  const cleaned = String(raw).replace(/[\s().-]/g, '');
  let e164 = null; let national = cleaned; let country = null; let cc = null;
  if (cleaned.startsWith('+')) {
    const digits = cleaned.slice(1);
    for (const len of [3, 2, 1]) {
      const cand = digits.slice(0, len);
      if (COUNTRY_CODES[cand]) { cc = cand; country = COUNTRY_CODES[cand]; national = digits.slice(len); break; }
    }
    if (!cc) { cc = digits.slice(0, 2); country = 'Paese non riconosciuto in tabella'; national = digits.slice(2); }
    e164 = `+${digits}`;
  } else if (cleaned.startsWith('00')) {
    return analyzePhone(`+${cleaned.slice(2)}`);
  } else {
    cc = '39'; country = 'Italia (presunto: nessun prefisso internazionale)'; national = cleaned;
    e164 = `+39${cleaned.replace(/^0+/, (m) => m)}`;
    if (/^3\d{8,9}$/.test(cleaned)) e164 = `+39${cleaned}`;
    else if (/^0\d{5,10}$/.test(cleaned)) e164 = `+39${cleaned}`;
    else e164 = null;
  }
  let kind = 'tipo non determinabile';
  if (cc === '39') {
    if (/^3\d{8,9}$/.test(national)) kind = 'mobile italiano (formato plausibile)';
    else if (/^0\d{5,10}$/.test(national)) kind = 'fisso italiano (formato plausibile)';
    else if (/^800\d{6}$/.test(national)) kind = 'numero verde 800';
    else if (/^899/.test(national)) kind = 'numerazione a sovrapprezzo 899: attenzione ai costi';
    else if (/^199|^892|^893|^894|^895|^895/.test(national)) kind = 'numerazione speciale/a tariffazione specifica';
  }
  const valid = e164 && /^\+\d{7,15}$/.test(e164);
  return { e164: valid ? e164 : null, cc, country, national, kind, valid: Boolean(valid) };
}

function analyzePlate(raw) {
  const plate = String(raw).toUpperCase().replace(/[\s-]/g, '');
  const modern = /^[A-Z]{2}\d{3}[A-Z]{2}$/.test(plate);
  const old = /^[A-Z]{2}\d{5,6}$/.test(plate) || /^[A-Z]\d{5}[A-Z]$/.test(plate);
  return { plate, format: modern ? 'targa italiana attuale (AA000AA)' : old ? 'formato italiano precedente' : 'formato non riconosciuto come targa italiana', valid: modern || old };
}

/* ---------------- rilevamento tipo ---------------- */
function detectType(q) {
  const s = q.trim();
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(s)) return 'email';
  if (net.isIP(s)) return 'ip';
  if (/\.onion(\/|$)/i.test(s)) return 'dark';
  if (/^[A-Za-z]{2}[\s-]?\d{3}[\s-]?[A-Za-z]{2}$/.test(s)) return 'plate';
  const digits = s.replace(/[\s().-]/g, '');
  if (/^(\+|00)?\d{7,15}$/.test(digits) && /[\d]/.test(s) && !/[A-Za-z]/.test(s)) return 'phone';
  if (/^(https?:\/\/)?([a-z0-9-]+\.)+[a-z]{2,}(:\d+)?(\/\S*)?$/i.test(s)) return 'domain';
  if (/^@[\w.]{2,}$/.test(s)) return 'username';
  if (/\b(via|viale|piazza|corso|largo|strada|vicolo|lungotevere|lungomare)\b/i.test(s) || /\b\d{5}\b/.test(s)) return 'address';
  if (/\b(s\.?r\.?l\.?|s\.?p\.?a\.?|s\.?a\.?s\.?|s\.?n\.?c\.?|ltd|gmbh|inc|llc)\b/i.test(s)) return 'company';
  return 'name';
}
function extractDomain(s) {
  return s.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/^www\./, '');
}

/* ---------------- deep web (fonti pubbliche non indicizzate) ---------------- */
function mapArchiveDocs(docs) {
  return (Array.isArray(docs) ? docs : []).map((d) => result({
    title: Array.isArray(d.title) ? d.title[0] : (d.title || d.identifier || '(senza titolo)'),
    kind: 'fact', source: 'Internet Archive',
    sourceUrl: d.identifier ? `https://archive.org/details/${enc(d.identifier)}` : null,
    confidence: 70,
    confidenceReason: 'Record di archivio pubblico: verifica edizione, data e diritti prima di citarlo.',
    description: [d.mediatype, d.date, Array.isArray(d.creator) ? d.creator.join(', ') : d.creator]
      .filter(Boolean).join(' · '),
    publishedAt: d.date && !Number.isNaN(Date.parse(d.date)) ? new Date(d.date).toISOString() : null,
    meta: { identifier: d.identifier || null, mediatype: d.mediatype || null },
  }));
}
async function internetArchiveSearch(query) {
  const url = `https://archive.org/advancedsearch.php?q=${enc(query)}&fl[]=identifier&fl[]=title&fl[]=creator&fl[]=date&fl[]=mediatype&rows=8&page=1&output=json`;
  const data = await cachedJson(url, { timeoutMs: 10000 });
  return mapArchiveDocs(data && data.response && data.response.docs);
}
function mapOpenAlexWorks(works) {
  return (Array.isArray(works) ? works : []).map((w) => result({
    title: w.display_name || w.title || '(senza titolo)', kind: 'fact', source: 'OpenAlex',
    sourceUrl: (w.primary_location && w.primary_location.landing_page_url) || w.doi || w.id,
    confidence: 78,
    confidenceReason: 'Metadati accademici aperti: controlla venue, DOI e ritiri/correzioni.',
    description: [
      w.publication_year ? `Anno ${w.publication_year}` : '',
      w.type || '',
      typeof w.cited_by_count === 'number' ? `citazioni ${w.cited_by_count}` : '',
      (w.authorships || []).slice(0, 4).map((a) => a.author && a.author.display_name).filter(Boolean).join(', '),
    ].filter(Boolean).join(' · '),
    publishedAt: w.publication_date ? `${w.publication_date}T00:00:00Z` : null,
    meta: { doi: w.doi || null, openalex: w.id || null },
  }));
}
async function openAlexSearch(query) {
  const key = OPENALEX_API_KEY() ? `&api_key=${enc(OPENALEX_API_KEY())}` : '';
  const data = await cachedJson(`https://api.openalex.org/works?search=${enc(query)}&per-page=6${key}`, { timeoutMs: 10000 });
  return mapOpenAlexWorks(data && data.results);
}
function mapCrossrefItems(items) {
  return (Array.isArray(items) ? items : []).map((w) => {
    const title = Array.isArray(w.title) ? w.title[0] : w.title;
    const issued = w.issued && w.issued['date-parts'] && w.issued['date-parts'][0];
    return result({
      title: title || '(senza titolo)', kind: 'fact', source: 'Crossref',
      sourceUrl: w.URL || (w.DOI ? `https://doi.org/${w.DOI}` : null),
      confidence: 78,
      confidenceReason: 'Metadati editoriali registrati via DOI: il testo completo puo\' essere a pagamento.',
      description: [w.type, Array.isArray(w['container-title']) ? w['container-title'][0] : '', w.publisher]
        .filter(Boolean).join(' · '),
      publishedAt: issued ? `${issued[0]}-${String(issued[1] || 1).padStart(2, '0')}-${String(issued[2] || 1).padStart(2, '0')}T00:00:00Z` : null,
      meta: { doi: w.DOI || null },
    });
  });
}
async function crossrefSearch(query) {
  const data = await cachedJson(`https://api.crossref.org/works?query.bibliographic=${enc(query)}&rows=6&select=DOI,title,URL,type,issued,container-title,publisher`, { timeoutMs: 10000 });
  return mapCrossrefItems(data && data.message && data.message.items);
}
function mapCommonCrawlRows(rows, indexName) {
  return (Array.isArray(rows) ? rows : []).slice(0, 10).map((r) => result({
    title: `Cattura Common Crawl: ${r.url || ''}`, kind: 'fact', source: `Common Crawl (${indexName})`,
    sourceUrl: r.url || null,
    confidence: 72,
    confidenceReason: 'URL presente nell\'indice di crawl pubblico: il contenuto archiviato va letto e datato.',
    description: [r.timestamp ? `cattura ${r.timestamp}` : '', r.status ? `HTTP ${r.status}` : '', r.mime || '']
      .filter(Boolean).join(' · '),
    meta: { timestamp: r.timestamp || null, status: r.status || null, digest: r.digest || null },
  }));
}
async function commonCrawlSearch(query) {
  const domain = extractDomain(query);
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(domain)) {
    return [result({
      title: 'Common Crawl: serve un dominio o URL', kind: 'inference', source: 'Common Crawl',
      sourceUrl: 'https://index.commoncrawl.org/',
      confidence: 40,
      confidenceReason: 'L\'indice Common Crawl si interroga per URL/dominio, non per testo libero.',
      description: 'Ripeti la ricerca deep con un dominio (es. example.com) per vedere le catture archiviate.',
    })];
  }
  const indexes = await cachedJson('https://index.commoncrawl.org/collinfo.json', { timeoutMs: 10000 });
  const candidates = (Array.isArray(indexes) ? indexes : []).filter((i) => i && i.id).slice(0, 2);
  if (!candidates.length) throw new Error('elenco indici Common Crawl vuoto');
  // Query esatta sul dominio (la wildcard su domini enormi va in timeout) e
  // fallback sull'indice precedente: il servizio risponde spesso 504 a tratti.
  let text = ''; let usedIndex = candidates[0].id; let lastErr = null;
  // v1.3.1: tentativi in parallelo con timeout breve: prima sequenziali fino
  // a ~40s, oltre il timeout UI (percezione: ricerca senza risultati).
  const attempts = [];
  for (const index of candidates) for (const target of [domain, `www.${domain}`]) {
    attempts.push(cachedText(`https://index.commoncrawl.org/${enc(index.id)}-index?url=${enc(target)}&output=json&limit=25`, { timeoutMs: 7000 })
      .then((t) => ({ t, id: index.id })));
  }
  const settled = await Promise.allSettled(attempts);
  for (const r of settled) {
    if (r.status === 'fulfilled' && r.value.t.trim()) { text = r.value.t; usedIndex = r.value.id; break; }
    if (r.status === 'rejected') lastErr = r.reason;
  }
  if (!text.trim() && lastErr && !/HTTP 404/.test(String(lastErr.message))) throw lastErr;
  const rows = text.split('\n').filter(Boolean).map((line) => { try { return JSON.parse(line); } catch { return null; } }).filter(Boolean);
  return mapCommonCrawlRows(rows, usedIndex);
}

/* ---------------- dark web (predisposto, spento di default) ---------------- */
const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';
function base32Decode(s) {
  let bits = 0; let value = 0; const out = [];
  for (const ch of s.toLowerCase()) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) return null;
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return Buffer.from(out);
}
function validateOnion(raw) {
  const input = String(raw || '').trim().toLowerCase()
    .replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
  const host = input.endsWith('.onion') ? input.slice(0, -6) : input;
  const labels = host.split('.');
  const label = labels[labels.length - 1] || '';
  if (!/^[a-z2-7]{56}$/.test(label)) {
    return { valid: false, host: input, reason: 'Un indirizzo .onion v3 ha 56 caratteri base32 prima di .onion.' };
  }
  const decoded = base32Decode(label);
  if (!decoded || decoded.length !== 35) return { valid: false, host: input, reason: 'Decodifica base32 non coerente.' };
  const pubkey = decoded.subarray(0, 32);
  const checksum = decoded.subarray(32, 34);
  const version = decoded[34];
  if (version !== 3) return { valid: false, host: input, reason: `Versione onion ${version}: atteso v3.` };
  const expected = crypto.createHash('sha3-256')
    .update(Buffer.concat([Buffer.from('.onion checksum', 'ascii'), pubkey, Buffer.from([version])]))
    .digest().subarray(0, 2);
  if (!crypto.timingSafeEqual(Buffer.from(checksum), Buffer.from(expected))) {
    return { valid: false, host: input, reason: 'Checksum .onion v3 non valido: indirizzo copiato male o inventato.' };
  }
  return { valid: true, host: `${labels.slice(0, -1).concat(label).join('.')}.onion`, reason: 'Formato e checksum .onion v3 validi (non prova che il servizio sia attivo o lecito).' };
}

/* Connettore Tor opzionale: SOLO se l'amministratore abilita ENABLE_DARKWEB=true
   e configura TOR_SOCKS_PROXY su un'installazione self-hosted con Tor locale.
   Recupera solo intestazioni/titolo della home, con limiti stretti. Mai attivo
   di default, mai su Render Free, mai fetch .onion in chiaro. */
function parseTorProxy() {
  if (!TOR_SOCKS_PROXY) return null;
  try {
    const u = new URL(TOR_SOCKS_PROXY);
    if (!['socks5:', 'socks5h:'].includes(u.protocol) || !u.hostname) return null;
    return { host: u.hostname, port: Number(u.port || 9050) };
  } catch { return null; }
}
function torFetchTitle(onionHost, { timeoutMs = 25000 } = {}) {
  return new Promise((resolve, reject) => {
    const proxy = parseTorProxy();
    if (!proxy) return reject(new Error('TOR_SOCKS_PROXY non configurato o non valido'));
    const socket = net.connect(proxy.port, proxy.host);
    let stage = 'greeting';
    let buffer = Buffer.alloc(0);
    const chunks = [];
    let total = 0;
    const timer = setTimeout(() => { socket.destroy(); reject(new Error('timeout connessione Tor')); }, timeoutMs);
    const fail = (err) => { clearTimeout(timer); socket.destroy(); reject(err); };
    socket.on('error', (err) => fail(new Error(`proxy Tor non raggiungibile: ${err.message}`)));
    socket.on('connect', () => socket.write(Buffer.from([0x05, 0x01, 0x00])));
    socket.on('data', (chunk) => {
      if (stage === 'http') {
        total += chunk.length;
        if (total > 256 * 1024) { socket.destroy(); }
        else chunks.push(chunk);
        return;
      }
      buffer = Buffer.concat([buffer, chunk]);
      if (stage === 'greeting') {
        if (buffer.length < 2) return;
        if (buffer[0] !== 0x05 || buffer[1] !== 0x00) return fail(new Error('proxy SOCKS5: metodo non accettato'));
        buffer = buffer.subarray(2);
        stage = 'connect';
        const hostBuf = Buffer.from(onionHost, 'ascii');
        const req = Buffer.concat([
          Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]), hostBuf,
          Buffer.from([0x00, 0x50]), // porta 80
        ]);
        socket.write(req);
      }
      if (stage === 'connect') {
        if (buffer.length < 5) return;
        if (buffer[1] !== 0x00) return fail(new Error(`proxy SOCKS5: connessione rifiutata (codice ${buffer[1]})`));
        const atyp = buffer[3];
        const addrLen = atyp === 0x01 ? 4 : atyp === 0x04 ? 16 : atyp === 0x03 ? buffer[4] + 1 : 0;
        if (!addrLen || buffer.length < 4 + addrLen + 2) return;
        const rest = buffer.subarray(4 + addrLen + 2);
        stage = 'http';
        if (rest.length) { total += rest.length; chunks.push(rest); }
        socket.write(`GET / HTTP/1.1\r\nHost: ${onionHost}\r\nUser-Agent: ${USER_AGENT}\r\nAccept: text/html\r\nConnection: close\r\n\r\n`);
      }
    });
    socket.on('end', () => {
      clearTimeout(timer);
      if (stage !== 'http') return reject(new Error('connessione Tor chiusa prima della risposta'));
      const raw = Buffer.concat(chunks).toString('utf8');
      const status = (raw.match(/^HTTP\/1\.[01] (\d{3})/) || [])[1] || '?';
      const title = stripHtml(((raw.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || '')).slice(0, 200);
      resolve({ status, title });
    });
  });
}
async function darkwebSearch(query) {
  const onion = validateOnion(query);
  const torReady = ENABLE_DARKWEB && Boolean(parseTorProxy());
  const results = [];
  results.push(result({
    title: onion.valid ? `Indirizzo .onion v3 valido: ${onion.host}` : 'Nessun indirizzo .onion v3 valido nella query',
    kind: 'inference', source: 'Validazione .onion v3 (formato + checksum)',
    confidence: onion.valid ? 90 : 30,
    confidenceReason: onion.reason,
    description: onion.valid
      ? `Apri http://${onion.host}/ solo in Tor Browser, dopo aver letto la checklist di sicurezza.`
      : 'Puoi cercare termini su Ahmia (indice clearnet) e incollare qui un indirizzo .onion per validarlo.',
    meta: { onion },
  }));
  results.push(...searchPivots(query, [
    ['Ahmia — indice .onion (clearnet, ricerca lecita)', `https://ahmia.fi/search/?q=${enc(query)}`],
    ['Tor Browser — download ufficiale', 'https://www.torproject.org/download/'],
    ['Tor Project — sicurezza e anonimato', 'https://support.torproject.org/'],
  ]));
  results.push(result({
    title: 'Checklist sicurezza dark web', kind: 'inference', source: 'Procedura operativa OSINT',
    confidence: 100,
    confidenceReason: 'Regole di ingaggio per ricerca lecita e monitoraggio difensivo.',
    description: [
      'Solo Tor Browser aggiornato, in macchina/VM dedicata se possibile.',
      'Niente login personali, niente download/eseguibili, niente pagamenti, niente acquisti.',
      'Niente credenziali, fughe dati o contenuti illeciti: se li incontri, chiudi e registra nell\'audit.',
      'Non inserire dati personali o del caso nei motori .onion.',
      'Registra finalita\' e base giuridica nelle note del caso prima di aprire servizi .onion.',
    ].join('\n'),
  }));
  const connectors = [{ name: 'Ahmia (pivot clearnet)', status: 'ok', detail: 'link, nessuno scraping' }];
  if (onion.valid && torReady) {
    try {
      const probe = await torFetchTitle(onion.host);
      results.unshift(result({
        title: `Servizio .onion risponde (HTTP ${probe.status})${probe.title ? `: ${probe.title}` : ''}`,
        kind: 'fact', source: 'Tor locale (SOCKS5, solo home/titolo)',
        confidence: 80,
        confidenceReason: 'Risposta ottenuta via Tor locale dell\'amministratore; contenuto non scaricato ne\' archiviato.',
        description: 'Verifica di raggiungibilita\' e titolo della home. Nessun download, nessun login.',
        meta: { httpStatus: probe.status },
      }));
      connectors.push({ name: 'Tor locale', status: 'ok', detail: `HTTP ${probe.status}` });
    } catch (err) {
      connectors.push({ name: 'Tor locale', status: 'error', detail: String(err.message || err) });
    }
  } else {
    connectors.push({
      name: 'Tor locale', status: 'ready',
      detail: ENABLE_DARKWEB
        ? 'abilitato ma TOR_SOCKS_PROXY assente/non valido'
        : 'disattivato (ENABLE_DARKWEB=false): predisposto per self-hosted con Tor locale',
    });
  }
  return { results, connectors, torReady };
}

/* ---------------- IA locale (proxy server opzionale) ---------------- */
function normalizeAiBaseUrl(raw) {
  const value = String(raw || '').trim().replace(/\/+$/, '');
  if (!value) return null;
  let u;
  try { u = new URL(value); } catch { return null; }
  if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password) return null;
  return value;
}
function aiProxyConfigured() {
  return Boolean(normalizeAiBaseUrl(LOCAL_AI_BASE_URL()));
}
async function aiProxyFetch(pathname, { method = 'GET', body = null, timeoutMs = 120000 } = {}) {
  const base = normalizeAiBaseUrl(LOCAL_AI_BASE_URL());
  if (!base) throw new Error('Proxy IA locale non configurato: imposta LOCAL_AI_BASE_URL sul server oppure usa la modalita\' browser-diretta.');
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(`${base}${pathname}`, {
      method, signal: ctrl.signal, redirect: 'manual',
      headers: {
        'Content-Type': 'application/json',
        ...(LOCAL_AI_API_KEY() ? { Authorization: `Bearer ${LOCAL_AI_API_KEY()}` } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await readLimitedText(res);
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { throw new Error(`Il motore IA ha risposto in formato non JSON (HTTP ${res.status}).`); }
    if (!res.ok) {
      const detail = (data.error && (data.error.message || data.error)) || `HTTP ${res.status}`;
      throw new Error(`Motore IA: ${String(detail).slice(0, 300)}`);
    }
    return data;
  } catch (err) {
    if (err && err.name === 'AbortError') throw new Error('Timeout IA locale: modello lento o motore spento.');
    if (err && /fetch failed/i.test(String(err.message))) {
      throw new Error('Motore IA locale non raggiungibile dal server: verifica che sia acceso e che LOCAL_AI_BASE_URL punti alla rete giusta.');
    }
    throw err;
  } finally { clearTimeout(timer); }
}
function validateAiChatBody(body) {
  const messages = Array.isArray(body && body.messages) ? body.messages : [];
  const clean = messages.slice(0, 24)
    .filter((m) => m && ['system', 'user', 'assistant'].includes(m.role) && typeof m.content === 'string')
    .map((m) => ({ role: m.role, content: m.content.slice(0, 32000) }));
  const totalChars = clean.reduce((n, m) => n + m.content.length, 0);
  if (!clean.length || totalChars > 64000) return null;
  const temperature = Number.isFinite(Number(body.temperature))
    ? Math.min(1.5, Math.max(0, Number(body.temperature))) : 0.3;
  const maxTokens = Number.isFinite(Number(body.max_tokens))
    ? Math.min(4096, Math.max(64, Math.round(Number(body.max_tokens)))) : 1200;
  const model = String(body.model || LOCAL_AI_MODEL() || '').trim().slice(0, 300);
  return { messages: clean, temperature, max_tokens: maxTokens, ...(model ? { model } : {}) };
}
function systemConfig() {
  return {
    localAiProxy: { configured: aiProxyConfigured(), model: LOCAL_AI_MODEL() || null },
    darkweb: { enabled: ENABLE_DARKWEB, torConfigured: Boolean(parseTorProxy()) },
    webcams: { windyConfigured: Boolean(WINDY_WEBCAMS_API_KEY()), catalogSize: WEBCAM_CATALOG.length },
    ipDefense: {
      abuseIpDbConfigured: Boolean(ABUSEIPDB_API_KEY()),
      greyNoiseConfigured: Boolean(GREYNOISE_API_KEY()),
    },
    exposure: { hibpConfigured: Boolean(HIBP_API_KEY()), passwordCheck: 'k-anonymity' },
    social: { youtubeConfigured: Boolean(YOUTUBE_API_KEY()), githubTokenConfigured: Boolean(GITHUB_TOKEN()), apiPlatforms: ['github', 'bluesky', 'mastodon', 'reddit'], pivotPlatforms: SOCIAL_PIVOT_ONLY },
    version: VERSION, demo: DEMO_MODE,
    security: authLib.securityStatus(DEMO_MODE ? {} : process.env),
    v1: typeof v1.v1ConnectorStatus === 'function' ? v1.v1ConnectorStatus() : {},
  };
}


/* ---------------- webcam pubbliche lecite (Cento Occhi) ----------------
   Solo webcam pensate per la visione pubblica: servizi ufficiali di
   traffico/meteo/turismo e aggregatori leciti. Mai raccolte di telecamere
   insicure/private, credenziali di default o stream non pubblici. */
const WINDY_WEBCAMS_API_KEY = () => cfg('WINDY_WEBCAMS_API_KEY');
const ABUSEIPDB_API_KEY = () => cfg('ABUSEIPDB_API_KEY');
const GREYNOISE_API_KEY = () => cfg('GREYNOISE_API_KEY');

function haversineKm(aLat, aLon, bLat, bLon) {
  const toRad = (d) => (d * Math.PI) / 180;
  const dLat = toRad(bLat - aLat);
  const dLon = toRad(bLon - aLon);
  const h = Math.sin(dLat / 2) ** 2
    + Math.cos(toRad(aLat)) * Math.cos(toRad(bLat)) * Math.sin(dLon / 2) ** 2;
  return 6371 * 2 * Math.atan2(Math.sqrt(h), Math.sqrt(1 - h));
}
function validCoords(lat, lon) {
  return Number.isFinite(lat) && Number.isFinite(lon)
    && lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180;
}

/* Catalogo curato: URL verificati rispondenti (HTTP 200) il 24/12/2026.
   lat/lon null = servizio nazionale/aggregatore, non un punto singolo. */
const WEBCAM_CATALOG = [
  { id: 'skyline-roma-colosseo', name: 'Roma — Colosseo', place: 'Roma, Lazio', country: 'IT', category: 'turismo', lat: 41.8902, lon: 12.4922, url: 'https://www.skylinewebcams.com/it/webcam/italia/lazio/roma/colosseo.html', source: 'SkylineWebcams' },
  { id: 'skyline-venezia-san-marco', name: 'Venezia — Piazza San Marco', place: 'Venezia, Veneto', country: 'IT', category: 'turismo', lat: 45.4341, lon: 12.3388, url: 'https://www.skylinewebcams.com/it/webcam/italia/veneto/venezia/piazza-san-marco.html', source: 'SkylineWebcams' },
  { id: 'skyline-firenze-ponte-vecchio', name: 'Firenze — Ponte Vecchio', place: 'Firenze, Toscana', country: 'IT', category: 'turismo', lat: 43.7680, lon: 11.2531, url: 'https://www.skylinewebcams.com/it/webcam/italia/toscana/firenze/ponte-vecchio.html', source: 'SkylineWebcams' },
  { id: 'skyline-napoli-vesuvio', name: 'Napoli — Vesuvio', place: 'Napoli, Campania', country: 'IT', category: 'meteo', lat: 40.8214, lon: 14.4260, url: 'https://www.skylinewebcams.com/it/webcam/italia/campania/napoli/vesuvio.html', source: 'SkylineWebcams' },
  { id: 'skyline-como-lago', name: 'Como — Lago di Como', place: 'Como, Lombardia', country: 'IT', category: 'turismo', lat: 45.8081, lon: 9.0852, url: 'https://www.skylinewebcams.com/it/webcam/italia/lombardia/como/lago-di-como.html', source: 'SkylineWebcams' },
  { id: 'autostrade-webcam', name: 'Autostrade per l\'Italia — webcam di rete', place: 'Rete autostradale italiana', country: 'IT', category: 'traffico', lat: null, lon: null, url: 'https://www.autostrade.it/it/webcam', source: 'Autostrade per l\'Italia (ufficiale)' },
  { id: 'cciss', name: 'CCISS — Viaggiare Informati', place: 'Italia', country: 'IT', category: 'traffico', lat: null, lon: null, url: 'https://www.cciss.it/', source: 'CCISS (ufficiale)' },
  { id: 'meteoam', name: 'MeteoAM — Servizio Meteorologico Aeronautica', place: 'Italia', country: 'IT', category: 'meteo', lat: null, lon: null, url: 'https://www.meteoam.it/', source: 'Aeronautica Militare (ufficiale)' },
  { id: 'earthcam-london', name: 'London — EarthCam', place: 'Londra, Regno Unito', country: 'GB', category: 'citta', lat: 51.5074, lon: -0.1278, url: 'https://www.earthcam.com/world/england/london/?cam=london', source: 'EarthCam' },
  { id: 'earthcam-times-square', name: 'New York — Times Square', place: 'New York, USA', country: 'US', category: 'citta', lat: 40.7580, lon: -73.9855, url: 'https://www.earthcam.com/usa/newyork/timessquare/?cam=tsrobo1', source: 'EarthCam' },
  { id: 'earthcam-paris', name: 'Paris — EarthCam', place: 'Parigi, Francia', country: 'FR', category: 'citta', lat: 48.8566, lon: 2.3522, url: 'https://www.earthcam.com/world/france/paris/?cam=paris', source: 'EarthCam' },
  { id: 'earthcam-dublin', name: 'Dublin — EarthCam', place: 'Dublino, Irlanda', country: 'IE', category: 'citta', lat: 53.3498, lon: -6.2603, url: 'https://www.earthcam.com/world/ireland/dublin/?cam=dublin', source: 'EarthCam' },
  { id: 'earthcam-miami', name: 'Miami — EarthCam', place: 'Miami, USA', country: 'US', category: 'citta', lat: 25.7617, lon: -80.1918, url: 'https://www.earthcam.com/usa/florida/miami/?cam=miami', source: 'EarthCam' },
  { id: 'earthcam-tokyo', name: 'Tokyo — EarthCam', place: 'Tokyo, Giappone', country: 'JP', category: 'citta', lat: 35.6762, lon: 139.6503, url: 'https://www.earthcam.com/world/japan/tokyo/?cam=tokyo', source: 'EarthCam' },
  { id: 'windy-webcams', name: 'Windy — mappa webcam mondiale', place: 'Mondo', country: '', category: 'aggregatore', lat: null, lon: null, url: 'https://www.windy.com/-Webcams/webcams', source: 'Windy' },
  { id: 'skyline-home', name: 'SkylineWebcams — catalogo', place: 'Mondo', country: '', category: 'aggregatore', lat: null, lon: null, url: 'https://www.skylinewebcams.com/', source: 'SkylineWebcams' },
  { id: 'earthcam-home', name: 'EarthCam — catalogo', place: 'Mondo', country: '', category: 'aggregatore', lat: null, lon: null, url: 'https://www.earthcam.com/', source: 'EarthCam' },
];

function filterWebcams(catalog, { q = '', category = '', country = '', lat = null, lon = null, radiusKm = null } = {}) {
  const needle = String(q || '').toLowerCase().trim();
  const hasCenter = validCoords(lat, lon);
  return catalog
    .map((w) => ({
      ...w,
      distanceKm: hasCenter && validCoords(w.lat, w.lon)
        ? Math.round(haversineKm(lat, lon, w.lat, w.lon) * 10) / 10 : null,
    }))
    .filter((w) => {
      if (category && w.category !== category) return false;
      if (country && w.country !== String(country).toUpperCase()) return false;
      if (needle && !`${w.name} ${w.place} ${w.category} ${w.source}`.toLowerCase().includes(needle)) return false;
      if (hasCenter && radiusKm) {
        if (w.distanceKm === null || w.distanceKm > radiusKm) return false;
      }
      return true;
    })
    .sort((a, b) => {
      if (a.distanceKm !== null && b.distanceKm !== null) return a.distanceKm - b.distanceKm;
      if (a.distanceKm !== null) return -1;
      if (b.distanceKm !== null) return 1;
      return a.name.localeCompare(b.name);
    });
}

async function fetchJsonHeaders(url, headers, { timeoutMs = 12000 } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchPublic(url, {
      signal: ctrl.signal,
      headers: { 'User-Agent': USER_AGENT, Accept: 'application/json', ...headers },
    });
    const text = await readLimitedText(res);
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { /* corpo non JSON */ }
    if (!res.ok) throw new Error(`HTTP ${res.status} dalla fonte`);
    return data;
  } catch (err) {
    if (err && err.name === 'AbortError') throw new Error(`timeout dopo ${Math.round(timeoutMs / 1000)}s: fonte lenta, riprova`);
    throw err;
  } finally { clearTimeout(timer); }
}

function mapWindyWebcams(data) {
  const list = Array.isArray(data && data.webcams) ? data.webcams : [];
  return list.map((w) => {
    const loc = w.location || {};
    const images = w.images || {};
    const current = images.current || {};
    const player = w.player || {};
    const urls = w.urls || {};
    return {
      id: `windy-${w.webcamId || w.id || ''}`,
      name: w.title || 'Webcam Windy',
      place: [loc.city, loc.region, loc.country].filter(Boolean).join(', '),
      country: loc.country_code || '',
      category: 'windy',
      lat: Number.isFinite(Number(loc.latitude)) ? Number(loc.latitude) : null,
      lon: Number.isFinite(Number(loc.longitude)) ? Number(loc.longitude) : null,
      url: safeHttpUrl(urls.detail || urls.provider
        || (w.webcamId ? `https://www.windy.com/webcams/${w.webcamId}` : null)),
      imageUrl: safeHttpUrl(current.preview || current.thumbnail || null),
      embedUrl: safeHttpUrl((player.live && player.live.embed) || (player.day && player.day.embed) || null),
      source: 'Windy Webcams API',
      lastUpdatedOn: w.lastUpdatedOn || null,
      status: w.status || null,
    };
  }).filter((w) => w.url);
}

async function windyWebcams({ lat = null, lon = null, radiusKm = 50, country = '', limit = 24 } = {}) {
  if (!WINDY_WEBCAMS_API_KEY()) {
    return {
      status: 'ready', items: [],
      detail: 'Chiave Windy non configurata: crea una chiave gratuita su api.windy.com/keys e impostala come env WINDY_WEBCAMS_API_KEY su Render (Environment). Catalogo curato e pivot restano disponibili.',
    };
  }
  const params = new URLSearchParams({
    include: 'images,location,player,urls',
    limit: String(Math.min(50, Math.max(1, limit))),
  });
  if (validCoords(lat, lon)) {
    params.set('nearby', `${lat},${lon},${Math.min(250, Math.max(1, radiusKm || 50))}`);
  }
  if (/^[A-Za-z]{2}$/.test(String(country || ''))) params.set('countries', String(country).toUpperCase());
  const url = `https://api.windy.com/webcams/api/v3/webcams?${params.toString()}`;
  const cacheKey = `windy:${url}`;
  const hit = cache.get(cacheKey);
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.data;
  const data = await fetchJsonHeaders(url, { 'x-windy-api-key': WINDY_WEBCAMS_API_KEY() });
  const out = { status: 'ok', items: mapWindyWebcams(data), detail: 'Anteprime Windy con token a scadenza breve: ricarica per aggiornarle.' };
  cacheSet(cacheKey, out);
  return out;
}

function webcamPivots(q) {
  const term = String(q || '').trim();
  return [
    ['Windy Webcams (mappa)', 'https://www.windy.com/-Webcams/webcams'],
    ['SkylineWebcams (ricerca)', term
      ? `https://www.skylinewebcams.com/it/ricerca.html?q=${enc(term)}`
      : 'https://www.skylinewebcams.com/'],
    ['EarthCam (ricerca)', term
      ? `https://www.earthcam.com/search/ft_search.php?term=${enc(term)}`
      : 'https://www.earthcam.com/'],
  ].map(([label, url]) => ({
    id: `pivot-${label}`, name: label, place: term || 'Mondo', country: '',
    category: 'pivot', lat: null, lon: null, url, source: 'Aggregatore lecito (pivot)',
    distanceKm: null,
  }));
}

async function webcamsSearch(params) {
  const catalog = filterWebcams(WEBCAM_CATALOG, params);
  let windy = { status: 'ready', items: [], detail: '' };
  try {
    windy = await windyWebcams(params);
    if (params.q) {
      const needle = String(params.q).toLowerCase();
      windy.items = windy.items.filter((w) => `${w.name} ${w.place}`.toLowerCase().includes(needle));
    }
    windy.items = filterWebcams(windy.items, { lat: params.lat, lon: params.lon, radiusKm: null });
  } catch (err) {
    windy = { status: 'error', items: [], detail: String(err.message || err) };
  }
  return {
    collectedAt: nowIso(),
    center: validCoords(params.lat, params.lon) ? { lat: params.lat, lon: params.lon, radiusKm: params.radiusKm || null } : null,
    catalog, windy, pivots: webcamPivots(params.q),
    limits: [
      'Solo webcam pubbliche pensate per la visione pubblica (traffico, meteo, turismo, aggregatori leciti).',
      'Niente raccolte di telecamere insicure/private, credenziali di default o stream non destinati al pubblico.',
      'Le anteprime appartengono ai rispettivi gestori: la visione avviene sui loro siti/embed secondo i loro termini.',
    ],
  };
}

/* ---------------- Difesa IP: IDS/IPS preliminare (difensivo) ----------------
   Nessuna scansione attiva di terzi: solo database pubblici di reputazione
   (InternetDB, RDAP/RIPEstat, DNSBL, liste Tor) e analisi locale di log. */
const SENSITIVE_PORTS = {
  21: ['FTP', 12], 22: ['SSH', 8], 23: ['Telnet', 25], 25: ['SMTP', 6],
  53: ['DNS', 3], 69: ['TFTP', 15], 111: ['RPCbind', 12], 135: ['MS-RPC', 15],
  139: ['NetBIOS', 15], 445: ['SMB', 22], 1433: ['MSSQL', 22], 1521: ['Oracle DB', 20],
  2049: ['NFS', 16], 2375: ['Docker API non cifrata', 30], 3306: ['MySQL', 22],
  3389: ['RDP', 22], 5432: ['PostgreSQL', 20], 5900: ['VNC', 24],
  6379: ['Redis', 26], 8080: ['HTTP alternativo', 5], 8443: ['HTTPS alternativo', 4],
  9200: ['Elasticsearch', 24], 11211: ['Memcached', 22], 27017: ['MongoDB', 24],
};
function ipRiskScore({ ports = [], vulns = [], tags = [], dnsblListed = [], torExit = false, abuseScore = null } = {}) {
  const factors = [];
  let score = 0;
  const add = (points, label) => { if (points > 0) { score += points; factors.push({ points, label }); } };
  for (const port of ports) {
    const known = SENSITIVE_PORTS[port];
    if (known) add(known[1], `Porta sensibile esposta ${port}/${known[0]} (+${known[1]})`);
  }
  const otherPorts = ports.filter((p) => !SENSITIVE_PORTS[p] && ![80, 443].includes(p));
  if (otherPorts.length > 6) add(Math.min(12, otherPorts.length), `Molte porte aperte (${ports.length} totali) (+${Math.min(12, otherPorts.length)})`);
  if (vulns.length) add(Math.min(35, vulns.length * 9), `${vulns.length} CVE note associate ai servizi (${vulns.slice(0, 4).join(', ')}${vulns.length > 4 ? '…' : ''})`);
  if (dnsblListed.length) add(Math.min(30, dnsblListed.length * 14), `Presente in DNSBL pubbliche: ${dnsblListed.join(', ')}`);
  if (torExit) add(10, 'Nodo di uscita Tor noto (+10): traffico anonimo, non prova di abuso');
  const tagSet = tags.map((t) => String(t).toLowerCase());
  if (tagSet.some((t) => /vpn|proxy/.test(t))) add(8, 'Tag VPN/proxy secondo InternetDB (+8)');
  if (tagSet.some((t) => /hosting|cloud|datacenter/.test(t))) add(4, 'IP di hosting/cloud (+4): comune per servizi legittimi');
  if (typeof abuseScore === 'number' && abuseScore > 0) {
    add(Math.round(abuseScore / 3), `AbuseIPDB confidence ${abuseScore}%`);
  }
  score = Math.min(100, score);
  const level = score >= 65 ? 'alto' : score >= 40 ? 'medio-alto' : score >= 20 ? 'medio' : score >= 8 ? 'basso' : 'minimo';
  if (!factors.length) factors.push({ points: 0, label: 'Nessun segnale di rischio dai database pubblici consultati (non e una garanzia).' });
  return { score, level, factors };
}
function hardeningChecklist({ ports = [], vulns = [] } = {}) {
  const out = [];
  for (const port of ports) {
    const known = SENSITIVE_PORTS[port];
    if (known) out.push(`Valuta di chiudere/filtrare la porta ${port}/${known[0]} o limitarla a IP fidati/VPN, con autenticazione forte.`);
  }
  if (vulns.length) out.push(`Aggiorna i servizi associati alle CVE note (${vulns.slice(0, 6).join(', ')}): verifica versioni reali prima di concludere che siano sfruttabili.`);
  out.push('Mantieni sistema e servizi aggiornati; disattiva servizi non necessari.');
  out.push('Firewall con policy di default deny in ingresso; apri solo le porte indispensabili.');
  out.push('Accessi amministrativi solo via VPN/chiavi, MFA dove possibile, log centralizzati e alert su brute force.');
  out.push('Backup offline testati e piano di ripristino: la prevenzione senza recupero e meta difesa.');
  return [...new Set(out)].slice(0, 14);
}

async function internetDb(ip) {
  if (net.isIP(ip) !== 4) return { status: 'ready', detail: 'InternetDB copre IPv4: per IPv6 restano RDAP/RIPEstat.', data: null };
  const data = await cachedJson(`https://internetdb.shodan.io/${enc(ip)}`, { timeoutMs: 12000 });
  return { status: 'ok', detail: 'Snapshot settimanale Shodan, nessuna scansione attiva da ARGUS.', data };
}
async function ipGeolocation(ip) {
  const data = await cachedJson(
    `https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource=${enc(ip)}`,
    { timeoutMs: 12000 },
  );
  const resources = (data.data && data.data.located_resources) || [];
  const loc = resources[0] && resources[0].locations && resources[0].locations[0];
  if (!loc || !validCoords(Number(loc.latitude), Number(loc.longitude))) return null;
  return {
    lat: Number(loc.latitude), lon: Number(loc.longitude),
    country: loc.country || null, city: loc.city || null,
    source: 'RIPEstat / MaxMind Geo Lite (approssimativa, spesso centro Paese/rete)',
  };
}
const DNSBL_ZONES = [
  ['Spamhaus ZEN', 'zen.spamhaus.org'],
  ['SpamCop', 'bl.spamcop.net'],
  ['SORBS', 'dnsbl.sorbs.net'],
  ['Barracuda', 'b.barracudacentral.org'],
];
async function dnsblCheck(ip) {
  if (net.isIP(ip) !== 4) return [];
  const reversed = ip.split('.').reverse().join('.');
  const out = [];
  for (const [name, zone] of DNSBL_ZONES) {
    try {
      const answers = await dns.resolve4(`${reversed}.${zone}`);
      const codes = answers.filter((a) => a.startsWith('127.'));
      const blocked = codes.some((a) => a.startsWith('127.255.255.'));
      out.push({
        name, zone,
        status: blocked ? 'unknown' : codes.length ? 'listed' : 'unknown',
        detail: blocked
          ? 'La lista ha rifiutato la query (resolver pubblico): esito ignoto, non pulito.'
          : codes.length ? `Risposta ${codes.join(', ')}` : 'Risposta non standard: esito ignoto.',
      });
    } catch (err) {
      const code = err && err.code;
      out.push({
        name, zone,
        status: code === 'ENOTFOUND' || code === 'ENODATA' ? 'clean' : 'unknown',
        detail: code === 'ENOTFOUND' || code === 'ENODATA'
          ? 'Non presente nella lista al momento della query.'
          : `Query non riuscita (${code || err.message}): esito ignoto.`,
      });
    }
  }
  return out;
}
async function torExitCheck(ip) {
  const text = await cachedText('https://check.torproject.org/torbulkexitlist', { timeoutMs: 15000 });
  return text.split(/\s+/).includes(ip);
}
async function abuseIpDb(ip) {
  if (!ABUSEIPDB_API_KEY()) return { status: 'ready', detail: 'Chiave AbuseIPDB non configurata (env ABUSEIPDB_API_KEY, gratuita).', data: null };
  const data = await fetchJsonHeaders(
    `https://api.abuseipdb.com/api/v2/check?ipAddress=${enc(ip)}&maxAgeInDays=90`,
    { Key: ABUSEIPDB_API_KEY() },
  );
  return { status: 'ok', detail: 'Segnalazioni community ultimi 90 giorni.', data: data.data || null };
}
async function greyNoise(ip) {
  if (!GREYNOISE_API_KEY()) return { status: 'ready', detail: 'Chiave GreyNoise non configurata (env GREYNOISE_API_KEY).', data: null };
  try {
    const data = await fetchJsonHeaders(
      `https://api.greynoise.io/v3/community/${enc(ip)}`,
      { key: GREYNOISE_API_KEY() },
    );
    return { status: 'ok', detail: 'Osservazioni GreyNoise community.', data };
  } catch (err) {
    if (/HTTP 404/.test(String(err.message))) {
      return { status: 'ok', detail: 'IP non osservato da GreyNoise community.', data: { noise: false } };
    }
    throw err;
  }
}

async function analyzeIpDefense(ip) {
  const connectors = [];
  const grab = async (name, fn, fallback) => {
    try {
      const value = await fn();
      connectors.push({ name, status: value && value.status ? value.status : 'ok', detail: (value && value.detail) || '' });
      return value;
    } catch (err) {
      connectors.push({ name, status: 'error', detail: String(err.message || err) });
      return fallback;
    }
  };
  const [idb, geo, dnsbl, torExit, abuse, grey, reverse] = await Promise.all([
    grab('Shodan InternetDB', () => internetDb(ip), { data: null }),
    grab('Geolocalizzazione RIPEstat', async () => {
      const g = await ipGeolocation(ip);
      return g ? { status: 'ok', detail: 'Approssimativa: non identifica una persona.', geo: g }
        : { status: 'ready', detail: 'Nessuna posizione approssimativa restituita.', geo: null };
    }, { geo: null }),
    grab('DNSBL pubbliche', async () => {
      const rows = await dnsblCheck(ip);
      return { status: 'ok', detail: rows.map((r) => `${r.name}: ${r.status}`).join(' · '), rows };
    }, { rows: [] }),
    grab('Lista Tor exit', async () => {
      const listed = await torExitCheck(ip);
      return { status: 'ok', detail: listed ? 'Presente nella lista ufficiale Tor exit.' : 'Non presente nella lista Tor exit.', listed };
    }, { listed: false }),
    grab('AbuseIPDB', () => abuseIpDb(ip), { data: null }),
    grab('GreyNoise', () => greyNoise(ip), { data: null }),
    grab('Reverse DNS', async () => {
      const names = await dns.reverse(ip).catch(() => []);
      return { status: 'ok', detail: names.join(', ') || 'Nessun PTR.', names };
    }, { names: [] }),
  ]);
  const idbData = (idb && idb.data) || {};
  const ports = Array.isArray(idbData.ports) ? idbData.ports : [];
  const vulns = Array.isArray(idbData.vulns) ? idbData.vulns : [];
  const tags = Array.isArray(idbData.tags) ? idbData.tags : [];
  const dnsblRows = (dnsbl && dnsbl.rows) || [];
  const listed = dnsblRows.filter((r) => r.status === 'listed').map((r) => r.name);
  const abuseScore = abuse && abuse.data && typeof abuse.data.abuseConfidenceScore === 'number'
    ? abuse.data.abuseConfidenceScore : null;
  const risk = ipRiskScore({ ports, vulns, tags, dnsblListed: listed, torExit: Boolean(torExit && torExit.listed), abuseScore });
  return {
    ip, collectedAt: nowIso(), connectors,
    internetDb: {
      ports, vulns, tags,
      hostnames: idbData.hostnames || [], cpes: idbData.cpes || [],
    },
    geo: (geo && geo.geo) || null,
    dnsbl: dnsblRows,
    torExit: Boolean(torExit && torExit.listed),
    abuseIpDb: (abuse && abuse.data) || null,
    greyNoise: (grey && grey.data) || null,
    reverseDns: (reverse && reverse.names) || [],
    risk, hardening: hardeningChecklist({ ports, vulns }),
    limits: [
      'Analisi preliminare e difensiva da database pubblici: nessuna scansione attiva, nessun exploit, nessun traffico verso l\'IP.',
      'InternetDB e uno snapshot settimanale: porte/CVE possono essere cambiate; le CVE sono inferite da banner/versioni.',
      'Punteggio euristico spiegato voce per voce: non e un verdetto di colpevolezza ne una garanzia di sicurezza.',
    ],
  };
}

/* IDS preliminare: analisi locale di log incollati/caricati. Nessuna
   conservazione lato server: il testo viene elaborato e scartato. */
const IDS_RULES = [
  { id: 'ssh-bruteforce', label: 'Brute force SSH', severity: 'alta', test: (l) => /sshd/i.test(l) && /(failed password|authentication failure|invalid user)/i.test(l) },
  { id: 'ftp-bruteforce', label: 'Brute force FTP', severity: 'alta', test: (l) => /(ftp|vsftpd|proftpd)/i.test(l) && /(530|login incorrect|authentication failed|failed login)/i.test(l) },
  { id: 'web-sqli', label: 'Tentativo SQL injection', severity: 'alta', test: (l) => /(union\s+(all\s+)?select|or\s+1\s*=\s*1|information_schema|sleep\s*\(\s*\d|benchmark\s*\(|'\s*--)/i.test(l) },
  { id: 'web-xss', label: 'Tentativo XSS', severity: 'media', test: (l) => /(<script|%3cscript|onerror\s*=|javascript:|alert\s*\()/i.test(l) },
  { id: 'web-traversal', label: 'Path traversal / file sensibili', severity: 'alta', test: (l) => /(\.\.\/|\.\.\\|%2e%2e|etc\/passwd|wp-config|\.env\b|phpmyadmin)/i.test(l) },
  { id: 'web-scan-404', label: 'Scansione web (404/403 ripetuti)', severity: 'media', test: (l) => /"(GET|POST|HEAD)\s+\S+\s+HTTP\/[0-9.]+"\s+(404|403)\b/.test(l) },
  { id: 'scanner-ua', label: 'User-agent da scanner noto', severity: 'media', test: (l) => /(nmap|masscan|zgrab|nikto|sqlmap|hydra|gobuster|dirbuster|wpscan|nuclei)/i.test(l) },
  { id: 'auth-fail-generic', label: 'Autenticazioni fallite', severity: 'media', test: (l) => /(failed login|login failed|invalid credentials|401\b.*(login|auth))/i.test(l) },
];
function extractIps(line) {
  const found = String(line).match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
  return [...new Set(found.filter((ip) => net.isIP(ip) === 4))];
}
function analyzeLogText(text, { maxLines = 20000 } = {}) {
  const lines = String(text || '').split(/\r?\n/).slice(0, maxLines);
  const alertsByKey = new Map();
  const perIp = new Map();
  let matched = 0;
  lines.forEach((line, index) => {
    if (!line.trim()) return;
    const ips = extractIps(line);
    for (const ip of ips) perIp.set(ip, (perIp.get(ip) || 0) + 1);
    for (const rule of IDS_RULES) {
      if (!rule.test(line)) continue;
      matched += 1;
      const ip = ips[0] || 'sconosciuto';
      const key = `${rule.id}|${ip}`;
      const current = alertsByKey.get(key) || {
        rule: rule.id, label: rule.label, severity: rule.severity, ip,
        count: 0, firstLine: index + 1, evidence: line.slice(0, 300),
      };
      current.count += 1;
      if (current.count >= 10 && current.severity === 'media') current.severity = 'alta';
      if (current.count >= 50) current.severity = 'critica';
      alertsByKey.set(key, current);
    }
  });
  const spikes = [...perIp.entries()]
    .filter(([, count]) => count >= 100)
    .map(([ip, count]) => ({
      rule: 'ip-spike', label: 'Picco di richieste da singolo IP', severity: count >= 500 ? 'alta' : 'media',
      ip, count, firstLine: null, evidence: `${count} righe con questo IP nel campione analizzato.`,
    }));
  const alerts = [...alertsByKey.values(), ...spikes]
    .sort((a, b) => b.count - a.count).slice(0, 100);
  const severityOrder = { critica: 4, alta: 3, media: 2, bassa: 1 };
  const maxSeverity = alerts.reduce(
    (m, a) => (severityOrder[a.severity] > severityOrder[m] ? a.severity : m), 'bassa',
  );
  return {
    linesAnalyzed: lines.length, matchedLines: matched,
    uniqueIps: perIp.size, maxSeverity: alerts.length ? maxSeverity : 'nessuna',
    alerts,
    topIps: [...perIp.entries()].sort((a, b) => b[1] - a[1]).slice(0, 20)
      .map(([ip, count]) => ({ ip, count })),
    rules: IDS_RULES.map(({ id, label, severity }) => ({ id, label, severity })),
    note: 'Analisi preliminare a regole su campione fornito dall\'utente: verifica sempre il contesto prima di bloccare un IP.',
  };
}

/* IPS preliminare: genera regole da applicare MANUALMENTE. ARGUS non
   applica nulla da solo, tantomeno su Render. */
function isPrivateOrLoopback(ip) {
  if (net.isIP(ip) === 4) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31)
      || (a === 192 && b === 168) || (a === 169 && b === 254) || a === 0;
  }
  const s = String(ip).toLowerCase();
  return s === '::1' || s.startsWith('fe80:') || s.startsWith('fc') || s.startsWith('fd');
}
function generateIpsRules({ ips = [], action = 'block', durationHours = 24, whitelist = [] } = {}) {
  const cleanIps = [...new Set((Array.isArray(ips) ? ips : [])
    .map((ip) => String(ip).trim()).filter((ip) => net.isIP(ip)))].slice(0, 200);
  const safeWhitelist = new Set((Array.isArray(whitelist) ? whitelist : [])
    .map((ip) => String(ip).trim()).filter((ip) => net.isIP(ip)));
  const warnings = [];
  const targets = [];
  for (const ip of cleanIps) {
    if (safeWhitelist.has(ip)) { warnings.push(`${ip}: in whitelist, escluso dalle regole.`); continue; }
    if (isPrivateOrLoopback(ip)) {
      warnings.push(`${ip}: loopback/LAN — NON incluso. Bloccare la rete locale puo chiuderti fuori: gestiscilo a mano se davvero serve.`);
      continue;
    }
    targets.push(ip);
  }
  const act = ['block', 'rate-limit', 'monitor'].includes(action) ? action : 'block';
  const hours = Math.min(24 * 30, Math.max(1, Number(durationHours) || 24));
  const v4 = targets.filter((ip) => net.isIP(ip) === 4);
  const header = [
    `# ARGUS IPS preliminare — azione: ${act} · durata consigliata: ${hours}h · generato ${nowIso()}`,
    '# REGOLE DA APPLICARE MANUALMENTE sul tuo host/firewall, dopo test.',
    '# ARGUS non applica regole da solo. Conserva un accesso di emergenza (console/VPN).',
    '',
  ];
  const iptables = [...header];
  const nftables = [...header, 'table inet argus {', '  set blocklist { type ipv4_addr; flags timeout; }', '}'];
  const pf = [...header];
  const windows = [...header];
  const fail2ban = [...header, '[argus-ips]', 'enabled = true', `bantime = ${hours * 3600}`, 'findtime = 600', 'maxretry = 5', ''];
  for (const ip of v4) {
    if (act === 'block') {
      iptables.push(`iptables -I INPUT -s ${ip} -j DROP  # rimuovi con: iptables -D INPUT -s ${ip} -j DROP`);
      nftables.push(`nft add element inet argus blocklist { ${ip} timeout ${hours}h }`);
      pf.push(`block drop in quick from ${ip} to any`);
      windows.push(`New-NetFirewallRule -DisplayName "ARGUS block ${ip}" -Direction Inbound -RemoteAddress ${ip} -Action Block`);
    } else if (act === 'rate-limit') {
      iptables.push(`iptables -I INPUT -s ${ip} -m conntrack --ctstate NEW -m limit --limit 10/min --limit-burst 20 -j ACCEPT`);
      iptables.push(`iptables -A INPUT -s ${ip} -m conntrack --ctstate NEW -j DROP`);
      nftables.push(`# ${ip}: applica un limit nel chain input, es. ip saddr ${ip} ct state new limit rate over 10/minute drop`);
      pf.push(`pass in quick proto tcp from ${ip} to any port { 22 80 443 } flags S/SA keep state (max-src-conn-rate 10/60, overload <argus> flush global)`);
      windows.push(`# ${ip}: Windows Firewall non ha rate-limit nativo semplice: valuta blocco temporaneo o WAF/reverse proxy.`);
    } else {
      iptables.push(`iptables -I INPUT -s ${ip} -j LOG --log-prefix "ARGUS-MONITOR " --log-level 4`);
      nftables.push(`# ${ip}: monitora con: nft add rule inet filter input ip saddr ${ip} log prefix "ARGUS-MONITOR "`);
      pf.push(`pass in log quick from ${ip} to any`);
      windows.push(`# ${ip}: abilita logging Windows Firewall e monitora, nessun blocco.`);
    }
    fail2ban.push(`# ban manuale: fail2ban-client set argus-ips banip ${ip}`);
  }
  if (!v4.length) {
    const note = '# Nessun IP pubblico valido da bloccare (controlla whitelist e indirizzi LAN esclusi).';
    iptables.push(note); nftables.push(note); pf.push(note); windows.push(note);
  }
  return {
    action: act, durationHours: hours, targets, warnings,
    rules: {
      iptables: iptables.join('\n'),
      nftables: nftables.join('\n'),
      pf: pf.join('\n'),
      windows: windows.join('\n'),
      fail2ban: fail2ban.join('\n'),
    },
    note: 'Regole preliminari da testare su host proprio o autorizzato. Verifica whitelist, servizi legittimi e accesso di emergenza prima di applicarle.',
  };
}



/* ---------------- Esposizione lecita (difensiva) ----------------
   L'utente controlla la PROPRIA esposizione o asset gestiti con
   autorizzazione. ARGUS non recupera dati rubati, non elenca credenziali
   trapelate e non identifica privati: solo metadati di violazione HIBP,
   password k-anonymity, igiene DNS del proprio dominio, menzioni pubbliche
   e checklist di rimozione/opt-out da compilare a mano. */
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;
function validEmail(v) { return EMAIL_RE.test(String(v || '').trim()) && String(v).length <= 254; }
function maskEmail(email) {
  const [local, domain] = String(email).split('@');
  if (!domain) return '***';
  return `${(local || '').slice(0, 2)}***@${domain}`;
}
function hibpPivots() {
  return [
    { label: 'Have I Been Pwned (controllo gratuito sul sito)', url: 'https://haveibeenpwned.com/' },
    { label: 'Mozilla Monitor', url: 'https://monitor.mozilla.org/' },
    { label: 'Google — Dark Web Report / Risultati su di te', url: 'https://myactivity.google.com/results-about-you' },
    { label: 'HIBP — chiave API (abbonamento)', url: 'https://haveibeenpwned.com/API/Key' },
  ];
}
function mapHibpBreaches(list) {
  return (Array.isArray(list) ? list : []).slice(0, 100).map((b) => ({
    name: String(b.Name || b.name || '').slice(0, 120),
    title: String(b.Title || b.title || b.Name || '').slice(0, 160),
    domain: String(b.Domain || '').slice(0, 160) || null,
    breachDate: b.BreachDate || null,
    addedDate: b.AddedDate || null,
    pwnCount: typeof b.PwnCount === 'number' ? b.PwnCount : null,
    dataClasses: (Array.isArray(b.DataClasses) ? b.DataClasses : []).map((c) => String(c).slice(0, 80)).slice(0, 30),
    description: stripHtml(String(b.Description || '')).slice(0, 600),
    isVerified: Boolean(b.IsVerified),
    isSensitive: Boolean(b.IsSensitive),
    isRetired: Boolean(b.IsRetired),
    isSpamList: Boolean(b.IsSpamList),
  })).filter((b) => b.name || b.title);
}
async function hibpFetch(pathname, { timeoutMs = 15000 } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchPublic(`${HIBP_BASE_URL}${pathname}`, {
      signal: ctrl.signal,
      headers: {
        'User-Agent': 'ARGUS-OSINT (esposizione lecita difensiva)',
        Accept: 'application/json',
        'hibp-api-key': HIBP_API_KEY(),
      },
    });
    const text = await readLimitedText(res);
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = null; }
    return { status: res.status, data, retryAfter: res.headers.get('retry-after') || null };
  } catch (err) {
    if (err && err.name === 'AbortError') throw new Error(`timeout HIBP dopo ${Math.round(timeoutMs / 1000)}s`);
    throw err;
  } finally { clearTimeout(timer); }
}
function hibpErrorDetail(status, retryAfter) {
  if (status === 401) return 'Chiave HIBP non valida (401): controlla env HIBP_API_KEY su Render.';
  if (status === 403) return 'HIBP rifiuta la richiesta (403): chiave senza permesso, dominio non verificato o User-Agent respinto.';
  if (status === 429) return `Limite HIBP raggiunto (429)${retryAfter ? `: riprova tra ${retryAfter}s` : ''}.`;
  return `HIBP ha risposto HTTP ${status}.`;
}
async function exposureEmail(email) {
  const clean = String(email || '').trim().toLowerCase();
  const base = {
    kind: 'email', target: maskEmail(clean), collectedAt: nowIso(),
    pivots: hibpPivots(),
    limits: [
      'Solo metadati di violazione (nome, data, tipi di dato): ARGUS non recupera ne mostra contenuti rubati o password.',
      'Usa solo email tue o di asset che gestisci con autorizzazione.',
      'Assenza da HIBP non prova assenza da ogni violazione: copertura limitata alle fonti HIBP.',
    ],
  };
  if (!HIBP_API_KEY()) {
    return {
      ...base, status: 'ready', configured: false, breaches: [],
      detail: 'Chiave HIBP non configurata: il controllo email via API richiede un abbonamento HIBP. Imposta env HIBP_API_KEY su Render (Environment) oppure usa i pivot gratuiti qui sotto. Nessun risultato inventato.',
    };
  }
  const cacheKey = `hibp-email:${crypto.createHash('sha256').update(clean).digest('hex')}`;
  const hit = cache.get(cacheKey);
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.data;
  const { status, data, retryAfter } = await hibpFetch(
    `/breachedaccount/${enc(clean)}?truncateResponse=false&includeUnverified=false`,
  );
  let out;
  if (status === 404) {
    out = { ...base, status: 'ok', configured: true, breaches: [], detail: 'Nessuna violazione nota in HIBP per questa email (404).' };
  } else if (status === 200) {
    const breaches = mapHibpBreaches(data);
    out = {
      ...base, status: 'ok', configured: true, breaches,
      detail: breaches.length
        ? `${breaches.length} violazioni note in HIBP: cambia password dove riusata e attiva 2FA.`
        : 'HIBP non elenca violazioni per questa email.',
    };
  } else {
    out = { ...base, status: 'error', configured: true, breaches: [], detail: hibpErrorDetail(status, retryAfter) };
  }
  cacheSet(cacheKey, out);
  return out;
}

/* Password compromessa: k-anonymity. Il browser calcola SHA-1 e invia solo
   il prefisso di 5 caratteri hex; qui validiamo quel prefisso e basta.
   La password intera e l'hash completo non arrivano mai al server. */
function validPasswordPrefix(v) { return /^[A-Fa-f0-9]{5}$/.test(String(v || '')); }
function parsePasswordRange(text) {
  return String(text || '').split(/\r?\n/).map((line) => {
    const [suffix, count] = line.trim().split(':');
    return { suffix: String(suffix || '').toUpperCase(), count: Number(count) || 0 };
  }).filter((e) => /^[A-F0-9]{35}$/.test(e.suffix) && e.count > 0);
}
async function passwordRange(prefix) {
  const clean = String(prefix || '').toUpperCase();
  if (!validPasswordPrefix(clean)) throw new Error('Prefisso non valido: servono esattamente 5 caratteri esadecimali.');
  const cacheKey = `pwned-range:${clean}`;
  const hit = cache.get(cacheKey);
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.data;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 15000);
  try {
    const res = await fetchPublic(`${PWNED_PASSWORDS_BASE_URL}/range/${clean}`, {
      signal: ctrl.signal,
      headers: { 'User-Agent': 'ARGUS-OSINT (k-anonymity)', 'Add-Padding': 'true' },
    });
    if (!res.ok) throw new Error(`Pwned Passwords ha risposto HTTP ${res.status}.`);
    const entries = parsePasswordRange(await readLimitedText(res));
    const out = {
      status: 'ok', collectedAt: nowIso(), entries,
      detail: 'Confronto suffisso nel browser: la password non ha lasciato il dispositivo.',
    };
    cacheSet(cacheKey, out);
    return out;
  } catch (err) {
    if (err && err.name === 'AbortError') throw new Error('timeout Pwned Passwords dopo 15s');
    throw err;
  } finally { clearTimeout(timer); }
}

/* Igiene email del proprio dominio: SPF/DMARC/DKIM/MX/CAA/DNSSEC da DNS
   pubblico. Difesa anti-spoofing (caso tipo Colmad): senza DMARC forte
   chiunque puo falsificare il mittente. */
const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'mail', 'dkim', 's1', 's2', 'smtp'];
function parseSpf(records) {
  const rec = (records || []).find((r) => /^v=spf1\b/i.test(r)) || null;
  if (!rec) return { present: false, record: null, policy: null };
  const policy = /(^|\s)-all(\s|$)/.test(rec) ? 'hardfail (-all)'
    : /(^|\s)~all(\s|$)/.test(rec) ? 'softfail (~all)'
      : /(^|\s)\?all(\s|$)/.test(rec) ? 'neutrale (?all)'
        : /(^|\s)\+all(\s|$)/.test(rec) ? 'permissivo (+all) — pericoloso' : 'nessun meccanismo all';
  return { present: true, record: rec, policy };
}
function parseDmarc(records) {
  const rec = (records || []).find((r) => /^v=DMARC1\b/i.test(r)) || null;
  if (!rec) return { present: false, record: null, policy: null, pct: null, rua: false };
  const tag = (name) => {
    const m = rec.match(new RegExp(`(?:^|;)\\s*${name}\\s*=\\s*([^;]+)`, 'i'));
    return m ? m[1].trim() : null;
  };
  return {
    present: true, record: rec,
    policy: (tag('p') || 'none').toLowerCase(),
    pct: tag('pct') ? Number(tag('pct')) : 100,
    rua: Boolean(tag('rua')),
  };
}
function emailHygieneScore({ spf, dmarc, mx = [], dkimSelectors = [], caa = [], dnssec = null } = {}) {
  const factors = [];
  let score = 0;
  const add = (points, label) => { score += points; factors.push({ points, label }); };
  if (spf && spf.present) {
    if (/hardfail/.test(spf.policy)) add(25, `SPF presente con -all (+25): ${spf.record}`);
    else if (/softfail/.test(spf.policy)) add(18, `SPF presente con ~all (+18): valuta -all quando sei sicuro dei mittenti.`);
    else if (/permissivo/.test(spf.policy)) add(2, 'SPF con +all (+2): praticamente nessun controllo, correggi subito.');
    else add(10, `SPF presente ma debole (${spf.policy}) (+10).`);
  } else factors.push({ points: 0, label: 'SPF assente (0): pubblica un record v=spf1 con i mittenti autorizzati e -all.' });
  if (dmarc && dmarc.present) {
    const basePts = dmarc.policy === 'reject' ? 35 : dmarc.policy === 'quarantine' ? 28 : 12;
    const pctFactor = dmarc.pct === null || dmarc.pct >= 100 ? 1 : Math.max(0.3, dmarc.pct / 100);
    add(Math.round(basePts * pctFactor),
      `DMARC p=${dmarc.policy}${dmarc.pct < 100 ? ` pct=${dmarc.pct}` : ''} (+${Math.round(basePts * pctFactor)})${dmarc.policy === 'none' ? ': solo monitoraggio, passa a quarantine/reject' : ''}.`);
    if (dmarc.rua) add(5, 'DMARC con rua (+5): ricevi i report aggregati.');
    else factors.push({ points: 0, label: 'DMARC senza rua (0): aggiungi rua=mailto: per vedere chi falsifica il dominio.' });
  } else factors.push({ points: 0, label: 'DMARC assente (0): senza DMARC lo spoofing del mittente e molto piu facile. Pubblica _dmarc con p=none, poi quarantine, poi reject.' });
  if (mx.length) add(10, `MX presenti (${mx.length}) (+10).`);
  else factors.push({ points: 0, label: 'Nessun MX (0): se il dominio non riceve posta, valuta SPF -all e DMARC reject per bloccare falsificazioni.' });
  if (dkimSelectors.length) add(15, `DKIM trovato su selettori comuni: ${dkimSelectors.join(', ')} (+15).`);
  else factors.push({ points: 0, label: 'DKIM non trovato sui selettori comuni (0): potrebbe usare un selettore personalizzato; verifica nel pannello del provider mail.' });
  if (caa.length) add(5, `CAA presente (+5): limita chi puo emettere certificati.`);
  else factors.push({ points: 0, label: 'CAA assente (0): valuta un record CAA con le CA autorizzate.' });
  if (dnssec === true) add(5, 'DNSSEC attivo secondo resolver DoH (+5).');
  else if (dnssec === false) factors.push({ points: 0, label: 'DNSSEC non rilevato (0): valuta l attivazione presso registrar/DNS.' });
  else factors.push({ points: 0, label: 'DNSSEC non determinabile da qui (0): verifica presso registrar.' });
  score = Math.min(100, score);
  const level = score >= 80 ? 'buona' : score >= 55 ? 'discreta' : score >= 30 ? 'debole' : 'critica';
  return { score, level, factors };
}
async function txtRecords(name) {
  try {
    const rows = await dns.resolveTxt(name);
    return rows.map((r) => r.join(''));
  } catch { return []; }
}
async function dnssecCheck(domain) {
  try {
    const data = await cachedJson(`https://dns.google/resolve?name=${enc(domain)}&type=DS`, { timeoutMs: 10000 });
    if (Array.isArray(data.Answer) && data.Answer.length) return true;
    const key = await cachedJson(`https://dns.google/resolve?name=${enc(domain)}&type=DNSKEY`, { timeoutMs: 10000 });
    if (Array.isArray(key.Answer) && key.Answer.length) return true;
    return data.Status === 0 ? false : null;
  } catch { return null; }
}
async function domainHygiene(domain) {
  const [txt, dmarcTxt, mx, caa, dnssec, dkimFound] = await Promise.all([
    txtRecords(domain),
    txtRecords(`_dmarc.${domain}`),
    dns.resolveMx(domain).catch(() => []),
    dns.resolveCaa(domain).catch(() => []),
    dnssecCheck(domain),
    (async () => {
      const found = [];
      await Promise.all(DKIM_SELECTORS.map(async (sel) => {
        const rows = await txtRecords(`${sel}._domainkey.${domain}`);
        if (rows.some((r) => /v=DKIM1|p=[A-Za-z0-9+/=]{20,}/.test(r))) found.push(sel);
      }));
      return found.sort();
    })(),
  ]);
  const spf = parseSpf(txt);
  const dmarc = parseDmarc(dmarcTxt);
  const mxList = mx.map((m) => `${m.priority} ${m.exchange}`);
  const caaList = caa.map((c) => JSON.stringify(c));
  const hygiene = emailHygieneScore({ spf, dmarc, mx: mxList, dkimSelectors: dkimFound, caa: caaList, dnssec });
  return { spf, dmarc, mx: mxList, dkimSelectors: dkimFound, caa: caaList, dnssec, hygiene };
}
async function exposureDomain(domain) {
  const clean = extractDomain(domain);
  const base = {
    kind: 'domain', target: clean, collectedAt: nowIso(), pivots: hibpPivots(),
    limits: [
      'Igiene DNS da record pubblici: non prova chi invia davvero la posta ne legge le caselle.',
      'La ricerca HIBP per dominio richiede dominio verificato sul tuo account HIBP e chiave API.',
      'ARGUS mostra solo aggregati HIBP del dominio, mai contenuti rubati.',
    ],
  };
  const cacheKey = `exposure-domain:${clean}`;
  const hit = cache.get(cacheKey);
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.data;
  const hygieneData = await domainHygiene(clean);
  let hibp;
  if (!HIBP_API_KEY()) {
    hibp = {
      status: 'ready', configured: false,
      detail: 'Chiave HIBP non configurata: verifica la proprieta del dominio su HIBP (dashboard Domain Search, verifica DNS/email) e imposta env HIBP_API_KEY su Render per l elenco aggregato delle caselle in violazioni note.',
      aliasCount: null, breaches: [],
    };
  } else {
    try {
      const { status, data, retryAfter } = await hibpFetch(`/breacheddomain/${enc(clean)}`);
      if (status === 200 && data && typeof data === 'object') {
        const aliases = Object.keys(data);
        const breachCounts = {};
        for (const list of Object.values(data)) {
          for (const name of (Array.isArray(list) ? list : [])) {
            breachCounts[name] = (breachCounts[name] || 0) + 1;
          }
        }
        hibp = {
          status: 'ok', configured: true, aliasCount: aliases.length,
          breaches: Object.entries(breachCounts)
            .map(([name, count]) => ({ name, aliases: count }))
            .sort((a, b) => b.aliases - a.aliases).slice(0, 50),
          detail: `${aliases.length} caselle del dominio in violazioni note HIBP (aggregato; dettaglio nella dashboard HIBP del dominio verificato).`,
        };
      } else if (status === 404) {
        hibp = { status: 'ok', configured: true, aliasCount: 0, breaches: [], detail: 'Nessuna casella del dominio in violazioni note HIBP (404).' };
      } else {
        hibp = { status: 'error', configured: true, aliasCount: null, breaches: [], detail: hibpErrorDetail(status, retryAfter) };
      }
    } catch (err) {
      hibp = { status: 'error', configured: true, aliasCount: null, breaches: [], detail: String(err.message || err) };
    }
  }
  const out = { ...base, status: 'ok', ...hygieneData, hibp };
  cacheSet(cacheKey, out);
  return out;
}

/* Menzioni pubbliche brand/dominio/username: GDELT/RSS esistenti.
   Controllo on-demand con watchlist locale nel browser: nessun
   monitoraggio continuo lato server (Render Free si addormenta). */
async function exposureMentions(term) {
  const clean = String(term || '').trim().slice(0, 120);
  const cacheKey = `mentions:${crypto.createHash('sha256').update(clean.toLowerCase()).digest('hex')}`;
  const hit = cache.get(cacheKey);
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.data;
  let items = [];
  let source = 'GDELT';
  let detail = '';
  try {
    items = await gdeltNews(`"${clean.replace(/"/g, '')}"`, 12);
    if (!items.length) throw new Error('nessun articolo GDELT');
  } catch (err) {
    items = await rssNews(clean, 12).catch(() => []);
    source = 'RSS ANSA/BBC (fallback)';
    detail = `GDELT non disponibile (${String(err.message || err)}): fallback RSS.`;
  }
  const out = {
    kind: 'mentions', term: clean, collectedAt: nowIso(), source, detail,
    items: items.map((r) => ({
      id: r.id, title: r.title, source: r.source, sourceUrl: r.sourceUrl,
      publishedAt: r.publishedAt, confidence: r.confidence,
      confidenceReason: r.confidenceReason, description: r.description,
    })),
    limits: [
      'Menzioni da notizie indicizzate (7 giorni GDELT / feed RSS): assenza non prova assenza sul web.',
      'Omonimi possibili: verifica ogni menzione alla fonte prima di attribuirla al tuo brand.',
      'Watchlist locale e controllo on-demand: nessun monitoraggio continuo lato server.',
    ],
  };
  cacheSet(cacheKey, out);
  return out;
}

/* Checklist rimozione/opt-out: link ufficiali da aprire e compilare a mano.
   verified=true: pagina confermata via web il 24/12/2026; false: percorso
   noto ma da riverificare sul sito del gestore prima di inviare dati. */
const OPT_OUT_CATALOG = [
  { id: 'google-results-about-you', name: 'Google — Risultati su di te', url: 'https://myactivity.google.com/results-about-you', verified: true, note: 'Trova e chiedi rimozione da Search di telefono, indirizzo, email personali. La pagina sorgente resta: rimuovi anche alla fonte.' },
  { id: 'google-removal-support', name: 'Google — rimozione dati personali (guida ufficiale)', url: 'https://support.google.com/websearch/answer/12719076', verified: true, note: 'Guida ufficiale Google ai percorsi di rimozione dai risultati.' },
  { id: 'hibp', name: 'Have I Been Pwned — notifiche violazioni', url: 'https://haveibeenpwned.com/', verified: true, note: 'Controllo gratuito e avvisi email sulle nuove violazioni note.' },
  { id: 'mozilla-monitor', name: 'Mozilla Monitor', url: 'https://monitor.mozilla.org/', verified: true, note: 'Monitoraggio violazioni per le tue email (account Mozilla).' },
  { id: 'spokeo', name: 'Spokeo — opt-out', url: 'https://www.spokeo.com/optout', verified: true, note: 'People-search USA: incolla URL della scheda e conferma via email. Ogni scheda richiede la sua richiesta.' },
  { id: 'beenverified', name: 'BeenVerified — opt-out', url: 'https://www.beenverified.com/app/optout/search', verified: true, note: 'Cerca la tua scheda, selezionala e conferma via email. Gratuito, senza account.' },
  { id: 'whitepages', name: 'Whitepages — suppression request', url: 'https://www.whitepages.com/suppression-requests', verified: true, note: 'Incolla URL della scheda; verifica telefonica con codice. Gratuito.' },
  { id: 'bing-removal', name: 'Bing — rimozione contenuti', url: 'https://www.bing.com/webmasters/tools/contentremoval', verified: false, note: 'Percorso noto ma da riverificare su Bing prima di inviare dati.' },
  { id: 'acxiom', name: 'Acxiom — opt-out marketing', url: 'https://www.acxiom.com/optout/', verified: false, note: 'Broker marketing: percorso noto, riverifica sul sito ufficiale.' },
  { id: 'lexisnexis', name: 'LexisNexis — opt-out', url: 'https://optout.lexisnexis.com/', verified: false, note: 'Broker dati/rischio: percorso noto, riverifica sul sito ufficiale; possono chiedere documenti.' },
  { id: 'truecaller', name: 'Truecaller — unlisting numero', url: 'https://www.truecaller.com/unlisting', verified: false, note: 'Rimozione numero dall elenco Truecaller: percorso noto, riverifica sul sito ufficiale.' },
];



/* ---------------- Social pubblico + correlazione con evidenze ----------------
   Solo contenuti/profili pubblici via API ufficiali/pubbliche o pivot di
   ricerca da aprire nel browser dell'utente. Niente profili privati,
   aggiramento login/paywall/CAPTCHA, scraping, riconoscimento facciale,
   doxxing o contatti privati. Username uguale = segnale debole, mai
   identita dedotta. Correlazione != identita ne prova. */
const YOUTUBE_API_KEY = () => cfg('YOUTUBE_API_KEY');
const GITHUB_TOKEN = () => cfg('GITHUB_TOKEN');
const GITHUB_API_BASE_URL = safeServiceBase(process.env.GITHUB_API_BASE_URL, 'https://api.github.com');
const BLUESKY_API_BASE_URL = safeServiceBase(process.env.BLUESKY_API_BASE_URL, 'https://public.api.bsky.app');
const MASTODON_API_BASE_URL = safeServiceBase(process.env.MASTODON_API_BASE_URL, 'https://mastodon.social');
const YOUTUBE_API_BASE_URL = safeServiceBase(process.env.YOUTUBE_API_BASE_URL, 'https://www.googleapis.com/youtube/v3');
const REDDIT_BASE_URL = safeServiceBase(process.env.REDDIT_BASE_URL, 'https://www.reddit.com');

const SOCIAL_PLATFORMS = [
  'github', 'bluesky', 'mastodon', 'youtube', 'reddit',
  'x', 'instagram', 'facebook', 'threads', 'linkedin', 'tiktok',
];
const SOCIAL_PIVOT_ONLY = ['x', 'instagram', 'facebook', 'threads', 'linkedin', 'tiktok'];

async function fetchPublicJson(url, { headers = {}, timeoutMs = 12000 } = {}) {
  const cacheKey = `social:${url}`;
  const hit = cache.get(cacheKey);
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.data;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchPublic(url, {
      signal: ctrl.signal,
      headers: { 'User-Agent': USER_AGENT, Accept: 'application/json', ...headers },
    });
    const text = await readLimitedText(res);
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = null; }
    const out = { status: res.status, data };
    if (res.ok) cacheSet(cacheKey, out);
    return out;
  } catch (err) {
    if (err && err.name === 'AbortError') throw new Error(`timeout dopo ${Math.round(timeoutMs / 1000)}s`);
    throw err;
  } finally { clearTimeout(timer); }
}
function socialResult({ platform, presence, ...rest }) {
  return result({
    ...rest,
    meta: {
      ...(rest.meta || {}),
      social: { platform, presence: presence || 'trovato-pubblico' },
    },
  });
}
function cleanUsername(q) {
  return String(q || '').trim().replace(/^@/, '').replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 60);
}
function extractHashtags(text) {
  return [...new Set((String(text || '').match(/#[\p{L}\p{N}_]+/gu) || [])
    .map((h) => h.toLowerCase()))].slice(0, 20);
}
function extractDomains(text) {
  const found = String(text || '').match(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/\S*)?/gi) || [];
  return [...new Set(found.map((d) => extractDomain(d)).filter((d) => DOMAIN_RE.test(d)))].slice(0, 10);
}

function mapGitHubUsers(data) {
  const items = Array.isArray(data && data.items) ? data.items : (data && data.login ? [data] : []);
  return items.slice(0, 10).map((u) => socialResult({
    platform: 'github',
    title: `GitHub: ${u.login}${u.name ? ` (${u.name})` : ''}`,
    kind: 'fact', source: 'GitHub API pubblica',
    sourceUrl: u.html_url || `https://github.com/${u.login}`,
    confidence: 88,
    confidenceReason: 'Profilo pubblico da API ufficiale GitHub senza autenticazione. Non prova che sia la stessa persona di altri profili con lo stesso username.',
    description: [u.type, u.bio ? stripHtml(u.bio).slice(0, 240) : '',
      typeof u.followers === 'number' ? `follower ${u.followers}` : '',
      typeof u.public_repos === 'number' ? `repo pubbliche ${u.public_repos}` : '',
      u.blog || '', u.location || ''].filter(Boolean).join(' · '),
    publishedAt: u.created_at || null,
    meta: {
      username: u.login, name: u.name || null,
      domains: extractDomains(`${u.blog || ''} ${u.bio || ''}`),
      hashtags: extractHashtags(u.bio || ''),
    },
  }));
}
function mapGitHubRepos(data) {
  const items = Array.isArray(data && data.items) ? data.items : [];
  return items.slice(0, 10).map((r) => socialResult({
    platform: 'github',
    title: `GitHub repo: ${r.full_name}`,
    kind: 'fact', source: 'GitHub API pubblica',
    sourceUrl: r.html_url,
    confidence: 88,
    confidenceReason: 'Repository pubblico da API ufficiale GitHub.',
    description: [r.description ? stripHtml(r.description).slice(0, 240) : '',
      r.language || '', typeof r.stargazers_count === 'number' ? `stelle ${r.stargazers_count}` : '',
      (r.topics || []).map((t) => `#${t}`).join(' ')].filter(Boolean).join(' · '),
    publishedAt: r.updated_at || null,
    meta: {
      username: r.owner && r.owner.login, name: r.full_name,
      domains: extractDomains(`${r.homepage || ''} ${r.description || ''}`),
      hashtags: [...(r.topics || []).map((t) => `#${String(t).toLowerCase()}`),
        ...extractHashtags(r.description || '')],
    },
  }));
}
function mapBlueskyActors(data) {
  const items = Array.isArray(data && data.actors) ? data.actors : (data && data.handle ? [data] : []);
  return items.slice(0, 10).map((a) => socialResult({
    platform: 'bluesky',
    title: `Bluesky: @${a.handle}${a.displayName ? ` (${a.displayName})` : ''}`,
    kind: 'fact', source: 'Bluesky / AT Protocol API pubblica',
    sourceUrl: `https://bsky.app/profile/${enc(a.handle)}`,
    confidence: 85,
    confidenceReason: 'Profilo pubblico da API AT Protocol senza autenticazione. Username uguale altrove resta segnale debole.',
    description: [a.description ? stripHtml(a.description).slice(0, 240) : '',
      typeof a.followersCount === 'number' ? `follower ${a.followersCount}` : ''].filter(Boolean).join(' · '),
    publishedAt: a.createdAt || null,
    meta: {
      username: a.handle, name: a.displayName || null,
      domains: extractDomains(a.description || ''),
      hashtags: extractHashtags(a.description || ''),
    },
  }));
}
function mapBlueskyPosts(data) {
  const items = Array.isArray(data && data.posts) ? data.posts : [];
  return items.slice(0, 10).map((p) => {
    const author = p.author || {};
    const record = p.record || {};
    const rkey = String(p.uri || '').split('/').pop();
    return socialResult({
      platform: 'bluesky',
      title: `Bluesky post di @${author.handle || '?'}: ${stripHtml(record.text || '').slice(0, 90)}`,
      kind: 'fact', source: 'Bluesky / AT Protocol API pubblica',
      sourceUrl: author.handle && rkey ? `https://bsky.app/profile/${enc(author.handle)}/post/${enc(rkey)}` : null,
      confidence: 82,
      confidenceReason: 'Post pubblico da API AT Protocol; il contenuto va letto alla fonte.',
      description: stripHtml(record.text || '').slice(0, 300),
      publishedAt: record.createdAt || p.indexedAt || null,
      meta: {
        username: author.handle || null, name: author.displayName || null,
        domains: extractDomains(record.text || ''),
        hashtags: extractHashtags(record.text || ''),
        mentions: extractMentions(record.text || ''),
      },
    });
  });
}
function extractMentions(text) {
  return [...new Set((String(text || '').match(/@([A-Za-z0-9_.-]{2,})/g) || [])
    .map((m) => m.slice(1).toLowerCase()))].slice(0, 20);
}
function mapMastodonAccounts(data) {
  const items = Array.isArray(data) ? data : (Array.isArray(data && data.accounts) ? data.accounts : []);
  return items.slice(0, 10).map((a) => socialResult({
    platform: 'mastodon',
    title: `Mastodon: @${a.acct}${a.display_name ? ` (${stripHtml(a.display_name)})` : ''}`,
    kind: 'fact', source: 'Mastodon API pubblica (istanza mastodon.social)',
    sourceUrl: a.url || null,
    confidence: 82,
    confidenceReason: 'Profilo pubblico da API Mastodon; copertura limitata a questa istanza e alla federazione visibile.',
    description: [a.note ? stripHtml(a.note).slice(0, 240) : '',
      typeof a.followers_count === 'number' ? `follower ${a.followers_count}` : ''].filter(Boolean).join(' · '),
    publishedAt: a.created_at || null,
    meta: {
      username: a.username || a.acct, name: a.display_name ? stripHtml(a.display_name) : null,
      domains: extractDomains(stripHtml(a.note || '')),
      hashtags: extractHashtags(stripHtml(a.note || '')),
    },
  }));
}
function mapMastodonStatuses(data) {
  const items = Array.isArray(data && data.statuses) ? data.statuses : [];
  return items.slice(0, 10).map((st) => {
    const account = st.account || {};
    const text = stripHtml(st.content || '');
    return socialResult({
      platform: 'mastodon',
      title: `Mastodon post di @${account.acct || '?'}: ${text.slice(0, 90)}`,
      kind: 'fact', source: 'Mastodon API pubblica (istanza mastodon.social)',
      sourceUrl: st.url || null,
      confidence: 80,
      confidenceReason: 'Post pubblico da API Mastodon; contenuto da leggere alla fonte.',
      description: text.slice(0, 300),
      publishedAt: st.created_at || null,
      meta: {
        username: account.username || null,
        name: account.display_name ? stripHtml(account.display_name) : null,
        domains: extractDomains(text),
        hashtags: [...(st.tags || []).map((t) => `#${String(t.name || '').toLowerCase()}`),
          ...extractHashtags(text)],
        mentions: (st.mentions || []).map((m) => String(m.username || '').toLowerCase()).filter(Boolean),
      },
    });
  });
}
function mapYouTubeItems(data) {
  const items = Array.isArray(data && data.items) ? data.items : [];
  return items.slice(0, 10).map((it) => {
    const sn = it.snippet || {};
    const id = it.id || {};
    const isChannel = id.kind === 'youtube#channel' || Boolean(id.channelId && !id.videoId);
    const url = id.videoId ? `https://www.youtube.com/watch?v=${enc(id.videoId)}`
      : id.channelId ? `https://www.youtube.com/channel/${enc(id.channelId)}` : null;
    return socialResult({
      platform: 'youtube',
      title: `YouTube ${isChannel ? 'canale' : 'video'}: ${sn.title || '(senza titolo)'}`,
      kind: 'fact', source: 'YouTube Data API v3 (chiave amministratore)',
      sourceUrl: url,
      confidence: 85,
      confidenceReason: 'Risultato pubblico da API ufficiale YouTube.',
      description: [sn.channelTitle || '', sn.description ? stripHtml(sn.description).slice(0, 220) : '']
        .filter(Boolean).join(' · '),
      publishedAt: sn.publishedAt || null,
      meta: {
        username: null, name: sn.channelTitle || null,
        domains: extractDomains(sn.description || ''),
        hashtags: extractHashtags(`${sn.title || ''} ${sn.description || ''}`),
      },
    });
  });
}
function mapRedditItems(data) {
  const children = data && data.data && Array.isArray(data.data.children) ? data.data.children : [];
  return children.slice(0, 10).map((c) => {
    const d = c.data || {};
    return socialResult({
      platform: 'reddit',
      title: `Reddit r/${d.subreddit || '?'}: ${d.title || '(senza titolo)'}`,
      kind: 'fact', source: 'Reddit endpoint pubblico JSON',
      sourceUrl: d.permalink ? `https://www.reddit.com${d.permalink}` : (d.url || null),
      confidence: 75,
      confidenceReason: 'Post pubblico Reddit; verifica contesto e moderazione alla fonte.',
      description: [d.author ? `autore u/${d.author}` : '',
        typeof d.score === 'number' ? `score ${d.score}` : '',
        d.selftext ? stripHtml(d.selftext).slice(0, 200) : ''].filter(Boolean).join(' · '),
      publishedAt: d.created_utc ? new Date(d.created_utc * 1000).toISOString() : null,
      meta: {
        username: d.author || null, name: null,
        domains: extractDomains(`${d.url || ''} ${d.selftext || ''}`),
        hashtags: extractHashtags(`${d.title || ''} ${d.selftext || ''}`),
      },
    });
  });
}

function socialPivotUrl(platform, query, mode) {
  const q = String(query || '').trim();
  const user = cleanUsername(q);
  const tag = q.replace(/^#/, '');
  switch (platform) {
    case 'x': return mode === 'username' && user ? `https://x.com/${enc(user)}` : `https://x.com/search?q=${enc(q)}&src=typed_query`;
    case 'instagram': return mode === 'username' && user ? `https://www.instagram.com/${enc(user)}/` : `https://www.instagram.com/explore/search/keyword/?q=${enc(q)}`;
    case 'facebook': return `https://www.facebook.com/search/top?q=${enc(q)}`;
    case 'threads': return mode === 'username' && user ? `https://www.threads.net/@${enc(user)}` : `https://www.threads.net/search?q=${enc(q)}`;
    case 'linkedin': return `https://www.linkedin.com/search/results/all/?keywords=${enc(q)}`;
    case 'tiktok': return mode === 'username' && user ? `https://www.tiktok.com/@${enc(user)}` : `https://www.tiktok.com/search?q=${enc(q)}`;
    case 'youtube': return `https://www.youtube.com/results?search_query=${enc(q)}`;
    case 'reddit': return mode === 'username' && user ? `https://www.reddit.com/user/${enc(user)}/` : `https://www.reddit.com/search/?q=${enc(q)}`;
    case 'github': return mode === 'username' && user ? `https://github.com/${enc(user)}` : `https://github.com/search?q=${enc(q)}&type=users`;
    case 'bluesky': return mode === 'username' && user ? `https://bsky.app/profile/${enc(user)}` : `https://bsky.app/search?q=${enc(q)}`;
    case 'mastodon': return `https://mastodon.social/search?q=${enc(mode === 'hashtag' ? `#${tag}` : q)}`;
    default: return null;
  }
}
function socialPivots(query, mode, platforms) {
  return (platforms || []).map((platform) => {
    const url = socialPivotUrl(platform, query, mode);
    if (!url) return null;
    return socialResult({
      platform, presence: 'non-verificabile',
      title: `${platform} — ricerca pubblica (pivot)`,
      kind: 'pivot', source: `Pivot ${platform} (da aprire nel tuo browser)`,
      sourceUrl: url, confidence: 0,
      confidenceReason: 'Pivot: ARGUS non fa scraping ne login su questa piattaforma. Apri il link e verifica tu contenuti pubblici; presenza username non verificabile da qui.',
      description: `Ricerca pubblica ${platform} per: ${query}`,
      meta: { username: mode === 'username' ? cleanUsername(query) : null },
    });
  }).filter(Boolean);
}

async function socialSearch({ query, mode = 'keyword', platforms = SOCIAL_PLATFORMS } = {}) {
  const q = String(query || '').trim().slice(0, 160);
  const cleanMode = ['username', 'keyword', 'hashtag', 'name'].includes(mode) ? mode : 'keyword';
  const wanted = (Array.isArray(platforms) && platforms.length ? platforms : SOCIAL_PLATFORMS)
    .filter((p) => SOCIAL_PLATFORMS.includes(p));
  const user = cleanUsername(q);
  const results = [];
  const connectors = [];
  const presence = {};
  const note = (platform, status, detail) => connectors.push({ name: platform, status, detail });
  const apiFail = (platform, detail) => {
    note(platform, 'error', detail);
    presence[platform] = 'non-verificabile';
    results.push(...socialPivots(q, cleanMode, [platform]));
  };

  if (wanted.includes('github')) {
    try {
      const headers = { Accept: 'application/vnd.github+json', ...(GITHUB_TOKEN() ? { Authorization: `Bearer ${GITHUB_TOKEN()}` } : {}) };
      let cards = [];
      if (cleanMode === 'username' && user) {
        const r = await fetchPublicJson(`${GITHUB_API_BASE_URL}/users/${enc(user)}`, { headers });
        if (r.status === 200) cards = mapGitHubUsers(r.data);
        else if (r.status === 404) presence.github = 'non-trovato';
        else throw new Error(`GitHub HTTP ${r.status}${r.status === 403 ? ' (rate limit pubblico)' : ''}`);
      } else {
        const users = await fetchPublicJson(
          `${GITHUB_API_BASE_URL}/search/users?q=${enc(q)}&per_page=6`, { headers });
        if (users.status !== 200) throw new Error(`GitHub HTTP ${users.status}${users.status === 403 ? ' (rate limit pubblico)' : ''}`);
        cards = mapGitHubUsers(users.data);
        if (cleanMode === 'keyword' || cleanMode === 'hashtag') {
          const repos = await fetchPublicJson(
            `${GITHUB_API_BASE_URL}/search/repositories?q=${enc(q)}&per_page=6&sort=updated`, { headers });
          if (repos.status === 200) cards.push(...mapGitHubRepos(repos.data));
        }
      }
      results.push(...cards);
      if (!presence.github) presence.github = cards.length ? 'trovato-pubblico' : 'non-trovato';
      note('github', 'ok', `API pubblica: ${cards.length} risultati`);
    } catch (err) { apiFail('github', String(err.message || err)); }
  }

  if (wanted.includes('bluesky')) {
    try {
      let cards = [];
      if (cleanMode === 'username' && user) {
        const actor = user.includes('.') ? user : `${user}.bsky.social`;
        const r = await fetchPublicJson(
          `${BLUESKY_API_BASE_URL}/xrpc/app.bsky.actor.getProfile?actor=${enc(actor)}`);
        if (r.status === 200) cards = mapBlueskyActors(r.data);
        else if (r.status === 400 || r.status === 404) presence.bluesky = 'non-trovato';
        else throw new Error(`Bluesky HTTP ${r.status}`);
      } else if (cleanMode === 'keyword' || cleanMode === 'hashtag') {
        const r = await fetchPublicJson(
          `${BLUESKY_API_BASE_URL}/xrpc/app.bsky.feed.searchPosts?q=${enc(q)}&limit=10&sort=latest`);
        if (r.status !== 200) throw new Error(`Bluesky HTTP ${r.status}`);
        cards = mapBlueskyPosts(r.data);
      } else {
        const r = await fetchPublicJson(
          `${BLUESKY_API_BASE_URL}/xrpc/app.bsky.actor.searchActors?q=${enc(q)}&limit=10`);
        if (r.status !== 200) throw new Error(`Bluesky HTTP ${r.status}`);
        cards = mapBlueskyActors(r.data);
      }
      results.push(...cards);
      if (!presence.bluesky) presence.bluesky = cards.length ? 'trovato-pubblico' : 'non-trovato';
      note('bluesky', 'ok', `API pubblica AT Protocol: ${cards.length} risultati`);
    } catch (err) { apiFail('bluesky', String(err.message || err)); }
  }

  if (wanted.includes('mastodon')) {
    try {
      const type = cleanMode === 'username' || cleanMode === 'name' ? 'accounts'
        : cleanMode === 'hashtag' ? 'hashtags' : 'statuses';
      const r = await fetchPublicJson(
        `${MASTODON_API_BASE_URL}/api/v2/search?q=${enc(q)}&type=${type}&limit=10&resolve=false`);
      if (r.status === 401 || r.status === 403) {
        throw new Error(`Mastodon HTTP ${r.status}: ricerca pubblica limitata su questa istanza`);
      }
      if (r.status !== 200) throw new Error(`Mastodon HTTP ${r.status}`);
      let cards = type === 'accounts' ? mapMastodonAccounts(r.data) : mapMastodonStatuses(r.data);
      if (type === 'hashtags' && Array.isArray(r.data && r.data.hashtags)) {
        cards = r.data.hashtags.slice(0, 10).map((h) => socialResult({
          platform: 'mastodon',
          title: `Mastodon hashtag: #${h.name}`,
          kind: 'fact', source: 'Mastodon API pubblica (istanza mastodon.social)',
          sourceUrl: h.url || `https://mastodon.social/tags/${enc(h.name)}`,
          confidence: 80,
          confidenceReason: 'Hashtag pubblico da API Mastodon su questa istanza.',
          description: '',
          meta: { hashtags: [`#${String(h.name).toLowerCase()}`] },
        }));
      }
      results.push(...cards);
      presence.mastodon = cards.length ? 'trovato-pubblico' : 'non-trovato';
      note('mastodon', 'ok', `API pubblica istanza: ${cards.length} risultati`);
    } catch (err) { apiFail('mastodon', String(err.message || err)); }
  }

  if (wanted.includes('youtube')) {
    if (!YOUTUBE_API_KEY()) {
      presence.youtube = 'non-verificabile';
      note('youtube', 'ready', 'Chiave YouTube non configurata (env YOUTUBE_API_KEY): pivot di ricerca pubblica.');
      results.push(...socialPivots(q, cleanMode, ['youtube']));
    } else {
      try {
        const r = await fetchPublicJson(
          `${YOUTUBE_API_BASE_URL}/search?part=snippet&q=${enc(q)}&maxResults=10&type=${cleanMode === 'username' || cleanMode === 'name' ? 'channel' : 'video,channel'}&key=${enc(YOUTUBE_API_KEY())}`);
        if (r.status !== 200) throw new Error(`YouTube HTTP ${r.status} (quota/chiave?)`);
        const cards = mapYouTubeItems(r.data);
        results.push(...cards);
        presence.youtube = cards.length ? 'trovato-pubblico' : 'non-trovato';
        note('youtube', 'ok', `Data API v3: ${cards.length} risultati`);
      } catch (err) { apiFail('youtube', String(err.message || err)); }
    }
  }

  if (wanted.includes('reddit')) {
    try {
      const url = cleanMode === 'username' && user
        ? `${REDDIT_BASE_URL}/user/${enc(user)}/about.json`
        : `${REDDIT_BASE_URL}/search.json?q=${enc(q)}&limit=10&sort=new`;
      const r = await fetchPublicJson(url);
      if (r.status === 403 || r.status === 429) {
        throw new Error(`Reddit HTTP ${r.status}: endpoint pubblico non disponibile lecitamente da qui`);
      }
      if (r.status === 404) {
        presence.reddit = 'non-trovato';
        note('reddit', 'ok', 'Endpoint pubblico: nessun profilo trovato');
      } else if (r.status !== 200) {
        throw new Error(`Reddit HTTP ${r.status}`);
      } else if (cleanMode === 'username' && r.data && r.data.data) {
        const d = r.data.data;
        results.push(socialResult({
          platform: 'reddit',
          title: `Reddit: u/${d.name}`,
          kind: 'fact', source: 'Reddit endpoint pubblico JSON',
          sourceUrl: `https://www.reddit.com/user/${enc(d.name)}/`,
          confidence: 80,
          confidenceReason: 'Profilo pubblico da endpoint Reddit; username uguale altrove resta segnale debole.',
          description: [typeof d.total_karma === 'number' ? `karma ${d.total_karma}` : '',
            d.subreddit && d.subreddit.public_description
              ? stripHtml(d.subreddit.public_description).slice(0, 200) : ''].filter(Boolean).join(' · '),
          publishedAt: d.created_utc ? new Date(d.created_utc * 1000).toISOString() : null,
          meta: { username: d.name, domains: extractDomains((d.subreddit && d.subreddit.public_description) || '') },
        }));
        presence.reddit = 'trovato-pubblico';
        note('reddit', 'ok', 'Endpoint pubblico: profilo trovato');
      } else {
        const cards = mapRedditItems(r.data);
        results.push(...cards);
        presence.reddit = cards.length ? 'trovato-pubblico' : 'non-trovato';
        note('reddit', 'ok', `Endpoint pubblico: ${cards.length} risultati`);
      }
    } catch (err) { apiFail('reddit', String(err.message || err)); }
  }

  for (const platform of SOCIAL_PIVOT_ONLY) {
    if (!wanted.includes(platform)) continue;
    presence[platform] = 'non-verificabile';
    note(platform, 'ready', 'Niente scraping/login: pivot di ricerca pubblica da aprire nel tuo browser.');
    results.push(...socialPivots(q, cleanMode, [platform]));
  }

  const order = { fact: 0, inference: 1, pivot: 2 };
  results.sort((a, b) => (order[a.kind] - order[b.kind]) || (b.confidence - a.confidence));
  return {
    query: q, mode: cleanMode, collectedAt: nowIso(), presence, connectors, results,
    limits: [
      'Solo contenuti/profili pubblici via API ufficiali/pubbliche o pivot: niente profili privati, login, scraping o riconoscimento facciale.',
      'Presenza username: trovato pubblico / non trovato / non verificabile sono esiti distinti; username uguale su piattaforme diverse e un segnale debole, non identita.',
      'X, Instagram, Facebook, Threads, LinkedIn, TikTok: solo pivot di ricerca pubblica (nessuna API pubblica senza credenziali). YouTube via API solo con YOUTUBE_API_KEY.',
      'Mastodon copre l istanza mastodon.social e la federazione visibile; Reddit solo se l endpoint pubblico risponde.',
    ],
  };
}

/* Motore correlazione: segnali espliciti tra elementi (schede social, caso,
   ricerche, posizioni, notizie, esposizione). Ogni arco elenca evidenze con
   link fonte, tipo segnale, punti e spiegazione. Correlazione non e
   identita ne prova: conferma/scarto restano manuali e locali. */
function normalizeElement(el, index) {
  const meta = (el && el.meta) || {};
  const text = `${(el && el.title) || ''} ${(el && el.description) || ''}`;
  return {
    id: String((el && el.id) || `el-${index}`),
    title: String((el && el.title) || '(senza titolo)').slice(0, 200),
    kind: String((el && el.kind) || 'fact'),
    source: String((el && el.source) || ''),
    sourceUrl: safeHttpUrl(el && el.sourceUrl),
    platform: (meta.social && meta.social.platform) || el.platform || null,
    username: String(meta.username || el.username || '').toLowerCase().replace(/^@/, '') || null,
    name: String(meta.name || el.name || '').trim().toLowerCase() || null,
    domains: [...new Set([...(meta.domains || []), ...(el.domains || []),
      ...extractDomains(text)])].map((d) => String(d).toLowerCase()),
    hashtags: [...new Set([...(meta.hashtags || []), ...(el.hashtags || []),
      ...extractHashtags(text)])].map((h) => String(h).toLowerCase()),
    keywords: [...new Set((el.keywords || []).map((k) => String(k).toLowerCase()))],
    mentions: [...new Set([...(meta.mentions || []), ...(el.mentions || []),
      ...extractMentions(text)])].map((m) => String(m).toLowerCase()),
    at: el.publishedAt || el.at || el.collectedAt || null,
    lat: typeof (meta.lat ?? el.lat) === 'number' ? (meta.lat ?? el.lat) : null,
    lon: typeof (meta.lon ?? el.lon) === 'number' ? (meta.lon ?? el.lon) : null,
  };
}
function correlateElements(elements) {
  const els = (Array.isArray(elements) ? elements : []).slice(0, 80)
    .map(normalizeElement);
  const edges = [];
  for (let i = 0; i < els.length; i += 1) {
    for (let j = i + 1; j < els.length; j += 1) {
      const a = els[i]; const b = els[j];
      if (a.id === b.id) continue;
      const signals = [];
      const evidence = (label, points) => signals.push({
        label, points,
        sources: [a.sourceUrl, b.sourceUrl].filter(Boolean),
      });
      if (a.username && b.username && a.username === b.username) {
        evidence(`Stesso username pubblico "@${a.username}" (segnale debole: puo essere omonimo)`, 35);
      }
      const sharedDomains = a.domains.filter((d) => b.domains.includes(d));
      if (sharedDomains.length) {
        evidence(`Stesso dominio/link pubblico: ${sharedDomains.slice(0, 3).join(', ')}`, 30);
      }
      if (a.name && b.name && a.name === b.name && a.name.length >= 4) {
        evidence(`Stesso nome pubblico "${a.name}"`, 20);
      }
      const sharedTags = a.hashtags.filter((h) => b.hashtags.includes(h));
      if (sharedTags.length) {
        evidence(`Hashtag condivisi: ${sharedTags.slice(0, 4).join(' ')}`, Math.min(24, sharedTags.length * 12));
      }
      const sharedKw = a.keywords.filter((k) => k.length > 3 && b.keywords.includes(k));
      if (sharedKw.length) {
        evidence(`Parole chiave condivise: ${sharedKw.slice(0, 4).join(', ')}`, Math.min(16, sharedKw.length * 8));
      }
      if (a.username && b.mentions.includes(a.username)
        && b.username && a.mentions.includes(b.username)) {
        evidence('Menzioni reciproche pubbliche', 25);
      } else if ((a.username && b.mentions.includes(a.username))
        || (b.username && a.mentions.includes(b.username))) {
        evidence('Menzione pubblica in una direzione', 12);
      }
      const ta = a.at ? Date.parse(a.at) : NaN;
      const tb = b.at ? Date.parse(b.at) : NaN;
      if (Number.isFinite(ta) && Number.isFinite(tb)) {
        const hours = Math.abs(ta - tb) / 3600000;
        if (hours <= 48) evidence(`Prossimita temporale dichiarata: ${Math.round(hours)} ore tra le date fonte`, hours <= 6 ? 12 : 8);
      }
      if (validCoords(a.lat, a.lon) && validCoords(b.lat, b.lon)) {
        const km = haversineKm(a.lat, a.lon, b.lat, b.lon);
        if (km <= 25) evidence(`Prossimita geografica dichiarata: ${Math.round(km * 10) / 10} km tra coordinate fonte`, km <= 2 ? 15 : 10);
      }
      if (!signals.length) continue;
      const score = Math.min(95, signals.reduce((n, s) => n + s.points, 0));
      if (score < 12) continue;
      const level = score >= 65 ? 'forte' : score >= 40 ? 'media' : 'debole';
      edges.push({
        id: crypto.createHash('sha1')
          .update(`${[a.id, b.id].sort().join('|')}|${signals.map((s) => s.label).join('|')}`)
          .digest('hex').slice(0, 16),
        from: { id: a.id, title: a.title, source: a.source, sourceUrl: a.sourceUrl, platform: a.platform },
        to: { id: b.id, title: b.title, source: b.source, sourceUrl: b.sourceUrl, platform: b.platform },
        signals, score, level, collectedAt: nowIso(),
        warning: 'Correlazione da segnali pubblici: non e identita ne prova. Conferma o scarta a mano dopo verifica alle fonti.',
      });
    }
  }
  edges.sort((x, y) => y.score - x.score);
  return {
    collectedAt: nowIso(), elements: els.length, edges: edges.slice(0, 100),
    note: 'Ogni collegamento elenca evidenze e punti: username uguale e omonimia restano segnali deboli finche non li confermi alle fonti.',
  };
}


/* ---------------- orchestrazione ricerca ---------------- */
async function runSearch(query, requestedType) {
  const type = requestedType && requestedType !== 'auto' ? requestedType : detectType(query);
  const results = [];
  const connectors = [];
  const limits = [
    'Solo fonti pubbliche/ufficiali: nessun dato da fughe, profili privati o registri riservati.',
    'I pivot sono link da verificare, non fatti. Gli omonimi vanno separati a mano.',
  ];
  let normalized = query.trim();
  let summary = '';

  async function steps(list) { await Promise.all(list.map(([n, f]) => step(n, f))); }
  async function step(name, fn) {
    try {
      const items = await fn();
      const arr = Array.isArray(items) ? items : [items];
      results.push(...arr.filter(Boolean));
      connectors.push({ name, status: 'ok', detail: `${arr.filter(Boolean).length} risultati` });
    } catch (err) {
      connectors.push({ name, status: 'error', detail: String(err && err.message || err) });
    }
  }

  if (type === 'social') {
    summary = 'Social pubblico: API ufficiali/pubbliche dove disponibili, pivot dichiarati altrove. Niente profili privati, login o scraping.';
    const mode = detectType(query) === 'username' ? 'username'
      : query.trim().startsWith('#') ? 'hashtag' : 'keyword';
    const social = await socialSearch({ query, mode });
    results.push(...social.results);
    connectors.push(...social.connectors.map((c) => ({ name: `Social ${c.name}`, status: c.status, detail: c.detail })));
    limits.push(...social.limits);
  } else if (type === 'exposure') {
    summary = 'Esposizione lecita difensiva: controlla solo email, domini, username e brand tuoi o gestiti con autorizzazione.';
    limits.push('Niente doxxing ne fughe dati di terzi: metadati HIBP, password k-anonymity, igiene DNS e menzioni pubbliche.');
    const detected = detectType(query);
    if (detected === 'email' && validEmail(query)) {
      normalized = maskEmail(query.trim().toLowerCase());
      await step('Esposizione email (HIBP)', async () => {
        const d = await exposureEmail(query);
        const cards = [result({
          title: d.configured
            ? (d.breaches.length ? `${d.breaches.length} violazioni note per ${d.target}` : `Nessuna violazione nota per ${d.target}`)
            : 'Controllo email HIBP: chiave non configurata',
          kind: 'inference', source: 'Have I Been Pwned (metadati)',
          sourceUrl: 'https://haveibeenpwned.com/',
          confidence: d.configured ? 85 : 40,
          confidenceReason: d.detail,
          description: d.breaches.map((b) => `${b.title} (${b.breachDate || 'data ignota'}): ${(b.dataClasses || []).join(', ')}`).join('\n')
            || 'Apri il pannello Esposizione per pivot gratuiti e checklist.',
          meta: { exposure: { kind: 'email', target: d.target, status: d.status, breachCount: d.breaches.length } },
        })];
        return cards;
      });
    } else if (detected === 'domain' && DOMAIN_RE.test(extractDomain(query))) {
      normalized = extractDomain(query);
      await step('Igiene DNS dominio', async () => {
        const d = await exposureDomain(query);
        return [result({
          title: `Igiene email ${d.target}: ${d.hygiene.score}/100 (${d.hygiene.level})`,
          kind: 'inference', source: 'DNS pubblico (SPF/DMARC/DKIM/MX/CAA/DNSSEC)',
          confidence: 88,
          confidenceReason: 'Punteggio spiegato voce per voce dai record DNS pubblici.',
          description: d.hygiene.factors.map((f) => `• ${f.label}`).join('\n'),
          meta: { exposure: { kind: 'domain', target: d.target, score: d.hygiene.score, level: d.hygiene.level } },
        })];
      });
    } else {
      normalized = query.trim();
      await step('Menzioni pubbliche', async () => {
        const d = await exposureMentions(query);
        return d.items.length ? d.items.map((i) => result({
          title: i.title, kind: 'fact', source: i.source, sourceUrl: i.sourceUrl,
          confidence: i.confidence, confidenceReason: i.confidenceReason,
          description: i.description, publishedAt: i.publishedAt,
          meta: { exposure: { kind: 'mentions', term: d.term } },
        })) : [result({
          title: `Nessuna menzione recente trovata per "${d.term}"`,
          kind: 'inference', source: d.source, confidence: 40,
          confidenceReason: 'Assenza nelle notizie indicizzate recenti non prova assenza sul web.',
          description: 'Aggiungi il termine alla watchlist nel pannello Esposizione per ricontrollarlo.',
          meta: { exposure: { kind: 'mentions', term: d.term } },
        })];
      });
    }
    results.push(...searchPivots(normalized, hibpPivots().map((p) => [p.label, p.url])));
  } else if (type === 'news') {
    summary = 'Notizie da GDELT e feed RSS pubblici in parallelo: se una fonte limita o e lenta, le altre rispondono.';
    await steps([['GDELT', () => gdeltNews(query)], ['RSS notizie', () => rssNews(query)]]);
    { const seen=new Set(); for(let i=results.length-1;i>=0;i--){const k=results[i].sourceUrl||results[i].title; if(seen.has(k)) results.splice(i,1); else seen.add(k);} }
    if (!results.length) results.push(...searchPivots(query, [
      ['Google News', `https://news.google.com/search?q=${enc(query)}&hl=it&gl=IT`],
    ]));
  } else if (type === 'domain' || type === 'email') {
    const domain = type === 'email' ? String(query.split('@')[1] || '').toLowerCase() : extractDomain(query);
    normalized = type === 'email' ? query.trim().toLowerCase() : domain;
    summary = type === 'email'
      ? `Analisi del dominio ${domain} dell'indirizzo email (non del titolare della casella).`
      : `DNS, registrazione RDAP e certificati pubblici per ${domain}.`;
    if (type === 'email') {
      results.push(result({
        title: `Formato email valido · dominio ${domain}`, kind: 'inference', source: 'Analisi formale',
        confidence: 60, confidenceReason: 'Il formato e\' corretto; non prova che la casella esista o chi la usa.',
        description: 'Nessuna verifica SMTP invasiva viene eseguita.', meta: { domain },
      }));
      limits.push('Il titolare di una casella email privata non e\' ricavabile da fonti aperte in modo lecito.');
    }
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(domain)) {
      connectors.push({ name: 'Validazione dominio', status: 'error', detail: `"${domain}" non e' un dominio valido` });
    } else {
      await steps([['DNS', () => dnsRecords(domain)], ['RDAP', async () => {
        try { return await rdap('domain', domain); } catch (e) {
          return [result({ title: `RDAP ${domain}: registro non raggiungibile da questo server`, kind:'inference', source:'RDAP (registro ufficiale)', sourceUrl:`https://rdap.org/domain/${enc(domain)}`, confidence:30, confidenceReason:`Il registro ha rifiutato o non ha risposto (${String(e.message||e)}): alcuni registri bloccano i server cloud. Apri il pivot RDAP dal browser.`, description:'DNS e certificati pubblici restano verificati nelle altre schede.', meta:{domain} })];
        } }]]);
    }
    results.push(...searchPivots(domain, [
      ['Certificati pubblici (crt.sh)', `https://crt.sh/?q=${enc(`%.${domain}`)}`],
      ['Sito web', `https://${domain}`],
    ]));
  } else if (type === 'ip') {
    summary = `Registro di assegnazione e rete (ASN/prefisso) per ${query}. La geolocalizzazione IP e' approssimativa e non identifica una persona.`;
    await steps([['RDAP', () => rdap('ip', query.trim())], ['RIPEstat', () => ripeStat(query.trim())], ['Difesa IP (IDS preliminare)', async () => {
      const d = await analyzeIpDefense(query.trim());
      const cards = [result({
        title: `Rischio IP preliminare: ${d.risk.score}/100 (${d.risk.level})`,
        kind: 'inference', source: 'ARGUS Difesa IP (database pubblici)',
        confidence: 65,
        confidenceReason: 'Punteggio euristico da InternetDB, DNSBL, Tor exit e reputazione: spiegato voce per voce, non un verdetto.',
        description: d.risk.factors.map((f) => `• ${f.label}`).join('\n'),
        meta: { risk: d.risk, defense: d, ...(d.geo ? { lat: d.geo.lat, lon: d.geo.lon, geoApprox: true } : {}) },
      })];
      if (d.internetDb.ports.length || d.internetDb.vulns.length) {
        cards.push(result({
          title: `Porte note: ${d.internetDb.ports.join(', ') || 'nessuna'}${d.internetDb.vulns.length ? ` · CVE: ${d.internetDb.vulns.join(', ')}` : ''}`,
          kind: 'fact', source: 'Shodan InternetDB (snapshot settimanale)',
          sourceUrl: `https://internetdb.shodan.io/${enc(query.trim())}`,
          confidence: 78,
          confidenceReason: 'Osservazioni Shodan gia raccolte: nessuna scansione attiva da ARGUS, dati possono essere cambiati.',
          description: [
            d.internetDb.hostnames.length ? `Hostname: ${d.internetDb.hostnames.join(', ')}` : '',
            d.internetDb.tags.length ? `Tag: ${d.internetDb.tags.join(', ')}` : '',
            d.reverseDns.length ? `Reverse DNS: ${d.reverseDns.join(', ')}` : '',
          ].filter(Boolean).join('\n'),
          meta: { ports: d.internetDb.ports, vulns: d.internetDb.vulns, tags: d.internetDb.tags },
        }));
      }
      cards.push(result({
        title: `DNSBL/Tor: ${d.dnsbl.map((r) => `${r.name}=${r.status}`).join(' · ')} · Tor exit: ${d.torExit ? 'si' : 'no'}`,
        kind: 'fact', source: 'DNSBL pubbliche + lista Tor Project',
        confidence: 82,
        confidenceReason: 'Query DNS e lista ufficiale al momento della ricerca; unknown = lista che rifiuta la query, non pulizia.',
        description: d.dnsbl.map((r) => `${r.name}: ${r.status} — ${r.detail}`).join('\n'),
        meta: { dnsbl: d.dnsbl, torExit: d.torExit },
      }));
      if (d.geo) {
        cards.push(result({
          title: `Posizione approssimativa IP: ${[d.geo.city, d.geo.country].filter(Boolean).join(', ') || 'Paese/rete'} (${d.geo.lat}, ${d.geo.lon})`,
          kind: 'inference', source: d.geo.source,
          confidence: 45,
          confidenceReason: 'Geolocalizzazione IP approssimativa, spesso centro della rete/Paese: non identifica persona ne indirizzo.',
          description: 'Usata solo per intreccio con webcam/notizie vicine, marcata come approssimativa.',
          meta: { lat: d.geo.lat, lon: d.geo.lon, geoApprox: true, country: d.geo.country },
        }));
      }
      return cards;
    }]]);
    results.push(...searchPivots(query.trim(), [
      ['RIPEstat', `https://stat.ripe.net/${enc(query.trim())}`],
      ['Shodan InternetDB', `https://internetdb.shodan.io/${enc(query.trim())}`],
      ['AbuseIPDB', `https://www.abuseipdb.com/check/${enc(query.trim())}`],
      ['GreyNoise', `https://viz.greynoise.io/ip/${enc(query.trim())}`],
    ]));
    limits.push('Un IP identifica una connessione/rete, non una persona: NAT, VPN e IP dinamici rendono l\'attribuzione inaffidabile.');
  } else if (type === 'address') {
    summary = 'Geocodifica OpenStreetMap e contesto pubblico dell\'indirizzo.';
    await step('Nominatim/OSM', () => nominatimSearch(query));
    results.push(...searchPivots(`"${query}"`, [
      ['Attivita\' a questo indirizzo (ricerca web)', `https://www.google.com/search?q=${enc(`"${query}" azienda OR negozio OR ufficio`)}`],
      ['Google Maps', `https://www.google.com/maps/search/${enc(query)}`],
    ]));
    limits.push('Non vengono elencati i residenti privati: solo luogo, contesto e attivita\' pubblicate.');
  } else if (type === 'phone') {
    const a = analyzePhone(query);
    normalized = a.e164 || query.trim();
    summary = `Analisi formale: ${a.country} · ${a.kind}.`;
    results.push(result({
      title: `${a.e164 || query} — ${a.kind}`, kind: 'inference', source: 'Analisi formale del numero',
      confidence: a.valid ? 80 : 35,
      confidenceReason: a.valid
        ? 'Prefisso e formato coerenti. Operatore attuale non determinabile: la portabilita\' rende ogni attribuzione indicativa.'
        : 'Formato non pienamente coerente: controlla prefisso internazionale e cifre.',
      description: `Paese: ${a.country}\nParte nazionale: ${a.national}\nFormato internazionale: ${a.e164 || 'non determinabile'}`,
      meta: a,
    }));
    const variants = [a.e164, query.trim()].filter(Boolean);
    results.push(...searchPivots(`"${variants[0]}"`, [
      ['Presenze pubbliche (numero tra virgolette)', `https://www.google.com/search?q=${enc(variants.map((v) => `"${v}"`).join(' OR '))}`],
      ['Pagine Bianche (elenchi pubblici)', `https://www.paginebianche.it/ricerca?qs=${enc(a.national)}`],
      ['Pagine Gialle (attivita\')', `https://www.paginegialle.it/ricerca/${enc(a.national)}`],
    ]));
    limits.push('Il titolare di un numero privato NON e\' ricavabile in modo lecito/affidabile da fonti aperte: solo presenze pubbliche (aziende, professionisti, annunci). Niente fughe dati o rubriche trafugate.');
  } else if (type === 'plate') {
    const a = analyzePlate(query);
    normalized = a.plate;
    summary = `Validazione formato: ${a.format}. Intestatario solo tramite visura PRA ufficiale.`;
    results.push(result({
      title: `${a.plate} — ${a.format}`, kind: 'inference', source: 'Analisi formale targa',
      confidence: a.valid ? 85 : 30,
      confidenceReason: 'Controllo sintattico del formato italiano; non prova esistenza ne\' intestatario.',
      description: 'Dati tecnici, RCA, revisione e bollo si verificano sui servizi ufficiali; l\'intestatario richiede visura PRA a pagamento con identita\' digitale e finalita\' registrata.',
      meta: a,
    }));
    results.push(...searchPivots(`targa ${a.plate}`, [
      ['ACI — servizi e visure PRA', 'https://www.aci.it/'],
      ['Portale dell\'Automobilista (MIT)', 'https://www.ilportaledellautomobilista.it/'],
      ['IVASS — verifica copertura RCA', 'https://www.ivass.it/'],
      ['Ricerca web della targa', `https://www.google.com/search?q=${enc(`"${a.plate}"`)}`],
    ]));
    limits.push('Nessuna interrogazione massiva o gratuita dell\'intestatario: workflow ufficiale PRA caso per caso.');
  } else if (type === 'username') {
    const u = query.trim().replace(/^@/, '');
    normalized = `@${u}`;
    summary = 'Pivot su profili pubblici con questo username: la stessa stringa non prova la stessa persona.';
    results.push(...searchPivots(`"${u}"`, [
      ['GitHub', `https://github.com/${enc(u)}`],
      ['Instagram', `https://www.instagram.com/${enc(u)}/`],
      ['X / Twitter', `https://x.com/${enc(u)}`],
      ['LinkedIn (ricerca)', `https://www.linkedin.com/search/results/all/?keywords=${enc(u)}`],
      ['YouTube', `https://www.youtube.com/results?search_query=${enc(u)}`],
    ]));
    limits.push('Username uguali su piattaforme diverse possono appartenere a persone diverse.');
  } else if (type === 'deep') {
    summary = 'Deep web lecito: archivi, pubblicazioni e crawl pubblici non indicizzati dai motori generalisti.';
    await steps([['Internet Archive', () => internetArchiveSearch(query)], ['OpenAlex', () => openAlexSearch(query)], ['Crossref', () => crossrefSearch(query)], ['Common Crawl', () => commonCrawlSearch(query)]]);
    results.push(...searchPivots(query, [
      ['EUR-Lex (diritto UE)', `https://eur-lex.europa.eu/search.html?qid=&text=${enc(query)}`],
      ['Registro Imprese / InfoCamere', 'https://www.registroimprese.it/'],
      ['Internet Archive (ricerca completa)', `https://archive.org/search?query=${enc(query)}`],
      ['Common Crawl Index', 'https://index.commoncrawl.org/'],
    ]));
    limits.push('Deep web non significa illecito: qui solo database, archivi e registri pubblici. I contenuti completi possono richiedere accesso istituzionale o pagamento.');
  } else if (type === 'dark') {
    summary = 'Dark web in modalita sicura: validazione .onion, indice Ahmia come pivot, checklist. Connettore Tor locale spento di default.';
    const dark = await darkwebSearch(query);
    results.push(...dark.results);
    connectors.push(...dark.connectors);
    limits.push('Mai acquisti, pagamenti, download, login personali, credenziali o fughe dati. Solo ricerca lecita e monitoraggio difensivo, con finalita registrata nel caso.');
    limits.push(dark.torReady
      ? 'Tor locale attivo su questa installazione: recuperati solo stato HTTP e titolo della home.'
      : 'Su questa installazione il connettore Tor e disattivato: apri i servizi .onion solo in Tor Browser.');
  } else {
    // name | company | object
    const labels = { name: 'persona (fonti pubbliche/professionali)', company: 'azienda', object: 'oggetto/seriale' };
    summary = `Ricerca ${labels[type] || type}: entita' pubbliche, notizie recenti e pivot mirati.`;
    await steps([['Wikipedia', () => wikipediaSearch(query)], ['Wikidata', () => wikidataSearch(query)], ['GDELT', () => gdeltNews(`"${query.replace(/"/g, '')}"`, 8)], ['RSS notizie', () => rssNews(query, 6)]]);
    const extra = type === 'company'
      ? [
        ['Registro Imprese / InfoCamere', 'https://www.registroimprese.it/'],
        ['LinkedIn aziende', `https://www.linkedin.com/search/results/companies/?keywords=${enc(query)}`],
      ]
      : type === 'object'
        ? [
          ['Ricerca inversa immagini (Google Lens)', 'https://lens.google.com/'],
          ['TinEye (reverse image)', 'https://tineye.com/'],
        ]
        : [
          ['LinkedIn persone', `https://www.linkedin.com/search/results/people/?keywords=${enc(query)}`],
          ['Albi/ordini professionali (ricerca web)', `https://www.google.com/search?q=${enc(`"${query}" albo OR ordine professionale`)}`],
        ];
    results.push(...searchPivots(`"${query}"`, extra));
    if (type === 'name') limits.push('Identita\' certa solo con elementi distintivi (ruolo, azienda, luogo): attenzione agli omonimi. Niente indirizzo/telefono privati se non pubblicati.');
    if (type === 'company') limits.push('Visure camerali complete (soci, bilanci, protesti) sono a pagamento tramite InfoCamere/fornitori autorizzati.');
  }

  const order = { fact: 0, inference: 1, pivot: 2 };
  results.sort((x, y) => (order[x.kind] - order[y.kind]) || (y.confidence - x.confidence));
  return { query: type === 'exposure' ? normalized : query, type, normalized, summary, limits, connectors, results, collectedAt: nowIso() };
}

/* ---------------- dashboard ---------------- */
async function dashboard() {
  const out = { collectedAt: nowIso(), news: [], quakes: [], connectors: [] };
  try {
    out.news = await gdeltNews('(climate OR economy OR technology) sourcelang:italian', 14);
    if (!out.news.length) throw new Error('nessun articolo restituito');
    out.connectors.push({ name: 'GDELT notizie', status: 'ok' });
  } catch (e) {
    out.news = await rssNews('', 14).catch(() => []);
    out.connectors.push({
      name: 'Notizie (RSS ANSA/BBC)', status: out.news.length ? 'ok' : 'error',
      detail: `GDELT non disponibile (${String(e.message || e)}): fallback RSS`,
    });
  }
  try {
    const data = await cachedJson('https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/4.5_day.geojson');
    out.quakes = (Array.isArray(data.features) ? data.features : []).slice(0, 24).map((f) => {
      const props = (f && f.properties) || {};
      const coords = f && f.geometry && Array.isArray(f.geometry.coordinates) ? f.geometry.coordinates : [];
      const time = Number(props.time);
      return {
        place: String(props.place || 'Luogo non dichiarato').slice(0, 200),
        mag: Number.isFinite(Number(props.mag)) ? Number(props.mag) : null,
        time: Number.isFinite(time) && !Number.isNaN(new Date(time).getTime()) ? new Date(time).toISOString() : null,
        url: safeHttpUrl(props.url),
        lon: validCoords(coords[1], coords[0]) ? Number(coords[0]) : null,
        lat: validCoords(coords[1], coords[0]) ? Number(coords[1]) : null,
      };
    }).filter((q) => q.time && q.mag !== null).slice(0, 12);
    out.connectors.push({ name: 'USGS terremoti M4.5+', status: 'ok' });
  } catch (e) { out.connectors.push({ name: 'USGS terremoti M4.5+', status: 'error', detail: String(e.message || e) }); }
  for (const name of ['Wikipedia/Wikidata', 'Nominatim/OSM', 'DNS', 'RDAP', 'RIPEstat', 'Internet Archive', 'OpenAlex/Crossref', 'Common Crawl', 'Webcam pubbliche (catalogo/Windy)', 'Difesa IP (InternetDB/DNSBL/Tor)', 'Esposizione lecita (HIBP/k-anonymity/DNS)', 'Social pubblico (GitHub/Bluesky/Mastodon + pivot)', 'Cyber intelligence (crt.sh/CISA KEV/NVD)', 'Aziende e registri (GLEIF/TED/sanzioni pivot)', 'Geo intelligence (Open-Meteo/OpenSky)', 'Verifica media (Wayback/Fact Check)']) {
    out.connectors.push({ name, status: 'ready' });
  }
  return out;
}


/* ---------------- back office + manuale (v1.2) ---------------- */
const MANUAL_PDF_PATH = path.join(__dirname, 'docs', 'ARGUS-manuale-1.3.pdf');
function requireCsrf(req, res) {
  const payload = sessionPayload(req);
  const expected = csrfTokenFor(payload);
  const provided = String(req.headers['x-argus-csrf'] || '');
  if (!expected || !provided || !timingSafeEqualStr(provided, expected)) {
    sendJson(res, 403, { error: 'Token CSRF mancante o non valido: ricarica la pagina e riprova.' });
    return false;
  }
  return true;
}
async function testApiKey(name) {
  const value = backoffice.getConfig(name);
  if (!value) return { ok: false, tested: false, detail: 'Chiave non configurata: niente da testare.' };
  try {
    if (name === 'GITHUB_TOKEN') {
      const data = await fetchJsonHeaders(`${GITHUB_API_BASE_URL}/rate_limit`, {
        Accept: 'application/vnd.github+json', Authorization: `Bearer ${value}`,
      }, { timeoutMs: 10000 });
      const core = data && data.resources && data.resources.core;
      return { ok: true, tested: true, detail: `Token GitHub accettato. Rate limit core: ${core ? `${core.remaining}/${core.limit}` : 'n/d'}.` };
    }
    if (name === 'HIBP_API_KEY') {
      const res = await fetchPublic(`${HIBP_BASE_URL}/subscription/status`, {
        timeoutMs: 10000,
        headers: { 'User-Agent': USER_AGENT, 'hibp-api-key': value, Accept: 'application/json' },
      });
      const text = await readLimitedText(res);
      if (!res.ok) return { ok: false, tested: true, detail: `HIBP ha risposto HTTP ${res.status}: chiave non valida o abbonamento non attivo.` };
      let sub = {};
      try { sub = JSON.parse(text); } catch { /* ok */ }
      return { ok: true, tested: true, detail: `Chiave HIBP accettata${sub.SubscriptionName ? ` (abbonamento: ${String(sub.SubscriptionName).slice(0, 60)})` : ''}.` };
    }
    return {
      ok: true, tested: false,
      detail: 'Formato valido. Test live non eseguito per questo servizio: consumerebbe quota o richiede una ricerca reale; la chiave verra usata dal connettore alla prossima ricerca.',
    };
  } catch (err) {
    return { ok: false, tested: true, detail: `Test fallito: ${String(err.message || err).slice(0, 200)}` };
  }
}
async function handleBackoffice(req, res, pathname, user) {
  if (apiRateLimited(clientIp(req), 'backoffice', 120, 60 * 1000)) {
    return sendJson(res, 429, { error: 'Troppe operazioni back office: riprova tra un minuto.' });
  }
  if (pathname === '/api/backoffice/state' && req.method === 'GET') {
    return sendJson(res, 200, {
      ok: true, ...backoffice.state({ version: VERSION, startedAt: PROCESS_STARTED_AT }),
      database: {
        ...databaseState,
        envPrecedence: Boolean(databaseLib.configFromEnv(process.env)),
        encryptionKeyConfigured: Boolean(process.env.ARGUS_ENCRYPTION_KEY),
        note: 'Env DATABASE_URL/ARGUS_DB_* ha precedenza sul runtime back office. Chiavi e secret TOTP cifrati AES-256-GCM nel DB.',
      },
    });
  }
  if (req.method !== 'POST') return sendJson(res, 404, { error: 'Endpoint back office non trovato.' });
  if (!requireCsrf(req, res)) return undefined;
  const body = await readBody(req, 256 * 1024);
  const actor = user.username;
  const done = (result, extra = {}) => sendJson(res, result.ok ? 200 : 400,
    result.ok ? { ok: true, ...result, ...extra } : { error: result.error || 'Operazione rifiutata.' });
  if (pathname === '/api/backoffice/keys/set') {
    return done(backoffice.setKey(String(body.name || ''), body.value, actor));
  }
  if (pathname === '/api/backoffice/keys/delete') {
    if (body.confirm !== true) return sendJson(res, 400, { error: 'Conferma eliminazione richiesta.' });
    return done(backoffice.deleteKey(String(body.name || ''), actor));
  }
  if (pathname === '/api/backoffice/keys/test') {
    const name = String(body.name || '');
    if (!backofficeLib.KEY_NAMES.has(name)) return sendJson(res, 400, { error: 'Chiave non supportata.' });
    backoffice.recordAudit('key-test', actor, name);
    return sendJson(res, 200, { ok: true, name, ...(await testApiKey(name)) });
  }
  if (pathname === '/api/backoffice/users/create') {
    return done(backoffice.createUser(
      { username: body.username, password: body.password, role: body.role }, actor));
  }
  if (pathname === '/api/backoffice/users/update') {
    const result = backoffice.updateUser(
      { username: body.username, role: body.role, disabled: body.disabled }, actor);
    if (result.ok && result.revokeSessions) revokeUserSessions(result.user.username);
    return done(result);
  }
  if (pathname === '/api/backoffice/users/reset-password') {
    const result = backoffice.resetUserPassword(body.username, actor);
    if (result.ok) revokeUserSessions(result.username);
    return done(result);
  }
  if (pathname === '/api/backoffice/users/delete') {
    if (body.confirm !== true) return sendJson(res, 400, { error: 'Conferma eliminazione richiesta.' });
    const result = backoffice.deleteUser(body.username, actor);
    if (result.ok) revokeUserSessions(String(body.username || '').trim().toLowerCase());
    return done(result);
  }
  if (pathname === '/api/backoffice/users/totp/setup') {
    return done(backoffice.totpSetup(body.username, actor));
  }
  if (pathname === '/api/backoffice/users/totp/verify') {
    return done(backoffice.totpVerify(body.username, body.code, actor, totpReplayGuard));
  }
  if (pathname === '/api/backoffice/users/totp/disable') {
    if (body.confirm !== true) return sendJson(res, 400, { error: 'Conferma disattivazione 2FA richiesta.' });
    const result = backoffice.totpDisable(body.username, actor);
    if (result.ok) revokeUserSessions(result.username);
    return done(result);
  }
  if (pathname === '/api/backoffice/database/test') {
    const normalized = databaseLib.normalizeDbConfig(body);
    if (normalized.error) return sendJson(res, 400, { error: normalized.error });
    const probe = databaseLib.createDatabase({ secret: DB_ENCRYPTION_SECRET });
    try {
      await probe.connect(normalized.config);
      backoffice.recordAudit('db-test', actor, `${normalized.config.type} ${normalized.config.host}`);
      return sendJson(res, 200, { ok: true, detail: `Connessione ${normalized.config.type} riuscita a ${normalized.config.host}:${normalized.config.port}/${normalized.config.database}.` });
    } catch (err) {
      return sendJson(res, 400, { error: `Connessione fallita: ${databaseLib.sanitizeDbError(err)}` });
    } finally { await probe.disconnect().catch(() => {}); }
  }
  if (pathname === '/api/backoffice/database/save') {
    const normalized = databaseLib.normalizeDbConfig(body);
    if (normalized.error) return sendJson(res, 400, { error: normalized.error });
    backoffice.setSetting('dbConfig', normalized.config, actor);
    backoffice.recordAudit('db-save', actor, `${normalized.config.type} ${normalized.config.host}`);
    const stateNow = await initDatabaseFromConfig();
    return sendJson(res, 200, {
      ok: true, database: stateNow,
      detail: stateNow.connected
        ? 'Database collegato, schema inizializzato, utenti/chiavi sincronizzati.'
        : `Configurazione salvata ma collegamento fallito: ${stateNow.lastError || 'errore sconosciuto'}. Fallback runtime effimero attivo.`,
      envPrecedence: Boolean(databaseLib.configFromEnv(process.env)),
    });
  }
  if (pathname === '/api/backoffice/database/init') {
    if (!database.status().connected) {
      const stateNow = await initDatabaseFromConfig();
      if (!stateNow.connected) return sendJson(res, 400, { error: `Database non collegato: ${stateNow.lastError || 'configura prima la connessione'}` });
    }
    await database.initSchema();
    await syncDatabaseSnapshot();
    backoffice.recordAudit('db-init', actor, database.status().config?.type || '');
    return sendJson(res, 200, { ok: true, database: databaseState, detail: 'Schema inizializzato e snapshot sincronizzato.' });
  }
  if (pathname === '/api/backoffice/database/disconnect') {
    if (body.confirm !== true) return sendJson(res, 400, { error: 'Conferma disconnessione richiesta.' });
    await database.disconnect().catch(() => {});
    const hadRuntime = Boolean(backoffice.getSetting('dbConfig'));
    if (hadRuntime) backoffice.deleteSetting('dbConfig', actor);
    backoffice.recordAudit('db-disconnect', actor, hadRuntime ? 'runtime rimossa' : 'solo sessione');
    databaseState = { connected: false, config: null, lastError: null, origin: null };
    return sendJson(res, 200, {
      ok: true,
      detail: databaseLib.configFromEnv(process.env)
        ? 'Disconnesso. Attenzione: la configurazione env DATABASE_URL resta attiva e si ricolleghera al riavvio.'
        : 'Database disconnesso e configurazione runtime eliminata. Torna il fallback effimero.',
    });
  }
  if (pathname === '/api/backoffice/export') {
    if (body.confirm !== true) return sendJson(res, 400, { error: 'Conferma richiesta: l export contiene segreti.' });
    return sendJson(res, 200, { ok: true, ...backoffice.exportConfig(actor) });
  }
  if (pathname === '/api/backoffice/import') {
    if (body.confirm !== true) return sendJson(res, 400, { error: 'Conferma import richiesta.' });
    return done(backoffice.importConfig({ keys: body.keys, users: body.users }, actor));
  }
  return sendJson(res, 404, { error: 'Endpoint back office non trovato.' });
}


async function executeOmniPlan(plan, user, req) {
  const results = [];
  for (const { action, params } of plan.actions) {
    try {
      let data = null;
      if (action === 'search') data = await runSearch(params.query, params.type || 'auto');
      else if (action === 'cyber') data = await v1.cyberSearch({ query: params.query, kind: params.kind || 'auto' });
      else if (action === 'companies') data = await v1.companiesSearch({ query: params.query, kind: params.kind || 'auto' });
      else if (action === 'geo') data = await v1.geoSearch({ place: params.place, radiusKm: params.radiusKm || 50, lat: null, lon: null });
      else if (action === 'exposure_email') data = await exposureEmail(params.email);
      else if (action === 'exposure_domain') data = await exposureDomain(extractDomain(params.domain));
      else if (action === 'exposure_mentions') data = await exposureMentions(params.term);
      else if (action === 'social_search') data = await socialSearch({ query: params.query, mode: params.mode || 'keyword' });
      else if (action === 'defense_ip') data = await analyzeIpDefense(params.ip);
      else if (action === 'webcams') data = await webcamsSearch({ q: params.query || '', category: '', country: '', lat: null, lon: null, radiusKm: null });
      else if (action === 'generate_ips_rules') data = generateIpsRules({ ips: [params.ip], action: params.action || 'block' });
      else if (action === 'backoffice_create_user') {
        const temp = backofficeLib.generateTempPassword();
        const created = backoffice.createUser(
          { username: params.username, password: temp, role: params.role || 'analyst' }, user.username);
        if (!created.ok) throw new Error(created.error);
        data = { user: created.user, temporaryPassword: temp, note: 'Password temporanea mostrata una sola volta; cambio obbligatorio al primo accesso.' };
      } else if (action === 'backoffice_delete_user') {
        const deleted = backoffice.deleteUser(params.username, user.username);
        if (!deleted.ok) throw new Error(deleted.error);
        revokeUserSessions(params.username);
        data = { deleted: params.username };
      } else if (action === 'backoffice_delete_key') {
        const deleted = backoffice.deleteKey(params.name, user.username);
        if (!deleted.ok) throw new Error(deleted.error);
        data = { deleted: params.name, fallbackEnv: deleted.fallbackEnv };
      } else if (action === 'backoffice_set_key') {
        data = { clientAction: 'open_panel', panel: 'backoffice', note: 'Per sicurezza la chiave si inserisce nel back office, mai nella barra Omni.' };
      } else {
        data = { clientAction: action, params };
      }
      results.push({ action, ok: true, data });
    } catch (err) {
      results.push({ action, ok: false, error: String(err.message || err).slice(0, 300) });
    }
  }
  return results;
}
async function handleOmni(req, res, pathname, user) {
  if (apiRateLimited(clientIp(req), 'omni', 60, 60 * 1000)) {
    return sendJson(res, 429, { error: 'Troppi comandi Omni: riprova tra un minuto.' });
  }
  const body = await readBody(req, 128 * 1024);
  if (pathname === '/api/omni/plan') {
    const command = String(body.command || '').trim().slice(0, 500);
    if (!command) return sendJson(res, 400, { error: 'Comando Omni vuoto.' });
    const parsed = omniLib.parseCommand(command);
    if (parsed) {
      const validated = omniLib.validatePlan(parsed, user.role);
      if (!validated.ok) return sendJson(res, 403, { error: validated.error });
      return sendJson(res, 200, { ok: true, source: 'parser-locale', plan: validated.plan });
    }
    return sendJson(res, 200, {
      ok: true, source: 'ia-locale-richiesta', plan: null,
      systemPrompt: omniLib.AI_PLAN_SYSTEM_PROMPT,
      allowlist: Object.keys(omniLib.ACTIONS),
      hint: 'Comando non riconosciuto dal parser locale: usa l IA locale configurata per produrre un piano JSON, oppure riformula (es. "cerca example.com", "apri webcam", "crea caso Verifica fornitore").',
    });
  }
  // execute
  if (DEMO_MODE && !demoLib.demoOmniAllowed(body.plan)) {
    return sendJson(res, 403, { error: 'DEMO sola lettura: azione Omni non consentita in demo.' });
  }
  const validated = omniLib.validatePlan(body.plan, user.role);
  if (!validated.ok) return sendJson(res, 400, { error: validated.error });
  const plan = validated.plan;
  if (DEMO_MODE && !demoLib.demoOmniAllowed(plan)) {
    return sendJson(res, 403, { error: 'DEMO sola lettura: azione Omni non consentita in demo.' });
  }
  if (plan.requiresConfirmation) {
    if (body.confirmed !== true) {
      return sendJson(res, 409, {
        error: 'Conferma richiesta per azioni mutative/sensibili.',
        code: 'confirmation_required', plan,
      });
    }
    if (!requireCsrf(req, res)) return undefined;
  }
  const results = await executeOmniPlan(plan, user, req);
  if (!DEMO_MODE) backoffice.recordAudit('omni-execute', user.username,
    plan.actions.map((a) => a.action).join(',').slice(0, 160));
  recordAccess('omni-execute', user, clientIp(req));
  return sendJson(res, 200, { ok: true, plan, results });
}

/* ---------------- HTTP ---------------- */
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };
function securityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(self)');
  res.setHeader('Content-Security-Policy', [
    "default-src 'self'",
    "script-src 'self' https://unpkg.com",
    "style-src 'self' https://unpkg.com",
    "img-src 'self' data: https: https://*.tile.openstreetmap.org https://unpkg.com",
    "frame-src https://webcams.windy.com https://www.windy.com",
    // connect-src ampio per l'IA locale browser-diretta configurata dall'utente
    // (loopback/LAN HTTPS): l'escaping integrale dei contenuti resta la difesa XSS.
    "connect-src 'self' https: http://127.0.0.1:* http://localhost:*",
    "font-src 'self' data:",
    "frame-ancestors 'none'", "base-uri 'self'", "form-action 'self'",
  ].join('; '));
}
function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}
function readBody(req, maxBytes = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = []; let settled = false;
    req.on('data', (c) => {
      size += c.length;
      if (size > maxBytes) {
        if (!settled) { settled = true; reject(new Error('body troppo grande')); }
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); }
      catch { reject(new Error('JSON non valido')); }
    });
    req.on('error', (err) => { if (!settled) { settled = true; reject(err); } });
  });
}

const server = http.createServer(async (req, res) => {
  securityHeaders(res);
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;
  try {
    if (pathname === '/healthz' || pathname === '/api/health') return sendJson(res, 200, { ok: true, service: 'argus-osint', version: VERSION, demo: DEMO_MODE, time: nowIso() });

    if (pathname === '/api/login' && req.method === 'POST') {
      if (DEMO_MODE) return sendJson(res, 403, { error: 'DEMO sola lettura: nessun login in demo.' });
      const ip = clientIp(req);
      if (loginBlocked(ip)) return sendJson(res, 429, { error: 'Troppi tentativi. Riprova tra qualche minuto.' });
      const body = await readBody(req);
      const username = String(body.username || process.env.ARGUS_ADMIN_USERNAME || 'admin').trim().slice(0, 80);
      const credentials = { username, password: body.password, totp: body.totp };
      const auth = backoffice.authenticateRuntime(credentials, totpReplayGuard)
        || authLib.authenticate(credentials, process.env, totpReplayGuard);
      if (auth.ok && auth.user) {
        loginAttempts.delete(ip);
        recordAccess('login-ok', auth.user, ip);
        const secure = req.headers['x-forwarded-proto'] === 'https' || process.env.NODE_ENV === 'production' || Boolean(process.env.RENDER);
        const token = makeSession(auth.user);
        res.setHeader('Set-Cookie', `osint_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}${secure ? '; Secure' : ''}`);
        let csrfToken = null;
        try {
          const payload = JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString('utf8'));
          csrfToken = csrfTokenFor(payload);
        } catch { csrfToken = null; }
        return sendJson(res, 200, { ok: true, user: auth.user, csrfToken });
      }
      loginFailed(ip);
      recordAccess('login-failed', { username, role: null }, ip);
      const status = auth.code === 'totp_required' || auth.code === 'totp_invalid' ? 401 : 401;
      return sendJson(res, status, { error: auth.error || 'Credenziali non valide.', code: auth.code || 'invalid_credentials' });
    }
    if (pathname === '/api/logout' && req.method === 'POST') {
      const user = sessionUser(req);
      const token = parseCookies(req).osint_session;
      if (token) sessionRevocations.add(token);
      recordAccess('logout', user, clientIp(req));
      const secure = req.headers['x-forwarded-proto'] === 'https' || process.env.NODE_ENV === 'production' || Boolean(process.env.RENDER);
      res.setHeader('Set-Cookie', `osint_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure ? '; Secure' : ''}`);
      return sendJson(res, 200, { ok: true });
    }
    if (pathname.startsWith('/api/')) {
      const user = sessionUser(req);
      if (!user) return sendJson(res, 401, { error: 'Sessione richiesta.' });
      if (DEMO_MODE) {
        if (!demoLib.demoApiAllowed(req.method, pathname)) {
          return sendJson(res, 403, { error: 'DEMO sola lettura: operazione non consentita in demo.' });
        }
        if (apiRateLimited(clientIp(req), 'demo', 40, 60 * 1000)) {
          return sendJson(res, 429, { error: 'DEMO: troppe richieste, riprova tra un minuto.' });
        }
        if (pathname === '/api/demo/examples' && req.method === 'GET') {
          return sendJson(res, 200, demoLib.demoExamples(nowIso()));
        }
      }
      if (!authLib.canAccess(user.role, req.method, pathname)) {
        return sendJson(res, 403, { error: `Ruolo ${user.role}: operazione non consentita.` });
      }
      if (pathname === '/api/manual.pdf' && req.method === 'GET') {
        if (!fs.existsSync(MANUAL_PDF_PATH)) return sendJson(res, 404, { error: 'Manuale non disponibile in questa build.' });
        const stat = fs.statSync(MANUAL_PDF_PATH);
        res.writeHead(200, {
          'Content-Type': 'application/pdf',
          'Content-Disposition': 'attachment; filename="ARGUS-manuale-1.3.pdf"',
          'Content-Length': stat.size, 'Cache-Control': 'private, no-store',
        });
        return fs.createReadStream(MANUAL_PDF_PATH).pipe(res);
      }
      if (user.mustChangePassword
        && !['/api/session', '/api/account/change-password', '/api/manual.pdf'].includes(pathname)) {
        return sendJson(res, 403, {
          error: 'Cambio password obbligatorio al primo accesso: imposta una nuova password per continuare.',
          code: 'must_change_password',
        });
      }
      if (pathname === '/api/session') {
        return sendJson(res, 200, {
          ok: true, authenticated: true, user, demo: DEMO_MODE,
          csrfToken: DEMO_MODE ? null : csrfTokenFor(sessionPayload(req)),
        });
      }
      if (pathname === '/api/account/change-password' && req.method === 'POST') {
        if (!requireCsrf(req, res)) return undefined;
        if (apiRateLimited(clientIp(req), 'account', 20, 60 * 1000)) return sendJson(res, 429, { error: 'Troppi tentativi: riprova tra un minuto.' });
        const body = await readBody(req);
        const result = backoffice.changeOwnPassword(user.username, body.currentPassword, body.newPassword);
        if (!result.ok) return sendJson(res, 400, { error: result.error });
        const payload = sessionPayload(req);
        revokeUserSessions(user.username, payload ? payload.n : null);
        recordAccess('password-changed', user, clientIp(req));
        return sendJson(res, 200, { ok: true, user: { username: user.username, role: user.role, mustChangePassword: false } });
      }
      if (pathname === '/api/omni/plan' || pathname === '/api/omni/execute') {
        if (req.method !== 'POST') return sendJson(res, 404, { error: 'Endpoint Omni non trovato.' });
        return handleOmni(req, res, pathname, user);
      }
      if (pathname.startsWith('/api/backoffice/')) {
        return handleBackoffice(req, res, pathname, user);
      }
      if (pathname === '/api/config') return sendJson(res, 200, systemConfig());
      if (pathname === '/api/security/status' && req.method === 'GET') {
        return sendJson(res, 200, {
          ok: true, version: VERSION, user,
          ...authLib.securityStatus(process.env),
          accessAudit: user.role === 'admin' ? accessAudit.slice(0, 20) : [],
          hardening: [
            'APP_PASSWORD lunga e unica, solo in env Render.',
            'SESSION_SECRET generata da Render, mai nel repo.',
            'Attiva ARGUS_TOTP_SECRET per 2FA admin se condividi l accesso.',
            'Utenti aggiuntivi solo hash scrypt in ARGUS_USERS_JSON.',
            'Ruolo observer per sola lettura/ricerca; analyst per lavoro operativo.',
            'Chiavi API opzionali solo env sync:false; ruotale se esposte.',
            'Render Free: nessun monitoraggio continuo; casi e watchlist nel browser, esporta backup.',
          ],
        });
      }
      if (['/api/cyber', '/api/companies', '/api/geo', '/api/media/verify'].includes(pathname) && req.method === 'POST') {
        if (apiRateLimited(clientIp(req), 'v1', 60, 60 * 1000)) return sendJson(res, 429, { error: 'Troppe richieste: riprova tra un minuto.' });
        const body = await readBody(req);
        try {
          if (pathname === '/api/cyber') {
            const query = String(body.query || '').trim().slice(0, 300);
            if (!query) return sendJson(res, 400, { error: 'Query cyber vuota.' });
            const kind = ['auto', 'domain', 'cve', 'url', 'keyword'].includes(body.kind) ? body.kind : 'auto';
            return sendJson(res, 200, await v1.cyberSearch({ query, kind }));
          }
          if (pathname === '/api/companies') {
            const query = String(body.query || '').trim().slice(0, 200);
            if (!query) return sendJson(res, 400, { error: 'Query aziende vuota.' });
            const kind = ['auto', 'entity', 'sanctions', 'tenders'].includes(body.kind) ? body.kind : 'auto';
            return sendJson(res, 200, await v1.companiesSearch({ query, kind }));
          }
          if (pathname === '/api/geo') {
            const lat = body.lat === '' || body.lat === null || body.lat === undefined ? null : Number(body.lat);
            const lon = body.lon === '' || body.lon === null || body.lon === undefined ? null : Number(body.lon);
            if ((lat === null) !== (lon === null) || (lat !== null && !validCoords(lat, lon))) {
              return sendJson(res, 400, { error: 'Coordinate non valide: lat -90..90, lon -180..180.' });
            }
            const radiusKm = Number.isFinite(Number(body.radiusKm)) ? Math.max(1, Math.min(500, Number(body.radiusKm))) : 50;
            return sendJson(res, 200, await v1.geoSearch({
              lat, lon, place: String(body.place || '').trim().slice(0, 160), radiusKm,
            }));
          }
          const mediaUrl = String(body.url || '').trim().slice(0, 1000);
          const claim = String(body.claim || '').trim().slice(0, 500);
          if (!mediaUrl && !claim) return sendJson(res, 400, { error: 'Indica URL da verificare o affermazione.' });
          return sendJson(res, 200, await v1.mediaVerify({ url: mediaUrl, claim }));
        } catch (err) {
          return sendJson(res, 502, { error: String(err.message || err) });
        }
      }
      if (pathname === '/api/ai/models' && req.method === 'GET') {
        if (apiRateLimited(clientIp(req), 'ai', 30, 60 * 1000)) return sendJson(res, 429, { error: 'Troppe richieste IA: riprova tra un minuto.' });
        try { return sendJson(res, 200, await aiProxyFetch('/models', { timeoutMs: 20000 })); }
        catch (err) { return sendJson(res, 502, { error: String(err.message || err) }); }
      }
      if (pathname === '/api/ai/chat' && req.method === 'POST') {
        if (apiRateLimited(clientIp(req), 'ai', 30, 60 * 1000)) return sendJson(res, 429, { error: 'Troppe richieste IA: riprova tra un minuto.' });
        const payload = validateAiChatBody(await readBody(req, 256 * 1024));
        if (!payload) return sendJson(res, 400, { error: 'Messaggi IA non validi o troppo lunghi.' });
        try { return sendJson(res, 200, await aiProxyFetch('/chat/completions', { method: 'POST', body: payload })); }
        catch (err) { return sendJson(res, 502, { error: String(err.message || err) }); }
      }
      if (pathname === '/api/webcams' && req.method === 'GET') {
        if (apiRateLimited(clientIp(req), 'webcams', 60, 60 * 1000)) return sendJson(res, 429, { error: 'Troppe richieste webcam: riprova tra un minuto.' });
        const num = (key) => {
          const v = url.searchParams.get(key);
          const n = v === null || v === '' ? null : Number(v);
          return Number.isFinite(n) ? n : null;
        };
        const lat = num('lat'); const lon = num('lon');
        if ((lat === null) !== (lon === null) || (lat !== null && !validCoords(lat, lon))) {
          return sendJson(res, 400, { error: 'Coordinate non valide: lat -90..90, lon -180..180.' });
        }
        const radiusKm = num('radius');
        if (radiusKm !== null && (radiusKm < 1 || radiusKm > 500)) {
          return sendJson(res, 400, { error: 'Raggio non valido: 1..500 km.' });
        }
        return sendJson(res, 200, await webcamsSearch({
          q: String(url.searchParams.get('q') || '').slice(0, 120),
          category: String(url.searchParams.get('category') || '').slice(0, 40),
          country: String(url.searchParams.get('country') || '').slice(0, 2),
          lat, lon, radiusKm,
        }));
      }
      if (pathname === '/api/geocode' && req.method === 'GET') {
        if (apiRateLimited(clientIp(req), 'geocode', 30, 60 * 1000)) return sendJson(res, 429, { error: 'Troppe geocodifiche: riprova tra un minuto.' });
        const q = String(url.searchParams.get('q') || '').trim().slice(0, 160);
        if (!q) return sendJson(res, 400, { error: 'Query vuota.' });
        try {
          const places = await nominatimSearch(q);
          const first = places.find((p) => p.meta && validCoords(p.meta.lat, p.meta.lon));
          return sendJson(res, 200, first
            ? { ok: true, lat: first.meta.lat, lon: first.meta.lon, label: first.title, source: first.source, confidence: first.confidence }
            : { ok: false, error: 'Luogo non geocodificato da Nominatim.' });
        } catch (err) {
          return sendJson(res, 502, { error: String(err.message || err) });
        }
      }
      if (pathname === '/api/defense/ip' && req.method === 'POST') {
        if (apiRateLimited(clientIp(req), 'defense', 60, 60 * 1000)) return sendJson(res, 429, { error: 'Troppe analisi IP: riprova tra un minuto.' });
        const body = await readBody(req);
        const ip = String(body.ip || '').trim();
        if (!net.isIP(ip)) return sendJson(res, 400, { error: 'Indirizzo IP non valido.' });
        return sendJson(res, 200, await analyzeIpDefense(ip));
      }
      if (pathname === '/api/defense/analyze-log' && req.method === 'POST') {
        if (apiRateLimited(clientIp(req), 'defense', 60, 60 * 1000)) return sendJson(res, 429, { error: 'Troppe analisi log: riprova tra un minuto.' });
        const body = await readBody(req, 512 * 1024);
        const text = String(body.text || '');
        if (!text.trim()) return sendJson(res, 400, { error: 'Log vuoto: incolla o carica un campione di log.' });
        if (text.length > 400000) return sendJson(res, 400, { error: 'Log troppo grande: massimo 400.000 caratteri per analisi.' });
        return sendJson(res, 200, analyzeLogText(text));
      }
      if (pathname === '/api/defense/rules' && req.method === 'POST') {
        const body = await readBody(req);
        return sendJson(res, 200, generateIpsRules(body || {}));
      }
      if (pathname.startsWith('/api/exposure/')) {
        if (apiRateLimited(clientIp(req), 'exposure', 40, 60 * 1000)) return sendJson(res, 429, { error: 'Troppi controlli esposizione: riprova tra un minuto.' });
        if (pathname === '/api/exposure/optout' && req.method === 'GET') {
          return sendJson(res, 200, { collectedAt: nowIso(), items: OPT_OUT_CATALOG });
        }
        if (req.method !== 'POST') return sendJson(res, 404, { error: 'Endpoint non trovato.' });
        const body = await readBody(req);
        if (pathname === '/api/exposure/email') {
          const email = String(body.email || '').trim();
          if (!validEmail(email)) return sendJson(res, 400, { error: 'Email non valida.' });
          try { return sendJson(res, 200, await exposureEmail(email)); }
          catch (err) { return sendJson(res, 502, { error: String(err.message || err) }); }
        }
        if (pathname === '/api/exposure/password-range') {
          const prefix = String(body.prefix || '').trim();
          if (!validPasswordPrefix(prefix)) return sendJson(res, 400, { error: 'Prefisso non valido: servono esattamente 5 caratteri esadecimali (mai la password intera).' });
          try { return sendJson(res, 200, await passwordRange(prefix)); }
          catch (err) { return sendJson(res, 502, { error: String(err.message || err) }); }
        }
        if (pathname === '/api/exposure/domain') {
          const domain = extractDomain(String(body.domain || ''));
          if (!DOMAIN_RE.test(domain)) return sendJson(res, 400, { error: 'Dominio non valido.' });
          try { return sendJson(res, 200, await exposureDomain(domain)); }
          catch (err) { return sendJson(res, 502, { error: String(err.message || err) }); }
        }
        if (pathname === '/api/exposure/mentions') {
          const term = String(body.term || '').trim().slice(0, 120);
          if (term.length < 2) return sendJson(res, 400, { error: 'Termine troppo corto.' });
          try { return sendJson(res, 200, await exposureMentions(term)); }
          catch (err) { return sendJson(res, 502, { error: String(err.message || err) }); }
        }
        return sendJson(res, 404, { error: 'Endpoint non trovato.' });
      }
      if (pathname === '/api/social/search' && req.method === 'POST') {
        if (apiRateLimited(clientIp(req), 'social', 40, 60 * 1000)) return sendJson(res, 429, { error: 'Troppe ricerche social: riprova tra un minuto.' });
        const body = await readBody(req);
        const query = String(body.query || '').trim().slice(0, 160);
        if (!query) return sendJson(res, 400, { error: 'Query social vuota.' });
        try {
          return sendJson(res, 200, await socialSearch({
            query, mode: String(body.mode || 'keyword'),
            platforms: Array.isArray(body.platforms) ? body.platforms.slice(0, 20) : undefined,
          }));
        } catch (err) { return sendJson(res, 502, { error: String(err.message || err) }); }
      }
      if (pathname === '/api/social/correlate' && req.method === 'POST') {
        if (apiRateLimited(clientIp(req), 'social', 40, 60 * 1000)) return sendJson(res, 429, { error: 'Troppe correlazioni: riprova tra un minuto.' });
        const body = await readBody(req, 512 * 1024);
        if (!Array.isArray(body.elements) || body.elements.length < 2) {
          return sendJson(res, 400, { error: 'Servono almeno 2 elementi da correlare.' });
        }
        return sendJson(res, 200, correlateElements(body.elements));
      }
      if (pathname === '/api/dashboard') return sendJson(res, 200, await dashboard());
      if (pathname === '/api/search' && req.method === 'POST') {
        if (apiRateLimited(clientIp(req), 'search', 90, 60 * 1000)) return sendJson(res, 429, { error: 'Troppe ricerche: riprova tra un minuto.' });
        const body = await readBody(req);
        const query = String(body.query || '').trim().slice(0, 300);
        if (!query) return sendJson(res, 400, { error: 'Query vuota.' });
        const allowed = ['auto', 'name', 'company', 'phone', 'address', 'plate', 'domain', 'email', 'ip', 'username', 'object', 'news', 'deep', 'dark', 'exposure', 'social'];
        const type = allowed.includes(body.type) ? body.type : 'auto';
        if (DEMO_MODE && !demoLib.demoSearchAllowed(query, type)) {
          return sendJson(res, 403, {
            error: 'DEMO: query non valida (2-200 caratteri). Le ricerche pubbliche sono libere in demo, con rate limit.',
            examples: demoLib.DEMO_SEARCHES,
          });
        }
        return sendJson(res, 200, await runSearch(query, type));
      }
      return sendJson(res, 404, { error: 'Endpoint non trovato.' });
    }

    // Pagina separata back office (v1.2.1): deep link e refresh gestiti dal
    // server. Senza sessione si va al login con ritorno; non-admin respinto;
    // anche /backoffice.html passa da qui, niente bypass statico.
    if ((pathname === '/backoffice' || pathname === '/backoffice/' || pathname === '/backoffice.html') && req.method === 'GET') {
      const user = sessionUser(req);
      if (!user) {
        res.writeHead(302, { Location: '/?next=%2Fbackoffice', 'Cache-Control': 'no-store' });
        return res.end();
      }
      if (user.role !== 'admin') {
        res.writeHead(403, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
        return res.end('<!doctype html><html lang="it"><head><meta charset="utf-8">'
          + '<meta name="viewport" content="width=device-width, initial-scale=1">'
          + '<title>A.R.G.U.S. // Back Office</title><link rel="stylesheet" href="/styles.css"></head>'
          + '<body><main class="login-view"><section class="login-card panel">'
          + '<h1 class="argus-title">A.R.G.U.S.<span class="argus-subtitle">Advanced Research &amp; Global Understanding System</span></h1>'
          + '<p class="form-error" role="alert">Back office riservato agli admin: il tuo ruolo non consente l accesso.</p>'
          + '<p><a class="btn-primary" href="/">Torna alla dashboard</a></p>'
          + '</section></main></body></html>');
      }
      if (pathname !== '/backoffice') {
        res.writeHead(302, { Location: '/backoffice', 'Cache-Control': 'no-store' });
        return res.end();
      }
      const pagePath = path.join(PUBLIC_DIR, 'backoffice.html');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      return fs.createReadStream(pagePath).pipe(res);
    }

    // Pagina dedicata Parti comuni (v1.3): dietro login per ogni ruolo,
    // deep link/refresh dal server; /common.html canonizza su /common.
    if ((pathname === '/common' || pathname === '/common/' || pathname === '/common.html') && req.method === 'GET') {
      const user = sessionUser(req);
      if (!user) {
        res.writeHead(302, { Location: '/?next=%2Fcommon', 'Cache-Control': 'no-store' });
        return res.end();
      }
      if (pathname !== '/common') {
        res.writeHead(302, { Location: '/common', 'Cache-Control': 'no-store' });
        return res.end();
      }
      const pagePath = path.join(PUBLIC_DIR, 'common.html');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      return fs.createReadStream(pagePath).pipe(res);
    }

    // Statici (la pagina di login e' nella stessa shell; i dati restano dietro /api)
    let decoded = pathname;
    try { decoded = decodeURIComponent(pathname); } catch { decoded = pathname; }
    const rel = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
    const filePath = path.resolve(PUBLIC_DIR, rel);
    let realPath = null;
    try { realPath = fs.realpathSync(filePath); } catch { realPath = null; }
    const realPublic = fs.realpathSync(PUBLIC_DIR);
    if (!realPath || !(realPath === realPublic || realPath.startsWith(realPublic + path.sep))
      || fs.statSync(realPath).isDirectory()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Non trovato');
    }
    res.writeHead(200, {
      'Content-Type': MIME[path.extname(filePath)] || 'application/octet-stream',
      'Cache-Control': rel === 'index.html' ? 'no-cache' : 'public, max-age=3600',
    });
    return fs.createReadStream(realPath).pipe(res);
  } catch (err) {
    return sendJson(res, 500, { error: 'Errore interno', detail: String(err && err.message || err) });
  }
});

if (require.main === module) {
  server.listen(PORT, HOST, () => {
    console.log(DEMO_MODE ? `ARGUS DEMO sola lettura su http://${HOST}:${PORT}` : `ARGUS su http://${HOST}:${PORT} (password ${APP_PASSWORD ? 'configurata' : 'MANCANTE: imposta APP_PASSWORD'})`);
  });
}
module.exports = {
  server, detectType, analyzePhone, analyzePlate, validateOnion, safeHttpUrl,
  normalizeAiBaseUrl, validateAiChatBody, mapArchiveDocs, mapOpenAlexWorks,
  mapCrossrefItems, mapCommonCrawlRows, systemConfig,
  haversineKm, validCoords, WEBCAM_CATALOG, filterWebcams, mapWindyWebcams,
  ipRiskScore, hardeningChecklist, analyzeLogText, generateIpsRules,
  isPrivateOrLoopback, analyzeIpDefense, webcamsSearch,
  VERSION, validEmail, maskEmail, mapHibpBreaches, exposureEmail,
  validPasswordPrefix, parsePasswordRange, passwordRange,
  parseSpf, parseDmarc, emailHygieneScore, exposureDomain,
  exposureMentions, OPT_OUT_CATALOG,
  SOCIAL_PLATFORMS, SOCIAL_PIVOT_ONLY, socialSearch, socialPivots, socialPivotUrl,
  mapGitHubUsers, mapGitHubRepos, mapBlueskyActors, mapBlueskyPosts,
  mapMastodonAccounts, mapMastodonStatuses, mapYouTubeItems, mapRedditItems,
  correlateElements, extractHashtags, extractDomains, extractMentions,
  fetchPublic, isPrivateHost, sessionUser, authLib, v1, backoffice, backofficeLib, omniLib, database, databaseLib, MANUAL_PDF_PATH, DEMO_MODE, demoLib,
};
