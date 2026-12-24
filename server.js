'use strict';
/*
 * ARGUS — Advanced Research & Global Understanding System. MVP OSINT lecito e verificabile.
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

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const APP_PASSWORD = process.env.APP_PASSWORD || '';
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const PUBLIC_DIR = path.join(__dirname, 'public');
const USER_AGENT = 'ARGUS-OSINT/0.3 (uso personale; fonti pubbliche; contatto: amministratore del servizio)';
const TRUST_PROXY = process.env.TRUST_PROXY === '1' || Boolean(process.env.RENDER);
const LOCAL_AI_BASE_URL = (process.env.LOCAL_AI_BASE_URL || '').replace(/\/+$/, '');
const LOCAL_AI_MODEL = process.env.LOCAL_AI_MODEL || '';
const LOCAL_AI_API_KEY = process.env.LOCAL_AI_API_KEY || '';
const ENABLE_DARKWEB = process.env.ENABLE_DARKWEB === 'true';
const TOR_SOCKS_PROXY = process.env.TOR_SOCKS_PROXY || '';
const OPENALEX_API_KEY = process.env.OPENALEX_API_KEY || '';

/* ---------------- util ---------------- */
const nowIso = () => new Date().toISOString();
const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest();
function timingSafeEqualStr(a, b) {
  return crypto.timingSafeEqual(sha256(a), sha256(b));
}
const b64url = (buf) => Buffer.from(buf).toString('base64url');
const fromB64url = (s) => Buffer.from(String(s), 'base64url').toString('utf8');

function makeSession() {
  const payload = { iat: Date.now(), exp: Date.now() + SESSION_TTL_MS, n: crypto.randomBytes(12).toString('hex') };
  const body = b64url(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}
function verifySession(token) {
  if (!token || typeof token !== 'string') return false;
  const [body, sig] = token.split('.');
  if (!body || !sig) return false;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  if (!timingSafeEqualStr(sig, expected)) return false;
  try {
    const payload = JSON.parse(fromB64url(body));
    return typeof payload.exp === 'number' && payload.exp > Date.now();
  } catch { return false; }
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
function isAuthed(req) {
  return verifySession(parseCookies(req).osint_session);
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
  const text = await res.text();
  if (Buffer.byteLength(text, 'utf8') > MAX_SOURCE_BYTES) throw new Error('risposta della fonte troppo grande');
  return text;
}
function cacheSet(url, data) {
  cache.set(url, { at: Date.now(), data });
  if (cache.size > 300) cache.delete(cache.keys().next().value);
}
async function cachedJson(url, { timeoutMs = 9000 } = {}) {
  const hit = cache.get(url);
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.data;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
      redirect: 'follow',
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
  return {
    id: crypto.createHash('sha1').update(`${kind}|${source}|${title}|${sourceUrl || ''}`).digest('hex').slice(0, 16),
    title, kind, source, sourceUrl: sourceUrl || null,
    collectedAt: nowIso(), publishedAt: publishedAt || null,
    confidence, confidenceReason, description: description || '', meta: meta || {},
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
  const data = await cachedJson(url, { timeoutMs: 25000 });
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
  return m ? `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z` : null;
}

/* Fallback notizie: feed RSS pubblici quando GDELT limita (429) o e' lento. */
const RSS_FEEDS = [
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
    const res = await fetch(url, { signal: ctrl.signal, headers: { 'User-Agent': USER_AGENT, Accept: 'application/rss+xml, application/xml, text/xml' } });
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
  for (const [name, url] of RSS_FEEDS) {
    try {
      const xml = await cachedText(url);
      for (const block of xml.split(/<item[\s>]/i).slice(1)) {
        const title = xmlField(block, 'title');
        const link = xmlField(block, 'link');
        if (!title || !link) continue;
        const hay = `${title} ${xmlField(block, 'description')}`.toLowerCase();
        if (terms.length && !terms.some((t) => hay.includes(t))) continue;
        const pub = xmlField(block, 'pubDate');
        items.push(result({
          title, kind: 'fact', source: `RSS ${name}`, sourceUrl: link,
          confidence: 75,
          confidenceReason: 'Titolo da feed RSS ufficiale della testata: il contenuto va letto alla fonte.',
          description: xmlField(block, 'description').slice(0, 280),
          publishedAt: pub && !Number.isNaN(Date.parse(pub)) ? new Date(pub).toISOString() : null,
        }));
      }
    } catch { /* un feed giu' non blocca gli altri */ }
  }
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
  return String(s).replace(/<[^>]*>/g, '').replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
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
  const data = await cachedJson(url, { timeoutMs: 15000 });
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
  const key = OPENALEX_API_KEY ? `&api_key=${enc(OPENALEX_API_KEY)}` : '';
  const data = await cachedJson(`https://api.openalex.org/works?search=${enc(query)}&per-page=6${key}`, { timeoutMs: 15000 });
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
  const data = await cachedJson(`https://api.crossref.org/works?query.bibliographic=${enc(query)}&rows=6&select=DOI,title,URL,type,issued,container-title,publisher`, { timeoutMs: 15000 });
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
  const indexes = await cachedJson('https://index.commoncrawl.org/collinfo.json', { timeoutMs: 15000 });
  const candidates = (Array.isArray(indexes) ? indexes : []).filter((i) => i && i.id).slice(0, 2);
  if (!candidates.length) throw new Error('elenco indici Common Crawl vuoto');
  // Query esatta sul dominio (la wildcard su domini enormi va in timeout) e
  // fallback sull'indice precedente: il servizio risponde spesso 504 a tratti.
  let text = ''; let usedIndex = candidates[0].id; let lastErr = null;
  outer:
  for (const index of candidates) {
    for (const target of [domain, `www.${domain}`]) {
      const url = `https://index.commoncrawl.org/${enc(index.id)}-index?url=${enc(target)}&output=json&limit=25`;
      try {
        text = await cachedText(url, { timeoutMs: 15000 });
        usedIndex = index.id;
        if (text.trim()) break outer;
      } catch (err) {
        lastErr = err;
        if (/HTTP 404/.test(String(err.message))) continue;
      }
    }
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
  return Boolean(normalizeAiBaseUrl(LOCAL_AI_BASE_URL));
}
async function aiProxyFetch(pathname, { method = 'GET', body = null, timeoutMs = 120000 } = {}) {
  const base = normalizeAiBaseUrl(LOCAL_AI_BASE_URL);
  if (!base) throw new Error('Proxy IA locale non configurato: imposta LOCAL_AI_BASE_URL sul server oppure usa la modalita\' browser-diretta.');
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(`${base}${pathname}`, {
      method, signal: ctrl.signal, redirect: 'manual',
      headers: {
        'Content-Type': 'application/json',
        ...(LOCAL_AI_API_KEY ? { Authorization: `Bearer ${LOCAL_AI_API_KEY}` } : {}),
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
  const model = String(body.model || LOCAL_AI_MODEL || '').trim().slice(0, 300);
  return { messages: clean, temperature, max_tokens: maxTokens, ...(model ? { model } : {}) };
}
function systemConfig() {
  return {
    localAiProxy: { configured: aiProxyConfigured(), model: LOCAL_AI_MODEL || null },
    darkweb: { enabled: ENABLE_DARKWEB, torConfigured: Boolean(parseTorProxy()) },
    webcams: { windyConfigured: Boolean(WINDY_WEBCAMS_API_KEY), catalogSize: WEBCAM_CATALOG.length },
    ipDefense: {
      abuseIpDbConfigured: Boolean(ABUSEIPDB_API_KEY),
      greyNoiseConfigured: Boolean(GREYNOISE_API_KEY),
    },
  };
}


/* ---------------- webcam pubbliche lecite (Cento Occhi) ----------------
   Solo webcam pensate per la visione pubblica: servizi ufficiali di
   traffico/meteo/turismo e aggregatori leciti. Mai raccolte di telecamere
   insicure/private, credenziali di default o stream non pubblici. */
const WINDY_WEBCAMS_API_KEY = process.env.WINDY_WEBCAMS_API_KEY || '';
const ABUSEIPDB_API_KEY = process.env.ABUSEIPDB_API_KEY || '';
const GREYNOISE_API_KEY = process.env.GREYNOISE_API_KEY || '';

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
    const res = await fetch(url, {
      signal: ctrl.signal, redirect: 'follow',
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
  if (!WINDY_WEBCAMS_API_KEY) {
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
  const data = await fetchJsonHeaders(url, { 'x-windy-api-key': WINDY_WEBCAMS_API_KEY });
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
  if (!ABUSEIPDB_API_KEY) return { status: 'ready', detail: 'Chiave AbuseIPDB non configurata (env ABUSEIPDB_API_KEY, gratuita).', data: null };
  const data = await fetchJsonHeaders(
    `https://api.abuseipdb.com/api/v2/check?ipAddress=${enc(ip)}&maxAgeInDays=90`,
    { Key: ABUSEIPDB_API_KEY },
  );
  return { status: 'ok', detail: 'Segnalazioni community ultimi 90 giorni.', data: data.data || null };
}
async function greyNoise(ip) {
  if (!GREYNOISE_API_KEY) return { status: 'ready', detail: 'Chiave GreyNoise non configurata (env GREYNOISE_API_KEY).', data: null };
  try {
    const data = await fetchJsonHeaders(
      `https://api.greynoise.io/v3/community/${enc(ip)}`,
      { key: GREYNOISE_API_KEY },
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

  if (type === 'news') {
    summary = 'Notizie da GDELT (ultimi 7 giorni) con fallback RSS delle testate se GDELT limita le richieste.';
    await step('GDELT', () => gdeltNews(query));
    if (!results.length) await step('RSS testate (fallback)', () => rssNews(query));
    if (!results.length) results.push(...searchPivots(query, [
      ['Google News', `https://news.google.com/search?q=${enc(query)}&hl=it&gl=IT`],
    ]));
  } else if (type === 'domain' || type === 'email') {
    const domain = type === 'email' ? query.split('@')[1].toLowerCase() : extractDomain(query);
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
      await step('DNS', () => dnsRecords(domain));
      await step('RDAP', () => rdap('domain', domain));
    }
    results.push(...searchPivots(domain, [
      ['Certificati pubblici (crt.sh)', `https://crt.sh/?q=${enc(`%.${domain}`)}`],
      ['Sito web', `https://${domain}`],
    ]));
  } else if (type === 'ip') {
    summary = `Registro di assegnazione e rete (ASN/prefisso) per ${query}. La geolocalizzazione IP e' approssimativa e non identifica una persona.`;
    await step('RDAP', () => rdap('ip', query.trim()));
    await step('RIPEstat', () => ripeStat(query.trim()));
    await step('Difesa IP (IDS preliminare)', async () => {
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
    });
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
    await step('Internet Archive', () => internetArchiveSearch(query));
    await step('OpenAlex', () => openAlexSearch(query));
    await step('Crossref', () => crossrefSearch(query));
    await step('Common Crawl', () => commonCrawlSearch(query));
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
    await step('Wikipedia', () => wikipediaSearch(query));
    await step('Wikidata', () => wikidataSearch(query));
    await step('GDELT', () => gdeltNews(`"${query.replace(/"/g, '')}"`, 8));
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
  return { query, type, normalized, summary, limits, connectors, results, collectedAt: nowIso() };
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
    out.quakes = (data.features || []).slice(0, 12).map((f) => ({
      place: f.properties.place, mag: f.properties.mag,
      time: new Date(f.properties.time).toISOString(),
      url: f.properties.url,
      lon: f.geometry && f.geometry.coordinates[0], lat: f.geometry && f.geometry.coordinates[1],
    }));
    out.connectors.push({ name: 'USGS terremoti M4.5+', status: 'ok' });
  } catch (e) { out.connectors.push({ name: 'USGS terremoti M4.5+', status: 'error', detail: String(e.message || e) }); }
  for (const name of ['Wikipedia/Wikidata', 'Nominatim/OSM', 'DNS', 'RDAP', 'RIPEstat', 'Internet Archive', 'OpenAlex/Crossref', 'Common Crawl', 'Webcam pubbliche (catalogo/Windy)', 'Difesa IP (InternetDB/DNSBL/Tor)']) {
    out.connectors.push({ name, status: 'ready' });
  }
  return out;
}

/* ---------------- HTTP ---------------- */
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon' };
function securityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Content-Security-Policy', [
    "default-src 'self'",
    "script-src 'self' https://unpkg.com",
    "style-src 'self' https://unpkg.com",
    "img-src 'self' data: https: https://*.tile.openstreetmap.org https://unpkg.com",
    "frame-src https://webcams.windy.com https://www.windy.com",
    // connect-src ampio per l'IA locale browser-diretta configurata dall'utente
    // (loopback/LAN HTTPS): l'escaping integrale dei contenuti resta la difesa XSS.
    "connect-src 'self' https: http://127.0.0.1:* http://localhost:* http://[::1]:*",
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
    if (pathname === '/healthz') return sendJson(res, 200, { ok: true, service: 'argus-osint', time: nowIso() });

    if (pathname === '/api/login' && req.method === 'POST') {
      if (!APP_PASSWORD) return sendJson(res, 503, { error: 'APP_PASSWORD non configurata sul server.' });
      const ip = clientIp(req);
      if (loginBlocked(ip)) return sendJson(res, 429, { error: 'Troppi tentativi. Riprova tra qualche minuto.' });
      const body = await readBody(req);
      if (typeof body.password === 'string' && timingSafeEqualStr(body.password, APP_PASSWORD)) {
        loginAttempts.delete(ip);
        const secure = req.headers['x-forwarded-proto'] === 'https' || process.env.NODE_ENV === 'production';
        res.setHeader('Set-Cookie', `osint_session=${makeSession()}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_MS / 1000}${secure ? '; Secure' : ''}`);
        return sendJson(res, 200, { ok: true });
      }
      loginFailed(ip);
      return sendJson(res, 401, { error: 'Password errata.' });
    }
    if (pathname === '/api/logout' && req.method === 'POST') {
      res.setHeader('Set-Cookie', 'osint_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
      return sendJson(res, 200, { ok: true });
    }
    if (pathname.startsWith('/api/')) {
      if (!isAuthed(req)) return sendJson(res, 401, { error: 'Sessione richiesta.' });
      if (pathname === '/api/session') return sendJson(res, 200, { ok: true, authenticated: true });
      if (pathname === '/api/config') return sendJson(res, 200, systemConfig());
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
      if (pathname === '/api/dashboard') return sendJson(res, 200, await dashboard());
      if (pathname === '/api/search' && req.method === 'POST') {
        if (apiRateLimited(clientIp(req), 'search', 90, 60 * 1000)) return sendJson(res, 429, { error: 'Troppe ricerche: riprova tra un minuto.' });
        const body = await readBody(req);
        const query = String(body.query || '').trim().slice(0, 300);
        if (!query) return sendJson(res, 400, { error: 'Query vuota.' });
        const allowed = ['auto', 'name', 'company', 'phone', 'address', 'plate', 'domain', 'email', 'ip', 'username', 'object', 'news', 'deep', 'dark'];
        const type = allowed.includes(body.type) ? body.type : 'auto';
        return sendJson(res, 200, await runSearch(query, type));
      }
      return sendJson(res, 404, { error: 'Endpoint non trovato.' });
    }

    // Statici (la pagina di login e' nella stessa shell; i dati restano dietro /api)
    let decoded = pathname;
    try { decoded = decodeURIComponent(pathname); } catch { decoded = pathname; }
    const rel = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
    const filePath = path.resolve(PUBLIC_DIR, rel);
    if (!(filePath === PUBLIC_DIR || filePath.startsWith(PUBLIC_DIR + path.sep))
      || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Non trovato');
    }
    res.writeHead(200, {
      'Content-Type': MIME[path.extname(filePath)] || 'application/octet-stream',
      'Cache-Control': rel === 'index.html' ? 'no-cache' : 'public, max-age=3600',
    });
    return fs.createReadStream(filePath).pipe(res);
  } catch (err) {
    return sendJson(res, 500, { error: 'Errore interno', detail: String(err && err.message || err) });
  }
});

if (require.main === module) {
  server.listen(PORT, HOST, () => {
    console.log(`ARGUS su http://${HOST}:${PORT} (password ${APP_PASSWORD ? 'configurata' : 'MANCANTE: imposta APP_PASSWORD'})`);
  });
}
module.exports = {
  server, detectType, analyzePhone, analyzePlate, validateOnion, safeHttpUrl,
  normalizeAiBaseUrl, validateAiChatBody, mapArchiveDocs, mapOpenAlexWorks,
  mapCrossrefItems, mapCommonCrawlRows, systemConfig,
  haversineKm, validCoords, WEBCAM_CATALOG, filterWebcams, mapWindyWebcams,
  ipRiskScore, hardeningChecklist, analyzeLogText, generateIpsRules,
  isPrivateOrLoopback, analyzeIpDefense, webcamsSearch,
};
