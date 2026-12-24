'use strict';

/**
 * ARGUS — autenticazione e autorizzazione (Node >= 20, zero dipendenze).
 *
 * Configurazione via variabili d'ambiente:
 *   APP_PASSWORD           Password dell'admin "storico" (compatibilita').
 *   ARGUS_ADMIN_USERNAME   Username di quell'admin (default: "admin").
 *   ARGUS_USERS_JSON       Utenti aggiuntivi, SOLO hash scrypt, mai in chiaro:
 *                          [{"username":"mario","role":"analyst",
 *                            "passwordHash":"scrypt$16384$8$1$<saltB64>$<hashB64>"}]
 *                          Generare gli hash con scripts/hash-password.js.
 *   ARGUS_TOTP_SECRET      Secret TOTP base32 globale per gli admin.
 *   ARGUS_SESSION_TTL_HOURS Durata sessione in ore (default 8, clamp 1..168).
 *
 * Limiti noti (deliberati, da conoscere prima di integrare):
 *   - Il TOTP e' UN secret globale condiviso da tutti gli account con ruolo
 *     admin (sia l'admin APP_PASSWORD sia gli utenti JSON role:"admin").
 *     Non esistono secret TOTP per-utente: analyst e observer accedono con
 *     la sola password. Chi ha bisogno di TOTP personali deve introdurre
 *     uno store utenti vero, non altre variabili d'ambiente.
 *   - Replay guard TOTP e revoche di sessione vivono in memoria nel singolo
 *     processo: un riavvio li azzera (un codice TOTP gia' usato torna valido
 *     per la sua finestra residua, una sessione revocata torna valida fino
 *     a scadenza). Con piu' istanze servono store condivisi. Il guard va
 *     creato UNA volta e riusato tra le richieste; authenticate() usa un
 *     guard di default di processo se non gliene viene passato uno.
 *   - canAccess() decide solo per utenti gia' autenticati: le rotte di
 *     login (non autenticate) vanno gestite fuori; POST /api/logout e'
 *     consentito a ogni ruolo autenticato.
 *   - Password: massimo 1024 byte (limite anti-DoS per scrypt), vale anche
 *     per APP_PASSWORD.
 */

const crypto = require('node:crypto');

const ROLES = Object.freeze(['admin', 'analyst', 'observer']);

/**
 * Rotte riservate agli admin. /api/security/config non esiste ancora in
 * server.js: e' dichiarata qui in anticipo cosi' che, se verra' aggiunta
 * (lettura/scrittura della configurazione di sicurezza), analyst e observer
 * ne restino fuori senza dover ricordare di aggiornare la matrice.
 */
const ADMIN_ONLY = Object.freeze(['/api/security/config', '/api/backoffice']);

/** POST di sola lettura/ricerca consentiti anche agli observer. */
const OBSERVER_POST_PATHS = Object.freeze([
  '/api/search',
  '/api/cyber',
  '/api/companies',
  '/api/geo',
  '/api/media/verify',
  '/api/social/search',
  '/api/social/correlate',
  '/api/defense/ip',
  '/api/defense/analyze-log',
  '/api/omni/plan',
  '/api/omni/execute',
]);

/**
 * Prefissi POST consentiti agli observer: l'esposizione e' lettura
 * difensiva (controllo email/dominio/password-range/mentions), quindi
 * consentita. Richiede almeno un segmento dopo il prefisso.
 */
const OBSERVER_POST_PREFIXES = Object.freeze(['/api/exposure/']);

/** Rotte vietate agli observer con qualsiasi metodo. */
const OBSERVER_DENIED_PATHS = Object.freeze(['/api/ai/chat', '/api/defense/rules']);

const DEFAULT_SESSION_TTL_MS = 8 * 60 * 60 * 1000; // allineato a server.js
const MAX_SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_PASSWORD_BYTES = 1024;
const MAX_USERS = 200;
const MAX_USERS_JSON_BYTES = 256 * 1024;

const SCRYPT_PARAMS = Object.freeze({ N: 16384, r: 8, p: 1, keylen: 64, saltBytes: 16 });

/**
 * Hash scrypt di una password nota e inutile ("argus-dummy-not-a-credential",
 * salt fisso): serve solo a spendere lo stesso tempo di una verifica vera
 * quando l'utente non esiste o la password admin e' sbagliata, per non
 * rivelare dai tempi di risposta quali username esistono. Il risultato
 * della verifica dummy viene sempre ignorato.
 */
const DUMMY_PASSWORD_HASH =
  'scrypt$16384$8$1$YXJndXMtZHVtbXktc2FsdA==$' +
  'G8Pq6+J2whaX8PwnWh5/smK1U3cHDew3OEIEvQALflmI0f0ai/5JvTTpdB9QS+3xGWLfyCbW5Yu+cEvXSFD3DA==';

const USERNAME_RE = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/;
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

// ---------------------------------------------------------------------------
// Utility
// ---------------------------------------------------------------------------

const warnedOnce = new Set();
function warnOnce(key, message) {
  if (warnedOnce.has(key) || warnedOnce.size > 100) return;
  warnedOnce.add(key);
  console.warn(message);
}

/** Normalizza uno username (trim + lowercase); null se non valido. */
function normalizeUsername(value) {
  if (typeof value !== 'string') return null;
  const normalized = value.trim().toLowerCase();
  return USERNAME_RE.test(normalized) ? normalized : null;
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function envObject(env) {
  return isPlainObject(env) ? env : {};
}

/** Confronto a tempo costante tra stringhe, indipendente dalla lunghezza. */
function timingSafeEqualString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (Buffer.byteLength(a, 'utf8') > 8192 || Buffer.byteLength(b, 'utf8') > 8192) return false;
  const digestA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const digestB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

function passwordBytesOk(password) {
  if (typeof password !== 'string' || password.length === 0) return false;
  return Buffer.byteLength(password, 'utf8') <= MAX_PASSWORD_BYTES;
}

// ---------------------------------------------------------------------------
// Hash password (scrypt)
// ---------------------------------------------------------------------------

function parsePasswordHash(stored) {
  if (typeof stored !== 'string' || stored.length > 512) return null;
  const parts = stored.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return null;
  const [, nRaw, rRaw, pRaw, saltB64, hashB64] = parts;
  for (const raw of [nRaw, rRaw, pRaw]) {
    if (!/^(0|[1-9]\d*)$/.test(raw)) return null;
  }
  const N = Number(nRaw);
  const r = Number(rRaw);
  const p = Number(pRaw);
  // Limiti anti-DoS: un hash malevolo in env non deve poter far allocare
  // gigabyte o bloccare il processo a ogni login.
  if (N < 1024 || N > 65536 || (N & (N - 1)) !== 0) return null; // potenza di 2
  if (r < 1 || r > 16 || p < 1 || p > 4) return null;
  if (N * r > 524288) return null; // ~64 MiB di memoria scrypt al massimo
  if (!BASE64_RE.test(saltB64) || !BASE64_RE.test(hashB64)) return null;
  const salt = Buffer.from(saltB64, 'base64');
  const hash = Buffer.from(hashB64, 'base64');
  // Base64 canonico: rifiuta varianti che Buffer.from accetterebbe in silenzio.
  if (salt.toString('base64') !== saltB64 || hash.toString('base64') !== hashB64) return null;
  if (salt.length < 8 || salt.length > 64) return null;
  if (hash.length < 16 || hash.length > 128) return null;
  return { N, r, p, salt, hash };
}

function isValidPasswordHash(stored) {
  return parsePasswordHash(stored) !== null;
}

function scryptOptions({ N, r, p }) {
  return { N, r, p, maxmem: 128 * N * r + 16 * 1024 * 1024 };
}

/**
 * Hash di una password nel formato scrypt$N$r$p$saltB64$hashB64
 * (N=16384, r=8, p=1, chiave 64 byte, salt casuale 16 byte).
 * Lancia TypeError/RangeError se la password non e' una stringa di 1..1024 byte.
 */
function hashPassword(password) {
  if (typeof password !== 'string') throw new TypeError('password deve essere una stringa');
  if (!passwordBytesOk(password)) {
    throw new RangeError(`password deve essere tra 1 e ${MAX_PASSWORD_BYTES} byte`);
  }
  const { N, r, p, keylen, saltBytes } = SCRYPT_PARAMS;
  const salt = crypto.randomBytes(saltBytes);
  const hash = crypto.scryptSync(password, salt, keylen, scryptOptions({ N, r, p }));
  return `scrypt$${N}$${r}$${p}$${salt.toString('base64')}$${hash.toString('base64')}`;
}

/** Verifica a tempo costante; false per qualsiasi input malformato. */
function verifyPassword(password, stored) {
  if (!passwordBytesOk(password)) return false;
  const parsed = parsePasswordHash(stored);
  if (!parsed) return false;
  try {
    const derived = crypto.scryptSync(password, parsed.salt, parsed.hash.length, scryptOptions(parsed));
    return crypto.timingSafeEqual(derived, parsed.hash);
  } catch {
    return false;
  }
}

function dummyVerify() {
  // Il risultato e' volutamente scartato: conta solo il tempo speso.
  verifyPassword('argus-dummy-not-a-credential', DUMMY_PASSWORD_HASH);
}

// ---------------------------------------------------------------------------
// Base32 (RFC 4648) e TOTP (RFC 6238, SHA1, 30s, 6 cifre)
// ---------------------------------------------------------------------------

function base32Encode(buffer, { padding = true } = {}) {
  if (!Buffer.isBuffer(buffer)) throw new TypeError('base32Encode richiede un Buffer');
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  if (padding) {
    while (output.length % 8 !== 0) output += '=';
  }
  return output;
}

/**
 * Decodifica base32 tollerante in ingresso (minuscole, spazi, trattini,
 * padding opzionale). Ritorna null se non valida.
 */
function base32Decode(input) {
  if (typeof input !== 'string') return null;
  const cleaned = input.replace(/[\s-]/g, '').toUpperCase();
  if (cleaned.length === 0 || cleaned.length > 512) return null;
  const unpadded = cleaned.replace(/=+$/, '');
  if (unpadded.includes('=') || !/^[A-Z2-7]+$/.test(unpadded)) return null;
  // Lunghezze impossibili per base32 senza padding.
  if ([1, 3, 6].includes(unpadded.length % 8)) return null;
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of unpadded) {
    value = (value << 5) | BASE32_ALPHABET.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

/** Secret TOTP casuale base32 senza padding (default 20 byte = 160 bit). */
function generateTotpSecret(byteLength = 20) {
  if (!Number.isInteger(byteLength) || byteLength < 10 || byteLength > 64) {
    throw new RangeError('byteLength deve essere un intero tra 10 e 64');
  }
  return base32Encode(crypto.randomBytes(byteLength), { padding: false });
}

function decodeTotpSecret(secretBase32) {
  const secret = base32Decode(secretBase32);
  // Sotto i 10 byte il secret e' troppo debole: trattato come non valido.
  if (!secret || secret.length < 10) return null;
  return secret;
}

function hotpCode(secret, counter) {
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = crypto.createHmac('sha1', secret).update(message).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    (digest[offset + 1] << 16) |
    (digest[offset + 2] << 8) |
    digest[offset + 3];
  return String(binary % 1000000).padStart(6, '0');
}

/** Codice TOTP corrente (o a `now`, ms epoch) per un secret base32. */
function totpCode(secretBase32, now = Date.now()) {
  const secret = decodeTotpSecret(secretBase32);
  if (!secret) throw new TypeError('secret TOTP base32 non valido');
  if (!Number.isFinite(now) || now < 0) throw new TypeError('now deve essere ms epoch >= 0');
  return hotpCode(secret, Math.floor(now / 30000));
}

function normalizeTotpCode(code) {
  if (typeof code !== 'string') return null;
  const cleaned = code.replace(/[\s-]/g, '');
  return /^\d{6}$/.test(cleaned) ? cleaned : null;
}

/**
 * Come verifyTotp ma ritorna il counter corrispondente (o null): e' il
 * valore da passare al replay guard. `window` = passi da 30s accettati
 * prima/dopo (default 1, clamp 0..5). `now` in ms epoch.
 */
function matchTotpCounter(secretBase32, code, { window = 1, now = Date.now() } = {}) {
  const secret = decodeTotpSecret(secretBase32);
  const normalized = normalizeTotpCode(code);
  if (!secret || !normalized) return null;
  const steps = Number.isInteger(window) ? Math.min(5, Math.max(0, window)) : 1;
  const at = Number.isFinite(now) && now >= 0 ? now : Date.now();
  const current = Math.floor(at / 30000);
  const candidate = Buffer.from(normalized, 'utf8');
  let matched = null;
  // Tutti i candidati vengono valutati: niente uscita anticipata sui tempi.
  for (let offset = -steps; offset <= steps; offset += 1) {
    const counter = current + offset;
    if (counter < 0) continue;
    const expected = Buffer.from(hotpCode(secret, counter), 'utf8');
    if (crypto.timingSafeEqual(candidate, expected)) matched = counter;
  }
  return matched;
}

/** true se il codice e' valido per il secret nella finestra data. */
function verifyTotp(secretBase32, code, options) {
  return matchTotpCounter(secretBase32, code, options) !== null;
}

/**
 * Anti-replay TOTP in memoria: un codice (username + counter) puo' essere
 * usato una volta sola. Le voci vengono potate quando il counter e' troppo
 * vecchio per essere ancora accettato. Vedi limiti in testa al file.
 */
function createTotpReplayGuard({ maxEntries = 10000 } = {}) {
  const seen = new Map(); // "username\0counter" -> scadenza ms
  const cap = Number.isInteger(maxEntries) && maxEntries > 0 ? maxEntries : 10000;

  function prune(now = Date.now()) {
    let removed = 0;
    for (const [key, expiresAt] of seen) {
      if (expiresAt <= now) {
        seen.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  return {
    /**
     * true se (username, counter) non era mai stato usato — e lo marca.
     * false se e' un replay o se gli argomenti non sono validi.
     */
    checkAndMark(username, counter, now = Date.now()) {
      const user = normalizeUsername(username);
      if (!user || !Number.isInteger(counter) || counter < 0) return false;
      prune(now);
      const key = `${user}\0${counter}`;
      if (seen.has(key)) return false;
      // Conserva la voce ~5 minuti oltre la fine del suo passo da 30s,
      // ben oltre qualsiasi finestra di verifica ammessa (max 5 passi).
      seen.set(key, (counter + 11) * 30000);
      while (seen.size > cap) {
        seen.delete(seen.keys().next().value); // via la piu' vecchia
      }
      return true;
    },
    has(username, counter) {
      const user = normalizeUsername(username);
      if (!user || !Number.isInteger(counter) || counter < 0) return false;
      return seen.has(`${user}\0${counter}`);
    },
    prune,
    size() {
      return seen.size;
    },
    clear() {
      seen.clear();
    },
  };
}

/** URL otpauth:// per le app authenticator (contiene il secret: trattarla da segreto). */
function otpauthUrl({ issuer = 'ARGUS', account, secret } = {}) {
  if (typeof account !== 'string' || account.trim() === '') {
    throw new TypeError('account obbligatorio');
  }
  if (!decodeTotpSecret(secret)) throw new TypeError('secret TOTP base32 non valido');
  const cleanIssuer = typeof issuer === 'string' && issuer.trim() !== '' ? issuer.trim() : 'ARGUS';
  const cleanAccount = account.trim();
  const label = `${encodeURIComponent(cleanIssuer)}:${encodeURIComponent(cleanAccount)}`;
  const params = new URLSearchParams({
    secret: secret.replace(/[\s-]/g, '').toUpperCase().replace(/=+$/, ''),
    issuer: cleanIssuer,
    algorithm: 'SHA1',
    digits: '6',
    period: '30',
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

// ---------------------------------------------------------------------------
// Utenti da ARGUS_USERS_JSON
// ---------------------------------------------------------------------------

function adminUsernameFromEnv(env) {
  const raw = env.ARGUS_ADMIN_USERNAME;
  if (raw === undefined || (typeof raw === 'string' && raw.trim() === '')) return 'admin';
  const normalized = normalizeUsername(raw);
  if (!normalized) {
    warnOnce(
      'admin-username',
      '[ARGUS auth] ARGUS_ADMIN_USERNAME non valido: uso "admin".'
    );
    return 'admin';
  }
  return normalized;
}

function appPasswordFromEnv(env) {
  const raw = env.APP_PASSWORD;
  if (typeof raw !== 'string' || raw.length === 0) return null;
  if (Buffer.byteLength(raw, 'utf8') > MAX_PASSWORD_BYTES) {
    warnOnce(
      'app-password-too-long',
      `[ARGUS auth] APP_PASSWORD supera ${MAX_PASSWORD_BYTES} byte: ignorata.`
    );
    return null;
  }
  return raw;
}

function parseUsersRaw(raw, reservedUsername) {
  if (raw === undefined || raw === null || raw === '') return [];
  if (typeof raw !== 'string' || Buffer.byteLength(raw, 'utf8') > MAX_USERS_JSON_BYTES) {
    console.warn('[ARGUS auth] ARGUS_USERS_JSON non e\' una stringa valida: utenti aggiuntivi ignorati.');
    return [];
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    // Mai loggare il contenuto: contiene hash e potrebbe contenere segreti.
    console.warn('[ARGUS auth] ARGUS_USERS_JSON non e\' JSON valido: utenti aggiuntivi ignorati.');
    return [];
  }
  if (!Array.isArray(parsed)) {
    console.warn('[ARGUS auth] ARGUS_USERS_JSON deve essere un array: utenti aggiuntivi ignorati.');
    return [];
  }
  if (parsed.length > MAX_USERS) {
    console.warn(`[ARGUS auth] ARGUS_USERS_JSON oltre ${MAX_USERS} utenti: eccedenza ignorata.`);
  }
  const users = [];
  const seen = new Set();
  if (reservedUsername) seen.add(reservedUsername);
  parsed.slice(0, MAX_USERS).forEach((entry, index) => {
    const reject = (reason) =>
      console.warn(`[ARGUS auth] ARGUS_USERS_JSON[${index}] ignorato: ${reason}.`);
    if (!isPlainObject(entry)) return reject('non e\' un oggetto');
    if (Object.prototype.hasOwnProperty.call(entry, 'password')) {
      return reject('contiene una password in chiaro, ammesso solo passwordHash');
    }
    const username = normalizeUsername(entry.username);
    if (!username) return reject('username non valido');
    const role = typeof entry.role === 'string' ? entry.role.trim().toLowerCase() : '';
    if (!ROLES.includes(role)) return reject('ruolo non valido');
    if (!isValidPasswordHash(entry.passwordHash)) return reject('passwordHash non valido');
    if (seen.has(username)) return reject('username duplicato o riservato all\'admin');
    seen.add(username);
    users.push(Object.freeze({ username, role, passwordHash: entry.passwordHash }));
    return undefined;
  });
  return users;
}

/**
 * Utenti aggiuntivi validi da env.ARGUS_USERS_JSON: [{username, role,
 * passwordHash}] con username normalizzato lowercase. Le voci invalide o
 * duplicate sono scartate con un warning che non contiene valori segreti.
 * Se APP_PASSWORD e' configurata, lo username admin e' riservato e una
 * voce JSON con lo stesso username viene scartata (niente shadowing).
 */
function parseArgusUsers(env = process.env) {
  const safeEnv = envObject(env);
  const reserved = appPasswordFromEnv(safeEnv) ? adminUsernameFromEnv(safeEnv) : null;
  return parseUsersRaw(safeEnv.ARGUS_USERS_JSON, reserved);
}

// Cache a una voce: authenticate() gira a ogni login e non deve ri-parsare
// (ne' ri-avvisare) a ogni tentativo. La chiave e' un hash della config,
// non la config stessa.
let usersCache = { key: null, users: [] };
function getUsers(env, adminUsername, appPasswordConfigured) {
  const raw = typeof env.ARGUS_USERS_JSON === 'string' ? env.ARGUS_USERS_JSON : '';
  const key = crypto
    .createHash('sha256')
    .update(`${raw}\0${adminUsername}\0${appPasswordConfigured ? '1' : '0'}`, 'utf8')
    .digest('hex');
  if (usersCache.key !== key) {
    usersCache = {
      key,
      users: Object.freeze(parseUsersRaw(raw, appPasswordConfigured ? adminUsername : null)),
    };
  }
  return usersCache.users;
}

// ---------------------------------------------------------------------------
// Autenticazione
// ---------------------------------------------------------------------------

const defaultReplayGuard = createTotpReplayGuard();

function authFailure(code, error) {
  return { ok: false, user: null, error, code };
}

function checkAdminTotp(username, totp, env, replayGuard) {
  const rawSecret = env.ARGUS_TOTP_SECRET;
  if (typeof rawSecret !== 'string' || rawSecret.trim() === '') return null; // non configurato
  if (!decodeTotpSecret(rawSecret)) {
    warnOnce(
      'totp-secret-invalid',
      '[ARGUS auth] ARGUS_TOTP_SECRET presente ma non e\' un secret base32 valido: login admin negato.'
    );
    return authFailure('totp_invalid', 'Codice TOTP non valido o mancante.');
  }
  if (typeof totp !== 'string' || totp.trim() === '') {
    return authFailure('totp_required', 'Codice TOTP non valido o mancante.');
  }
  const counter = matchTotpCounter(rawSecret, totp);
  if (counter === null) {
    return authFailure('totp_invalid', 'Codice TOTP non valido o mancante.');
  }
  const guard =
    replayGuard && typeof replayGuard.checkAndMark === 'function' ? replayGuard : defaultReplayGuard;
  if (!guard.checkAndMark(username, counter)) {
    return authFailure('totp_invalid', 'Codice TOTP non valido o mancante.');
  }
  return null;
}

/**
 * Verifica credenziali. Ritorna sempre {ok, user:{username,role}|null,
 * error, code}. Errori generici anti-enumerazione: username sconosciuto e
 * password sbagliata danno lo stesso esito (e tempi simili, via dummy
 * scrypt). I codici totp_required/totp_invalid emergono solo dopo una
 * password admin corretta. Se ARGUS_TOTP_SECRET e' configurata, il TOTP
 * e' obbligatorio per ogni account admin; analyst/observer ne sono esenti
 * (vedi limiti in testa al file).
 */
function authenticate(credentials = {}, env = process.env, replayGuard = defaultReplayGuard) {
  const safeEnv = envObject(env);
  const input = isPlainObject(credentials) ? credentials : {};
  const username = normalizeUsername(input.username);
  const password = input.password;
  const generic = () => authFailure('invalid_credentials', 'Credenziali non valide.');

  if (!username || !passwordBytesOk(password)) {
    dummyVerify();
    return generic();
  }

  const adminUsername = adminUsernameFromEnv(safeEnv);
  const appPassword = appPasswordFromEnv(safeEnv);
  const users = getUsers(safeEnv, adminUsername, appPassword !== null);

  let role = null;
  if (appPassword !== null && username === adminUsername) {
    if (!timingSafeEqualString(password, appPassword)) {
      dummyVerify();
      return generic();
    }
    role = 'admin';
  } else {
    const user = users.find((candidate) => candidate.username === username);
    if (!user) {
      dummyVerify();
      return generic();
    }
    if (!verifyPassword(password, user.passwordHash)) return generic();
    role = user.role;
  }

  if (role === 'admin') {
    const totpFailure = checkAdminTotp(username, input.totp, safeEnv, replayGuard);
    if (totpFailure) return totpFailure;
  }
  return { ok: true, user: { username, role }, error: null, code: null };
}

// ---------------------------------------------------------------------------
// Sessioni firmate HMAC e revoche
// ---------------------------------------------------------------------------

function sessionSecretBuffer(secret) {
  if (Buffer.isBuffer(secret)) return secret.length >= 16 ? secret : null;
  if (typeof secret === 'string' && Buffer.byteLength(secret, 'utf8') >= 16) {
    return Buffer.from(secret, 'utf8');
  }
  return null;
}

/**
 * Crea un token di sessione "body.sig" (base64url), payload
 * {sub, role, iat, exp, n} con iat/exp in ms epoch e n casuale che fa da
 * jti per le revoche. user: {username|sub, role}. ttlMs default 8 ore,
 * massimo 30 giorni. Lancia se utente/ruolo/secret non sono validi
 * (secret minimo 16 byte).
 */
function makeSession(user, secret, ttlMs = DEFAULT_SESSION_TTL_MS, claims = {}) {
  const key = sessionSecretBuffer(secret);
  if (!key) throw new TypeError('secret di sessione mancante o sotto i 16 byte');
  const input = isPlainObject(user) ? user : {};
  const sub = normalizeUsername(input.username ?? input.sub);
  const role = typeof input.role === 'string' ? input.role.trim().toLowerCase() : '';
  if (!sub) throw new TypeError('username di sessione non valido');
  if (!ROLES.includes(role)) throw new TypeError('ruolo di sessione non valido');
  const ttl =
    Number.isFinite(ttlMs) && ttlMs > 0 ? Math.min(Math.floor(ttlMs), MAX_SESSION_TTL_MS) : DEFAULT_SESSION_TTL_MS;
  const iat = Date.now();
  const payload = {
    sub,
    role,
    iat,
    exp: iat + ttl,
    n: crypto.randomBytes(18).toString('base64url'),
    ...(claims && claims.mustChangePassword ? { mcp: 1 } : {}),
  };
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', key).update(body, 'utf8').digest('base64url');
  return `${body}.${sig}`;
}

/**
 * Verifica firma (tempo costante), scadenza e forma del payload.
 * Ritorna {sub, role, iat, exp, n} oppure null. Opzioni: {now, revocations}
 * — se revocations e' fornita, una sessione revocata ritorna null.
 */
function verifySession(token, secret, { now = Date.now(), revocations = null } = {}) {
  const key = sessionSecretBuffer(secret);
  if (!key || typeof token !== 'string' || token.length === 0 || token.length > 4096) return null;
  const parts = token.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  const [body, sig] = parts;
  if (!/^[A-Za-z0-9_-]+$/.test(body) || !/^[A-Za-z0-9_-]+$/.test(sig)) return null;
  const expected = crypto.createHmac('sha256', key).update(body, 'utf8').digest();
  const provided = Buffer.from(sig, 'base64url');
  if (provided.length !== expected.length || !crypto.timingSafeEqual(provided, expected)) return null;
  let payload;
  try {
    payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (!isPlainObject(payload)) return null;
  const at = Number.isFinite(now) ? now : Date.now();
  const sub = normalizeUsername(payload.sub);
  if (!sub || sub !== payload.sub) return null;
  if (!ROLES.includes(payload.role)) return null;
  if (!Number.isFinite(payload.iat) || !Number.isFinite(payload.exp)) return null;
  if (payload.exp <= at) return null; // scaduta
  if (payload.iat > at + 60000) return null; // emessa nel futuro (oltre skew)
  if (payload.exp <= payload.iat || payload.exp - payload.iat > MAX_SESSION_TTL_MS + 60000) return null;
  if (typeof payload.n !== 'string' || !/^[A-Za-z0-9_-]{8,128}$/.test(payload.n)) return null;
  const session = { sub, role: payload.role, iat: payload.iat, exp: payload.exp, n: payload.n, mustChangePassword: payload.mcp === 1 };
  if (revocations && typeof revocations.isRevoked === 'function' && revocations.isRevoked(session)) {
    return null;
  }
  return session;
}

/**
 * Lista di revoca in memoria per il logout, indicizzata sul campo n (jti)
 * della sessione. add/isRevoked accettano il payload verificato, il token
 * grezzo o il solo n (con exp opzionale come secondo argomento di add).
 * Vedi limiti in testa al file: un riavvio azzera le revoche.
 */
function createSessionRevocations({ maxEntries = 10000 } = {}) {
  const revoked = new Map(); // n -> exp ms
  const cap = Number.isInteger(maxEntries) && maxEntries > 0 ? maxEntries : 10000;

  function resolve(input) {
    if (isPlainObject(input)) {
      const n = input.n ?? input.jti;
      return typeof n === 'string' ? { n, exp: input.exp } : null;
    }
    if (typeof input !== 'string' || input.length === 0) return null;
    if (!input.includes('.')) return { n: input, exp: undefined };
    // Token grezzo: il payload non e' verificato, ma revocare un n
    // arbitrario e' innocuo (al massimo si revoca una sessione altrui
    // solo conoscendone gia' il token). Per il logout va comunque
    // preferito il payload gia' verificato.
    try {
      const payload = JSON.parse(Buffer.from(input.split('.')[0], 'base64url').toString('utf8'));
      return isPlainObject(payload) && typeof payload.n === 'string'
        ? { n: payload.n, exp: payload.exp }
        : null;
    } catch {
      return null;
    }
  }

  function prune(now = Date.now()) {
    let removed = 0;
    for (const [n, exp] of revoked) {
      if (exp <= now) {
        revoked.delete(n);
        removed += 1;
      }
    }
    return removed;
  }

  return {
    /** Revoca una sessione. true se registrata, false se input non valido. */
    add(input, expOverride) {
      const resolved = resolve(input);
      if (!resolved || !/^[A-Za-z0-9_-]{8,128}$/.test(resolved.n)) return false;
      const exp = Number.isFinite(expOverride)
        ? expOverride
        : Number.isFinite(resolved.exp)
          ? resolved.exp
          : Date.now() + DEFAULT_SESSION_TTL_MS;
      if (exp <= Date.now()) return false; // gia' scaduta: niente da revocare
      if (revoked.size >= cap) prune();
      revoked.set(resolved.n, exp);
      while (revoked.size > cap) {
        // Via la voce che scade prima.
        let oldestKey = null;
        let oldestExp = Infinity;
        for (const [n, entryExp] of revoked) {
          if (entryExp < oldestExp) {
            oldestExp = entryExp;
            oldestKey = n;
          }
        }
        revoked.delete(oldestKey);
      }
      return true;
    },
    isRevoked(input) {
      const resolved = resolve(input);
      if (!resolved) return false;
      const exp = revoked.get(resolved.n);
      if (exp === undefined) return false;
      if (exp <= Date.now()) {
        revoked.delete(resolved.n);
        return false;
      }
      return true;
    },
    prune,
    size() {
      return revoked.size;
    },
    clear() {
      revoked.clear();
    },
  };
}

// ---------------------------------------------------------------------------
// Permessi
// ---------------------------------------------------------------------------

function normalizePathname(pathname) {
  if (typeof pathname !== 'string' || pathname.length === 0 || pathname.length > 2048) return null;
  let path = pathname.split(/[?#]/, 1)[0];
  if (!path.startsWith('/') || path.includes('\\')) return null;
  // Segmenti codificati che potrebbero aggirare la matrice a valle.
  if (/%2e|%2f|%5c/i.test(path)) return null;
  if (path.split('/').some((segment) => segment === '.' || segment === '..')) return null;
  if (path.length > 1) path = path.replace(/\/+$/, '');
  return path === '' ? '/' : path;
}

function matchesPathList(path, list) {
  return list.some((entry) => path === entry || path.startsWith(`${entry}/`));
}

/**
 * Matrice permessi per utenti autenticati. Ritorna boolean.
 *   admin:    tutto.
 *   analyst:  tutto tranne ADMIN_ONLY.
 *   observer: GET/HEAD ovunque tranne ADMIN_ONLY e le rotte vietate
 *             (/api/ai/chat, /api/defense/rules); POST solo sulle rotte di
 *             ricerca/lettura in OBSERVER_POST_PATHS e sotto
 *             /api/exposure/; nessun altro metodo.
 * POST /api/logout e GET /api/security/status sono consentiti a ogni ruolo.
 * Ruolo, metodo o pathname non validi: false.
 */
function canAccess(role, method, pathname) {
  const cleanRole = typeof role === 'string' ? role.trim().toLowerCase() : '';
  const cleanMethod = typeof method === 'string' ? method.trim().toUpperCase() : '';
  const path = normalizePathname(pathname);
  if (!ROLES.includes(cleanRole) || cleanMethod === '' || path === null) return false;

  if (cleanRole === 'admin') return true;
  if (matchesPathList(path, ADMIN_ONLY)) return false;
  if (cleanRole === 'analyst') return true;

  // observer
  if (cleanMethod === 'POST' && path === '/api/logout') return true;
  if (matchesPathList(path, OBSERVER_DENIED_PATHS)) return false;
  if (cleanMethod === 'GET' || cleanMethod === 'HEAD') return true;
  if (cleanMethod !== 'POST') return false;
  if (OBSERVER_POST_PATHS.includes(path)) return true;
  return OBSERVER_POST_PREFIXES.some(
    (prefix) => path.startsWith(prefix) && path.length > prefix.length
  );
}

// ---------------------------------------------------------------------------
// Stato sicurezza (mai valori segreti)
// ---------------------------------------------------------------------------

function sessionTtlHours(env) {
  const parsed = Number(env.ARGUS_SESSION_TTL_HOURS);
  if (!Number.isFinite(parsed) || parsed <= 0) return DEFAULT_SESSION_TTL_MS / 3600000;
  return Math.min(168, Math.max(1, parsed));
}

function sessionTtlMs(env = process.env) {
  return Math.round(sessionTtlHours(envObject(env)) * 3600000);
}

/**
 * Fotografia della configurazione di sicurezza: solo booleani, conteggi e
 * descrizioni statiche. Nessun valore segreto, nessuno username.
 * totpConfigured e' true solo se il secret e' presente E decodificabile
 * come base32 di almeno 10 byte (un secret malformato blocca i login
 * admin: deve risultare non configurato, non "a posto").
 * roles.admin include l'admin APP_PASSWORD se configurato.
 */
function securityStatus(env = process.env) {
  const safeEnv = envObject(env);
  const adminUsername = adminUsernameFromEnv(safeEnv);
  const appPasswordConfigured = appPasswordFromEnv(safeEnv) !== null;
  const users = getUsers(safeEnv, adminUsername, appPasswordConfigured);
  const roles = { admin: appPasswordConfigured ? 1 : 0, analyst: 0, observer: 0 };
  for (const user of users) roles[user.role] += 1;
  const totpRaw = safeEnv.ARGUS_TOTP_SECRET;
  return {
    appPasswordConfigured,
    totpConfigured: typeof totpRaw === 'string' && decodeTotpSecret(totpRaw) !== null,
    additionalUsers: users.length,
    roles,
    sessionTtlHours: sessionTtlHours(safeEnv),
    loginRateLimit: '8 tentativi falliti/10 minuti per IP',
    cookie: 'HttpOnly; SameSite=Lax; Secure su HTTPS',
  };
}

module.exports = {
  ROLES,
  ADMIN_ONLY,
  OBSERVER_POST_PATHS,
  OBSERVER_POST_PREFIXES,
  OBSERVER_DENIED_PATHS,
  DEFAULT_SESSION_TTL_MS,
  normalizeUsername,
  timingSafeEqualString,
  hashPassword,
  verifyPassword,
  isValidPasswordHash,
  base32Encode,
  base32Decode,
  generateTotpSecret,
  totpCode,
  verifyTotp,
  matchTotpCounter,
  createTotpReplayGuard,
  otpauthUrl,
  parseArgusUsers,
  authenticate,
  makeSession,
  verifySession,
  createSessionRevocations,
  canAccess,
  sessionTtlMs,
  securityStatus,
};
