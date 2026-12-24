'use strict';
/**
 * ARGUS v1.2 — back office admin: chiavi API runtime e utenti runtime.
 *
 * Precedenza configurazione: valore inserito nel back office (runtime)
 * sopra variabile d'ambiente. Eliminando il valore runtime si torna
 * all'eventuale valore env. I valori non vengono mai restituiti al
 * browser (solo stato/origine/maschera), mai loggati, mai in audit.
 *
 * Persistenza: senza ARGUS_DATA_DIR tutto vive in memoria del processo
 * (su Render Free si perde a riavvio/deploy). Con ARGUS_DATA_DIR lo store
 * viene salvato cifrato AES-256-GCM in <dir>/backoffice-store.enc.json
 * (permessi 0600), chiave derivata dal segreto server.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const authLib = require('./auth');

const KEY_CATALOG = Object.freeze([
  { name: 'HIBP_API_KEY', service: 'Have I Been Pwned', purpose: 'Controllo email/dominio in violazioni note (modulo Esposizione)', cost: 'Abbonamento a pagamento', url: 'https://haveibeenpwned.com/API/Key', secret: true },
  { name: 'WINDY_WEBCAMS_API_KEY', service: 'Windy Webcams', purpose: 'Webcam pubbliche mondiali per coordinate/Paese', cost: 'Gratuita (registrazione)', url: 'https://api.windy.com/keys', secret: true },
  { name: 'ABUSEIPDB_API_KEY', service: 'AbuseIPDB', purpose: 'Reputazione IP (Difesa IP)', cost: 'Gratuita con limiti', url: 'https://www.abuseipdb.com/account/api', secret: true },
  { name: 'GREYNOISE_API_KEY', service: 'GreyNoise', purpose: 'Reputazione/classificazione IP (Difesa IP)', cost: 'Gratuita con limiti / piani a pagamento', url: 'https://viz.greynoise.io/account/api-key', secret: true },
  { name: 'OPENALEX_API_KEY', service: 'OpenAlex', purpose: 'Deep web accademico senza limiti IP condivisi', cost: 'Gratuita', url: 'https://openalex.org/', secret: true },
  { name: 'YOUTUBE_API_KEY', service: 'YouTube Data API v3', purpose: 'Ricerca social YouTube via API', cost: 'Gratuita con quota', url: 'https://console.cloud.google.com/apis/credentials', secret: true },
  { name: 'GITHUB_TOKEN', service: 'GitHub', purpose: 'Alza il rate limit API pubblica GitHub (sola lettura pubblica)', cost: 'Gratuita', url: 'https://github.com/settings/tokens', secret: true },
  { name: 'NVD_API_KEY', service: 'NVD (NIST)', purpose: 'CVE cyber intelligence con limiti maggiori', cost: 'Gratuita', url: 'https://nvd.nist.gov/developers/request-an-api-key', secret: true },
  { name: 'URLHAUS_AUTH_KEY', service: 'URLhaus (abuse.ch)', purpose: 'Reputazione URL malevoli noti', cost: 'Gratuita (registrazione)', url: 'https://auth.abuse.ch/', secret: true },
  { name: 'THREATFOX_AUTH_KEY', service: 'ThreatFox (abuse.ch)', purpose: 'Indicatori di compromissione pubblici', cost: 'Gratuita (registrazione)', url: 'https://auth.abuse.ch/', secret: true },
  { name: 'PHISHTANK_APP_KEY', service: 'PhishTank', purpose: 'Verifica URL phishing noti', cost: 'Gratuita (registrazione)', url: 'https://phishtank.org/api_info.php', secret: true },
  { name: 'GOOGLE_SAFE_BROWSING_API_KEY', service: 'Google Safe Browsing', purpose: 'Verifica URL pericolosi noti', cost: 'Gratuita con quota', url: 'https://console.cloud.google.com/apis/credentials', secret: true },
  { name: 'OPENCORPORATES_API_KEY', service: 'OpenCorporates', purpose: 'Registri societari internazionali', cost: 'Piani gratuiti limitati / a pagamento', url: 'https://opencorporates.com/api_accounts/new', secret: true },
  { name: 'OPENSKY_USERNAME', service: 'OpenSky Network', purpose: 'Username per limiti ADS-B maggiori (Geo)', cost: 'Gratuita (registrazione)', url: 'https://opensky-network.org/', secret: false },
  { name: 'OPENSKY_PASSWORD', service: 'OpenSky Network', purpose: 'Password OpenSky (Geo)', cost: 'Gratuita (registrazione)', url: 'https://opensky-network.org/', secret: true },
  { name: 'FACTCHECK_API_KEY', service: 'Google Fact Check Tools', purpose: 'Verifica affermazioni (Verifica media)', cost: 'Gratuita con quota', url: 'https://console.cloud.google.com/apis/credentials', secret: true },
  { name: 'LOCAL_AI_BASE_URL', service: 'IA locale (proxy server)', purpose: 'Endpoint OpenAI-compatibile raggiungibile dal server (solo self-hosted)', cost: 'Configurazione, non una chiave', url: 'https://lmstudio.ai/docs', secret: false },
  { name: 'LOCAL_AI_MODEL', service: 'IA locale (proxy server)', purpose: 'Modello predefinito del proxy IA', cost: 'Configurazione, non una chiave', url: 'https://lmstudio.ai/docs', secret: false },
  { name: 'LOCAL_AI_API_KEY', service: 'IA locale (proxy server)', purpose: 'Chiave opzionale del motore IA locale', cost: 'Dipende dal motore locale', url: 'https://lmstudio.ai/docs', secret: true },
]);
const KEY_NAMES = new Set(KEY_CATALOG.map((k) => k.name));
const MAX_KEY_VALUE = 2048;
const MIN_PASSWORD_LENGTH = 12;

function maskValue(value) {
  const v = String(value || '');
  if (!v) return null;
  if (v.length <= 8) return '••••••••';
  return `${v.slice(0, 3)}••••${v.slice(-2)}`;
}
function validKeyValue(name, value) {
  if (typeof value !== 'string') return false;
  const v = value.trim();
  if (!v || v.length > MAX_KEY_VALUE) return false;
  if (/[\r\n\0]/.test(v)) return false;
  if (name === 'LOCAL_AI_BASE_URL') {
    try {
      const u = new URL(v);
      if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password) return false;
    } catch { return false; }
  }
  return true;
}
function strongPasswordOk(pw) {
  return typeof pw === 'string' && pw.length >= MIN_PASSWORD_LENGTH
    && Buffer.byteLength(pw, 'utf8') <= 1024;
}
function generateTempPassword() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#%*-_';
  const bytes = crypto.randomBytes(20);
  return [...bytes].map((b) => alphabet[b % alphabet.length]).join('');
}

function createBackoffice({ env = process.env, secret = '', dataDir = null } = {}) {
  const envSnapshot = {};
  for (const name of KEY_NAMES) {
    const v = env[name];
    if (typeof v === 'string' && v.trim() !== '') envSnapshot[name] = v.trim();
  }
  const runtimeKeys = new Map(); // name -> value
  const runtimeUsers = new Map(); // username -> record
  const settings = {}; // es. dbConfig (cifrato a riposo nello store)
  let changeListener = null;
  const audit = [];
  const storeKey = crypto.createHash('sha256')
    .update(`argus-backoffice-store-v1\0${String(secret || env.SESSION_SECRET || env.APP_PASSWORD || 'argus-local')}`)
    .digest();
  const storeFile = dataDir ? path.join(dataDir, 'backoffice-store.enc.json') : null;
  let persistenceError = null;

  function recordAudit(event, actor, detail) {
    audit.unshift({
      at: new Date().toISOString(), event,
      actor: actor ? String(actor).slice(0, 80) : null,
      detail: detail ? String(detail).slice(0, 160) : null, // mai valori segreti
    });
    if (audit.length > 100) audit.length = 100;
  }
  function persist() {
    if (!storeFile) {
      if (changeListener) { try { changeListener(); } catch { /* best effort */ } }
      return;
    }
    try {
      fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
      const plain = JSON.stringify({
        keys: Object.fromEntries(runtimeKeys),
        users: [...runtimeUsers.values()],
        settings,
      });
      if (changeListener) { try { changeListener(); } catch { /* sync DB best effort */ } }
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', storeKey, iv);
      const data = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
      const payload = JSON.stringify({
        v: 1, iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'),
        data: data.toString('base64'),
      });
      const tmp = `${storeFile}.tmp`;
      fs.writeFileSync(tmp, payload, { mode: 0o600 });
      fs.renameSync(tmp, storeFile);
      try { fs.chmodSync(storeFile, 0o600); } catch { /* best effort */ }
      persistenceError = null;
    } catch (err) {
      persistenceError = `Salvataggio store back office fallito: ${String(err.message || err).slice(0, 160)}`;
      console.warn('[ARGUS backoffice]', persistenceError);
    }
  }
  function load() {
    if (!storeFile || !fs.existsSync(storeFile)) return;
    try {
      const payload = JSON.parse(fs.readFileSync(storeFile, 'utf8'));
      const decipher = crypto.createDecipheriv('aes-256-gcm', storeKey, Buffer.from(payload.iv, 'base64'));
      decipher.setAuthTag(Buffer.from(payload.tag, 'base64'));
      const plain = Buffer.concat([
        decipher.update(Buffer.from(payload.data, 'base64')), decipher.final(),
      ]).toString('utf8');
      const parsed = JSON.parse(plain);
      for (const [name, value] of Object.entries(parsed.keys || {})) {
        if (KEY_NAMES.has(name) && validKeyValue(name, value)) runtimeKeys.set(name, value.trim());
      }
      if (parsed.settings && typeof parsed.settings === 'object') Object.assign(settings, parsed.settings);
      for (const u of Array.isArray(parsed.users) ? parsed.users : []) {
        const username = authLib.normalizeUsername(u && u.username);
        if (!username || !authLib.ROLES.includes(u.role) || !authLib.isValidPasswordHash(u.passwordHash)) continue;
        runtimeUsers.set(username, sanitizeUserRecord(u, username));
      }
    } catch (err) {
      persistenceError = 'Store back office presente ma non decifrabile (segreto cambiato?): configurazione runtime ignorata.';
      console.warn('[ARGUS backoffice]', persistenceError);
    }
  }
  function sanitizeUserRecord(u, username) {
    return {
      username, role: u.role, passwordHash: u.passwordHash,
      disabled: Boolean(u.disabled), mustChangePassword: Boolean(u.mustChangePassword),
      totpSecret: typeof u.totpSecret === 'string' && u.totpSecret ? u.totpSecret : null,
      totpPending: typeof u.totpPending === 'string' && u.totpPending ? u.totpPending : null,
      createdAt: typeof u.createdAt === 'string' ? u.createdAt : new Date().toISOString(),
      updatedAt: typeof u.updatedAt === 'string' ? u.updatedAt : new Date().toISOString(),
    };
  }
  load();

  /* ---------- configurazione chiavi ---------- */
  function getConfig(name) {
    if (runtimeKeys.has(name)) return runtimeKeys.get(name);
    return envSnapshot[name] || '';
  }
  function configOrigin(name) {
    if (runtimeKeys.has(name)) return 'backoffice';
    if (envSnapshot[name]) return 'env';
    return null;
  }
  function keysState() {
    return KEY_CATALOG.map((entry) => {
      const origin = configOrigin(entry.name);
      const value = getConfig(entry.name);
      return {
        ...entry, configured: Boolean(value), origin,
        masked: value ? (entry.secret ? maskValue(value) : value.slice(0, 80)) : null,
        runtime: runtimeKeys.has(entry.name),
      };
    });
  }
  function setKey(name, value, actor) {
    if (!KEY_NAMES.has(name)) return { ok: false, error: 'Chiave non supportata.' };
    if (!validKeyValue(name, value)) return { ok: false, error: 'Valore non valido (vuoto, troppo lungo o formato errato).' };
    runtimeKeys.set(name, value.trim());
    persist();
    recordAudit('key-set', actor, name);
    return { ok: true };
  }
  function deleteKey(name, actor) {
    if (!KEY_NAMES.has(name)) return { ok: false, error: 'Chiave non supportata.' };
    const had = runtimeKeys.delete(name);
    persist();
    recordAudit('key-delete', actor, name);
    return { ok: true, removedRuntime: had, fallbackEnv: Boolean(envSnapshot[name]) };
  }

  /* ---------- utenti ---------- */
  function envUsers() {
    const list = [];
    const adminName = authLib.normalizeUsername(env.ARGUS_ADMIN_USERNAME) || 'admin';
    if (typeof env.APP_PASSWORD === 'string' && env.APP_PASSWORD) {
      list.push({ username: adminName, role: 'admin', origin: 'env', disabled: false, mustChangePassword: false, totp: Boolean(env.ARGUS_TOTP_SECRET) });
    }
    for (const u of authLib.parseArgusUsers(env)) {
      list.push({ username: u.username, role: u.role, origin: 'env', disabled: false, mustChangePassword: false, totp: u.role === 'admin' && Boolean(env.ARGUS_TOTP_SECRET) });
    }
    return list;
  }
  function publicUser(u) {
    return {
      username: u.username, role: u.role, origin: 'backoffice',
      disabled: Boolean(u.disabled), mustChangePassword: Boolean(u.mustChangePassword),
      totp: Boolean(u.totpSecret), totpPending: Boolean(u.totpPending),
      createdAt: u.createdAt, updatedAt: u.updatedAt,
    };
  }
  function usersState() {
    const envList = envUsers();
    const runtime = [...runtimeUsers.values()].map(publicUser)
      .sort((a, b) => a.username.localeCompare(b.username));
    return [...envList, ...runtime];
  }
  function usernameTaken(username) {
    return runtimeUsers.has(username) || envUsers().some((u) => u.username === username);
  }
  function activeAdminCount() {
    let n = envUsers().filter((u) => u.role === 'admin').length;
    for (const u of runtimeUsers.values()) if (u.role === 'admin' && !u.disabled) n += 1;
    return n;
  }
  function createUser({ username, password, role }, actor) {
    const name = authLib.normalizeUsername(username);
    if (!name) return { ok: false, error: 'Username non valido: minuscole, numeri, punto, trattino, underscore (max 64).' };
    if (!authLib.ROLES.includes(role)) return { ok: false, error: 'Ruolo non valido.' };
    if (!strongPasswordOk(password)) return { ok: false, error: `Password iniziale: almeno ${MIN_PASSWORD_LENGTH} caratteri.` };
    if (usernameTaken(name)) return { ok: false, error: 'Username gia in uso.' };
    const now = new Date().toISOString();
    runtimeUsers.set(name, {
      username: name, role, passwordHash: authLib.hashPassword(password),
      disabled: false, mustChangePassword: true, totpSecret: null, totpPending: null,
      createdAt: now, updatedAt: now,
    });
    persist();
    recordAudit('user-create', actor, `${name} (${role})`);
    return { ok: true, user: publicUser(runtimeUsers.get(name)) };
  }
  function guardAdminRemoval(target, actor, action) {
    if (target.username === actor) return `Non puoi ${action} il tuo stesso account.`;
    if (target.role === 'admin' && !target.disabled && activeAdminCount() <= 1) {
      return 'Ultimo admin attivo: operazione bloccata per non chiuderti fuori.';
    }
    return null;
  }
  function updateUser({ username, role, disabled }, actor) {
    const name = authLib.normalizeUsername(username);
    const target = name ? runtimeUsers.get(name) : null;
    if (!target) return { ok: false, error: 'Utente runtime non trovato (gli utenti env si modificano su Render).' };
    const nextRole = role === undefined ? target.role : role;
    const nextDisabled = disabled === undefined ? target.disabled : Boolean(disabled);
    if (!authLib.ROLES.includes(nextRole)) return { ok: false, error: 'Ruolo non valido.' };
    const losesAdmin = target.role === 'admin' && (nextRole !== 'admin' || nextDisabled) && !target.disabled;
    if (losesAdmin) {
      const guard = guardAdminRemoval(target, actor, nextDisabled ? 'disabilitare' : 'retrocedere');
      if (guard) return { ok: false, error: guard };
    }
    if (nextDisabled && target.username === actor) return { ok: false, error: 'Non puoi disabilitare il tuo stesso account.' };
    target.role = nextRole; target.disabled = nextDisabled;
    target.updatedAt = new Date().toISOString();
    persist();
    recordAudit('user-update', actor, `${name} ruolo=${nextRole} disabilitato=${nextDisabled}`);
    return { ok: true, user: publicUser(target), revokeSessions: true };
  }
  function resetUserPassword(username, actor) {
    const name = authLib.normalizeUsername(username);
    const target = name ? runtimeUsers.get(name) : null;
    if (!target) return { ok: false, error: 'Utente runtime non trovato.' };
    const temp = generateTempPassword();
    target.passwordHash = authLib.hashPassword(temp);
    target.mustChangePassword = true;
    target.updatedAt = new Date().toISOString();
    persist();
    recordAudit('user-reset-password', actor, name);
    return { ok: true, username: name, temporaryPassword: temp, revokeSessions: true };
  }
  function deleteUser(username, actor) {
    const name = authLib.normalizeUsername(username);
    const target = name ? runtimeUsers.get(name) : null;
    if (!target) return { ok: false, error: 'Utente runtime non trovato.' };
    const guard = guardAdminRemoval(target, actor, 'eliminare');
    if (guard) return { ok: false, error: guard };
    runtimeUsers.delete(name);
    persist();
    recordAudit('user-delete', actor, name);
    return { ok: true, revokeSessions: true };
  }
  function changeOwnPassword(username, currentPassword, newPassword) {
    const name = authLib.normalizeUsername(username);
    const target = name ? runtimeUsers.get(name) : null;
    if (!target) return { ok: false, error: 'Cambio password disponibile solo per utenti creati nel back office.' };
    if (!authLib.verifyPassword(String(currentPassword || ''), target.passwordHash)) {
      return { ok: false, error: 'Password attuale non corretta.' };
    }
    if (!strongPasswordOk(newPassword)) return { ok: false, error: `Nuova password: almeno ${MIN_PASSWORD_LENGTH} caratteri.` };
    if (newPassword === currentPassword) return { ok: false, error: 'La nuova password deve essere diversa da quella temporanea.' };
    target.passwordHash = authLib.hashPassword(newPassword);
    target.mustChangePassword = false;
    target.updatedAt = new Date().toISOString();
    persist();
    recordAudit('user-change-password', name, name);
    return { ok: true };
  }
  /* TOTP per-utente: setup crea pending, verify attiva, disable rimuove. */
  function totpSetup(username, actor) {
    const name = authLib.normalizeUsername(username);
    const target = name ? runtimeUsers.get(name) : null;
    if (!target) return { ok: false, error: 'Utente runtime non trovato.' };
    target.totpPending = authLib.generateTotpSecret();
    target.updatedAt = new Date().toISOString();
    persist();
    recordAudit('user-totp-setup', actor, name);
    return {
      ok: true, username: name, secret: target.totpPending,
      otpauthUrl: authLib.otpauthUrl({ issuer: 'ARGUS', account: name, secret: target.totpPending }),
    };
  }
  function totpVerify(username, code, actor, replayGuard) {
    const name = authLib.normalizeUsername(username);
    const target = name ? runtimeUsers.get(name) : null;
    if (!target || !target.totpPending) return { ok: false, error: 'Nessun setup 2FA in attesa per questo utente.' };
    const counter = authLib.matchTotpCounter(target.totpPending, String(code || ''));
    if (counter === null) return { ok: false, error: 'Codice 2FA non valido.' };
    if (replayGuard && !replayGuard.checkAndMark(name, counter)) return { ok: false, error: 'Codice 2FA gia usato.' };
    target.totpSecret = target.totpPending;
    target.totpPending = null;
    target.updatedAt = new Date().toISOString();
    persist();
    recordAudit('user-totp-enable', actor, name);
    return { ok: true, username: name };
  }
  function totpDisable(username, actor) {
    const name = authLib.normalizeUsername(username);
    const target = name ? runtimeUsers.get(name) : null;
    if (!target) return { ok: false, error: 'Utente runtime non trovato.' };
    target.totpSecret = null; target.totpPending = null;
    target.updatedAt = new Date().toISOString();
    persist();
    recordAudit('user-totp-disable', actor, name);
    return { ok: true, username: name, revokeSessions: true };
  }

  /**
   * Autenticazione utente runtime. Ritorna null se l'utente non e' runtime
   * (il chiamante prova env), altrimenti esito {ok,user|error,code}.
   * Precedenza 2FA: secret per-utente se attivo; altrimenti, per admin,
   * il secret globale env ARGUS_TOTP_SECRET se configurato.
   */
  function authenticateRuntime({ username, password, totp }, replayGuard) {
    const name = authLib.normalizeUsername(username);
    if (!name || !runtimeUsers.has(name)) return null;
    const target = runtimeUsers.get(name);
    const generic = { ok: false, user: null, code: 'invalid_credentials', error: 'Credenziali non valide.' };
    if (target.disabled) { authLib.verifyPassword('dummy', target.passwordHash); return generic; }
    if (!authLib.verifyPassword(String(password || ''), target.passwordHash)) return generic;
    const secret = target.totpSecret
      || (target.role === 'admin' && typeof env.ARGUS_TOTP_SECRET === 'string' && env.ARGUS_TOTP_SECRET.trim()
        ? env.ARGUS_TOTP_SECRET : null);
    if (secret) {
      if (!totp || !String(totp).trim()) {
        return { ok: false, user: null, code: 'totp_required', error: 'Codice TOTP non valido o mancante.' };
      }
      const counter = authLib.matchTotpCounter(secret, String(totp));
      if (counter === null) return { ok: false, user: null, code: 'totp_invalid', error: 'Codice TOTP non valido o mancante.' };
      if (replayGuard && !replayGuard.checkAndMark(name, counter)) {
        return { ok: false, user: null, code: 'totp_invalid', error: 'Codice TOTP non valido o mancante.' };
      }
    }
    return {
      ok: true,
      user: { username: name, role: target.role, mustChangePassword: Boolean(target.mustChangePassword) },
      error: null, code: null,
    };
  }
  function runtimeUser(username) {
    const name = authLib.normalizeUsername(username);
    return name ? runtimeUsers.get(name) || null : null;
  }

  /* ---------- export / import per Render ---------- */
  function exportConfig(actor) {
    const lines = [
      '# ARGUS — configurazione esportata dal back office.',
      '# CONTIENE SEGRETI: incollala solo in Render Dashboard > Environment,',
      '# non condividerla e cancellala dopo l uso.',
    ];
    for (const [name, value] of [...runtimeKeys.entries()].sort()) {
      lines.push(`${name}=${value}`);
    }
    if (settings.dbConfig && settings.dbConfig.host) {
      const c = settings.dbConfig;
      const scheme = c.type === 'mysql' ? 'mysql' : 'postgres';
      const ssl = c.ssl === 'require' ? (c.type === 'mysql' ? '?ssl=true' : '?sslmode=require') : '';
      lines.push(`DATABASE_URL=${scheme}://${encodeURIComponent(c.user)}:${encodeURIComponent(c.password || '')}@${c.host}:${c.port}/${encodeURIComponent(c.database)}${ssl}`);
    }
    const users = [...runtimeUsers.values()].map((u) => ({
      username: u.username, role: u.role, passwordHash: u.passwordHash,
    }));
    if (users.length) lines.push(`ARGUS_USERS_JSON=${JSON.stringify(users)}`);
    recordAudit('config-export', actor, `${runtimeKeys.size} chiavi, ${users.length} utenti`);
    return {
      envText: lines.join('\n'),
      keys: Object.fromEntries(runtimeKeys),
      users,
      note: 'Gli hash utenti esportati non includono stato disabilitato, cambio password obbligatorio ne 2FA per-utente: su Render valgono ruolo e password. Le chiavi esportate diventano persistenti solo dopo averle incollate in Render Environment e ridistribuito.',
    };
  }
  function importConfig({ keys, users }, actor) {
    let importedKeys = 0; let importedUsers = 0; const skipped = [];
    if (keys && typeof keys === 'object' && !Array.isArray(keys)) {
      for (const [name, value] of Object.entries(keys)) {
        if (KEY_NAMES.has(name) && validKeyValue(name, value)) {
          runtimeKeys.set(name, value.trim()); importedKeys += 1;
        } else skipped.push(`chiave ${String(name).slice(0, 60)}`);
      }
    }
    if (Array.isArray(users)) {
      for (const entry of users.slice(0, 200)) {
        const name = entry && authLib.normalizeUsername(entry.username);
        if (!name || !authLib.ROLES.includes(entry.role)
          || !authLib.isValidPasswordHash(entry.passwordHash) || usernameTaken(name)) {
          skipped.push(`utente ${String(entry && entry.username || '?').slice(0, 60)}`);
          continue;
        }
        const now = new Date().toISOString();
        runtimeUsers.set(name, {
          username: name, role: entry.role, passwordHash: entry.passwordHash,
          disabled: false, mustChangePassword: false, totpSecret: null, totpPending: null,
          createdAt: now, updatedAt: now,
        });
        importedUsers += 1;
      }
    }
    persist();
    recordAudit('config-import', actor, `${importedKeys} chiavi, ${importedUsers} utenti, ${skipped.length} scartati`);
    return { ok: true, importedKeys, importedUsers, skipped };
  }

  function snapshot() {
    return {
      keys: Object.fromEntries(runtimeKeys),
      users: [...runtimeUsers.values()].map((u) => ({ ...u, totpPending: null })),
    };
  }
  function restoreSnapshot({ keys = {}, users = [] }, actor) {
    let nk = 0; let nu = 0;
    for (const [name, value] of Object.entries(keys)) {
      if (KEY_NAMES.has(name) && validKeyValue(name, value)) { runtimeKeys.set(name, value.trim()); nk += 1; }
    }
    for (const u of users) {
      const username = authLib.normalizeUsername(u && u.username);
      if (!username || !authLib.ROLES.includes(u.role) || !authLib.isValidPasswordHash(u.passwordHash)) continue;
      if (envUsers().some((e) => e.username === username)) continue;
      runtimeUsers.set(username, sanitizeUserRecord(u, username));
      nu += 1;
    }
    recordAudit('db-restore', actor, `${nk} chiavi, ${nu} utenti dal database`);
    return { keys: nk, users: nu };
  }
  function getSetting(name) { return settings[name] || null; }
  function setSetting(name, value, actor) {
    settings[name] = value;
    persist();
    recordAudit('setting-set', actor, name);
  }
  function deleteSetting(name, actor) {
    delete settings[name];
    persist();
    recordAudit('setting-delete', actor, name);
  }
  function onChange(fn) { changeListener = typeof fn === 'function' ? fn : null; }

  function state({ version, startedAt }) {
    return {
      version,
      uptimeSeconds: Math.round(process.uptime()),
      startedAt,
      persistence: {
        mode: storeFile ? 'file-cifrato' : 'memoria-processo',
        dataDirConfigured: Boolean(storeFile),
        error: persistenceError,
        warning: storeFile
          ? 'Store cifrato su ARGUS_DATA_DIR: persiste finche il disco persiste.'
          : 'ATTENZIONE Render Free: chiavi e utenti inseriti qui vivono nella memoria del processo e si PERDONO a riavvio, deploy o reset. Per renderli permanenti usa Esporta configurazione e incollala in Render Environment.',
      },
      precedence: 'Back office runtime sopra variabile d ambiente; eliminando il valore runtime torna quello env.',
      counts: {
        keysConfigured: keysState().filter((k) => k.configured).length,
        keysRuntime: runtimeKeys.size,
        users: usersState().length,
        usersRuntime: runtimeUsers.size,
      },
      keys: keysState(),
      users: usersState(),
      audit: audit.slice(0, 30),
    };
  }

  return {
    getConfig, configOrigin, keysState, setKey, deleteKey,
    usersState, createUser, updateUser, resetUserPassword, deleteUser,
    changeOwnPassword, totpSetup, totpVerify, totpDisable,
    authenticateRuntime, runtimeUser, exportConfig, importConfig,
    state, recordAudit, snapshot, restoreSnapshot, getSetting, setSetting, deleteSetting, onChange,
    _runtimeKeys: runtimeKeys, _runtimeUsers: runtimeUsers,
  };
}

module.exports = {
  KEY_CATALOG, KEY_NAMES, MIN_PASSWORD_LENGTH,
  maskValue, validKeyValue, strongPasswordOk, generateTempPassword,
  createBackoffice,
};
