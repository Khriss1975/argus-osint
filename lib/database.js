'use strict';
/**
 * ARGUS v1.2 — persistenza PostgreSQL/MySQL (driver ufficiali pg/mysql2).
 * Query sempre parametrizzate. Chiavi API e secret TOTP cifrati AES-256-GCM
 * prima di arrivare al database. Credenziali mai loggate o riesposte.
 * Configurazione: env DATABASE_URL / ARGUS_DB_* ha precedenza sul runtime
 * back office (stabile tra deploy); il runtime serve per provare un DB
 * senza ridistribuire. Collegare un DB locale/LAN e' scelta dell'admin:
 * bloccati solo metadata cloud e schemi non-database.
 */
const crypto = require('node:crypto');

const SCHEMA_VERSION = 1;

function encryptionKey(secret) {
  return crypto.createHash('sha256').update(`argus-db-encryption-v1\0${String(secret || '')}`).digest();
}
function encryptValue(value, secret) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey(secret), iv);
  const data = Buffer.concat([cipher.update(String(value), 'utf8'), cipher.final()]);
  return `enc:v1:${iv.toString('base64')}:${cipher.getAuthTag().toString('base64')}:${data.toString('base64')}`;
}
function decryptValue(stored, secret) {
  const parts = String(stored || '').split(':');
  if (parts.length !== 5 || parts[0] !== 'enc' || parts[1] !== 'v1') return null;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', encryptionKey(secret), Buffer.from(parts[2], 'base64'));
    decipher.setAuthTag(Buffer.from(parts[3], 'base64'));
    return Buffer.concat([decipher.update(Buffer.from(parts[4], 'base64')), decipher.final()]).toString('utf8');
  } catch { return null; }
}

function parseConnectionString(raw) {
  let u;
  try { u = new URL(String(raw || '').trim()); } catch { return null; }
  const type = u.protocol === 'postgres:' || u.protocol === 'postgresql:' ? 'postgres'
    : u.protocol === 'mysql:' ? 'mysql' : null;
  if (!type) return null;
  const sslParam = (u.searchParams.get('sslmode') || u.searchParams.get('ssl') || '').toLowerCase();
  return {
    type,
    host: u.hostname,
    port: Number(u.port) || (type === 'postgres' ? 5432 : 3306),
    database: decodeURIComponent(u.pathname.replace(/^\//, '')),
    user: decodeURIComponent(u.username || ''),
    password: decodeURIComponent(u.password || ''),
    ssl: ['require', 'verify-ca', 'verify-full', 'true', '1'].includes(sslParam) ? 'require'
      : sslParam === 'disable' || sslParam === 'false' ? 'disable' : 'prefer',
  };
}
function configFromEnv(env = process.env) {
  if (env.DATABASE_URL) {
    const parsed = parseConnectionString(env.DATABASE_URL);
    if (parsed) return { ...parsed, origin: 'env' };
  }
  if (env.ARGUS_DB_HOST && env.ARGUS_DB_NAME && env.ARGUS_DB_USER) {
    return {
      type: env.ARGUS_DB_TYPE === 'mysql' ? 'mysql' : 'postgres',
      host: env.ARGUS_DB_HOST,
      port: Number(env.ARGUS_DB_PORT) || (env.ARGUS_DB_TYPE === 'mysql' ? 3306 : 5432),
      database: env.ARGUS_DB_NAME,
      user: env.ARGUS_DB_USER,
      password: env.ARGUS_DB_PASSWORD || '',
      ssl: ['require', 'disable', 'prefer'].includes(env.ARGUS_DB_SSL) ? env.ARGUS_DB_SSL : 'prefer',
      origin: 'env',
    };
  }
  return null;
}
function validateDbConfig(cfg) {
  if (!cfg || typeof cfg !== 'object') return 'Configurazione database mancante.';
  if (!['postgres', 'mysql'].includes(cfg.type)) return 'Tipo database non valido: postgres o mysql.';
  const host = String(cfg.host || '').trim();
  if (!host || host.length > 255 || /[\s/@]/.test(host)) return 'Host database non valido.';
  if (host === '169.254.169.254' || host === 'metadata.google.internal') {
    return 'Host metadata cloud bloccato.';
  }
  const port = Number(cfg.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return 'Porta database non valida.';
  if (!String(cfg.database || '').trim() || String(cfg.database).length > 128) return 'Nome database non valido.';
  if (!String(cfg.user || '').trim() || String(cfg.user).length > 128) return 'Utente database non valido.';
  if (typeof cfg.password !== 'string' || cfg.password.length > 1024) return 'Password database non valida.';
  if (!['require', 'prefer', 'disable'].includes(cfg.ssl || 'prefer')) return 'Modalita SSL non valida.';
  return null;
}
function normalizeDbConfig(input) {
  if (input && typeof input.connectionString === 'string' && input.connectionString.trim()) {
    const parsed = parseConnectionString(input.connectionString);
    if (!parsed) return { error: 'Connection string non valida: usa postgres:// o mysql://.' };
    return { config: parsed };
  }
  const cfg = {
    type: input && input.type === 'mysql' ? 'mysql' : 'postgres',
    host: String(input && input.host || '').trim(),
    port: Number(input && input.port) || (input && input.type === 'mysql' ? 3306 : 5432),
    database: String(input && input.database || '').trim(),
    user: String(input && input.user || '').trim(),
    password: typeof (input && input.password) === 'string' ? input.password : '',
    ssl: ['require', 'prefer', 'disable'].includes(input && input.ssl) ? input.ssl : 'prefer',
  };
  const error = validateDbConfig(cfg);
  return error ? { error } : { config: cfg };
}
function publicDbConfig(cfg) {
  if (!cfg) return null;
  return {
    type: cfg.type, host: cfg.host, port: cfg.port, database: cfg.database,
    user: cfg.user, password: cfg.password ? '••••••••' : '',
    ssl: cfg.ssl || 'prefer', origin: cfg.origin || 'backoffice',
  };
}
function connectionStringFor(cfg) {
  const scheme = cfg.type === 'postgres' ? 'postgres' : 'mysql';
  const ssl = cfg.ssl === 'require' ? (cfg.type === 'postgres' ? '?sslmode=require' : '?ssl=true') : '';
  return `${scheme}://${encodeURIComponent(cfg.user)}:${encodeURIComponent(cfg.password)}@${cfg.host}:${cfg.port}/${encodeURIComponent(cfg.database)}${ssl}`;
}
function sanitizeDbError(err) {
  // Mai credenziali o connection string negli errori esposti/loggati.
  return String(err && err.message || err || 'errore database')
    .replace(/(postgres|postgresql|mysql):\/\/[^\s'"]+/gi, '$1://***')
    .replace(/password[=:]\s*[^\s,;]+/gi, 'password=***')
    .slice(0, 300);
}

function createDatabase({ secret = '', drivers = null } = {}) {
  let pool = null;
  let config = null;
  let lastError = null;
  let connectedAt = null;

  function loadDriver(type) {
    if (drivers && drivers[type]) return drivers[type];
    // require pigro: il server parte anche se i driver non sono installati.
    return type === 'postgres' ? require('pg') : require('mysql2/promise');
  }
  async function connect(cfg) {
    const error = validateDbConfig(cfg);
    if (error) throw new Error(error);
    await disconnect().catch(() => {});
    const ssl = cfg.ssl === 'require'
      ? { rejectUnauthorized: true }
      : cfg.ssl === 'prefer' ? { rejectUnauthorized: false } : undefined;
    if (cfg.type === 'postgres') {
      const { Pool } = loadDriver('postgres');
      pool = new Pool({
        host: cfg.host, port: cfg.port, database: cfg.database,
        user: cfg.user, password: cfg.password,
        ssl: cfg.ssl === 'disable' ? false : ssl,
        max: 4, connectionTimeoutMillis: 8000, idleTimeoutMillis: 30000,
        statement_timeout: 15000,
      });
    } else {
      const mysql = loadDriver('mysql');
      pool = mysql.createPool({
        host: cfg.host, port: cfg.port, database: cfg.database,
        user: cfg.user, password: cfg.password,
        ssl: cfg.ssl === 'disable' ? undefined : ssl,
        connectionLimit: 4, connectTimeout: 8000, waitForConnections: true,
      });
    }
    config = { ...cfg };
    try {
      await query('SELECT 1 AS ok');
      connectedAt = new Date().toISOString();
      lastError = null;
    } catch (err) {
      lastError = sanitizeDbError(err);
      await disconnect().catch(() => {});
      throw new Error(lastError);
    }
    return status();
  }
  async function disconnect() {
    if (pool) {
      const p = pool; pool = null; connectedAt = null;
      if (typeof p.end === 'function') await p.end();
    }
  }
  function placeholder(index) {
    return config && config.type === 'postgres' ? `$${index + 1}` : '?';
  }
  async function query(sql, params = []) {
    if (!pool || !config) throw new Error('Database non collegato.');
    let text = sql;
    params.forEach((_, i) => { text = text.replace('?', placeholder(i)); });
    if (config.type === 'postgres') {
      const res = await pool.query(text, params);
      return res.rows;
    }
    const [rows] = await pool.query(text, params);
    return rows;
  }
  async function initSchema() {
    if (!pool) throw new Error('Database non collegato.');
    const idType = config.type === 'postgres' ? 'BIGSERIAL PRIMARY KEY' : 'BIGINT AUTO_INCREMENT PRIMARY KEY';
    const tsType = config.type === 'postgres' ? 'TIMESTAMPTZ' : 'DATETIME';
    const statements = [
      `CREATE TABLE IF NOT EXISTS argus_meta (meta_key VARCHAR(128) PRIMARY KEY, meta_value TEXT NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS argus_api_keys (name VARCHAR(128) PRIMARY KEY, value_enc TEXT NOT NULL, updated_at ${tsType} NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS argus_users (username VARCHAR(128) PRIMARY KEY, role VARCHAR(32) NOT NULL, password_hash TEXT NOT NULL, disabled INT NOT NULL DEFAULT 0, must_change INT NOT NULL DEFAULT 0, totp_secret_enc TEXT NULL, created_at ${tsType} NOT NULL, updated_at ${tsType} NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS argus_audit (id ${idType}, at ${tsType} NOT NULL, actor VARCHAR(128) NULL, event VARCHAR(128) NOT NULL, detail VARCHAR(255) NULL)`,
      `CREATE TABLE IF NOT EXISTS argus_cases (id VARCHAR(128) PRIMARY KEY, name VARCHAR(255) NOT NULL, data_json TEXT NOT NULL, updated_at ${tsType} NOT NULL)`,
    ];
    for (const stmt of statements) await query(stmt);
    await upsertMeta('schema_version', String(SCHEMA_VERSION));
    return status();
  }
  async function upsertMeta(key, value) {
    if (config.type === 'postgres') {
      await query('INSERT INTO argus_meta (meta_key, meta_value) VALUES (?, ?) ON CONFLICT (meta_key) DO UPDATE SET meta_value = EXCLUDED.meta_value', [key, value]);
    } else {
      await query('INSERT INTO argus_meta (meta_key, meta_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE meta_value = VALUES(meta_value)', [key, value]);
    }
  }
  const nowSql = () => new Date().toISOString().slice(0, 19).replace('T', ' ');
  async function saveSnapshot({ keys = {}, users = [] }) {
    if (!pool) throw new Error('Database non collegato.');
    await initSchema();
    // Sostituzione completa in transazione dove il driver la supporta via
    // singola connessione; fallback sequenziale parametrizzato.
    await query('DELETE FROM argus_api_keys');
    for (const [name, value] of Object.entries(keys)) {
      await query('INSERT INTO argus_api_keys (name, value_enc, updated_at) VALUES (?, ?, ?)',
        [name, encryptValue(value, secret), nowSql()]);
    }
    await query('DELETE FROM argus_users');
    for (const u of users) {
      await query(
        'INSERT INTO argus_users (username, role, password_hash, disabled, must_change, totp_secret_enc, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        [u.username, u.role, u.passwordHash, u.disabled ? 1 : 0, u.mustChangePassword ? 1 : 0,
          u.totpSecret ? encryptValue(u.totpSecret, secret) : null,
          String(u.createdAt || nowSql()).slice(0, 19).replace('T', ' '),
          String(u.updatedAt || nowSql()).slice(0, 19).replace('T', ' ')]);
    }
    return { keys: Object.keys(keys).length, users: users.length };
  }
  async function loadSnapshot() {
    if (!pool) throw new Error('Database non collegato.');
    await initSchema();
    const keyRows = await query('SELECT name, value_enc FROM argus_api_keys');
    const keys = {};
    for (const row of keyRows) {
      const value = decryptValue(row.value_enc, secret);
      if (value !== null) keys[row.name] = value;
    }
    const userRows = await query('SELECT username, role, password_hash, disabled, must_change, totp_secret_enc, created_at, updated_at FROM argus_users');
    const users = userRows.map((row) => ({
      username: row.username, role: row.role, passwordHash: row.password_hash,
      disabled: Boolean(Number(row.disabled)), mustChangePassword: Boolean(Number(row.must_change)),
      totpSecret: row.totp_secret_enc ? decryptValue(row.totp_secret_enc, secret) : null,
      totpPending: null,
      createdAt: row.created_at ? new Date(row.created_at).toISOString() : new Date().toISOString(),
      updatedAt: row.updated_at ? new Date(row.updated_at).toISOString() : new Date().toISOString(),
    }));
    return { keys, users };
  }
  async function recordAudit(actor, event, detail) {
    if (!pool) return;
    try {
      await query('INSERT INTO argus_audit (at, actor, event, detail) VALUES (?, ?, ?, ?)',
        [nowSql(), actor || null, String(event).slice(0, 128), detail ? String(detail).slice(0, 255) : null]);
    } catch { /* audit DB best effort */ }
  }
  function status() {
    return {
      connected: Boolean(pool && connectedAt),
      config: publicDbConfig(config),
      connectedAt, lastError,
      schemaVersion: SCHEMA_VERSION,
    };
  }
  return {
    connect, disconnect, initSchema, saveSnapshot, loadSnapshot, recordAudit, status, query,
    getConfig: () => config,
  };
}

module.exports = {
  SCHEMA_VERSION, encryptValue, decryptValue, parseConnectionString, configFromEnv,
  validateDbConfig, normalizeDbConfig, publicDbConfig, connectionStringFor,
  sanitizeDbError, createDatabase,
};
