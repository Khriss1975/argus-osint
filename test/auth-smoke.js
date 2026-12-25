'use strict';

/**
 * Test standalone per lib/auth.js e scripts/hash-password.js.
 * Esecuzione: node test/auth-smoke.js   (exit code != 0 se qualcosa fallisce)
 */

const assert = require('node:assert');
const crypto = require('node:crypto');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

const auth = require('../lib/auth');
const {
  ROLES,
  ADMIN_ONLY,
  normalizeUsername,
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
  securityStatus,
} = auth;

// Cattura i warning per verificare che non contengano mai segreti.
const warnings = [];
const originalWarn = console.warn;
console.warn = (...args) => warnings.push(args.join(' '));

let passed = 0;
const failures = [];
function test(name, fn) {
  try {
    fn();
    passed += 1;
  } catch (err) {
    failures.push(`${name}: ${err.message}`);
  }
}

const ANALYST_PASSWORD = 'passphrase-analista-di-prova';
const analystHash = hashPassword(ANALYST_PASSWORD);
const totpSecret = generateTotpSecret();

// ---------------------------------------------------------------- hash scrypt
test('hashPassword: formato e verifica', () => {
  const stored = hashPassword('una passphrase di prova');
  assert.match(stored, /^scrypt\$16384\$8\$1\$[A-Za-z0-9+/]+={0,2}\$[A-Za-z0-9+/]+={0,2}$/);
  assert.strictEqual(isValidPasswordHash(stored), true);
  assert.strictEqual(verifyPassword('una passphrase di prova', stored), true);
  assert.strictEqual(verifyPassword('passphrase sbagliata', stored), false);
  assert.notStrictEqual(hashPassword('una passphrase di prova'), stored); // salt casuale
});

test('hashPassword/verifyPassword: limiti e input malformati', () => {
  assert.throws(() => hashPassword(''), RangeError);
  assert.throws(() => hashPassword('x'.repeat(1025)), RangeError);
  assert.throws(() => hashPassword(42), TypeError);
  assert.strictEqual(verifyPassword('x'.repeat(1025), analystHash), false);
  assert.strictEqual(verifyPassword(null, analystHash), false);
  for (const bad of ['', 'plaintext', 'scrypt$16384$8$1$solo-salt', 'bcrypt$10$abc$def', null, 42]) {
    assert.strictEqual(isValidPasswordHash(bad), false);
    assert.strictEqual(verifyPassword(ANALYST_PASSWORD, bad), false);
  }
  // Parametri assurdi (DoS) rifiutati prima di qualsiasi calcolo.
  const salt = Buffer.alloc(16).toString('base64');
  const hash = Buffer.alloc(64).toString('base64');
  assert.strictEqual(isValidPasswordHash(`scrypt$1073741824$8$1$${salt}$${hash}`), false);
  assert.strictEqual(isValidPasswordHash(`scrypt$1000$8$1$${salt}$${hash}`), false); // N non potenza di 2
});

test('verifyPassword: hash manomesso e password unicode', () => {
  const parts = analystHash.split('$');
  parts[5] = (parts[5][0] === 'A' ? 'B' : 'A') + parts[5].slice(1);
  assert.strictEqual(verifyPassword(ANALYST_PASSWORD, parts.join('$')), false);
  const unicode = hashPassword('pässwörd-🔐-lunga');
  assert.strictEqual(verifyPassword('pässwörd-🔐-lunga', unicode), true);
});

// --------------------------------------------------------------------- base32
test('base32: vettori RFC 4648 e roundtrip', () => {
  const vectors = [
    ['', ''],
    ['f', 'MY======'],
    ['fo', 'MZXQ===='],
    ['foo', 'MZXW6==='],
    ['foob', 'MZXW6YQ='],
    ['fooba', 'MZXW6YTB'],
    ['foobar', 'MZXW6YTBOI======'],
  ];
  for (const [plain, encoded] of vectors) {
    assert.strictEqual(base32Encode(Buffer.from(plain, 'utf8')), encoded);
    if (plain) assert.strictEqual(base32Decode(encoded).toString('utf8'), plain);
  }
  const random = crypto.randomBytes(37);
  assert.deepStrictEqual(base32Decode(base32Encode(random)), random);
  // Ingresso tollerante: minuscole, spazi, niente padding.
  assert.strictEqual(base32Decode('mzxw6 ytb').toString('utf8'), 'fooba');
  assert.strictEqual(base32Decode('MZXW6YT!'), null);
  assert.strictEqual(base32Decode('A'), null); // lunghezza impossibile
  assert.strictEqual(base32Decode(''), null);
  assert.strictEqual(base32Decode(42), null);
});

// ----------------------------------------------------------------------- TOTP
test('TOTP: vettori RFC 6238 (SHA1, 6 cifre)', () => {
  // Secret ASCII "12345678901234567890" dei vettori RFC.
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  assert.strictEqual(totpCode(secret, 59000), '287082');
  assert.strictEqual(totpCode(secret, 1111111109000), '081804');
  assert.strictEqual(totpCode(secret, 1234567890000), '005924');
  assert.strictEqual(verifyTotp(secret, '287082', { now: 59000, window: 0 }), true);
  assert.strictEqual(verifyTotp(secret, '287 082', { now: 59000, window: 0 }), true);
  assert.strictEqual(verifyTotp(secret, '000000', { now: 59000, window: 0 }), false);
  assert.strictEqual(verifyTotp(secret, '28708', { now: 59000 }), false);
  assert.strictEqual(verifyTotp('non-base32!', '287082', { now: 59000 }), false);
});

test('TOTP: finestra di validita\' e counter', () => {
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  // Codice del passo 1 (t=59s) presentato nel passo 2 (t=89s).
  assert.strictEqual(verifyTotp(secret, '287082', { now: 89000, window: 1 }), true);
  assert.strictEqual(verifyTotp(secret, '287082', { now: 89000, window: 0 }), false);
  assert.strictEqual(matchTotpCounter(secret, '287082', { now: 89000, window: 1 }), 1);
  assert.strictEqual(matchTotpCounter(secret, '999999', { now: 89000, window: 1 }), null);
});

test('TOTP: replay guard e potatura', () => {
  const guard = createTotpReplayGuard();
  const now = 10 * 30000;
  assert.strictEqual(guard.checkAndMark('Admin', 10, now), true);
  assert.strictEqual(guard.checkAndMark('admin', 10, now), false); // replay
  assert.strictEqual(guard.checkAndMark('altro', 10, now), true); // chiave per-utente
  assert.strictEqual(guard.has('admin', 10), true);
  assert.strictEqual(guard.checkAndMark('admin', -1, now), false);
  assert.strictEqual(guard.size(), 2);
  assert.strictEqual(guard.prune((10 + 11) * 30000), 2); // voci scadute
  assert.strictEqual(guard.size(), 0);
});

test('TOTP: generazione secret e URL otpauth', () => {
  assert.match(totpSecret, /^[A-Z2-7]{32}$/); // 20 byte, senza padding
  assert.strictEqual(base32Decode(totpSecret).length, 20);
  assert.strictEqual(generateTotpSecret(10).length, 16);
  assert.throws(() => generateTotpSecret(9), RangeError);
  const url = new URL(otpauthUrl({ issuer: 'ARGUS', account: 'capo', secret: totpSecret }));
  assert.strictEqual(url.protocol, 'otpauth:');
  assert.strictEqual(url.searchParams.get('secret'), totpSecret);
  assert.strictEqual(url.searchParams.get('issuer'), 'ARGUS');
  assert.strictEqual(url.searchParams.get('algorithm'), 'SHA1');
  assert.strictEqual(url.searchParams.get('digits'), '6');
  assert.strictEqual(url.searchParams.get('period'), '30');
  assert.throws(() => otpauthUrl({ account: '', secret: totpSecret }), TypeError);
  assert.throws(() => otpauthUrl({ account: 'capo', secret: 'debole' }), TypeError);
});

// ------------------------------------------------------------- utenti da JSON
test('parseArgusUsers: voci valide, normalizzazione, duplicati', () => {
  const env = {
    ARGUS_USERS_JSON: JSON.stringify([
      { username: '  MARIO ', role: 'Analyst', passwordHash: analystHash },
      { username: 'mario', role: 'observer', passwordHash: analystHash }, // duplicato
      { username: 'luisa', role: 'observer', passwordHash: analystHash },
    ]),
  };
  assert.deepStrictEqual(parseArgusUsers(env), [
    { username: 'mario', role: 'analyst', passwordHash: analystHash },
    { username: 'luisa', role: 'observer', passwordHash: analystHash },
  ]);
});

test('parseArgusUsers: input invalidi ignorati senza far trapelare segreti', () => {
  assert.deepStrictEqual(parseArgusUsers({ ARGUS_USERS_JSON: '{json rotto marker-segreto' }), []);
  assert.deepStrictEqual(parseArgusUsers({ ARGUS_USERS_JSON: '{"non":"array"}' }), []);
  assert.deepStrictEqual(parseArgusUsers({}), []);
  const env = {
    ARGUS_USERS_JSON: JSON.stringify([
      'non-un-oggetto',
      { username: 'ok', role: 'superuser', passwordHash: analystHash },
      { username: 'ok2', role: 'analyst', password: 'marker-password-in-chiaro' },
      { username: 'ok3', role: 'analyst', passwordHash: 'marker-hash-non-valido' },
      { username: 'nome non valido!', role: 'analyst', passwordHash: analystHash },
      { username: 'valido', role: 'observer', passwordHash: analystHash },
    ]),
  };
  assert.deepStrictEqual(
    parseArgusUsers(env).map((user) => user.username),
    ['valido']
  );
});

test('parseArgusUsers: username admin riservato se APP_PASSWORD e\' attiva', () => {
  const env = {
    APP_PASSWORD: 'password-admin-di-prova',
    ARGUS_USERS_JSON: JSON.stringify([
      { username: 'admin', role: 'observer', passwordHash: analystHash },
      { username: 'mario', role: 'analyst', passwordHash: analystHash },
    ]),
  };
  assert.deepStrictEqual(
    parseArgusUsers(env).map((user) => user.username),
    ['mario']
  );
});

test('normalizeUsername', () => {
  assert.strictEqual(normalizeUsername('  Mario.Rossi '), 'mario.rossi');
  assert.strictEqual(normalizeUsername('a'), 'a');
  assert.strictEqual(normalizeUsername('-mario'), null);
  assert.strictEqual(normalizeUsername('mario rossi'), null);
  assert.strictEqual(normalizeUsername(''), null);
  assert.strictEqual(normalizeUsername(null), null);
});

// -------------------------------------------------------------- authenticate
const usersJson = JSON.stringify([
  { username: 'mario', role: 'analyst', passwordHash: analystHash },
  { username: 'luisa', role: 'observer', passwordHash: analystHash },
  { username: 'boss', role: 'admin', passwordHash: analystHash },
]);

test('authenticate: admin via APP_PASSWORD (compatibilita\')', () => {
  const env = { APP_PASSWORD: 'password-admin-di-prova' };
  assert.deepStrictEqual(authenticate({ username: 'admin', password: 'password-admin-di-prova' }, env), {
    ok: true,
    user: { username: 'admin', role: 'admin' },
    error: null,
    code: null,
  });
  assert.strictEqual(
    authenticate({ username: 'ADMIN', password: 'password-admin-di-prova' }, env).ok,
    true
  );
  const custom = { APP_PASSWORD: 'password-admin-di-prova', ARGUS_ADMIN_USERNAME: 'Capo' };
  assert.deepStrictEqual(
    authenticate({ username: 'capo', password: 'password-admin-di-prova' }, custom).user,
    { username: 'capo', role: 'admin' }
  );
  assert.strictEqual(
    authenticate({ username: 'admin', password: 'password-admin-di-prova' }, custom).ok,
    false
  );
});

test('authenticate: utenti JSON per ruolo', () => {
  const env = { ARGUS_USERS_JSON: usersJson };
  assert.deepStrictEqual(authenticate({ username: 'mario', password: ANALYST_PASSWORD }, env).user, {
    username: 'mario',
    role: 'analyst',
  });
  assert.deepStrictEqual(authenticate({ username: 'luisa', password: ANALYST_PASSWORD }, env).user, {
    username: 'luisa',
    role: 'observer',
  });
});

test('authenticate: errori generici anti-enumerazione', () => {
  const env = { APP_PASSWORD: 'password-admin-di-prova', ARGUS_USERS_JSON: usersJson };
  const unknown = authenticate({ username: 'inesistente', password: 'qualsiasi' }, env);
  const wrongJson = authenticate({ username: 'mario', password: 'sbagliata' }, env);
  const wrongAdmin = authenticate({ username: 'admin', password: 'sbagliata' }, env);
  const malformed = authenticate({ username: 42, password: null }, env);
  const unconfigured = authenticate({ username: 'admin', password: 'qualsiasi' }, {});
  for (const result of [unknown, wrongJson, wrongAdmin, malformed, unconfigured]) {
    assert.deepStrictEqual(result, {
      ok: false,
      user: null,
      error: 'Credenziali non valide.',
      code: 'invalid_credentials',
    });
  }
});

test('authenticate: TOTP obbligatorio solo per gli admin, con anti-replay', () => {
  const env = {
    APP_PASSWORD: 'password-admin-di-prova',
    ARGUS_USERS_JSON: usersJson,
    ARGUS_TOTP_SECRET: totpSecret,
  };
  const guard = createTotpReplayGuard();
  const code = totpCode(totpSecret);

  const missing = authenticate({ username: 'admin', password: 'password-admin-di-prova' }, env, guard);
  assert.strictEqual(missing.ok, false);
  assert.strictEqual(missing.code, 'totp_required');

  // Codice certamente sbagliato: diverso da tutti quelli nella finestra.
  const validNow = new Set([
    totpCode(totpSecret, Date.now() - 30000),
    code,
    totpCode(totpSecret, Date.now() + 30000),
  ]);
  const wrongCode = ['000000', '000001', '000002', '000003'].find((c) => !validNow.has(c));
  const wrong = authenticate(
    { username: 'admin', password: 'password-admin-di-prova', totp: wrongCode },
    env,
    guard
  );
  assert.strictEqual(wrong.ok, false);
  assert.strictEqual(wrong.code, 'totp_invalid');

  assert.strictEqual(
    authenticate({ username: 'admin', password: 'password-admin-di-prova', totp: code }, env, guard).ok,
    true
  );
  const replay = authenticate(
    { username: 'admin', password: 'password-admin-di-prova', totp: code },
    env,
    guard
  );
  assert.strictEqual(replay.ok, false);
  assert.strictEqual(replay.code, 'totp_invalid');

  // Admin da JSON: stesso obbligo, stesso secret globale.
  assert.strictEqual(
    authenticate({ username: 'boss', password: ANALYST_PASSWORD }, env, createTotpReplayGuard()).code,
    'totp_required'
  );
  assert.strictEqual(
    authenticate(
      { username: 'boss', password: ANALYST_PASSWORD, totp: totpCode(totpSecret) },
      env,
      createTotpReplayGuard()
    ).ok,
    true
  );

  // Analyst e observer: nessun TOTP richiesto (limite documentato).
  assert.strictEqual(authenticate({ username: 'mario', password: ANALYST_PASSWORD }, env, guard).ok, true);
  assert.strictEqual(authenticate({ username: 'luisa', password: ANALYST_PASSWORD }, env, guard).ok, true);
});

test('authenticate: secret TOTP malformato chiude i login admin, non gli altri', () => {
  const env = {
    APP_PASSWORD: 'password-admin-di-prova',
    ARGUS_USERS_JSON: usersJson,
    ARGUS_TOTP_SECRET: 'questo-non-e-base32!',
  };
  const admin = authenticate(
    { username: 'admin', password: 'password-admin-di-prova', totp: '123456' },
    env,
    createTotpReplayGuard()
  );
  assert.strictEqual(admin.ok, false);
  assert.strictEqual(admin.code, 'totp_invalid');
  assert.strictEqual(authenticate({ username: 'mario', password: ANALYST_PASSWORD }, env).ok, true);
});

// ------------------------------------------------------------------- sessioni
const SESSION_SECRET = 'secret-di-sessione-di-prova-lungo';

function craftToken(payload, secret) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(body, 'utf8').digest('base64url');
  return `${body}.${sig}`;
}

test('sessioni: roundtrip e campi payload', () => {
  const token = makeSession({ username: 'Mario', role: 'analyst' }, SESSION_SECRET, 60000);
  const payload = verifySession(token, SESSION_SECRET);
  assert.strictEqual(payload.sub, 'mario');
  assert.strictEqual(payload.role, 'analyst');
  assert.strictEqual(payload.exp - payload.iat, 60000);
  assert.match(payload.n, /^[A-Za-z0-9_-]{8,128}$/);
  assert.deepStrictEqual(Object.keys(payload).sort(), ['exp', 'iat', 'mustChangePassword', 'n', 'role', 'sub']);
  // Anche la forma {sub, role} e' accettata.
  assert.strictEqual(verifySession(makeSession({ sub: 'luisa', role: 'observer' }, SESSION_SECRET), SESSION_SECRET).sub, 'luisa');
});

test('sessioni: manomissione, secret sbagliato, scadenza, ruolo invalido', () => {
  const token = makeSession({ username: 'mario', role: 'analyst' }, SESSION_SECRET, 60000);
  const [body, sig] = token.split('.');
  // Manometti il primo carattere: l'ultimo carattere base64url puo' contenere
  // bit di padding e decodificare nella stessa firma (test instabile).
  const tamperedSig = `${body}.${sig.startsWith('A') ? 'B' : 'A'}${sig.slice(1)}`;
  assert.strictEqual(verifySession(tamperedSig, SESSION_SECRET), null);
  const forgedBody = Buffer.from(
    JSON.stringify({ sub: 'mario', role: 'admin', iat: Date.now(), exp: Date.now() + 60000, n: 'abcdefgh1234' }),
    'utf8'
  ).toString('base64url');
  assert.strictEqual(verifySession(`${forgedBody}.${sig}`, SESSION_SECRET), null);
  assert.strictEqual(verifySession(token, 'altro-secret-di-sessione-lungo'), null);
  assert.strictEqual(verifySession('non-un-token', SESSION_SECRET), null);
  assert.strictEqual(verifySession(null, SESSION_SECRET), null);
  assert.strictEqual(verifySession(token, 'corto'), null);

  const now = Date.now();
  const expired = craftToken(
    { sub: 'mario', role: 'analyst', iat: now - 120000, exp: now - 60000, n: 'abcdefgh1234' },
    SESSION_SECRET
  );
  assert.strictEqual(verifySession(expired, SESSION_SECRET), null);
  const badRole = craftToken(
    { sub: 'mario', role: 'superuser', iat: now, exp: now + 60000, n: 'abcdefgh1234' },
    SESSION_SECRET
  );
  assert.strictEqual(verifySession(badRole, SESSION_SECRET), null);
  const future = craftToken(
    { sub: 'mario', role: 'analyst', iat: now + 3600000, exp: now + 7200000, n: 'abcdefgh1234' },
    SESSION_SECRET
  );
  assert.strictEqual(verifySession(future, SESSION_SECRET), null);
});

test('sessioni: revoche per logout e potatura', () => {
  const revocations = createSessionRevocations();
  const token = makeSession({ username: 'mario', role: 'analyst' }, SESSION_SECRET, 60000);
  const payload = verifySession(token, SESSION_SECRET);
  assert.strictEqual(revocations.isRevoked(payload), false);
  assert.strictEqual(revocations.add(payload), true);
  assert.strictEqual(revocations.isRevoked(payload), true);
  assert.strictEqual(revocations.isRevoked(token), true);
  assert.strictEqual(verifySession(token, SESSION_SECRET, { revocations }), null);
  // Senza la lista passata, il token resta formalmente valido: la revoca
  // va collegata in server.js, non e' magica.
  assert.notStrictEqual(verifySession(token, SESSION_SECRET), null);
  assert.strictEqual(revocations.add('n-non-valido!'), false);
  assert.strictEqual(revocations.add('abcdefgh1234', Date.now() + 1000), true);
  assert.strictEqual(revocations.size(), 2);
  assert.strictEqual(revocations.prune(Date.now() + 120000), 2);
  assert.strictEqual(revocations.size(), 0);
});

test('makeSession: input invalidi lanciano', () => {
  assert.throws(() => makeSession({ username: 'mario', role: 'analyst' }, 'corto'), TypeError);
  assert.throws(() => makeSession({ username: 'nome invalido!', role: 'analyst' }, SESSION_SECRET), TypeError);
  assert.throws(() => makeSession({ username: 'mario', role: 'superuser' }, SESSION_SECRET), TypeError);
});

// ------------------------------------------------------------------- permessi
test('canAccess: matrice observer/analyst/admin', () => {
  const cases = [
    // [ruolo, metodo, pathname, atteso]
    ['admin', 'GET', '/api/security/status', true],
    ['admin', 'POST', '/api/ai/chat', true],
    ['admin', 'DELETE', '/api/qualsiasi', true],
    ['admin', 'GET', '/api/security/config', true],
    ['analyst', 'POST', '/api/ai/chat', true],
    ['analyst', 'POST', '/api/defense/rules', true],
    ['analyst', 'DELETE', '/api/qualsiasi', true],
    ['analyst', 'GET', '/api/security/config', false], // ADMIN_ONLY
    ['analyst', 'POST', '/api/security/config', false],
    ['observer', 'GET', '/api/security/status', true],
    ['observer', 'GET', '/api/geocode', true],
    ['observer', 'GET', '/api/ai/models', true],
    ['observer', 'HEAD', '/api/search', true],
    ['observer', 'POST', '/api/search', true],
    ['observer', 'POST', '/api/cyber', true],
    ['observer', 'POST', '/api/companies', true],
    ['observer', 'POST', '/api/geo', true],
    ['observer', 'POST', '/api/media/verify', true],
    ['observer', 'POST', '/api/social/search', true],
    ['observer', 'POST', '/api/social/correlate', true],
    ['observer', 'POST', '/api/defense/ip', true],
    ['observer', 'POST', '/api/defense/analyze-log', true],
    ['observer', 'POST', '/api/exposure/email', true],
    ['observer', 'POST', '/api/exposure/password-range', true],
    ['observer', 'POST', '/api/exposure/domain', true],
    ['observer', 'POST', '/api/exposure/mentions', true],
    ['observer', 'POST', '/api/logout', true],
    ['observer', 'POST', '/api/ai/chat', false],
    ['observer', 'GET', '/api/ai/chat', false],
    ['observer', 'POST', '/api/defense/rules', false],
    ['observer', 'POST', '/api/security/status', false],
    ['observer', 'GET', '/api/security/config', false],
    ['observer', 'POST', '/api/exposure', false], // serve un segmento
    ['observer', 'POST', '/api/exposure/', false],
    ['observer', 'POST', '/api/sconosciuta', false],
    ['observer', 'PUT', '/api/search', false],
    ['observer', 'DELETE', '/api/search', false],
    ['observer', 'POST', '/api/search?x=1', true], // query ignorata
    ['observer', 'POST', '/api/exposure/../ai/chat', false], // traversal
    ['observer', 'POST', '/api/%2e%2e/ai/chat', false],
    ['superuser', 'GET', '/api/search', false],
    [null, 'GET', '/api/search', false],
    ['observer', null, '/api/search', false],
    ['observer', 'GET', 'api/search', false], // deve iniziare con /
    ['observer', 'GET', null, false],
  ];
  for (const [role, method, pathname, expected] of cases) {
    assert.strictEqual(
      canAccess(role, method, pathname),
      expected,
      `canAccess(${role}, ${method}, ${pathname})`
    );
  }
  assert.deepStrictEqual([...ROLES], ['admin', 'analyst', 'observer']);
  assert.deepStrictEqual([...ADMIN_ONLY], ['/api/security/config', '/api/backoffice']);
});

// -------------------------------------------------------------- securityStatus
test('securityStatus: solo booleani/conteggi, nessun segreto', () => {
  const env = {
    APP_PASSWORD: 'marker-password-admin',
    ARGUS_USERS_JSON: usersJson,
    ARGUS_TOTP_SECRET: totpSecret,
    ARGUS_SESSION_TTL_HOURS: '12',
  };
  const status = securityStatus(env);
  assert.deepStrictEqual(Object.keys(status).sort(), [
    'additionalUsers',
    'appPasswordConfigured',
    'cookie',
    'loginRateLimit',
    'roles',
    'sessionTtlHours',
    'totpConfigured',
  ]);
  assert.strictEqual(status.appPasswordConfigured, true);
  assert.strictEqual(status.totpConfigured, true);
  assert.strictEqual(status.additionalUsers, 3);
  assert.deepStrictEqual(status.roles, { admin: 2, analyst: 1, observer: 1 }); // APP_PASSWORD + boss
  assert.strictEqual(status.sessionTtlHours, 12);
  assert.strictEqual(status.loginRateLimit, '8 tentativi falliti/10 minuti per IP');
  assert.strictEqual(status.cookie, 'HttpOnly; SameSite=Lax; Secure su HTTPS');
  const serialized = JSON.stringify(status);
  for (const secret of ['marker-password-admin', totpSecret, analystHash, ANALYST_PASSWORD]) {
    assert.strictEqual(serialized.includes(secret), false);
  }

  const empty = securityStatus({});
  assert.deepStrictEqual(empty.roles, { admin: 0, analyst: 0, observer: 0 });
  assert.strictEqual(empty.appPasswordConfigured, false);
  assert.strictEqual(empty.totpConfigured, false);
  assert.strictEqual(empty.additionalUsers, 0);
  assert.strictEqual(empty.sessionTtlHours, 8);

  // Secret TOTP presente ma malformato: risulta non configurato.
  assert.strictEqual(securityStatus({ ARGUS_TOTP_SECRET: 'non-base32!' }).totpConfigured, false);
  assert.strictEqual(securityStatus({ ARGUS_SESSION_TTL_HOURS: 'abc' }).sessionTtlHours, 8);
  assert.strictEqual(securityStatus({ ARGUS_SESSION_TTL_HOURS: '999' }).sessionTtlHours, 168);
});

// ------------------------------------------------------------------------ CLI
const cliPath = path.join(__dirname, '..', 'scripts', 'hash-password.js');

test('CLI --stdin: stampa hash ed esempio JSON senza la password', () => {
  const password = 'password-cli-di-prova-lunga';
  const output = execFileSync(
    process.execPath,
    [cliPath, '--stdin', '--username', 'Mario', '--role', 'observer'],
    { input: `${password}\n`, encoding: 'utf8' }
  );
  assert.strictEqual(output.includes(password), false);
  const [hashLine, jsonLine] = output.trim().split('\n');
  assert.strictEqual(isValidPasswordHash(hashLine), true);
  assert.strictEqual(verifyPassword(password, hashLine), true);
  const example = JSON.parse(jsonLine);
  assert.deepStrictEqual(example, { username: 'mario', role: 'observer', passwordHash: hashLine });
});

test('CLI: password come argomento rifiutata e mai riecheggiata', () => {
  const marker = 'marker-password-in-argv';
  const result = spawnSync(process.execPath, [cliPath, marker], { encoding: 'utf8' });
  assert.strictEqual(result.status, 2);
  assert.strictEqual(`${result.stdout}${result.stderr}`.includes(marker), false);
  assert.match(result.stderr, /--stdin/);
});

test('CLI: senza argomenti spiega l\'uso; --help esce con 0', () => {
  const noArgs = spawnSync(process.execPath, [cliPath], { encoding: 'utf8' });
  assert.strictEqual(noArgs.status, 2);
  assert.match(noArgs.stdout, /--stdin/);
  assert.match(noArgs.stdout, /--totp-secret/);
  const help = spawnSync(process.execPath, [cliPath, '--help'], { encoding: 'utf8' });
  assert.strictEqual(help.status, 0);
});

test('CLI --totp-secret: secret base32 e URL otpauth coerenti', () => {
  const output = execFileSync(process.execPath, [cliPath, '--totp-secret', '--account', 'capo'], {
    encoding: 'utf8',
  });
  const [secretLine, urlLine] = output.trim().split('\n');
  assert.match(secretLine, /^[A-Z2-7]{32}$/);
  const url = new URL(urlLine);
  assert.strictEqual(url.searchParams.get('secret'), secretLine);
  assert.strictEqual(url.searchParams.get('issuer'), 'ARGUS');
});

// --------------------------------------------------------------------- esito
console.warn = originalWarn;

test('warning: nessun segreto nei log', () => {
  const joined = warnings.join('\n');
  for (const secret of [
    'marker-segreto',
    'marker-password-in-chiaro',
    'marker-hash-non-valido',
    analystHash,
    ANALYST_PASSWORD,
  ]) {
    assert.strictEqual(joined.includes(secret), false);
  }
  assert.ok(warnings.length > 0, 'i warning difensivi devono essere stati emessi');
});

if (failures.length > 0) {
  console.error(`auth-smoke: ${passed} ok, ${failures.length} FALLITI`);
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exitCode = 1;
} else {
  console.log(`auth-smoke: ${passed} test ok`);
}
