'use strict';
/* Smoke v1.2.1: manuale PDF, pagina separata back office, Omni, database mock. */
const assert = require('node:assert');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const omni = require('../lib/omni');
const databaseLib = require('../lib/database');
const backofficeLib = require('../lib/backoffice');
const authLib = require('../lib/auth');

/* ---- Omni parser + validazione piano ---- */
assert.equal(omni.parseCommand('cerca example.com').actions[0].action, 'search');
assert.equal(omni.parseCommand('webcam vicino a Roma').actions[0].action, 'webcams');
assert.equal(omni.parseCommand('crea caso Verifica fornitore').actions[0].params.name, 'Verifica fornitore');
assert.equal(omni.parseCommand('scarica manuale').actions[0].action, 'download_manual');
assert.equal(omni.parseCommand('apri back office').actions[0].params.panel, 'backoffice');
assert.equal(omni.parseCommand('crea utente mario.rossi come analyst').actions[0].action, 'backoffice_create_user');
assert.equal(omni.parseCommand('analizza ip 8.8.8.8 difesa').actions[0].action, 'defense_ip');
assert.equal(omni.parseCommand('dimmi qualcosa di interessante sul mondo'), null);
let v = omni.validatePlan({ summary: 'x', actions: [{ action: 'shell', params: { cmd: 'id' } }] }, 'admin');
assert.equal(v.ok, false, 'azione fuori allowlist rifiutata');
v = omni.validatePlan({ actions: [{ action: 'backoffice_delete_user', params: { username: 'x' } }] }, 'observer');
assert.equal(v.ok, false, 'observer non puo azioni admin');
v = omni.validatePlan({ actions: [{ action: 'search', params: { query: 'example.com', type: 'domain', evil: 'x' } }] }, 'observer');
assert.equal(v.ok, true);
assert.equal(v.plan.actions[0].params.evil, undefined, 'parametri extra scartati');
v = omni.validatePlan({ actions: [{ action: 'create_case', params: { name: 'Caso' } }] }, 'analyst');
assert.equal(v.plan.requiresConfirmation, true, 'mutazione richiede conferma');

/* ---- Database mock driver ---- */
async function testDatabaseMock() {
  const store = { keys: [], users: [], sql: [] };
  class FakePool {
    async query(text, params) {
      store.sql.push({ text, params });
      if (text.startsWith('SELECT 1')) return { rows: [{ ok: 1 }] };
      if (text.startsWith('DELETE FROM argus_api_keys')) { store.keys = []; return { rows: [] }; }
      if (text.startsWith('DELETE FROM argus_users')) { store.users = []; return { rows: [] }; }
      if (text.startsWith('INSERT INTO argus_api_keys')) {
        store.keys.push({ name: params[0], value_enc: params[1] }); return { rows: [] };
      }
      if (text.startsWith('INSERT INTO argus_users')) {
        store.users.push({
          username: params[0], role: params[1], password_hash: params[2],
          disabled: params[3], must_change: params[4], totp_secret_enc: params[5],
          created_at: params[6], updated_at: params[7],
        });
        return { rows: [] };
      }
      if (text.startsWith('SELECT name, value_enc')) return { rows: store.keys };
      if (text.startsWith('SELECT username')) return { rows: store.users };
      return { rows: [] };
    }
    async end() {}
  }
  const db = databaseLib.createDatabase({
    secret: 'test-encryption-secret',
    drivers: { postgres: { Pool: FakePool } },
  });
  const cfg = databaseLib.normalizeDbConfig({
    connectionString: 'postgres://argus:segreta@db.example.com:5432/argus?sslmode=require',
  }).config;
  assert.equal(cfg.ssl, 'require');
  assert.equal(databaseLib.publicDbConfig(cfg).password, '••••••••');
  assert.ok(!JSON.stringify(databaseLib.publicDbConfig(cfg)).includes('segreta'));
  assert.ok(databaseLib.validateDbConfig({ ...cfg, host: '169.254.169.254' }), 'metadata bloccato');
  await db.connect(cfg);
  await db.initSchema();
  await db.saveSnapshot({
    keys: { HIBP_API_KEY: 'chiave-segreta-test' },
    users: [{
      username: 'mario', role: 'analyst', passwordHash: authLib.hashPassword('password-lunga-test'),
      disabled: false, mustChangePassword: true, totpSecret: 'JBSWY3DPEHPK3PXP',
      createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
    }],
  });
  assert.ok(!JSON.stringify(store).includes('chiave-segreta-test'), 'chiave cifrata nel DB');
  assert.ok(!JSON.stringify(store).includes('JBSWY3DPEHPK3PXP'), 'secret TOTP cifrato nel DB');
  assert.ok(store.sql.every((q) => !q.text.includes('chiave-segreta')), 'query parametrizzate');
  const snap = await db.loadSnapshot();
  assert.equal(snap.keys.HIBP_API_KEY, 'chiave-segreta-test');
  assert.equal(snap.users[0].totpSecret, 'JBSWY3DPEHPK3PXP');
  await db.disconnect();
  // SQL injection: valori sempre parametri, mai interpolati
  const inj = databaseLib.normalizeDbConfig({
    type: 'mysql', host: 'localhost', database: "x'; DROP TABLE users;--", user: 'u', password: 'p',
  });
  assert.ok(inj.config, 'nome DB ostile accettato come dato, parametrizzato a valle');
}

/* ---- Back office store unit ---- */
function testBackofficeUnit() {
  const bo = backofficeLib.createBackoffice({
    env: { APP_PASSWORD: 'admin-pw', HIBP_API_KEY: 'env-key' }, secret: 'segreto-test-lungo',
  });
  assert.equal(bo.getConfig('HIBP_API_KEY'), 'env-key');
  assert.equal(bo.setKey('HIBP_API_KEY', 'runtime-key', 'admin').ok, true);
  assert.equal(bo.getConfig('HIBP_API_KEY'), 'runtime-key', 'runtime sopra env');
  const state = bo.state({ version: '1.2.1', startedAt: new Date().toISOString() });
  assert.ok(!JSON.stringify(state).includes('runtime-key'), 'valore mai riesposto');
  bo.deleteKey('HIBP_API_KEY', 'admin');
  assert.equal(bo.getConfig('HIBP_API_KEY'), 'env-key', 'fallback env dopo delete');
  const created = bo.createUser({ username: 'luigi', password: 'temporanea-lunga-1', role: 'analyst' }, 'admin');
  assert.equal(created.ok, true);
  assert.equal(bo.createUser({ username: 'luigi', password: 'temporanea-lunga-1', role: 'analyst' }, 'admin').ok, false);
  assert.equal(bo.createUser({ username: 'admin', password: 'temporanea-lunga-1', role: 'analyst' }, 'admin').ok, false, 'username env riservato');
  const auth = bo.authenticateRuntime({ username: 'luigi', password: 'temporanea-lunga-1' }, authLib.createTotpReplayGuard());
  assert.equal(auth.ok, true);
  assert.equal(auth.user.mustChangePassword, true);
  assert.equal(bo.changeOwnPassword('luigi', 'temporanea-lunga-1', 'nuova-password-lunga').ok, true);
  assert.equal(bo.runtimeUser('luigi').mustChangePassword, false);
  const setup = bo.totpSetup('luigi', 'admin');
  assert.equal(setup.ok, true);
  const code = authLib.totpCode(setup.secret);
  assert.equal(bo.totpVerify('luigi', code, 'admin', authLib.createTotpReplayGuard()).ok, true);
  const auth2 = bo.authenticateRuntime({ username: 'luigi', password: 'nuova-password-lunga' }, authLib.createTotpReplayGuard());
  assert.equal(auth2.code, 'totp_required');
  // ultimo admin: env admin esiste, crea admin runtime e prova auto-eliminazione
  bo.createUser({ username: 'admin2', password: 'temporanea-lunga-2', role: 'admin' }, 'admin');
  assert.equal(bo.deleteUser('admin2', 'admin2').ok, false, 'auto-eliminazione bloccata');
  const exported = bo.exportConfig('admin');
  assert.ok(exported.envText.includes('ARGUS_USERS_JSON='));
  assert.ok(!exported.envText.includes('nuova-password-lunga'), 'export senza password in chiaro');
}

/* ---- HTTP integration ---- */
async function testHttp() {
  const seen = { hibpKey: null };
  const mock = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.url.startsWith('/hibp/breachedaccount/')) {
      seen.hibpKey = req.headers['hibp-api-key'];
      return res.end(JSON.stringify([{
        Name: 'Adobe', Title: 'Adobe', Domain: 'adobe.com', BreachDate: '2013-10-04',
        DataClasses: ['Email addresses'], Description: 'Storica.', IsVerified: true,
      }]));
    }
    if (req.url === '/hibp/subscription/status') {
      seen.hibpKey = req.headers['hibp-api-key'];
      return res.end(JSON.stringify({ SubscriptionName: 'Test' }));
    }
    res.statusCode = 404;
    return res.end('{}');
  });
  await new Promise((r) => mock.listen(0, '127.0.0.1', r));
  const mockPort = mock.address().port;
  process.env.APP_PASSWORD = 'test-admin-password';
  process.env.SESSION_SECRET = 'test-session-secret-lungo';
  process.env.HIBP_BASE_URL = `http://127.0.0.1:${mockPort}/hibp`;
  delete process.env.HIBP_API_KEY;
  delete process.env.DATABASE_URL;
  const { server } = require('../server');
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const call = async (pathName, { method = 'GET', cookie, csrf, body } = {}) => {
    const res = await fetch(base + pathName, {
      method,
      headers: {
        'Content-Type': 'application/json',
        ...(cookie ? { Cookie: cookie } : {}),
        ...(csrf ? { 'X-ARGUS-CSRF': csrf } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = {};
    try { data = JSON.parse(text); } catch { data = { text }; }
    return { res, data, text };
  };
  try {
    // manuale protetto
    let r = await call('/api/manual.pdf');
    assert.equal(r.res.status, 401, 'manuale senza login rifiutato');
    // login admin
    r = await call('/api/login', { method: 'POST', body: { username: 'admin', password: 'test-admin-password' } });
    assert.equal(r.res.status, 200);
    const adminCookie = r.res.headers.get('set-cookie').split(';')[0];
    const csrf = r.data.csrfToken;
    assert.ok(csrf, 'csrf token al login');
    // manuale scaricabile
    const manualRes = await fetch(base + '/api/manual.pdf', { headers: { Cookie: adminCookie } });
    assert.equal(manualRes.status, 200);
    assert.match(manualRes.headers.get('content-type'), /application\/pdf/);
    assert.match(manualRes.headers.get('content-disposition'), /attachment; filename="ARGUS-manuale-1.3.pdf"/);
    const pdf = Buffer.from(await manualRes.arrayBuffer());
    assert.equal(pdf.subarray(0, 5).toString(), '%PDF-');
    assert.ok(pdf.length > 10000, 'PDF sostanzioso');
    assert.ok(pdf.includes(Buffer.from('Barra Omni')), 'testo manuale presente');
    // home con bottone + omni + ruota dentata, back office NON inline (v1.2.1)
    const home = await (await fetch(base + '/')).text();
    assert.ok(home.includes('Scarica manuale PDF'));
    assert.ok(home.includes('omniPanel'));
    assert.ok(!home.includes('backofficePanel'), 'pannello back office non piu inline in dashboard');
    assert.ok(home.includes('id="backofficeGear"'), 'ruota dentata in topbar');
    assert.ok(home.includes('href="/backoffice"'), 'ruota dentata apre la pagina separata');
    assert.ok(home.includes('aria-label="Back office"'), 'aria-label ruota dentata');
    assert.ok(home.includes('title="Back office"'), 'tooltip ruota dentata');
    // pagina separata: senza login redirect al login con ritorno (deep link)
    let page = await fetch(base + '/backoffice', { redirect: 'manual' });
    assert.equal(page.status, 302, 'back office senza login: redirect');
    assert.equal(page.headers.get('location'), '/?next=%2Fbackoffice');
    page = await fetch(base + '/backoffice.html', { redirect: 'manual' });
    assert.equal(page.status, 302, 'niente bypass statico /backoffice.html senza login');
    // admin: pagina separata completa, refresh/deep link ok
    page = await fetch(base + '/backoffice', { headers: { Cookie: adminCookie } });
    assert.equal(page.status, 200, 'admin apre la pagina back office');
    const boPage = await page.text();
    assert.ok(boPage.includes('A.R.G.U.S.'));
    assert.ok(boPage.includes('Advanced Research &amp; Global Understanding System'));
    assert.ok(boPage.includes('<h1>Back Office</h1>'));
    assert.ok(boPage.includes('Torna alla dashboard'));
    assert.ok(boPage.includes('backofficePanel'));
    assert.ok(boPage.includes('backofficeKeys'));
    assert.ok(boPage.includes('backofficeCreateUser'));
    assert.ok(boPage.includes('backofficeDbForm'));
    assert.ok(boPage.includes('/api/manual.pdf'), 'bottone manuale in pagina back office');
    page = await fetch(base + '/backoffice.html', { headers: { Cookie: adminCookie }, redirect: 'manual' });
    assert.equal(page.status, 302, 'admin: /backoffice.html canonizza su /backoffice');
    assert.equal(page.headers.get('location'), '/backoffice');
    // back office state + CSRF obbligatorio
    r = await call('/api/backoffice/state', { cookie: adminCookie });
    assert.equal(r.res.status, 200);
    assert.equal(r.data.version, '1.3.0');
    assert.ok(r.data.keys.length >= 15);
    assert.ok(r.data.database, 'stato database presente');
    r = await call('/api/backoffice/keys/set', {
      method: 'POST', cookie: adminCookie, body: { name: 'HIBP_API_KEY', value: 'runtime-hibp-key' },
    });
    assert.equal(r.res.status, 403, 'mutazione senza CSRF rifiutata');
    r = await call('/api/backoffice/keys/set', {
      method: 'POST', cookie: adminCookie, csrf, body: { name: 'HIBP_API_KEY', value: 'runtime-hibp-key' },
    });
    assert.equal(r.res.status, 200);
    r = await call('/api/backoffice/state', { cookie: adminCookie });
    assert.ok(!JSON.stringify(r.data).includes('runtime-hibp-key'), 'chiave mai riesposta');
    const hibpState = r.data.keys.find((k) => k.name === 'HIBP_API_KEY');
    assert.equal(hibpState.origin, 'backoffice');
    assert.ok(hibpState.masked.includes('••••'));
    // chiave runtime usata davvero dal connettore esposizione
    r = await call('/api/exposure/email', {
      method: 'POST', cookie: adminCookie, body: { email: 'test@example.com' },
    });
    assert.equal(r.res.status, 200);
    assert.equal(seen.hibpKey, 'runtime-hibp-key', 'connettore usa chiave runtime');
    // test chiave
    r = await call('/api/backoffice/keys/test', {
      method: 'POST', cookie: adminCookie, csrf, body: { name: 'HIBP_API_KEY' },
    });
    assert.equal(r.data.ok, true);
    assert.equal(r.data.tested, true);
    // crea utente, login, cambio obbligatorio
    r = await call('/api/backoffice/users/create', {
      method: 'POST', cookie: adminCookie, csrf,
      body: { username: 'analista1', password: 'temporanea-lunga-9', role: 'analyst' },
    });
    assert.equal(r.res.status, 200);
    r = await call('/api/login', { method: 'POST', body: { username: 'analista1', password: 'temporanea-lunga-9' } });
    assert.equal(r.res.status, 200);
    assert.equal(r.data.user.mustChangePassword, true);
    const userCookie = r.res.headers.get('set-cookie').split(';')[0];
    const userCsrf = r.data.csrfToken;
    r = await call('/api/search', { method: 'POST', cookie: userCookie, body: { query: 'example.com' } });
    assert.equal(r.res.status, 403, 'bloccato finche non cambia password');
    assert.equal(r.data.code, 'must_change_password');
    r = await call('/api/backoffice/state', { cookie: userCookie });
    assert.equal(r.res.status, 403, 'analyst fuori dal back office');
    r = await call('/api/account/change-password', {
      method: 'POST', cookie: userCookie, csrf: userCsrf,
      body: { currentPassword: 'temporanea-lunga-9', newPassword: 'definitiva-lunga-9' },
    });
    assert.equal(r.res.status, 200);
    r = await call('/api/session', { cookie: userCookie });
    assert.equal(r.data.user.mustChangePassword, false);
    // analyst: pagina back office respinta 403 con messaggio e ritorno
    page = await fetch(base + '/backoffice', { headers: { Cookie: userCookie } });
    assert.equal(page.status, 403, 'analyst respinto dalla pagina back office');
    const denied = await page.text();
    assert.ok(denied.includes('riservato agli admin'));
    assert.ok(denied.includes('Torna alla dashboard'));
    assert.ok(!denied.includes('backofficeKeys'), 'nessuna sezione back office ai non-admin');
    // Omni: parser, conferma, permessi
    r = await call('/api/omni/plan', { method: 'POST', cookie: adminCookie, body: { command: 'cerca example.com' } });
    assert.equal(r.data.plan.actions[0].action, 'search');
    r = await call('/api/omni/execute', {
      method: 'POST', cookie: adminCookie,
      body: { plan: { summary: 'x', actions: [{ action: 'create_case', params: { name: 'Caso Omni' } }] } },
    });
    assert.equal(r.res.status, 409, 'mutazione Omni richiede conferma');
    r = await call('/api/omni/execute', {
      method: 'POST', cookie: adminCookie, csrf,
      body: { confirmed: true, plan: { summary: 'x', actions: [{ action: 'create_case', params: { name: 'Caso Omni' } }] } },
    });
    assert.equal(r.res.status, 200);
    assert.equal(r.data.results[0].data.clientAction, 'create_case');
    r = await call('/api/omni/execute', {
      method: 'POST', cookie: userCookie, csrf: userCsrf,
      body: { confirmed: true, plan: { actions: [{ action: 'backoffice_delete_user', params: { username: 'analista1' } }] } },
    });
    assert.equal(r.res.status, 400, 'analyst non esegue azioni admin via Omni');
    r = await call('/api/omni/execute', {
      method: 'POST', cookie: adminCookie, csrf,
      body: { confirmed: true, plan: { actions: [{ action: 'shell', params: { cmd: 'id' } }] } },
    });
    assert.equal(r.res.status, 400, 'piano fuori allowlist rifiutato');
    // export senza audit valori
    r = await call('/api/backoffice/export', {
      method: 'POST', cookie: adminCookie, csrf, body: { confirm: true },
    });
    assert.equal(r.res.status, 200);
    assert.ok(r.data.envText.includes('HIBP_API_KEY=runtime-hibp-key'), 'export per Render con chiave runtime');
    assert.ok(r.data.envText.includes('ARGUS_USERS_JSON='));
    assert.ok(!r.data.envText.includes('definitiva-lunga-9'));
    // database test verso host irraggiungibile: errore onesto, niente credenziali
    r = await call('/api/backoffice/database/test', {
      method: 'POST', cookie: adminCookie, csrf,
      body: { type: 'postgres', host: '127.0.0.1', port: 1, database: 'argus', user: 'u', password: 'segreta-db', ssl: 'disable' },
    });
    assert.equal(r.res.status, 400);
    assert.ok(!JSON.stringify(r.data).includes('segreta-db'), 'password DB mai negli errori');
    // eliminazione chiave runtime
    r = await call('/api/backoffice/keys/delete', {
      method: 'POST', cookie: adminCookie, csrf, body: { name: 'HIBP_API_KEY', confirm: true },
    });
    assert.equal(r.res.status, 200);
    // grep segreti nei file serviti
    for (const f of ['public/backoffice.js', 'public/omni.js', 'docs/manuale.md']) {
      const content = fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
      assert.ok(!content.includes('runtime-hibp-key'));
    }
  } finally {
    await new Promise((r) => server.close(r));
    await new Promise((r) => mock.close(r));
  }
}

(async () => {
  await testDatabaseMock();
  testBackofficeUnit();
  await testHttp();
  console.log('V1.2.1 SMOKE OK: manuale PDF, pagina separata back office da ruota dentata, chiavi/utenti/2FA/CSRF, Omni parser/piano/conferme/permessi, database mock cifrato.');
})().catch((err) => { console.error(err); process.exit(1); });
