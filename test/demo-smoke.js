'use strict';
/* Test v1.3: demo sola lettura + file Docker/CI preparati (non pubblicati). */
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const demo = require('../lib/demo');

const root = path.join(__dirname, '..');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitHealth(port) {
  for (let i = 0; i < 50; i += 1) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/healthz`);
      if (r.ok) return r.json();
    } catch { /* riprova */ }
    await sleep(200);
  }
  throw new Error(`server ${port} non partito`);
}
async function call(port, method, pathname, body, headers = {}) {
  const r = await fetch(`http://127.0.0.1:${port}${pathname}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await r.json().catch(() => ({}));
  return { status: r.status, data, headers: r.headers };
}

async function main() {
  // Unita demo
  assert.strictEqual(demo.demoSearchAllowed('example.com', 'domain'), true);
  assert.strictEqual(demo.demoSearchAllowed('Albert Einstein', 'name'), true, 'v1.3.1: ricerche pubbliche libere in demo');
  assert.strictEqual(demo.demoSearchAllowed('x', 'name'), false, 'query troppo corta rifiutata');
  assert.strictEqual(demo.demoSearchAllowed('example.com', 'tipo-inventato'), false);
  assert.strictEqual(demo.demoApiAllowed('GET', '/api/backoffice/state'), false);
  assert.strictEqual(demo.demoApiAllowed('POST', '/api/backoffice/keys/set'), false);
  assert.strictEqual(demo.demoApiAllowed('POST', '/api/search'), true);
  assert.strictEqual(demo.demoOmniAllowed({ requiresConfirmation: true, actions: [{ action: 'create_case', params: {} }] }), false);
  assert.strictEqual(demo.demoOmniAllowed({ requiresConfirmation: false, actions: [{ action: 'open_panel', params: { panel: 'backoffice' } }] }), false);
  const ex = demo.demoExamples(new Date().toISOString());
  assert.ok(ex.saved.length >= 4 && ex.caseName.includes('demo'));

  // Statici Docker/CI
  const dockerfile = fs.readFileSync(path.join(root, 'Dockerfile'), 'utf8');
  assert.match(dockerfile, /USER argus/);
  assert.match(dockerfile, /HEALTHCHECK/);
  assert.match(dockerfile, /build-manual/);
  const compose = fs.readFileSync(path.join(root, 'docker-compose.yml'), 'utf8');
  assert.match(compose, /postgres:17-alpine/);
  assert.match(compose, /ghcr\.io\/khriss1975\/argus-osint/);
  const ci = fs.readFileSync(path.join(root, '.github/workflows/ci.yml'), 'utf8');
  assert.match(ci, /npm test/);
  assert.match(ci, /screenshots\.js/);
  assert.match(ci, /upload-artifact/);
  const dockerWf = fs.readFileSync(path.join(root, '.github/workflows/docker.yml'), 'utf8');
  assert.match(dockerWf, /packages: write/);
  assert.match(dockerWf, /ghcr\.io\/khriss1975\/argus-osint/);
  const render = fs.readFileSync(path.join(root, 'render.yaml'), 'utf8');
  assert.match(render, /name: argus-osint-demo/);
  assert.match(render, /ARGUS_DEMO/);

  // Server demo: nessuna password, chiavi finte in env non devono trapelare/usarsi
  const demoPort = 3211;
  const demoServer = spawn(process.execPath, ['server.js'], {
    cwd: root,
    env: {
      ...process.env, PORT: String(demoPort), HOST: '127.0.0.1', ARGUS_DEMO: '1',
      APP_PASSWORD: 'demo-test-password', SESSION_SECRET: 'demo-test-secret',
      HIBP_API_KEY: 'fake-key-must-not-leak', DATABASE_URL: 'postgres://x:y@127.0.0.1:1/db',
    },
    stdio: 'ignore',
  });
  const normalPort = 3212;
  const normalServer = spawn(process.execPath, ['server.js'], {
    cwd: root,
    env: {
      ...process.env, PORT: String(normalPort), HOST: '127.0.0.1',
      APP_PASSWORD: 'normal-test-password', SESSION_SECRET: 'normal-test-secret',
    },
    stdio: 'ignore',
  });
  try {
    const health = await waitHealth(demoPort);
    assert.strictEqual(health.demo, true);
    assert.strictEqual(health.version, '1.3.1');

    const session = await call(demoPort, 'GET', '/api/session');
    assert.strictEqual(session.status, 200);
    assert.strictEqual(session.data.demo, true);
    assert.strictEqual(session.data.user.role, 'observer');
    assert.strictEqual(session.data.csrfToken, null);

    const examples = await call(demoPort, 'GET', '/api/demo/examples');
    assert.strictEqual(examples.status, 200);
    assert.ok(examples.data.saved.length >= 4);

    const config = await call(demoPort, 'GET', '/api/config');
    assert.strictEqual(config.data.demo, true);
    assert.strictEqual(config.data.exposure.hibpConfigured, false, 'chiave reale mai usata in demo');
    assert.ok(!JSON.stringify(config.data).includes('fake-key-must-not-leak'));

    for (const [method, pathname, body] of [
      ['POST', '/api/login', { password: 'demo-test-password' }],
      ['GET', '/api/backoffice/state', undefined],
      ['POST', '/api/backoffice/keys/set', { name: 'HIBP_API_KEY', value: 'x' }],
      ['POST', '/api/backoffice/users/create', { username: 'x', password: 'password-lunga-1', role: 'admin' }],
      ['POST', '/api/account/change-password', { currentPassword: 'x', newPassword: 'password-lunga-1' }],
      ['POST', '/api/ai/chat', { messages: [{ role: 'user', content: 'ciao' }] }],
      ['POST', '/api/defense/rules', { ips: ['8.8.8.8'] }],
      ['DELETE', '/api/session', undefined],
    ]) {
      const r = await call(demoPort, method, pathname, body);
      assert.strictEqual(r.status, 403, `${method} ${pathname} deve essere 403 in demo, ottenuto ${r.status}`);
    }

    const freeSearch = await call(demoPort, 'POST', '/api/search', { query: 'ZZ999ZZ', type: 'plate' });
    assert.strictEqual(freeSearch.status, 200, 'v1.3.1: ricerca arbitraria pubblica consentita in demo');
    assert.ok(freeSearch.data.results.length > 0);

    const omniMutate = await call(demoPort, 'POST', '/api/omni/execute', {
      confirmed: true,
      plan: { summary: 'Crea caso', actions: [{ action: 'create_case', params: { name: 'X' } }] },
    });
    assert.strictEqual(omniMutate.status, 403);

    const backofficePage = await fetch(`http://127.0.0.1:${demoPort}/backoffice`);
    assert.strictEqual(backofficePage.status, 403);
    const home = await (await fetch(`http://127.0.0.1:${demoPort}/`)).text();
    assert.match(home, /DEMO — dati di esempio, sola lettura/);

    // Login normale invariato con demo spenta
    await waitHealth(normalPort);
    const noAuth = await call(normalPort, 'GET', '/api/session');
    assert.strictEqual(noAuth.status, 401);
    const login = await call(normalPort, 'POST', '/api/login', { password: 'normal-test-password' });
    assert.strictEqual(login.status, 200);
    assert.strictEqual(login.data.user.role, 'admin');
  } finally {
    demoServer.kill('SIGTERM');
    normalServer.kill('SIGTERM');
  }
  console.log('demo-smoke: OK');
}

main().catch((err) => { console.error(err); process.exit(1); });
