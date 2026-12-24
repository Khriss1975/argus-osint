'use strict';
/* Smoke test: avvia il server su porta effimera con password di test. */
process.env.APP_PASSWORD = 'test-password-smoke';
process.env.SESSION_SECRET = 'test-secret-smoke';
const assert = require('node:assert');
const { server, detectType, analyzePhone, analyzePlate } = require('../server');

async function main() {
  // Unita': rilevamento tipo e analisi formali
  assert.equal(detectType('example.com'), 'domain');
  assert.equal(detectType('mario.rossi@example.com'), 'email');
  assert.equal(detectType('8.8.8.8'), 'ip');
  assert.equal(detectType('+39 333 1234567'), 'phone');
  assert.equal(detectType('AB123CD'), 'plate');
  assert.equal(detectType('@khriss'), 'username');
  assert.equal(detectType('Via Roma 1, 20121 Milano'), 'address');
  const phone = analyzePhone('+39 333 1234567');
  assert.equal(phone.e164, '+393331234567');
  assert.match(phone.kind, /mobile/);
  assert.equal(analyzePlate('ab 123 cd').valid, true);
  assert.equal(analyzePlate('XYZ').valid, false);

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const health = await fetch(`${base}/healthz`);
    assert.equal(health.status, 200);
    assert.equal((await health.json()).ok, true);

    const noAuth = await fetch(`${base}/api/dashboard`);
    assert.equal(noAuth.status, 401, 'API protette senza sessione');

    const wrong = await fetch(`${base}/api/login`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'sbagliata' }),
    });
    assert.equal(wrong.status, 401, 'login errato rifiutato');

    const ok = await fetch(`${base}/api/login`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'test-password-smoke' }),
    });
    assert.equal(ok.status, 200, 'login corretto accettato');
    const cookie = (ok.headers.get('set-cookie') || '').split(';')[0];
    assert.match(cookie, /^osint_session=/);
    assert.match(ok.headers.get('set-cookie'), /HttpOnly/);

    const session = await fetch(`${base}/api/session`, { headers: { Cookie: cookie } });
    assert.equal(session.status, 200);

    const search = await fetch(`${base}/api/search`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ query: 'AB123CD', type: 'auto' }),
    });
    assert.equal(search.status, 200);
    const data = await search.json();
    assert.equal(data.type, 'plate');
    assert.ok(data.results.length >= 3);
    assert.ok(data.limits.length >= 2);
    assert.ok(data.results.every((r) => r.source && r.collectedAt && typeof r.confidence === 'number'));

    const home = await fetch(`${base}/`);
    assert.equal(home.status, 200);
    assert.match(await home.text(), /OSINT WORKBENCH/);

    console.log('SMOKE OK: auth, sessione, API protette, ricerca targa, home.');
  } finally {
    server.close();
  }
}
main().catch((err) => { console.error('SMOKE FAIL:', err); process.exit(1); });
