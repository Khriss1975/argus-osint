'use strict';
/* Smoke v1.3.1: pagina Parti comuni protetta, layout ultrawide/multi-schermo,
   comandi Omni dedicati. Nessun segreto reale: password di test locale. */
process.env.APP_PASSWORD = process.env.APP_PASSWORD || 'password-test-v13-lunga';
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const omni = require('../lib/omni');
const app = require('../server');

assert.equal(app.VERSION, '1.3.1');
assert.equal(omni.parseCommand('apri parti comuni').actions[0].params.panel, 'common');
assert.equal(omni.parseCommand('layout ultrawide').actions[0].params.panel, 'ultrawide');
assert.equal(omni.parseCommand('multi schermo').actions[0].params.panel, 'multiscreen');
assert.equal(omni.validatePlan({ actions: [{ action: 'open_panel', params: { panel: 'common' } }] }, 'observer').ok, true);

const root = path.join(__dirname, '..');
const index = fs.readFileSync(path.join(root, 'public/index.html'), 'utf8');
const common = fs.readFileSync(path.join(root, 'public/common.html'), 'utf8');
const layoutJs = fs.readFileSync(path.join(root, 'public/layout.js'), 'utf8');
const layoutCss = fs.readFileSync(path.join(root, 'public/layout.css'), 'utf8');
const commonJs = fs.readFileSync(path.join(root, 'public/common.js'), 'utf8');
for (const html of [index, common]) {
  assert.ok(html.includes('data-layout-ultrawide'), 'pulsante ultrawide presente');
  assert.ok(html.includes('data-layout-multi'), 'pulsante multi-schermo presente');
  assert.ok(html.includes('aria-pressed'), 'aria-pressed sui pulsanti layout');
  assert.ok(html.includes('/layout.css') && html.includes('/layout.js'), 'asset layout caricati');
}
assert.ok(index.includes('href="/common"'), 'link Parti comuni in dashboard');
assert.ok(common.includes('href="/"'), 'ritorno dashboard da Parti comuni');
for (const id of ['commonCaseSelect', 'commonEvidence', 'commonEntities', 'commonTimeline', 'commonGraph', 'commonCustody', 'commonWatch', 'commonCorrelations']) {
  assert.ok(common.includes(`id="${id}"`), `pannello comune ${id}`);
}
assert.ok(layoutJs.includes('getScreenDetails'), 'Window Management API usata');
assert.ok(layoutJs.includes('BroadcastChannel'), 'sincronizzazione BroadcastChannel');
assert.ok(layoutJs.includes('argus.layout.v1'), 'preferenza layout persistita');
assert.ok(commonJs.includes('argus.cases.v1') && commonJs.includes('osint.saved'), 'stesse chiavi stato della dashboard');
assert.ok(layoutCss.includes('layout-ultrawide') && layoutCss.includes('repeat(12'), 'griglia ultrawide 12 colonne');

async function main() {
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${app.server.address().port}`;
  try {
    const health = await (await fetch(`${base}/api/health`)).json();
    assert.equal(health.version, '1.3.1');
    const anon = await fetch(`${base}/common`, { redirect: 'manual' });
    assert.equal(anon.status, 302, 'common senza login -> redirect');
    assert.ok((anon.headers.get('location') || '').includes('next=%2Fcommon'));
    const login = await fetch(`${base}/api/login`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: process.env.APP_PASSWORD }),
    });
    assert.equal(login.status, 200, 'login test');
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    assert.ok(cookie, 'cookie sessione');
    const page = await fetch(`${base}/common`, { headers: { Cookie: cookie } });
    assert.equal(page.status, 200, 'common autenticata 200');
    assert.ok((await page.text()).includes('Parti comuni'));
    const canon = await fetch(`${base}/common.html`, { headers: { Cookie: cookie }, redirect: 'manual' });
    assert.equal(canon.status, 302);
    assert.equal(canon.headers.get('location'), '/common');
    const home = await fetch(`${base}/`, { headers: { Cookie: cookie } });
    assert.equal(home.status, 200);
    console.log('v13-smoke OK');
  } finally {
    await new Promise((resolve) => app.server.close(resolve));
  }
}
main().catch((err) => { console.error(err); process.exit(1); });
