'use strict';
/* Screenshot ARGUS via Chrome headless + DevTools Protocol, zero dipendenze.
   Uso locale/CI:
     ARGUS_URL=http://127.0.0.1:3100 ARGUS_DEMO_URL=http://127.0.0.1:3101 \
     APP_PASSWORD=<password-di-test> node scripts/screenshots.js [outDir]
   Richiede Chrome/Chromium (CHROME_BIN per percorso personalizzato).
   Nessun segreto viene scritto negli screenshot o nei log. */
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const OUT = process.argv[2] || path.join(__dirname, '..', 'screenshots');
const BASE = (process.env.ARGUS_URL || 'http://127.0.0.1:3100').replace(/\/+$/, '');
const DEMO = (process.env.ARGUS_DEMO_URL || '').replace(/\/+$/, '');
const PASSWORD = process.env.APP_PASSWORD || '';
const CHROME = process.env.CHROME_BIN || 'google-chrome';
const PORT = 9333;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitJson(url, tries = 150) {
  for (let i = 0; i < tries; i += 1) {
    try { const r = await fetch(url); if (r.ok) return await r.json(); } catch { /* riprova */ }
    await sleep(200);
  }
  throw new Error(`Chrome DevTools non raggiungibile: ${url}`);
}

function cdp(wsUrl) {
  const ws = new WebSocket(wsUrl);
  let id = 0;
  const pending = new Map();
  ws.addEventListener('message', (ev) => {
    const msg = JSON.parse(String(ev.data));
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(new Error(msg.error.message || 'CDP error'));
      else resolve(msg.result || {});
    }
  });
  const ready = new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true });
    ws.addEventListener('error', reject, { once: true });
  });
  return {
    ready,
    send(method, params = {}) {
      id += 1;
      const myId = id;
      return new Promise((resolve, reject) => {
        pending.set(myId, { resolve, reject });
        ws.send(JSON.stringify({ id: myId, method, params }));
      });
    },
    close() { try { ws.close(); } catch { /* chiuso */ } },
  };
}

async function main() {
  fs.mkdirSync(OUT, { recursive: true });
  const profile = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'argus-chrome-'));
  const chrome = spawn(CHROME, [
    '--headless=new', '--disable-gpu', '--no-sandbox', '--disable-dev-shm-usage',
    '--disable-software-rasterizer', '--no-first-run', '--no-default-browser-check',
    '--hide-scrollbars', '--remote-debugging-address=127.0.0.1',
    `--remote-debugging-port=${PORT}`, `--user-data-dir=${profile}`,
    '--window-size=1440,1000', 'about:blank',
  ], { stdio: ['ignore', 'pipe', 'pipe'] });
  let chromeLog = '';
  chrome.stderr.on('data', (d) => { chromeLog = (chromeLog + d).slice(-4000); });
  chrome.on('error', (err) => { chromeLog += `\nspawn error: ${err.message}`; });
  try {
    let targets;
    try {
      targets = await waitJson(`http://127.0.0.1:${PORT}/json/list`);
    } catch (err) {
      throw new Error(`${err.message}\nChrome (${CHROME}) log:\n${chromeLog || '(vuoto)'}`);
    }
    const page = targets.find((t) => t.type === 'page');
    if (!page) throw new Error('Nessuna pagina Chrome disponibile');
    const client = cdp(page.webSocketDebuggerUrl);
    await client.ready;
    await client.send('Page.enable');
    await client.send('Runtime.enable');

    async function evaluate(expression) {
      const r = await client.send('Runtime.evaluate', {
        expression, awaitPromise: true, returnByValue: true,
      });
      if (r.exceptionDetails) throw new Error('Valutazione pagina fallita');
      return r.result ? r.result.value : undefined;
    }
    async function goto(url) {
      await client.send('Page.navigate', { url });
      await sleep(2600);
    }
    async function shot(name, width, height, mobile = false) {
      await client.send('Emulation.setDeviceMetricsOverride', {
        width, height, deviceScaleFactor: 1, mobile,
      });
      await sleep(700);
      const r = await client.send('Page.captureScreenshot', { format: 'png' });
      const file = path.join(OUT, name);
      fs.writeFileSync(file, Buffer.from(r.data, 'base64'));
      console.log(`screenshot: ${file}`);
      return file;
    }

    const files = [];
    // Login + dashboard desktop (password di test solo via env).
    await goto(`${BASE}/`);
    if (PASSWORD) {
      await evaluate(`fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:${JSON.stringify(PASSWORD)}})}).then(r=>r.status)`);
      await goto(`${BASE}/`);
    }
    await evaluate('window.scrollTo(0,0)');
    files.push(await shot('01-dashboard-desktop.png', 1440, 1000));
    // Barra Omni in evidenza.
    await evaluate("document.querySelector('#omniPanel')?.scrollIntoView({block:'start'}); window.scrollBy(0,-12)");
    files.push(await shot('02-barra-omni.png', 1440, 1000));
    // Back office pagina separata (solo se login admin riuscito).
    await goto(`${BASE}/backoffice`);
    files.push(await shot('03-backoffice.png', 1440, 1000));
    // Mobile dashboard.
    await goto(`${BASE}/`);
    files.push(await shot('05-dashboard-mobile.png', 390, 844, true));
    // Demo pubblica sola lettura.
    if (DEMO) {
      await client.send('Network.enable').catch(() => {});
      await client.send('Network.clearBrowserCookies').catch(() => {});
      await goto(`${DEMO}/`);
      await evaluate('window.scrollTo(0,0)');
      files.push(await shot('04-demo-pubblica.png', 1440, 1000));
      await evaluate("document.querySelector('#omniPanel')?.scrollIntoView({block:'start'}); window.scrollBy(0,-12)");
      files.push(await shot('06-demo-omni.png', 1440, 1000));
    }
    client.close();
    console.log(JSON.stringify({ ok: true, files }, null, 2));
  } finally {
    chrome.kill('SIGTERM');
    await sleep(300);
    try { fs.rmSync(profile, { recursive: true, force: true }); } catch { /* profilo temporaneo */ }
  }
}

main().catch((err) => { console.error(String(err.message || err)); process.exit(1); });
