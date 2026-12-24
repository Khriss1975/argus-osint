'use strict';
/* Smoke test: mock IA locale + mock Tor SOCKS5, poi server su porta effimera. */
const assert = require('node:assert');
const http = require('node:http');
const net = require('node:net');
const fs = require('node:fs');
const path = require('node:path');

process.env.APP_PASSWORD = 'test-password-smoke';
process.env.SESSION_SECRET = 'test-secret-smoke';

function startMockAi() {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/v1/models') {
        return res.end(JSON.stringify({ data: [{ id: '/Users/test/models/qwen-test' }, { id: 'llama-test' }] }));
      }
      if (req.url === '/v1/chat/completions' && req.method === 'POST') {
        let body = '';
        req.on('data', (c) => { body += c; });
        req.on('end', () => {
          const parsed = JSON.parse(body);
          assert.ok(Array.isArray(parsed.messages));
          res.end(JSON.stringify({
            choices: [{ message: { role: 'assistant', content: 'Analisi mock con citazione https://example.com' } }],
          }));
        });
        return undefined;
      }
      res.statusCode = 404;
      return res.end('{}');
    });
    srv.listen(0, '127.0.0.1', () => resolve(srv));
  });
}

function startMockTor() {
  return new Promise((resolve) => {
    const srv = net.createServer((socket) => {
      let stage = 'greeting';
      let buffer = Buffer.alloc(0);
      socket.on('data', (chunk) => {
        if (stage === 'http') {
          if (chunk.toString('utf8').includes('\r\n\r\n')) {
            socket.end('HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<html><head><title>Servizio Onion Mock</title></head><body>ok</body></html>');
          }
          return;
        }
        buffer = Buffer.concat([buffer, chunk]);
        if (stage === 'greeting' && buffer.length >= 3) {
          socket.write(Buffer.from([0x05, 0x00]));
          buffer = buffer.subarray(3);
          stage = 'connect';
        }
        if (stage === 'connect' && buffer.length >= 5) {
          const hostLen = buffer[4];
          if (buffer.length < 5 + hostLen + 2) return;
          // risposta SOCKS5: successo, BND.ADDR 0.0.0.0:0
          socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          stage = 'http';
        }
      });
    });
    srv.listen(0, '127.0.0.1', () => resolve(srv));
  });
}

async function main() {
  const mockAi = await startMockAi();
  const mockTor = await startMockTor();
  process.env.LOCAL_AI_BASE_URL = `http://127.0.0.1:${mockAi.address().port}/v1`;
  process.env.LOCAL_AI_MODEL = 'llama-test';
  process.env.ENABLE_DARKWEB = 'true';
  process.env.TOR_SOCKS_PROXY = `socks5h://127.0.0.1:${mockTor.address().port}`;

  const {
    server, detectType, analyzePhone, analyzePlate, validateOnion, safeHttpUrl,
    normalizeAiBaseUrl, validateAiChatBody, mapArchiveDocs, mapOpenAlexWorks,
    mapCrossrefItems, mapCommonCrawlRows, haversineKm, validCoords,
    WEBCAM_CATALOG, filterWebcams, mapWindyWebcams, ipRiskScore,
    analyzeLogText, generateIpsRules, isPrivateOrLoopback,
  } = require('../server');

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

  // .onion v3: valido, checksum rotto, formato rotto
  const validOnion = 'facebookwkhpilnemxj7asaniu7vnjjbiltxjqhye3mhbshg7kx5tfyd.onion';
  assert.equal(validateOnion(validOnion).valid, true);
  assert.equal(validateOnion(`https://${validOnion}/path`).valid, true);
  assert.equal(validateOnion('facebookwkhpilnemxj7asaniu7vnjjbiltxjqhye3mhbshg7kx5tfye.onion').valid, false);
  assert.equal(validateOnion('abc.onion').valid, false);
  assert.equal(validateOnion('example.com').valid, false);
  assert.equal(detectType(validOnion), 'dark');

  // URL sicure + IA locale validation
  assert.equal(safeHttpUrl('javascript:alert(1)'), null);
  assert.equal(safeHttpUrl('https://example.com/x'), 'https://example.com/x');
  assert.equal(normalizeAiBaseUrl('http://127.0.0.1:1234/v1/'), 'http://127.0.0.1:1234/v1');
  assert.equal(normalizeAiBaseUrl('ftp://x'), null);
  assert.equal(normalizeAiBaseUrl('http://user:pass@127.0.0.1:1234/v1'), null);
  assert.ok(validateAiChatBody({ messages: [{ role: 'user', content: 'ciao' }] }));
  assert.equal(validateAiChatBody({ messages: [] }), null);
  assert.equal(validateAiChatBody({ messages: [{ role: 'root', content: 'x' }] }), null);

  // Mapper deep web (dati campione, nessuna rete)
  assert.equal(mapArchiveDocs([{ identifier: 'abc', title: 'Libro', mediatype: 'texts', date: '2020-01-01' }])[0].source, 'Internet Archive');
  assert.equal(mapOpenAlexWorks([{ display_name: 'Paper', publication_year: 2024, cited_by_count: 3 }])[0].confidence, 78);
  assert.equal(mapCrossrefItems([{ title: ['Studio'], DOI: '10.1/x', issued: { 'date-parts': [[2023, 5, 1]] } }])[0].publishedAt, '2023-05-01T00:00:00Z');
  assert.equal(mapCommonCrawlRows([{ url: 'https://example.com/', timestamp: '20240101000000', status: '200' }], 'CC-TEST')[0].kind, 'fact');

  // Webcam pubbliche: haversine, catalogo, filtri, mapper Windy
  assert.ok(Math.abs(haversineKm(41.8902, 12.4922, 45.4642, 9.19) - 476) < 25, 'Roma-Milano ~476 km');
  assert.equal(validCoords(91, 0), false);
  assert.equal(validCoords(41.9, 12.5), true);
  assert.ok(WEBCAM_CATALOG.length >= 12);
  assert.ok(WEBCAM_CATALOG.every((w) => /^https:\/\//.test(w.url)), 'catalogo solo URL https');
  assert.ok(!JSON.stringify(WEBCAM_CATALOG).toLowerCase().includes('insecam'), 'niente raccolte telecamere insicure');
  const nearRome = filterWebcams(WEBCAM_CATALOG, { lat: 41.8902, lon: 12.4922, radiusKm: 25 });
  assert.ok(nearRome.some((w) => /Colosseo/.test(w.name) && w.distanceKm < 1));
  assert.ok(!nearRome.some((w) => /Venezia/.test(w.name)), 'raggio esclude webcam lontane');
  assert.ok(filterWebcams(WEBCAM_CATALOG, { category: 'traffico', country: 'IT' }).length >= 2);
  assert.ok(filterWebcams(WEBCAM_CATALOG, { q: 'vesuvio' }).length === 1);
  const windyMapped = mapWindyWebcams({ webcams: [{
    webcamId: 123, title: 'Test Cam', status: 'active',
    location: { latitude: 41.9, longitude: 12.5, city: 'Roma', country: 'Italia', country_code: 'IT' },
    images: { current: { preview: 'https://images.example/cam.jpg' } },
    player: { live: { embed: 'https://webcams.windy.com/webcams/public/embed/player/123/live' } },
    urls: { detail: 'https://www.windy.com/webcams/123' },
  }] });
  assert.equal(windyMapped[0].name, 'Test Cam');
  assert.equal(windyMapped[0].imageUrl, 'https://images.example/cam.jpg');
  assert.match(windyMapped[0].embedUrl, /windy/);

  // Difesa IP: punteggio rischio su dati mock
  const risky = ipRiskScore({
    ports: [22, 23, 445, 3306, 6379], vulns: ['CVE-2024-0001', 'CVE-2024-0002'],
    tags: ['vpn'], dnsblListed: ['Spamhaus ZEN'], torExit: true, abuseScore: 60,
  });
  assert.ok(risky.score >= 65 && risky.level === 'alto', `rischio alto atteso, ottenuto ${risky.score}`);
  assert.ok(risky.factors.length >= 5);
  const calm = ipRiskScore({ ports: [53, 443], vulns: [], tags: [], dnsblListed: [], torExit: false });
  assert.ok(calm.score <= 8, 'IP tranquillo punteggio basso');

  // IDS preliminare su log campione
  const ids = analyzeLogText([
    'sshd[1]: Failed password for invalid user admin from 203.0.113.10 port 51234 ssh2',
    'sshd[2]: Failed password for root from 203.0.113.10 port 51240 ssh2',
    '203.0.113.20 - - [24/Dec/2026:03:13:01 +0100] "GET /.env HTTP/1.1" 404 512 "-" "curl/8.0"',
    '198.51.100.7 - - [24/Dec/2026:03:14:10 +0100] "GET /s?q=1 UNION SELECT password FROM users HTTP/1.1" 403 512 "-" "sqlmap/1.8"',
    '198.51.100.8 - - [24/Dec/2026:03:15:00 +0100] "GET /../../etc/passwd HTTP/1.1" 403 512 "-" "Mozilla/5.0"',
    'riga normale senza eventi',
  ].join('\n'));
  assert.ok(ids.alerts.some((a) => a.rule === 'ssh-bruteforce' && a.ip === '203.0.113.10' && a.count === 2));
  assert.ok(ids.alerts.some((a) => a.rule === 'web-sqli'));
  assert.ok(ids.alerts.some((a) => a.rule === 'web-traversal'));
  assert.ok(ids.alerts.some((a) => a.rule === 'scanner-ua'));
  assert.equal(analyzeLogText('tutto tranquillo').alerts.length, 0);

  // IPS preliminare: formati, whitelist, LAN esclusa
  const ips = generateIpsRules({
    ips: ['203.0.113.10', '192.168.1.5', '198.51.100.9', 'non-un-ip'],
    whitelist: ['198.51.100.9'], action: 'block', durationHours: 24,
  });
  assert.deepEqual(ips.targets, ['203.0.113.10']);
  assert.ok(ips.warnings.some((w) => /192\.168/.test(w)));
  assert.match(ips.rules.iptables, /iptables -I INPUT -s 203\.0\.113\.10 -j DROP/);
  assert.match(ips.rules.nftables, /nft add element/);
  assert.match(ips.rules.pf, /block drop in quick from 203\.0\.113\.10/);
  assert.match(ips.rules.windows, /New-NetFirewallRule/);
  assert.match(ips.rules.fail2ban, /banip 203\.0\.113\.10/);
  assert.equal(isPrivateOrLoopback('127.0.0.1'), true);
  assert.equal(isPrivateOrLoopback('8.8.8.8'), false);
  const monitor = generateIpsRules({ ips: ['203.0.113.11'], action: 'monitor' });
  assert.match(monitor.rules.iptables, /LOG/);

  // Nessun riferimento vietato nei file del progetto
  const root = path.join(__dirname, '..');
  const files = ['server.js', 'README.md', 'render.yaml', 'public/index.html', 'public/app.js', 'public/styles.css'];
  for (const f of files) {
    const content = fs.readFileSync(path.join(root, f), 'utf8');
    assert.ok(!/matri[x]/i.test(content), `${f}: riferimento vietato trovato`);
    assert.ok(!/frida[y]/i.test(content), `${f}: riferimento vietato trovato`);
  }

  // Boot anti-blocco: Leaflet async, app.js indipendente, watchdog splash
  const indexHtml = fs.readFileSync(path.join(root, 'public/index.html'), 'utf8');
  assert.match(indexHtml, /<script async src="https:\/\/unpkg\.com\/leaflet@[^"]+\/leaflet\.js"><\/script>/,
    'Leaflet deve caricarsi async: mai bloccare app.js');
  assert.ok(indexHtml.indexOf('/app.js') > indexHtml.indexOf('leaflet.js'));
  const appJs = fs.readFileSync(path.join(root, 'public/app.js'), 'utf8');
  assert.match(appJs, /Watchdog: la splash non deve MAI restare bloccata/);
  assert.match(appJs, /setTimeout\(\(\) => \{ \$\('#boot'\)\.classList\.add\('done'\); \}, 4000\)/);
  assert.match(appJs, /pendingMarkers/, 'marker in attesa se Leaflet arriva tardi');
  assert.match(indexHtml, /Webcam pubbliche/);
  assert.match(indexHtml, /IDS \/ IPS preliminare/);
  assert.match(indexHtml, /Ultime posizioni note/);

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const health = await fetch(`${base}/healthz`);
    assert.equal(health.status, 200);
    assert.equal((await health.json()).ok, true);
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff');
    assert.match(health.headers.get('content-security-policy') || '', /connect-src[^;]*127\.0\.0\.1/);

    const noAuth = await fetch(`${base}/api/dashboard`);
    assert.equal(noAuth.status, 401, 'API protette senza sessione');
    const noAuthAi = await fetch(`${base}/api/ai/models`);
    assert.equal(noAuthAi.status, 401, 'proxy IA protetto senza sessione');

    // Cookie malformato: 401, non 500
    const badCookie = await fetch(`${base}/api/session`, { headers: { Cookie: 'osint_session=%E0%A4%A' } });
    assert.equal(badCookie.status, 401);

    // Path traversal statico
    const traversal = await fetch(`${base}/..%2fserver.js`);
    assert.equal(traversal.status, 404);
    const traversal2 = await fetch(`${base}/%2e%2e/server.js`);
    assert.equal(traversal2.status, 404);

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

    const config = await (await fetch(`${base}/api/config`, { headers: { Cookie: cookie } })).json();
    assert.equal(config.localAiProxy.configured, true);
    assert.equal(config.darkweb.enabled, true);
    assert.equal(config.darkweb.torConfigured, true);
    assert.ok(!JSON.stringify(config).includes('127.0.0.1'), 'config non espone endpoint env');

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

    // Dark web con Tor mock: titolo home recuperato
    const dark = await (await fetch(`${base}/api/search`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ query: validOnion, type: 'dark' }),
    })).json();
    assert.equal(dark.type, 'dark');
    assert.ok(dark.results.some((r) => /Servizio Onion Mock/.test(r.title)), 'titolo .onion via Tor mock');
    assert.ok(dark.results.some((r) => /Ahmia/.test(r.title)), 'pivot Ahmia presente');
    assert.ok(dark.limits.some((l) => /Mai acquisti/.test(l)));

    // Proxy IA locale con mock
    const models = await (await fetch(`${base}/api/ai/models`, { headers: { Cookie: cookie } })).json();
    assert.equal(models.data.length, 2);
    const chat = await (await fetch(`${base}/api/ai/chat`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ messages: [{ role: 'user', content: 'riassumi' }], model: 'llama-test' }),
    })).json();
    assert.match(chat.choices[0].message.content, /Analisi mock/);
    const badChat = await fetch(`${base}/api/ai/chat`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ messages: [] }),
    });
    assert.equal(badChat.status, 400);

    // Webcam: catalogo senza chiave Windy, filtri e validazione coordinate
    const cams = await (await fetch(`${base}/api/webcams?lat=41.8902&lon=12.4922&radius=25`, {
      headers: { Cookie: cookie },
    })).json();
    assert.ok(cams.catalog.some((w) => /Colosseo/.test(w.name)), 'webcam Colosseo nel raggio');
    assert.ok(['ready', 'ok', 'error'].includes(cams.windy.status));
    assert.ok(cams.pivots.length >= 3);
    assert.ok(cams.limits.some((l) => /visione pubblica/.test(l)));
    const badCoords = await fetch(`${base}/api/webcams?lat=999&lon=12`, { headers: { Cookie: cookie } });
    assert.equal(badCoords.status, 400);
    const noAuthCams = await fetch(`${base}/api/webcams`);
    assert.equal(noAuthCams.status, 401, 'webcam protette senza sessione');

    // Difesa IP: validazione, IDS log, regole IPS via API
    const badIp = await fetch(`${base}/api/defense/ip`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ ip: 'non-un-ip' }),
    });
    assert.equal(badIp.status, 400);
    const idsApi = await (await fetch(`${base}/api/defense/analyze-log`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ text: 'sshd: Failed password for root from 203.0.113.10 port 22 ssh2' }),
    })).json();
    assert.ok(idsApi.alerts.some((a) => a.rule === 'ssh-bruteforce'));
    const rulesApi = await (await fetch(`${base}/api/defense/rules`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ ips: ['203.0.113.10', '10.0.0.5'], action: 'rate-limit', durationHours: 12 }),
    })).json();
    assert.deepEqual(rulesApi.targets, ['203.0.113.10']);
    assert.match(rulesApi.rules.iptables, /limit/);
    const emptyLog = await fetch(`${base}/api/defense/analyze-log`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ text: '   ' }),
    });
    assert.equal(emptyLog.status, 400);

    const home = await fetch(`${base}/`);
    assert.equal(home.status, 200);
    const homeText = await home.text();
    assert.match(homeText, /ARGUS/);
    assert.match(homeText, /IA locale/);
    assert.match(homeText, /Deep \/ Dark/);
    assert.match(homeText, /Cento Occhi|Webcam pubbliche/);
    assert.match(homeText, /Difesa IP|IDS/);
    assert.ok(!/matri[x]/i.test(homeText));

    console.log('SMOKE OK: auth, API protette, targa, dark/Tor mock, proxy IA mock, deep mapper, webcam/intreccio, IDS/IPS, boot watchdog, header, traversal, home Stark.');
  } finally {
    server.close();
    mockAi.close();
    mockTor.close();
  }
}
main().catch((err) => { console.error('SMOKE FAIL:', err); process.exit(1); });
