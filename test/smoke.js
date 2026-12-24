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
    mapCrossrefItems, mapCommonCrawlRows,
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

  // Nessun riferimento vietato nei file del progetto
  const root = path.join(__dirname, '..');
  const files = ['server.js', 'README.md', 'render.yaml', 'public/index.html', 'public/app.js', 'public/styles.css'];
  for (const f of files) {
    const content = fs.readFileSync(path.join(root, f), 'utf8');
    assert.ok(!/matri[x]/i.test(content), `${f}: riferimento vietato trovato`);
    assert.ok(!/frida[y]/i.test(content), `${f}: riferimento vietato trovato`);
  }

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

    const home = await fetch(`${base}/`);
    assert.equal(home.status, 200);
    const homeText = await home.text();
    assert.match(homeText, /ARGUS/);
    assert.match(homeText, /IA locale/);
    assert.match(homeText, /Deep \/ Dark/);
    assert.ok(!/matri[x]/i.test(homeText));

    console.log('SMOKE OK: auth, sessione, API protette, targa, dark/Tor mock, proxy IA mock, deep mapper, header, traversal, home Stark.');
  } finally {
    server.close();
    mockAi.close();
    mockTor.close();
  }
}
main().catch((err) => { console.error('SMOKE FAIL:', err); process.exit(1); });
