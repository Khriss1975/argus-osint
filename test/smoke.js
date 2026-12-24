'use strict';
/* Smoke test: mock IA locale + mock Tor SOCKS5, poi server su porta effimera. */
const assert = require('node:assert');
const http = require('node:http');
const net = require('node:net');
const fs = require('node:fs');
const path = require('node:path');

process.env.APP_PASSWORD = 'test-password-smoke';
process.env.SESSION_SECRET = 'test-secret-smoke';
process.env.ARGUS_USERS_JSON = JSON.stringify([{ username: 'osservatore', role: 'observer', passwordHash: require('../lib/auth').hashPassword('test-observer-password') }]);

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

function startMockExposureSocial() {
  const seen = { padding: null, hibpKey: null };
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      const url = new URL(req.url, 'http://127.0.0.1');
      const json = (obj, status = 200) => {
        res.statusCode = status;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(obj));
      };
      if (url.pathname.startsWith('/hibp/breachedaccount/')) {
        seen.hibpKey = req.headers['hibp-api-key'];
        if (decodeURIComponent(url.pathname).includes('pulita@')) return json(null, 404);
        return json([{
          Name: 'Adobe', Title: 'Adobe', Domain: 'adobe.com', BreachDate: '2013-10-04',
          AddedDate: '2013-12-04T00:00:00Z', PwnCount: 152445165,
          DataClasses: ['Email addresses', 'Passwords'],
          Description: 'Violazione <script>alert(1)</script> storica.',
          IsVerified: true, IsSensitive: false,
        }]);
      }
      if (url.pathname.startsWith('/hibp/breacheddomain/')) {
        return json({ alice: ['Adobe'], bob: ['Adobe', 'LinkedIn'] });
      }
      if (url.pathname.startsWith('/pwned/range/')) {
        seen.padding = req.headers['add-padding'];
        res.setHeader('Content-Type', 'text/plain');
        // Suffisso SHA-1 di una password di prova notoriamente compromessa + padding a zero.
        return res.end('1E4C9B93F3F0682250B6CF8331B7EE68FD8:12345\r\n00000000000000000000000000000000000:0\r\n');
      }
      if (url.pathname === '/github/users/octocat') {
        return json({ login: 'octocat', name: 'The Octocat', type: 'User', bio: 'Mascotte #opensource example.com', blog: 'https://example.com', followers: 100, public_repos: 8, html_url: 'https://github.com/octocat', created_at: '2011-01-25T18:44:36Z' });
      }
      if (url.pathname === '/github/search/users') {
        return json({ items: [{ login: 'octocat', type: 'User', html_url: 'https://github.com/octocat' }] });
      }
      if (url.pathname === '/github/search/repositories') {
        return json({ items: [{ full_name: 'octocat/hello', description: 'Demo #opensource', language: 'JavaScript', stargazers_count: 42, topics: ['osint'], homepage: 'https://example.com', html_url: 'https://github.com/octocat/hello', owner: { login: 'octocat' }, updated_at: '2026-12-24T00:00:00Z' }] });
      }
      if (url.pathname === '/bluesky/xrpc/app.bsky.actor.getProfile') {
        return json({ handle: 'octocat.bsky.social', displayName: 'Octo Cat', description: 'Profilo pubblico #opensource example.com', followersCount: 12, createdAt: '2024-01-01T00:00:00Z' });
      }
      if (url.pathname === '/bluesky/xrpc/app.bsky.actor.searchActors') {
        return json({ actors: [{ handle: 'octocat.bsky.social', displayName: 'Octo Cat', description: 'bio' }] });
      }
      if (url.pathname === '/bluesky/xrpc/app.bsky.feed.searchPosts') {
        return json({ posts: [{ uri: 'at://did:plc:x/app.bsky.feed.post/abc123', author: { handle: 'octocat.bsky.social', displayName: 'Octo Cat' }, record: { text: 'Ciao #opensource da example.com @amico', createdAt: '2026-12-24T10:00:00Z' } }] });
      }
      if (url.pathname === '/mastodon/api/v2/search') {
        if (url.searchParams.get('type') === 'accounts') {
          return json({ accounts: [{ acct: 'octocat@mastodon.social', username: 'octocat', display_name: 'Octo Cat', note: '<p>Bio #opensource example.com</p>', followers_count: 7, url: 'https://mastodon.social/@octocat', created_at: '2023-01-01T00:00:00Z' }] });
        }
        return json({ statuses: [{ content: '<p>Post #opensource example.com</p>', url: 'https://mastodon.social/@octocat/1', created_at: '2026-12-24T11:00:00Z', account: { acct: 'octocat@mastodon.social', username: 'octocat', display_name: 'Octo Cat' }, tags: [{ name: 'opensource' }], mentions: [] }] });
      }
      if (url.pathname.startsWith('/reddit/')) return json({ error: 403 }, 403);
      return json({}, 404);
    });
    srv.listen(0, '127.0.0.1', () => resolve({ srv, seen }));
  });
}

async function main() {
  const mockAi = await startMockAi();
  const mockTor = await startMockTor();
  const mockExpo = await startMockExposureSocial();
  const mockBase = `http://127.0.0.1:${mockExpo.srv.address().port}`;
  process.env.HIBP_API_KEY = 'test-hibp-key';
  process.env.HIBP_BASE_URL = `${mockBase}/hibp`;
  process.env.PWNED_PASSWORDS_BASE_URL = `${mockBase}/pwned`;
  process.env.GITHUB_API_BASE_URL = `${mockBase}/github`;
  process.env.BLUESKY_API_BASE_URL = `${mockBase}/bluesky`;
  process.env.MASTODON_API_BASE_URL = `${mockBase}/mastodon`;
  process.env.REDDIT_BASE_URL = `${mockBase}/reddit`;
  delete process.env.YOUTUBE_API_KEY;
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
    VERSION, validEmail, maskEmail, mapHibpBreaches, validPasswordPrefix,
    parsePasswordRange, parseSpf, parseDmarc, emailHygieneScore, OPT_OUT_CATALOG,
    socialPivots, mapGitHubUsers, mapBlueskyActors, mapBlueskyPosts,
    mapMastodonAccounts, mapMastodonStatuses, correlateElements,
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

  // Esposizione lecita: validazioni, mapper, igiene DNS, opt-out
  assert.equal(VERSION, '1.0.0');
  assert.equal(validEmail('nome@tuodominio.it'), true);
  assert.equal(validEmail('non-una-email'), false);
  assert.equal(maskEmail('mario.rossi@example.com'), 'ma***@example.com');
  const hibpMapped = mapHibpBreaches([{
    Name: 'Adobe', Title: 'Adobe', BreachDate: '2013-10-04', PwnCount: 10,
    DataClasses: ['Passwords'], Description: 'Testo <b>html</b><script>alert(1)</script>',
    IsVerified: true,
  }]);
  assert.equal(hibpMapped[0].name, 'Adobe');
  assert.ok(!hibpMapped[0].description.includes('<script>'), 'descrizione HIBP ripulita da HTML');
  assert.equal(validPasswordPrefix('5BAA6'), true);
  assert.equal(validPasswordPrefix('5baa6'), true);
  assert.equal(validPasswordPrefix('password'), false, 'password intera rifiutata come prefisso');
  assert.equal(validPasswordPrefix('5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8'), false, 'hash completo rifiutato');
  assert.equal(validPasswordPrefix('XYZ12'), false);
  assert.equal(validPasswordPrefix('5BAA'), false);
  const rangeParsed = parsePasswordRange('1E4C9B93F3F0682250B6CF8331B7EE68FD8:12345\n00000000000000000000000000000000000:0\nspazzatura');
  assert.deepEqual(rangeParsed, [{ suffix: '1E4C9B93F3F0682250B6CF8331B7EE68FD8', count: 12345 }]);
  assert.equal(parseSpf(['v=spf1 include:_spf.example.com -all']).policy, 'hardfail (-all)');
  assert.match(parseSpf(['v=spf1 +all']).policy, /permissivo/);
  assert.equal(parseSpf([]).present, false);
  const dmarc = parseDmarc(['v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@example.com']);
  assert.equal(dmarc.policy, 'reject');
  assert.equal(dmarc.rua, true);
  const hygieneGood = emailHygieneScore({
    spf: parseSpf(['v=spf1 -all']), dmarc, mx: ['10 mail.example.com'],
    dkimSelectors: ['google'], caa: ['{}'], dnssec: true,
  });
  assert.ok(hygieneGood.score >= 90, `igiene buona attesa, ottenuta ${hygieneGood.score}`);
  const hygieneBad = emailHygieneScore({
    spf: parseSpf([]), dmarc: parseDmarc([]), mx: [], dkimSelectors: [], caa: [], dnssec: false,
  });
  assert.equal(hygieneBad.score, 0);
  assert.equal(hygieneBad.level, 'critica');
  assert.ok(OPT_OUT_CATALOG.length >= 8);
  assert.ok(OPT_OUT_CATALOG.every((i) => /^https:\/\//.test(i.url)), 'opt-out solo URL https');
  assert.ok(OPT_OUT_CATALOG.some((i) => i.verified && /google/.test(i.id)));
  assert.ok(OPT_OUT_CATALOG.some((i) => !i.verified), 'percorsi da riverificare marcati');

  // Assenza chiave HIBP: stato onesto in processo separato senza env
  const { execFileSync } = require('node:child_process');
  const noKeyOut = execFileSync(process.execPath, ['-e', `
    delete process.env.HIBP_API_KEY;
    const { exposureEmail } = require(${JSON.stringify(path.join(__dirname, '..', 'server.js'))});
    exposureEmail('nome@example.com').then((d) => console.log(JSON.stringify(d)));
  `], { encoding: 'utf8', env: { ...process.env, HIBP_API_KEY: '' } });
  const noKey = JSON.parse(noKeyOut.trim().split('\n').pop());
  assert.equal(noKey.configured, false);
  assert.equal(noKey.status, 'ready');
  assert.match(noKey.detail, /chiave HIBP non configurata/i);
  assert.ok(noKey.pivots.length >= 3);
  assert.equal(noKey.breaches.length, 0, 'nessun risultato inventato senza chiave');

  // Social: mapper mock, pivot validati, correlazione fixture
  const gh = mapGitHubUsers({ login: 'octocat', name: 'The Octocat', bio: '#opensource example.com', html_url: 'https://github.com/octocat' });
  assert.equal(gh[0].meta.social.platform, 'github');
  assert.equal(gh[0].meta.username, 'octocat');
  assert.ok(gh[0].meta.domains.includes('example.com'));
  assert.ok(gh[0].meta.hashtags.includes('#opensource'));
  const bsky = mapBlueskyActors({ actors: [{ handle: 'octocat.bsky.social', displayName: 'Octo', description: 'bio example.com' }] });
  assert.equal(bsky[0].meta.social.presence, 'trovato-pubblico');
  const bskyPosts = mapBlueskyPosts({ posts: [{ uri: 'at://x/app.bsky.feed.post/abc', author: { handle: 'a.bsky.social' }, record: { text: 'ciao #tag @amico', createdAt: '2026-12-24T10:00:00Z' } }] });
  assert.ok(bskyPosts[0].meta.mentions.includes('amico'));
  const masto = mapMastodonAccounts({ accounts: [{ acct: 'octocat@mastodon.social', username: 'octocat', display_name: 'Octo', note: '<p>bio</p>', url: 'https://mastodon.social/@octocat' }] });
  assert.equal(masto[0].meta.username, 'octocat');
  const mastoPosts = mapMastodonStatuses({ statuses: [{ content: '<p>post #tag</p>', url: 'https://mastodon.social/@a/1', created_at: '2026-12-24T11:00:00Z', account: { username: 'a' }, tags: [{ name: 'tag' }], mentions: [] }] });
  assert.ok(mastoPosts[0].meta.hashtags.includes('#tag'));
  const pivots = socialPivots('octocat', 'username', ['x', 'instagram', 'facebook', 'threads', 'linkedin', 'tiktok', 'youtube']);
  assert.equal(pivots.length, 7);
  assert.ok(pivots.every((p) => p.kind === 'pivot' && p.confidence === 0
    && /^https:\/\//.test(p.sourceUrl)
    && p.meta.social.presence === 'non-verificabile'), 'pivot social https, confidenza 0, non verificabile');
  assert.ok(pivots.every((p) => /scraping|login/.test(p.confidenceReason)), 'pivot dichiara niente scraping/login');

  const corr = correlateElements([
    { id: 'a', title: 'GitHub octocat', kind: 'fact', source: 'GitHub API', sourceUrl: 'https://github.com/octocat', meta: { username: 'octocat', name: 'Octo Cat', domains: ['example.com'], hashtags: ['#opensource'], social: { platform: 'github' } }, publishedAt: '2026-12-24T10:00:00Z', lat: 41.89, lon: 12.49 },
    { id: 'b', title: 'Mastodon octocat', kind: 'fact', source: 'Mastodon API', sourceUrl: 'https://mastodon.social/@octocat', meta: { username: 'octocat', name: 'Octo Cat', domains: ['example.com'], hashtags: ['#opensource'], social: { platform: 'mastodon' } }, publishedAt: '2026-12-24T12:00:00Z', lat: 41.90, lon: 12.50 },
    { id: 'c', title: 'Elemento estraneo', kind: 'fact', source: 'Altro', sourceUrl: 'https://example.org/', meta: { username: 'altro', domains: ['example.org'] } },
  ]);
  assert.equal(corr.edges.length, 1, 'solo la coppia con segnali viene collegata');
  const edge = corr.edges[0];
  assert.ok(edge.score >= 65 && edge.level === 'forte', `correlazione forte attesa: ${edge.score}`);
  assert.ok(edge.signals.some((s) => /username/.test(s.label) && /debole/.test(s.label)));
  assert.ok(edge.signals.some((s) => /dominio/.test(s.label)));
  assert.ok(edge.signals.every((s) => s.sources.length >= 1 && s.points > 0), 'evidenze con link fonte');
  assert.match(edge.warning, /non e identita/);
  assert.equal(correlateElements([{ id: 'x', title: 'solo' }]).edges.length, 0);

  // Immagini & Privacy: logica pura locale (hash, EXIF fixture, rettangoli)
  const imgPriv = require('../public/image-privacy');
  const grayA = Array.from({ length: 72 }, (_, i) => (i % 9) * 20);
  const grayB = Array.from({ length: 72 }, (_, i) => 255 - (i % 9) * 20);
  const hashA = imgPriv.dHashFromGray(grayA);
  const hashB = imgPriv.dHashFromGray(grayB);
  assert.match(hashA, /^[0-9a-f]{16}$/);
  assert.equal(imgPriv.hammingDistanceHex(hashA, hashA), 0);
  assert.ok(imgPriv.hammingDistanceHex(hashA, hashB) > 20, 'hash opposti lontani');
  assert.equal(imgPriv.hammingDistanceHex('xyz', hashA), null);
  assert.deepEqual(imgPriv.clampRect({ x: -5, y: 90, width: 50, height: 50 }, 100, 100),
    { x: 0, y: 90, width: 50, height: 10 });

  // Fixture JPEG EXIF costruita in test: TIFF little-endian, IFD0+Exif+GPS
  function buildExifJpeg() {
    const tiff = Buffer.alloc(320);
    tiff.write('II', 0, 'ascii');
    tiff.writeUInt16LE(42, 2);
    tiff.writeUInt32LE(8, 4); // IFD0 a 8
    let dataOff = 160;
    const putAscii = (str) => {
      const off = dataOff;
      tiff.write(`${str}\0`, off, 'ascii');
      dataOff += str.length + 1;
      return off;
    };
    const putRationals = (vals) => {
      const off = dataOff;
      vals.forEach(([num, den], i) => {
        tiff.writeUInt32LE(num, off + i * 8);
        tiff.writeUInt32LE(den, off + i * 8 + 4);
      });
      dataOff += vals.length * 8;
      return off;
    };
    const makeOff = putAscii('TestMake');
    const modelOff = putAscii('TestModel X');
    const dateOff = putAscii('2026:12:24 19:00:00');
    const origOff = putAscii('2026:12:24 18:30:00');
    const latOff = putRationals([[41, 1], [53, 1], [24, 1]]); // 41.89
    const lonOff = putRationals([[12, 1], [29, 1], [24, 1]]); // 12.49
    const entry = (ifd, i, tag, type, count, value) => {
      const o = ifd + 2 + i * 12;
      tiff.writeUInt16LE(tag, o);
      tiff.writeUInt16LE(type, o + 2);
      tiff.writeUInt32LE(count, o + 4);
      if (type === 2 && count <= 4) tiff.write(value, o + 8, 'ascii');
      else tiff.writeUInt32LE(value, o + 8);
    };
    // IFD0 a 8: 5 entry
    tiff.writeUInt16LE(5, 8);
    entry(8, 0, 0x010f, 2, 9, makeOff);
    entry(8, 1, 0x0110, 2, 12, modelOff);
    entry(8, 2, 0x0132, 2, 20, dateOff);
    entry(8, 3, 0x8769, 4, 1, 74); // Exif IFD
    entry(8, 4, 0x8825, 4, 1, 92); // GPS IFD
    tiff.writeUInt32LE(0, 8 + 2 + 5 * 12);
    // Exif IFD a 74: DateTimeOriginal
    tiff.writeUInt16LE(1, 74);
    entry(74, 0, 0x9003, 2, 20, origOff);
    tiff.writeUInt32LE(0, 74 + 2 + 12);
    // GPS IFD a 92: latRef, lat, lonRef, lon
    tiff.writeUInt16LE(4, 92);
    entry(92, 0, 1, 2, 2, 'N');
    entry(92, 1, 2, 5, 3, latOff);
    entry(92, 2, 3, 2, 2, 'E');
    entry(92, 3, 4, 5, 3, lonOff);
    tiff.writeUInt32LE(0, 92 + 2 + 4 * 12);
    const app1Size = 2 + 6 + tiff.length;
    const jpeg = Buffer.alloc(2 + 2 + app1Size + 2);
    jpeg.writeUInt16BE(0xffd8, 0);
    jpeg.writeUInt16BE(0xffe1, 2);
    jpeg.writeUInt16BE(app1Size, 4);
    jpeg.write('Exif\0\0', 6, 'binary');
    tiff.copy(jpeg, 12);
    jpeg.writeUInt16BE(0xffd9, jpeg.length - 2);
    return jpeg;
  }
  const exif = imgPriv.parseExifJpeg(buildExifJpeg());
  assert.equal(exif.present, true, `EXIF fixture: ${exif.error}`);
  assert.equal(exif.make, 'TestMake');
  assert.equal(exif.model, 'TestModel X');
  assert.equal(exif.dateTimeOriginal, '2026:12:24 18:30:00');
  assert.ok(Math.abs(exif.gps.lat - 41.89) < 0.001, `GPS lat ${exif.gps.lat}`);
  assert.ok(Math.abs(exif.gps.lon - 12.49) < 0.001, `GPS lon ${exif.gps.lon}`);
  assert.equal(imgPriv.parseExifJpeg(Buffer.from('non jpeg')).present, false);
  assert.equal(imgPriv.parseExifJpeg(Buffer.from([0xff, 0xd8, 0xff, 0xd9])).present, false);

  // Nessun riferimento vietato nei file del progetto
  const root = path.join(__dirname, '..');
  const files = ['server.js', 'README.md', 'render.yaml', 'public/index.html', 'public/app.js', 'public/styles.css', 'public/image-privacy.js', 'public/v1.js', 'public/v1.css', 'lib/auth.js', 'lib/v1-connectors.js', 'scripts/hash-password.js'];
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
  assert.match(indexHtml, /A\.R\.G\.U\.S\./, 'titolo puntato A.R.G.U.S.');
  assert.match(indexHtml, /Advanced Research &amp; Global Understanding System/, 'sottotitolo acronimo');
  assert.match(indexHtml, /esposizione lecita/i);
  assert.match(indexHtml, /social pubblico/i);
  assert.match(indexHtml, /correlazione con evidenze/i);
  assert.match(appJs, /k-anonymity/);
  assert.match(appJs, /hash\.slice\(0, 5\)/, 'solo prefisso hash inviato');
  assert.ok(!/localStorage\.setItem\([^)]*password/i.test(appJs), 'password mai in localStorage');
  assert.match(appJs, /exposureSummaryForExport/);
  assert.match(appJs, /correlationsForExport/);
  assert.match(appJs, /data-corr-discard/, 'scarto manuale correlazioni');
  assert.match(indexHtml, /immagini &amp; privacy/i);
  assert.match(indexHtml, /nessun riconoscimento facciale/i);
  assert.match(indexHtml, /OCR LOCALE: NON ATTIVO/);
  assert.ok(!/<script[^>]+tesseract/i.test(indexHtml), 'niente CDN OCR che blocca il boot');
  assert.ok(indexHtml.indexOf('/image-privacy.js') < indexHtml.indexOf('/app.js'));
  assert.match(appJs, /FaceDetector/);
  assert.match(appJs, /imagePrivacySummary/);
  assert.ok(!/landmarks|faceDescriptor|faceRecognition/i.test(appJs), 'niente biometria identificativa');
  const imgPrivSrc = fs.readFileSync(path.join(root, 'public/image-privacy.js'), 'utf8');
  assert.match(imgPrivSrc, /NIENTE riconoscimento/);
  assert.ok(!/fetch\(|XMLHttpRequest/.test(imgPrivSrc), 'modulo immagini senza rete/upload');
  // Scansione segreti nei sorgenti (valori, non nomi env)
  for (const f of files) {
    const content = fs.readFileSync(path.join(root, f), 'utf8');
    assert.ok(!/APP_PASSWORD\s*=\s*['"](?![^'"]*(scegli|example|placeholder|test-))[^'"]+['"]/.test(content), `${f}: password nel codice`);
    assert.ok(!/HIBP_API_KEY\s*=\s*['"][A-Za-z0-9]{16,}['"]/.test(content), `${f}: chiave HIBP nel codice`);
    assert.ok(!/YOUTUBE_API_KEY\s*=\s*['"][A-Za-z0-9_-]{16,}['"]/.test(content), `${f}: chiave YouTube nel codice`);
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


    // v1.0: sicurezza, ruoli, endpoint nuovi (validazioni senza rete reale)
    const security = await (await fetch(`${base}/api/security/status`, { headers: { Cookie: cookie } })).json();
    assert.equal(security.version, '1.0.0');
    assert.equal(security.user.role, 'admin');
    assert.equal(security.roles.observer, 1);
    assert.ok(!JSON.stringify(security).includes('test-password-smoke'), 'status senza segreti');
    for (const [pathName, body, expected] of [
      ['/api/cyber', { query: '' }, 400],
      ['/api/companies', { query: '' }, 400],
      ['/api/geo', { lat: 91, lon: 12 }, 400],
      ['/api/media/verify', {}, 400],
    ]) {
      const r = await fetch(`${base}${pathName}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
        body: JSON.stringify(body),
      });
      assert.equal(r.status, expected, `${pathName} validazione v1`);
    }
    const mediaPrivate = await (await fetch(`${base}/api/media/verify`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ url: 'http://127.0.0.1/admin' }),
    })).json();
    assert.equal(mediaPrivate.ok, false, 'media URL privato bloccato anti-SSRF');
    const observerLogin = await fetch(`${base}/api/login`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'osservatore', password: 'test-observer-password' }),
    });
    assert.equal(observerLogin.status, 200, 'login observer');
    const observerCookie = (observerLogin.headers.get('set-cookie') || '').split(';')[0];
    const observerAi = await fetch(`${base}/api/ai/chat`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: observerCookie },
      body: JSON.stringify({ messages: [{ role: 'user', content: 'ciao' }] }),
    });
    assert.equal(observerAi.status, 403, 'observer non usa IA chat');
    const observerRules = await fetch(`${base}/api/defense/rules`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: observerCookie },
      body: JSON.stringify({ ips: ['203.0.113.10'] }),
    });
    assert.equal(observerRules.status, 403, 'observer non genera regole IPS');
    const observerCyber = await fetch(`${base}/api/cyber`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: observerCookie },
      body: JSON.stringify({ query: '' }),
    });
    assert.equal(observerCyber.status, 400, 'observer puo usare ricerche v1 (validazione, non 403)');
    await fetch(`${base}/api/logout`, { method: 'POST', headers: { Cookie: observerCookie }, body: '{}' });
    const revoked = await fetch(`${base}/api/session`, { headers: { Cookie: observerCookie } });
    assert.equal(revoked.status, 401, 'logout revoca sessione');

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

    // Esposizione + Social: auth, endpoint, mock HIBP/password/GitHub/Bluesky/Mastodon
    const healthApi = await fetch(`${base}/api/health`);
    assert.equal(healthApi.status, 200, '/api/health pubblico');
    assert.equal((await healthApi.json()).version, '1.0.0');
    for (const pathName of ['/api/exposure/email', '/api/exposure/password-range', '/api/social/search', '/api/social/correlate']) {
      const r = await fetch(`${base}${pathName}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}',
      });
      assert.equal(r.status, 401, `${pathName} protetto senza sessione`);
    }
    const config2 = await (await fetch(`${base}/api/config`, { headers: { Cookie: cookie } })).json();
    assert.equal(config2.exposure.hibpConfigured, true);
    assert.equal(config2.social.youtubeConfigured, false);
    assert.equal(config2.version, '1.0.0');

    const badEmail = await fetch(`${base}/api/exposure/email`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ email: 'non-una-email' }),
    });
    assert.equal(badEmail.status, 400);
    const emailCheck = await (await fetch(`${base}/api/exposure/email`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ email: 'mario.rossi@example.com' }),
    })).json();
    assert.equal(emailCheck.target, 'ma***@example.com', 'email mascherata in risposta');
    assert.equal(emailCheck.breaches.length, 1);
    assert.equal(emailCheck.breaches[0].name, 'Adobe');
    assert.ok(!emailCheck.breaches[0].description.includes('<script>'));
    assert.equal(mockExpo.seen.hibpKey, 'test-hibp-key', 'header hibp-api-key inviato');
    const cleanEmail = await (await fetch(`${base}/api/exposure/email`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ email: 'pulita@example.com' }),
    })).json();
    assert.equal(cleanEmail.breaches.length, 0);
    assert.match(cleanEmail.detail, /Nessuna violazione nota/);

    for (const badPrefix of ['password', '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8', 'XYZ12', '5BAA', '']) {
      const r = await fetch(`${base}/api/exposure/password-range`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
        body: JSON.stringify({ prefix: badPrefix }),
      });
      assert.equal(r.status, 400, `prefisso rifiutato: ${badPrefix.slice(0, 12)}`);
    }
    const range = await (await fetch(`${base}/api/exposure/password-range`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ prefix: '5BAA6' }),
    })).json();
    assert.equal(range.entries.length, 1, 'padding a zero filtrato');
    assert.equal(range.entries[0].count, 12345);
    assert.equal(mockExpo.seen.padding, 'true', 'header Add-Padding inviato');

    const badDomain = await fetch(`${base}/api/exposure/domain`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ domain: 'non un dominio' }),
    });
    assert.equal(badDomain.status, 400);
    const domainCheck = await (await fetch(`${base}/api/exposure/domain`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ domain: 'example.com' }),
    })).json();
    assert.equal(domainCheck.target, 'example.com');
    assert.equal(typeof domainCheck.hygiene.score, 'number');
    assert.ok(domainCheck.hygiene.factors.length >= 5);
    assert.equal(domainCheck.hibp.aliasCount, 2, 'aggregato HIBP dominio da mock');
    assert.ok(domainCheck.hibp.breaches.some((b) => b.name === 'Adobe' && b.aliases === 2));
    assert.ok(!JSON.stringify(domainCheck).includes('alice'), 'niente alias email esposti, solo aggregati');

    const optout = await (await fetch(`${base}/api/exposure/optout`, { headers: { Cookie: cookie } })).json();
    assert.ok(optout.items.length >= 8);
    assert.ok(optout.items.every((i) => /^https:\/\//.test(i.url)));

    const social = await (await fetch(`${base}/api/social/search`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({
        query: 'octocat', mode: 'username',
        platforms: ['github', 'bluesky', 'mastodon', 'youtube', 'reddit', 'x', 'instagram'],
      }),
    })).json();
    assert.equal(social.presence.github, 'trovato-pubblico');
    assert.equal(social.presence.bluesky, 'trovato-pubblico');
    assert.equal(social.presence.mastodon, 'trovato-pubblico');
    assert.equal(social.presence.youtube, 'non-verificabile', 'YouTube senza chiave = pivot');
    assert.equal(social.presence.reddit, 'non-verificabile', 'Reddit 403 = pivot dichiarato');
    assert.equal(social.presence.x, 'non-verificabile');
    assert.equal(social.presence.instagram, 'non-verificabile');
    assert.ok(social.results.some((r) => r.kind === 'fact' && /GitHub: octocat/.test(r.title)));
    assert.ok(social.results.filter((r) => r.kind === 'pivot').length >= 4);
    assert.ok(social.results.every((r) => !r.sourceUrl || /^https:\/\//.test(r.sourceUrl)));
    assert.ok(social.limits.some((l) => /segnale debole/.test(l)));

    const corrApi = await (await fetch(`${base}/api/social/correlate`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ elements: [
        { id: 'a', title: 'GitHub octocat', source: 'GitHub API', sourceUrl: 'https://github.com/octocat', meta: { username: 'octocat', domains: ['example.com'], hashtags: ['#opensource'] } },
        { id: 'b', title: 'Mastodon octocat', source: 'Mastodon API', sourceUrl: 'https://mastodon.social/@octocat', meta: { username: 'octocat', domains: ['example.com'], hashtags: ['#opensource'] } },
      ] }),
    })).json();
    assert.equal(corrApi.edges.length, 1);
    assert.ok(corrApi.edges[0].signals.length >= 3);
    const corrBad = await fetch(`${base}/api/social/correlate`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ elements: [{ id: 'solo', title: 'solo' }] }),
    });
    assert.equal(corrBad.status, 400);

    const exposureSearch = await (await fetch(`${base}/api/search`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ query: 'mario.rossi@example.com', type: 'exposure' }),
    })).json();
    assert.equal(exposureSearch.type, 'exposure');
    assert.ok(!JSON.stringify(exposureSearch).includes('mario.rossi@example.com'), 'email intera non riecheggiata');

    const home = await fetch(`${base}/`);
    assert.equal(home.status, 200);
    const homeText = await home.text();
    assert.match(homeText, /ARGUS/);
    assert.match(homeText, /IA locale/);
    assert.match(homeText, /Deep \/ Dark/);
    assert.match(homeText, /Cento Occhi|Webcam pubbliche/);
    assert.match(homeText, /Difesa IP|IDS/);
    assert.match(homeText, /A\.R\.G\.U\.S\./);
    assert.match(homeText, /Advanced Research &amp; Global Understanding System/);
    assert.match(homeText, /esposizione lecita/i);
    assert.match(homeText, /social pubblico/i);
    assert.match(homeText, /immagini &amp; privacy/i);
    assert.match(homeText, /v1\.js/);
    assert.match(homeText, /id="username"/);
    assert.match(homeText, /id="totp"/);
    assert.ok(!/matri[x]/i.test(homeText));

    console.log('SMOKE OK: auth, API protette, targa, dark/Tor mock, proxy IA mock, deep mapper, webcam/intreccio, IDS/IPS, esposizione lecita (HIBP/password mock), social pubblico + correlazione evidenze, immagini privacy locale, titolo A.R.G.U.S., boot watchdog, header, traversal, home Stark, v1.0 cyber/aziende/geo/media, ruoli/2FA/revoca.');
  } finally {
    server.close();
    mockAi.close();
    mockTor.close();
    mockExpo.srv.close();
  }
}
main().catch((err) => { console.error('SMOKE FAIL:', err); process.exit(1); });
