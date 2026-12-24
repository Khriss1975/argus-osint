'use strict';
/**
 * Smoke test standalone per lib/v1-connectors.js.
 * Mock HTTP locale su loopback: nessuna rete esterna, nessuna chiave reale.
 * Esecuzione: node test/v1-connectors-smoke.js
 */

const assert = require('node:assert/strict');
const http = require('node:http');

const {
  cyberSearch,
  companiesSearch,
  geoSearch,
  mediaVerify,
  mapCrtSh,
  searchKev,
  mapNvd,
  mapGleif,
  mapTed,
  mapOpenMeteo,
  mapOpenSky,
  mapWaybackCdx,
  matchSanctionsName,
  isPrivateHostnameOrIp,
  v1ConnectorStatus,
} = require('../lib/v1-connectors');

let passed = 0;
function check(name, fn) {
  fn();
  passed += 1;
  console.log(`ok - ${name}`);
}
async function checkAsync(name, fn) {
  await fn();
  passed += 1;
  console.log(`ok - ${name}`);
}

function assertResultShape(r) {
  for (const key of ['id', 'title', 'kind', 'source', 'sourceUrl', 'collectedAt', 'publishedAt', 'confidence', 'confidenceReason', 'description', 'meta']) {
    assert.ok(key in r, `campo ${key} mancante in ${JSON.stringify(r)}`);
  }
  assert.equal(typeof r.confidence, 'number');
  assert.ok(r.confidence >= 0 && r.confidence <= 100, 'confidenza percentuale 0-100');
  assert.ok(['fact','inference','pivot'].includes(r.kind), `kind standard ARGUS: ${r.kind}`);
  if (r.kind === 'pivot') assert.equal(r.confidence, 0, 'i pivot devono avere confidence 0');
}

function json(res, status, body) {
  const text = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(text) });
  res.end(text);
}

async function main() {
  // Nessuna chiave: i casi "senza chiave" devono restare onesti.
  for (const name of ['NVD_API_KEY', 'URLHAUS_AUTH_KEY', 'THREATFOX_AUTH_KEY', 'PHISHTANK_APP_KEY',
    'GOOGLE_SAFE_BROWSING_API_KEY', 'OPENCORPORATES_API_KEY', 'FACTCHECK_API_KEY',
    'OPENSKY_USERNAME', 'OPENSKY_PASSWORD']) {
    delete process.env[name];
  }

  const seen = { tedBody: null, nominatimQuery: null };
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const path = url.pathname;
    const readBody = (cb) => {
      let data = '';
      req.on('data', (chunk) => { data += chunk; });
      req.on('end', () => cb(data));
    };

    if (path.startsWith('/crt')) {
      const q = url.searchParams.get('q') || '';
      if (q.includes('redirect-test')) {
        res.writeHead(302, { Location: 'https://example.com/fuori-allowlist' });
        return res.end();
      }
      if (q.includes('fallisce')) return json(res, 200, []);
      return json(res, 200, [
        { id: 1, issuer_name: 'C=US, O=Let\'s Encrypt, CN=R3', common_name: 'example.com', name_value: 'example.com\nwww.example.com', not_before: '2025-01-01T00:00:00', not_after: '2025-04-01T00:00:00' },
        { id: 1, issuer_name: 'C=US, O=Let\'s Encrypt, CN=R3', common_name: 'example.com', name_value: 'example.com\nwww.example.com', not_before: '2025-01-01T00:00:00', not_after: '2025-04-01T00:00:00' },
        { id: 2, issuer_name: 'C=US, O=DigiCert Inc, CN=RapidSSL', common_name: '*.example.com', name_value: '*.example.com\napi.example.com\nwww.example.com', not_before: '2025-02-01T00:00:00', not_after: '2026-02-01T00:00:00' },
      ]);
    }
    if (path.startsWith('/mnemonic')) {
      if (path.includes('fallisce')) return json(res, 404, { error: 'not found' });
      return json(res, 200, {
        data: [{
          query: 'example.com', rrtype: 'A', answer: ['93.184.216.34'],
          firstSeenTimestamp: 1700000000000, lastSeenTimestamp: 1730000000000,
        }],
      });
    }
    if (path.startsWith('/kev')) {
      return json(res, 200, {
        title: 'CISA KEV mock',
        vulnerabilities: [
          {
            cveID: 'CVE-2024-12345', vendorProject: 'Acme', product: 'Widget',
            vulnerabilityName: 'Acme Widget RCE', dateAdded: '2024-06-01',
            shortDescription: 'Esecuzione remota di codice in Acme Widget.',
            requiredAction: 'Applicare la patch del vendor.', dueDate: '2024-06-22',
            knownRansomwareCampaignUse: 'Unknown',
          },
          {
            cveID: 'CVE-2023-9999', vendorProject: 'Altra', product: 'Cosa',
            vulnerabilityName: 'Altro problema', dateAdded: '2023-01-01',
            shortDescription: 'Descrizione diversa.', requiredAction: 'Aggiornare.', dueDate: '2023-02-01',
          },
        ],
      });
    }
    if (path.startsWith('/nvd')) {
      return json(res, 200, {
        totalResults: 1,
        vulnerabilities: [{
          cve: {
            id: url.searchParams.get('cveId') || 'CVE-2024-12345',
            published: '2024-05-01T00:00:00.000', lastModified: '2024-06-02T00:00:00.000',
            vulnStatus: 'Analyzed',
            descriptions: [{ lang: 'en', value: 'Remote code execution in Acme Widget.' }],
            metrics: { cvssMetricV31: [{ cvssData: { version: '3.1', baseScore: 9.8, baseSeverity: 'CRITICAL', vectorString: 'CVSS:3.1/AV:N' } }] },
            weaknesses: [{ description: [{ lang: 'en', value: 'CWE-78' }] }],
          },
        }],
      });
    }
    if (path.startsWith('/gleif')) {
      return json(res, 200, {
        data: [{
          type: 'lei-records',
          attributes: {
            lei: '5493006KJTI84C8Q3X12',
            entity: {
              legalName: { name: 'ACME ITALIA S.P.A.' }, status: 'ACTIVE', category: 'GENERAL',
              legalAddress: { city: 'Roma', country: 'IT' },
            },
            registration: { status: 'ISSUED', initialRegistrationDate: '2020-01-15T00:00:00Z', lastUpdateDate: '2025-01-15T00:00:00Z' },
          },
        }],
      });
    }
    if (path.startsWith('/ted')) {
      return readBody((data) => {
        seen.tedBody = JSON.parse(data || '{}');
        json(res, 200, {
          totalNoticeCount: 42,
          notices: [{
            'publication-number': '123456-2025',
            'notice-title': { ita: 'Servizi informatici per ente pubblico', eng: 'IT services' },
            'publication-date': '2025-03-01',
            'buyer-name': { ita: 'Comune di Esempio' },
            links: { html: { ITA: 'https://ted.europa.eu/it/notice/-/detail/123456-2025' } },
          }],
        });
      });
    }
    if (path.startsWith('/meteo')) {
      return json(res, 200, {
        latitude: 41.9, longitude: 12.5, timezone: 'Europe/Rome',
        current: { time: '2025-03-01T12:00', temperature_2m: 15.2, apparent_temperature: 14.0, relative_humidity_2m: 60, weather_code: 1, wind_speed_10m: 10, wind_direction_10m: 180, pressure_msl: 1015 },
        hourly: { time: ['2025-03-01T12:00', '2025-03-01T13:00'], temperature_2m: [15, 17], precipitation_probability: [10, 40], weather_code: [1, 2] },
      });
    }
    if (path.startsWith('/opensky')) {
      assert.ok(url.searchParams.get('lamin'), 'bbox OpenSky attesa');
      return json(res, 200, {
        time: 1740000000,
        states: [
          ['abc123', 'ITY123  ', 'Italy', 1740000000, 1740000000, 12.51, 41.91, 9000, false, 230, 90, 0, null, 9200, '1234', false, 0],
          ['def456', 'DLH456', 'Germany', 1740000000, 1740000000, 12.4, 41.8, 0, true, 0, 0, 0, null, 0, null, false, 0],
        ],
      });
    }
    if (path.startsWith('/wayback')) {
      return json(res, 200, [
        ['timestamp', 'original', 'statuscode', 'mimetype', 'digest'],
        ['20200101000000', 'https://example.com/articolo', '200', 'text/html', 'AAA'],
        ['20230601000000', 'https://example.com/articolo', '200', 'text/html', 'BBB'],
        ['20250101000000', 'https://example.com/articolo', '200', 'text/html', 'CCC'],
      ]);
    }
    if (path.startsWith('/nominatim')) {
      seen.nominatimQuery = url.searchParams.get('q');
      assert.equal(url.searchParams.get('limit'), '1', 'Nominatim deve usare limit=1');
      return json(res, 200, [{ lat: '41.9028', lon: '12.4964', display_name: 'Roma, Lazio, Italia', type: 'city', osm_type: 'relation', osm_id: 41485 }]);
    }
    if (path.startsWith('/factcheck')) {
      return json(res, 200, { claims: [] });
    }
    return json(res, 404, { error: 'route mock sconosciuta: ' + path });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  process.env.CRT_SH_BASE_URL = base + '/crt';
  process.env.MNEMONIC_PDNS_BASE_URL = base + '/mnemonic';
  process.env.CISA_KEV_URL = base + '/kev/feed.json';
  process.env.NVD_BASE_URL = base + '/nvd';
  process.env.GLEIF_BASE_URL = base + '/gleif';
  process.env.TED_BASE_URL = base + '/ted';
  process.env.OPEN_METEO_BASE_URL = base + '/meteo';
  process.env.OPENSKY_BASE_URL = base + '/opensky';
  process.env.WAYBACK_BASE_URL = base + '/wayback';
  process.env.NOMINATIM_BASE_URL = base + '/nominatim';
  process.env.FACTCHECK_BASE_URL = base + '/factcheck';

  try {
    /* ---------- Mapper puri ---------- */
    check('isPrivateHostnameOrIp blocca privati/loopback/codifiche alternative', () => {
      for (const h of ['localhost', '127.0.0.1', '10.0.0.5', '192.168.1.1', '172.16.0.1', '169.254.1.1',
        '::1', '[::1]', 'fe80::1', 'fd00::1', '2130706433', '0x7f000001', '0177.0.0.1',
        'intranet.local', 'server', 'http://127.0.0.1/admin', '100.64.1.1', '0.0.0.0']) {
        assert.equal(isPrivateHostnameOrIp(h), true, h);
      }
      for (const h of ['example.com', '8.8.8.8', '93.184.216.34', '2606:4700:4700::1111']) {
        assert.equal(isPrivateHostnameOrIp(h), false, h);
      }
    });

    check('mapCrtSh deduplica sottodomini e certificati', () => {
      const mapped = mapCrtSh([
        { id: 1, name_value: 'example.com\nwww.example.com', issuer_name: 'CA Uno', not_before: '2025-01-01', not_after: '2025-04-01' },
        { id: 1, name_value: 'example.com\nwww.example.com', issuer_name: 'CA Uno' },
        { id: 2, name_value: 'www.example.com', issuer_name: 'CA Due' },
      ], 'example.com');
      assert.equal(mapped.length, 2);
      const www = mapped.find((r) => r.meta.hostname === 'www.example.com');
      assert.equal(www.meta.certificati, 2);
      mapped.forEach(assertResultShape);
    });

    check('searchKev trova per CVE, vendor e prodotto', () => {
      const feed = { vulnerabilities: [{ cveID: 'CVE-2024-12345', vendorProject: 'Acme', product: 'Widget', vulnerabilityName: 'RCE', shortDescription: 'x', dateAdded: '2024-06-01' }] };
      assert.equal(searchKev(feed, 'CVE-2024-12345').length, 1);
      assert.equal(searchKev(feed, 'acme widget').length, 1);
      assert.equal(searchKev(feed, 'inesistente').length, 0);
    });

    check('mapper NVD/GLEIF/TED/Meteo/OpenSky/Wayback producono il formato compatibile', () => {
      mapNvd({ vulnerabilities: [{ cve: { id: 'CVE-2024-1', descriptions: [{ lang: 'en', value: 'd' }] } }] }).forEach(assertResultShape);
      mapGleif({ data: [{ attributes: { lei: 'X', entity: { legalName: { name: 'ACME' } } } }] }).forEach(assertResultShape);
      const ted = mapTed({ notices: [{ 'publication-number': '1-2025', 'notice-title': { ita: 'Gara' } }] });
      ted.forEach(assertResultShape);
      assert.match(ted[0].sourceUrl, /ted\.europa\.eu/);
      mapOpenMeteo({ latitude: 1, longitude: 2, current: { temperature_2m: 20 }, hourly: { time: ['t'], temperature_2m: [20] } }, {}).forEach(assertResultShape);
      const flights = mapOpenSky({ states: [['abc', 'CALL', 'Italy', 1, 1, 12.5, 41.9, 100, false, 200, 90]] }, {});
      flights.forEach(assertResultShape);
      assert.equal(flights[0].meta.lat, 41.9);
      assert.equal(flights[0].meta.lon, 12.5);
      const wb = mapWaybackCdx([
        ['timestamp', 'original', 'statuscode', 'mimetype', 'digest'],
        ['20200101000000', 'https://example.com/', '200', 'text/html', 'A'],
        ['20250101000000', 'https://example.com/', '200', 'text/html', 'B'],
      ], 'https://example.com/');
      wb.forEach(assertResultShape);
      assert.equal(wb[0].meta.conteggioSnapshot, 2);
      assert.equal(wb.length, 3); // riepilogo + prima + ultima
      assert.equal(mapWaybackCdx([], 'https://example.com/')[0].meta.conteggioSnapshot, 0);
    });

    check('matchSanctionsName: esatto, alias, omonimia segnalata, nessun falso match', () => {
      const entries = [
        { name: 'Mario Rossi', aliases: ['M. Rossi'], source: 'Lista mock', id: '1' },
        { name: 'Società Esempio S.p.A.', source: 'Lista mock', id: '2' },
      ];
      const exact = matchSanctionsName('mario rossi', entries);
      assert.equal(exact.length, 1);
      assert.equal(exact[0].score, 1);
      assert.match(exact[0].avviso, /omonimia/i);
      assert.equal(matchSanctionsName('Societa Esempio', entries).length, 1);
      assert.equal(matchSanctionsName('Luigi Verdi', entries).length, 0);
      assert.deepEqual(matchSanctionsName('', entries), []);
    });

    check('v1ConnectorStatus espone solo booleani, mai valori di chiave', () => {
      process.env.URLHAUS_AUTH_KEY = 'segreto-di-test-da-non-esporre';
      try {
        const status = v1ConnectorStatus();
        assert.equal(status.keys.URLHAUS_AUTH_KEY, true);
        assert.equal(status.keys.NVD_API_KEY, false);
        assert.ok(!JSON.stringify(status).includes('segreto-di-test'));
        for (const v of Object.values(status.keys)) assert.equal(typeof v, 'boolean');
      } finally {
        delete process.env.URLHAUS_AUTH_KEY;
      }
    });

    /* ---------- cyberSearch ---------- */
    await checkAsync('cyberSearch dominio: crt.sh dedupe + passive DNS + pivot confidence 0', async () => {
      const out = await cyberSearch({ query: 'example.com', kind: 'auto' });
      assert.equal(out.ok, true);
      assert.equal(out.kind, 'domain');
      out.results.forEach(assertResultShape);
      const hosts = out.results.filter((r) => r.meta && r.meta.typeSpecific === 'sottodominio').map((r) => r.meta.hostname);
      assert.deepEqual(hosts.sort(), ['api.example.com', 'example.com', 'www.example.com']);
      assert.ok(out.results.some((r) => r.meta && r.meta.typeSpecific === 'passive-dns'));
      assert.ok(out.results.filter((r) => r.kind === 'pivot').length >= 3);
      assert.ok(out.connectors.some((c) => c.name === 'crt.sh' && c.status === 'ok'));
    });

    await checkAsync('cyberSearch dominio con passive DNS giù: pivot dichiarato, niente dati inventati', async () => {
      const out = await cyberSearch({ query: 'fallisce.example.com', kind: 'domain' });
      assert.equal(out.ok, true);
      assert.ok(out.connectors.some((c) => c.name === 'Mnemonic passive DNS' && c.status === 'pivot'));
      assert.ok(!out.results.some((r) => r.meta && r.meta.typeSpecific === 'passive-dns'));
    });

    await checkAsync('redirect fuori allowlist bloccato', async () => {
      const out = await cyberSearch({ query: 'redirect-test.example.com', kind: 'domain' });
      const crt = out.connectors.find((c) => c.name === 'crt.sh');
      assert.equal(crt.status, 'errore');
      assert.match(crt.detail, /allowlist/i);
    });

    await checkAsync('cyberSearch CVE: KEV + NVD senza chiave', async () => {
      const out = await cyberSearch({ query: 'CVE-2024-12345' });
      assert.equal(out.kind, 'cve');
      out.results.forEach(assertResultShape);
      assert.ok(out.results.some((r) => r.source.includes('CISA')));
      assert.ok(out.results.some((r) => r.source.includes('NVD') && r.meta.cvss.punteggio === 9.8));
    });

    await checkAsync('cyberSearch keyword: ricerca KEV per vendor/prodotto', async () => {
      const out = await cyberSearch({ query: 'Acme Widget', kind: 'keyword' });
      assert.ok(out.results.some((r) => r.meta.cveId === 'CVE-2024-12345'));
    });

    await checkAsync('cyberSearch URL senza chiavi: stato onesto, pivot, mai "sicuro"', async () => {
      const out = await cyberSearch({ query: 'https://example.com/pagina', kind: 'url' });
      assert.equal(out.ok, true);
      out.results.forEach(assertResultShape);
      assert.ok(out.results.every((r) => r.kind === 'pivot' && r.confidence === 0));
      assert.ok(out.connectors.filter((c) => c.status === 'non_configurato').length >= 4);
      assert.ok(out.limits.some((l) => /non rende un URL sicuro/i.test(l)));
    });

    await checkAsync('cyberSearch URL privato bloccato (SSRF)', async () => {
      const out = await cyberSearch({ query: 'http://127.0.0.1/admin', kind: 'url' });
      assert.equal(out.ok, false);
      assert.equal(out.results.length, 0);
      assert.ok(out.connectors.some((c) => c.status === 'bloccato'));
    });

    /* ---------- companiesSearch ---------- */
    await checkAsync('companiesSearch entity: GLEIF reale, OpenCorporates pivot senza chiave', async () => {
      const out = await companiesSearch({ query: 'ACME ITALIA S.P.A.', kind: 'entity' });
      assert.equal(out.ok, true);
      out.results.forEach(assertResultShape);
      const gleif = out.results.find((r) => r.source.includes('GLEIF'));
      assert.equal(gleif.meta.lei, '5493006KJTI84C8Q3X12');
      assert.ok(out.connectors.some((c) => c.name === 'OpenCorporates' && c.status === 'non_configurato'));
      assert.ok(out.results.some((r) => r.kind === 'pivot' && /OpenCorporates/.test(r.title)));
    });

    await checkAsync('companiesSearch sanctions: solo pivot ufficiali + avviso omonimia, nessun esito inventato', async () => {
      const out = await companiesSearch({ query: 'Mario Rossi', kind: 'sanctions' });
      assert.ok(out.results.every((r) => r.kind === 'pivot' && r.confidence === 0));
      assert.ok(out.limits.some((l) => /OMONIMIA/.test(l)));
      assert.ok(out.connectors.some((c) => c.status === 'pivot'));
    });

    await checkAsync('companiesSearch tenders: TED API v3 + pivot ANAC', async () => {
      const out = await companiesSearch({ query: 'servizi informatici', kind: 'tenders' });
      out.results.forEach(assertResultShape);
      const ted = out.results.find((r) => r.meta && r.meta.typeSpecific === 'gara-appalto');
      assert.equal(ted.meta.publicationNumber, '123456-2025');
      assert.match(seen.tedBody.query, /servizi informatici/);
      assert.ok(out.results.some((r) => r.kind === 'pivot' && /ANAC/.test(r.title)));
    });

    /* ---------- geoSearch ---------- */
    await checkAsync('geoSearch con luogo: Nominatim limit=1, meteo, voli con meta lat/lon, pivot AIS/satelliti/allerte', async () => {
      const out = await geoSearch({ place: 'Roma', radiusKm: 50 });
      assert.equal(out.ok, true);
      assert.equal(seen.nominatimQuery, 'Roma');
      assert.equal(out.centro.lat, 41.9028);
      out.results.forEach(assertResultShape);
      assert.ok(out.results.some((r) => r.meta && r.meta.typeSpecific === 'meteo'));
      const flights = out.results.filter((r) => r.meta && r.meta.typeSpecific === 'volo');
      assert.equal(flights.length, 2);
      assert.equal(typeof flights[0].meta.lat, 'number');
      assert.equal(typeof flights[0].meta.lon, 'number');
      assert.ok(out.results.filter((r) => r.kind === 'pivot').length >= 3);
    });

    await checkAsync('geoSearch coordinate non valide rifiutate senza risultati inventati', async () => {
      const out = await geoSearch({ lat: 999, lon: 12 });
      assert.equal(out.ok, false);
      assert.equal(out.results.length, 0);
      const out2 = await geoSearch({});
      assert.equal(out2.ok, false);
    });

    /* ---------- mediaVerify ---------- */
    await checkAsync('mediaVerify: Wayback storico, fact-check pivot senza chiave, checklist spiegata', async () => {
      const out = await mediaVerify({ url: 'https://example.com/articolo', claim: 'Affermazione da verificare' });
      assert.equal(out.ok, true);
      out.results.forEach(assertResultShape);
      const summary = out.results.find((r) => r.meta && r.meta.typeSpecific === 'archivio-web');
      assert.equal(summary.meta.conteggioSnapshot, 3);
      assert.ok(out.results.some((r) => r.kind === 'pivot' && /Save Page Now/.test(r.title)));
      assert.ok(out.results.some((r) => r.kind === 'pivot' && /Fact Check Explorer/.test(r.title)));
      assert.ok(out.results.some((r) => r.kind === 'pivot' && /C2PA/.test(r.title)));
      assert.ok(out.connectors.some((c) => c.name === 'Fact Check Tools' && c.status === 'non_configurato'));
      // 10 URL + 30 snapshot + 10 continuità + 15 claim + 0 fact-check + 0 C2PA = 65/100
      assert.equal(out.checklistScore.points, 65);
      assert.equal(out.checklistScore.maxPoints, 100);
      assert.match(out.checklistScore.explanation, /Non è un giudizio di verità/);
    });

    await checkAsync('mediaVerify URL privato bloccato, nessuna fetch verso l\'utente', async () => {
      for (const bad of ['http://localhost:8080/x', 'http://192.168.0.1/x', 'file:///etc/passwd', 'https://10.1.2.3/x']) {
        const out = await mediaVerify({ url: bad, claim: 'x' });
        assert.equal(out.ok, false, bad);
        assert.equal(out.results.length, 0, bad);
      }
    });

    console.log(`\nTutti gli smoke test v1-connectors superati: ${passed} controlli.`);
  } finally {
    server.close();
  }
}

main().catch((err) => {
  console.error('SMOKE TEST FALLITO:', err);
  process.exitCode = 1;
});
