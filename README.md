# A.R.G.U.S.

**Advanced Research & Global Understanding System**

> Argo, il gigante dai cento occhi che non dorme mai: quando alcuni occhi si chiudono, gli altri restano aperti.

Workstation OSINT **lecita e verificabile** v1.3.0 con interfaccia HUD olografica ciano/oro (nucleo luminoso astratto, anelli HUD, particelle orbitali, radar): notizie ed eventi dal mondo, ricerca unificata su nome, azienda, telefono, indirizzo, targa, dominio, email, IP, username, oggetto, notizie, **deep web** e **dark web in modalità sicura**, **webcam pubbliche lecite** intrecciate con posizioni note e notizie, **difesa IP con IDS/IPS preliminare**, **esposizione lecita difensiva** (violazioni email/dominio, password k-anonymity, igiene DNS anti-spoofing, watchlist menzioni, checklist opt-out), **social pubblico con correlazione a evidenze**, **immagini & privacy locale** (oscuramento volti, EXIF, hash duplicati), più **collegamento a un'IA locale** (LM Studio, MLX, Ollama) — solo da **fonti pubbliche, ufficiali o autorizzate**, con fonte, data di raccolta, tipo (fatto / inferenza / pivot) e confidenza dichiarata per ogni scheda.

> Non è uno strumento di doxxing. Il titolare privato di un numero di telefono o di una targa **non** viene ricavato: per la targa il percorso è la visura PRA ufficiale a pagamento, caso per caso; per il telefono solo analisi formale e presenze pubbliche. Niente fughe dati, profili privati, aggiramento di login/paywall/CAPTCHA, riconoscimento facciale o scraping selvaggio.

## Open source

A.R.G.U.S. è distribuito con licenza [MIT](LICENSE). Contributi benvenuti nel perimetro lecito del progetto: leggi [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) e [CHANGELOG.md](CHANGELOG.md).

Repository: https://github.com/Khriss1975/argus-osint

[![CI](https://github.com/Khriss1975/argus-osint/actions/workflows/ci.yml/badge.svg)](https://github.com/Khriss1975/argus-osint/actions/workflows/ci.yml)
[![Docker GHCR](https://github.com/Khriss1975/argus-osint/actions/workflows/docker.yml/badge.svg)](https://github.com/Khriss1975/argus-osint/actions/workflows/docker.yml)

## Demo pubblica sola lettura (v1.3)

Modalità vetrina con `ARGUS_DEMO=1`, pensata per un **servizio separato** (in `render.yaml`: `argus-osint-demo`, Render Free): accesso senza password come osservatore demo, banner evidente «DEMO — dati di esempio, sola lettura», caso interamente fittizio precaricato, ricerche limitate a esempi guidati su fonti pubbliche, rate limit stretto anti-abuso. Back office, utenti, chiavi API, database, IA proxy e ogni mutazione sono bloccati **server-side** (403), anche via barra Omni; nessuna chiave API reale viene usata o esposta in demo. Il servizio vero resta protetto da password e non va mai avviato con `ARGUS_DEMO=1`.

**Demo online:** https://argus-osint-demo.onrender.com (Render Free: al primo accesso può impiegare circa un minuto a svegliarsi).

Prova locale: `ARGUS_DEMO=1 PORT=3101 node server.js` e apri http://127.0.0.1:3101.

## Docker e GHCR (v1.3)

Immagine multi-stage Node 24 Alpine, utente non-root, healthcheck, manuale PDF generato in build. Pubblicazione prevista su GitHub Container Registry dal workflow `.github/workflows/docker.yml` (push su `main` e tag `v*`; le pull request costruiscono senza pubblicare):

```bash
docker pull ghcr.io/khriss1975/argus-osint:latest
docker run --rm -p 3000:3000 -e APP_PASSWORD='scegli-una-password-lunga' -e SESSION_SECRET='segreto-lungo-casuale' ghcr.io/khriss1975/argus-osint:latest
```

Con database PostgreSQL incluso (volume persistente, rete interna):

```bash
cp .env.example .env   # imposta APP_PASSWORD, SESSION_SECRET, POSTGRES_PASSWORD
docker compose up -d
# http://127.0.0.1:3000
```

Variante MySQL: `docker compose -f docker-compose.yml -f docker-compose.mysql.yml up -d`. I segreti stanno solo nel file `.env` locale, mai nel repo o nell'immagine (`.dockerignore` rigoroso).

## CI e screenshot (v1.3)

Il workflow `.github/workflows/ci.yml` esegue a ogni push su `main` e pull request: `npm ci`, controllo sintassi, suite test completa, generazione manuale, avvio ARGUS + demo locali e screenshot automatici (dashboard desktop, barra Omni, back office, demo, mobile) con Chrome headless via `scripts/screenshots.js`, caricati come artefatti Actions `argus-screenshots`. In locale: avvia i due server e lancia `npm run screenshots -- screenshots` con `ARGUS_URL`, `ARGUS_DEMO_URL` e `APP_PASSWORD` di test in env.

## Avvio locale

Requisiti: Node.js >= 20. Dipendenze runtime: driver ufficiali `pg` e `mysql2` per il database opzionale.

```bash
git clone https://github.com/Khriss1975/argus-osint.git
cd argus-osint
npm install
APP_PASSWORD='scegli-una-password-forte' SESSION_SECRET='segreto-lungo-casuale' npm start
# http://127.0.0.1:3000  (HOST=127.0.0.1 per limitare alla macchina locale)
```

Variabili ambiente (vedi `.env.example`):

| Variabile | Uso |
|---|---|
| `APP_PASSWORD` | Password di accesso al sito. Mai nel repo. |
| `SESSION_SECRET` | Firma dei cookie di sessione. Su Render generata automaticamente. |
| `PORT` / `HOST` | Porta e interfaccia (Render li imposta da sé; `HOST=0.0.0.0` nel Blueprint). |
| `LOCAL_AI_BASE_URL` / `LOCAL_AI_MODEL` / `LOCAL_AI_API_KEY` | Proxy IA locale opzionale (self-hosted). Vuote = solo modalità browser-diretta. |
| `ENABLE_DARKWEB` / `TOR_SOCKS_PROXY` | Connettore Tor opzionale, **spento di default**. Solo self-hosted con Tor locale. |
| `WINDY_WEBCAMS_API_KEY` | Webcam Windy API v3 (chiave gratuita da api.windy.com/keys). Senza: catalogo curato + pivot. |
| `ABUSEIPDB_API_KEY` / `GREYNOISE_API_KEY` | Reputazione IP opzionale (chiavi gratuite). Senza: InternetDB/DNSBL/Tor restano attivi. |
| `HIBP_API_KEY` | Esposizione lecita: chiave Have I Been Pwned con abbonamento per controllo email/dominio via API. Senza: pivot gratuiti, password k-anonymity e igiene DNS restano attivi. |
| `YOUTUBE_API_KEY` | Social: YouTube Data API v3 opzionale. Senza: YouTube resta pivot di ricerca pubblica. GitHub/Bluesky/Mastodon senza chiave. |
| `ARGUS_ADMIN_USERNAME` / `ARGUS_USERS_JSON` / `ARGUS_TOTP_SECRET` | Ruoli e 2FA opzionali. `APP_PASSWORD` resta admin; utenti aggiuntivi solo hash scrypt; TOTP solo admin. |
| `NVD_API_KEY` / `URLHAUS_AUTH_KEY` / `THREATFOX_AUTH_KEY` / `PHISHTANK_APP_KEY` / `GOOGLE_SAFE_BROWSING_API_KEY` | Cyber intelligence opzionale. Senza: crt.sh/CISA KEV e pivot/stati onesti. |
| `OPENCORPORATES_API_KEY` | Aziende opzionale. GLEIF/TED pubblici; sanzioni UE/OFAC pivot ufficiali. |
| `OPENSKY_USERNAME` / `OPENSKY_PASSWORD` | Geo opzionale: OpenSky anonimo ha limiti stretti. |
| `FACTCHECK_API_KEY` | Verifica media opzionale. Wayback CDX pubblico. |
| `DATABASE_URL` / `ARGUS_DB_*` | Database PostgreSQL/MySQL opzionale per persistenza utenti/chiavi cifrate/audit/casi. Precedenza sul runtime back office. |
| `ARGUS_ENCRYPTION_KEY` | Chiave cifratura AES-256-GCM dedicata per chiavi API e secret TOTP nel DB/store. |
| `ARGUS_DATA_DIR` | Store back office cifrato su file (solo self-hosted con disco persistente). |

## Test

```bash
npm run check   # controllo sintassi
npm test        # smoke test completi v1.2 (manuale PDF, back office, Omni, database mock) + v1.0: auth/ruoli/TOTP, connettori v1 con mock, API, deep/dark, webcam, intreccio, IDS/IPS, esposizione, social/correlazione, proxy IA e Tor mock
```

## Deploy su Render (Free, nessuna carta)

Il file `render.yaml` è un Blueprint: servizio web Node, regione Frankfurt, piano **free**, health check `/healthz`, `APP_PASSWORD` chiesta alla creazione (`sync: false`), `SESSION_SECRET` generata da Render, `ENABLE_DARKWEB=false`.

Limiti del piano Free, dichiarati anche in UI:

- il servizio si addormenta dopo ~15 minuti senza traffico (riavvio circa 1 minuto);
- nessun disco persistente: caso, note, audit e impostazioni IA vivono nel **localStorage del browser** e si esportano in report Markdown/JSON;
- il proxy IA e il connettore Tor **non** funzionano su Render (il motore/Tor stanno sul tuo Mac, non sul server): lì valgono modalità browser-diretta per l'IA e Tor Browser per gli .onion.

## Fonti e connettori

| Ambito | Fonte | Note |
|---|---|---|
| Notizie/eventi | GDELT DOC API + RSS ANSA/BBC | GDELT ultimi 7 giorni; se limita (429) fallback ai feed RSS ufficiali delle testate |
| Terremoti | USGS GeoJSON M4.5+ | Ultime 24 ore |
| Entità pubbliche | Wikipedia (IT), Wikidata | Possibili omonimi: verifica manuale |
| Indirizzi | OpenStreetMap / Nominatim | Uso leggero, cache 5 minuti, User-Agent identificabile |
| Domini/email | DNS pubblico, RDAP, crt.sh (pivot) | Contatti personali spesso redatti |
| IP | RDAP, RIPEstat (ASN/prefisso, geo approssimativa), Shodan InternetDB, DNSBL, lista Tor exit, AbuseIPDB/GreyNoise opzionali | Un IP è una rete, non una persona; nessuna scansione attiva |
| Telefono | Analisi formale + pivot su elenchi pubblici | Operatore indicativo (portabilità); titolare privato non ricavabile |
| Targa IT | Validazione formato + pivot ufficiali ACI/PRA, Portale Automobilista, IVASS | Intestatario solo con visura PRA ufficiale |
| Nome/azienda/username/oggetto | API sopra + pivot mirati marcati | I pivot sono link da verificare, non fatti |
| Deep web | Internet Archive, OpenAlex, Crossref, Common Crawl + pivot EUR-Lex/Registro Imprese | Archivi e pubblicazioni non indicizzati dai motori generalisti |
| Dark web | Validazione .onion v3 (formato+checksum), Ahmia come pivot, Tor locale opzionale | Spento di default; vedi sezione dedicata |
| Webcam pubbliche | Catalogo curato verificato (SkylineWebcams, EarthCam, Autostrade, CCISS, MeteoAM) + Windy API con chiave gratuita + pivot leciti | Solo visione pubblica; niente telecamere insicure/private |
| Esposizione lecita | Have I Been Pwned API v3 (chiave opzionale), Pwned Passwords k-anonymity, DNS pubblico SPF/DMARC/DKIM/MX/CAA/DNSSEC, GDELT/RSS menzioni, catalogo opt-out ufficiale | Solo asset propri/autorizzati; metadati, mai contenuti rubati |
| Social pubblico | GitHub API, Bluesky/AT Protocol, Mastodon API, Reddit endpoint pubblico, YouTube Data API con chiave opzionale; X/Instagram/Facebook/Threads/LinkedIn/TikTok solo pivot | Solo profili/contenuti pubblici; niente login/scraping/privati |

| Cyber | crt.sh, CISA KEV, NVD, passive DNS pubblico, URLhaus/ThreatFox/PhishTank/Safe Browsing con chiavi opzionali | Nessuna scansione attiva; senza chiavi reputazione = pivot/stato onesto |
| Aziende | GLEIF LEI, TED EU, OpenCorporates opzionale, sanzioni UE/OFAC e ANAC pivot | Omonimia sempre segnalata; visure complete a pagamento |
| Geo | Open-Meteo, OpenSky ADS-B, pivot AIS/satelliti/allerte | OpenSky anonimo limitato; AIS senza API gratuita affidabile integrata |
| Verifica media | Wayback CDX, Fact Check Tools opzionale, C2PA locale | Trasparenza, non verdetto di verità/autenticità |

Ogni risposta dei connettori è in cache 5 minuti lato server, con timeout, limite di dimensione e stato dichiarato in UI. Nessun risultato inventato: se una fonte non risponde, l'errore viene mostrato.

## IA locale

Pannello «IA locale» nella dashboard. Due modalità:

### A) Browser-diretta (predefinita, anche dal sito su Render)

Il browser chiama direttamente il motore OpenAI-compatibile sul tuo Mac. Preset: LM Studio `http://127.0.0.1:1234/v1`, MLX `http://127.0.0.1:8080/v1`, Ollama `http://127.0.0.1:11434/v1`, oppure endpoint personalizzato. Impostazioni e chiave opzionale restano nel localStorage del browser.

1. **LM Studio**: carica un modello, avvia il server locale (porta 1234) e attiva **CORS** nelle impostazioni del server.
2. **MLX** (mlx-lm): avvia `mlx_lm.server` sulla porta 8080; gli id-modello possono essere percorsi assoluti: l'interfaccia mostra il nome cartella ma invia l'id esatto.
3. **Ollama**: avvia con `OLLAMA_ORIGINS=* ollama serve` per consentire le chiamate dal browser.

Avvertenza: da un sito **HTTPS** alcuni browser bloccano le chiamate a endpoint **HTTP locali** (mixed content). Se il test connessione fallisce dal sito pubblicato, usa l'app in locale (`npm start` sul Mac) oppure la modalità proxy su installazione self-hosted.

### B) Proxy server (self-hosted)

Se il server gira sulla stessa rete del motore, imposta `LOCAL_AI_BASE_URL` (ed eventualmente `LOCAL_AI_MODEL`, `LOCAL_AI_API_KEY`) e scegli «Proxy server» nel pannello. Il client non può indicare URL arbitrari al proxy: l'endpoint lo decide solo l'amministratore via env (anti-SSRF), con sessione obbligatoria, timeout e limiti di dimensione.

In entrambe le modalità all'IA vengono inviate **solo le schede selezionate** (caso salvato, ultima scansione, note). Il prompt di sistema impone citazioni di fonte/URL, distinzione fatti/inferenze e divieto di inventare identità. Se il motore è spento, l'errore è dichiarato: nessuna analisi inventata.

## Deep web e dark web

**Deep web** = contenuti non indicizzati ma leciti: la ricerca «DEEP WEB» interroga Internet Archive, OpenAlex, Crossref e l'indice Common Crawl (per dominio/URL), con pivot ufficiali (EUR-Lex, Registro Imprese). Le schede entrano nel caso e nel report come le altre, con audit locale.

**Dark web** = servizi .onion via Tor, solo per ricerca lecita e monitoraggio difensivo:

- validazione indirizzi .onion v3 (56 caratteri base32, versione e checksum SHA3-256);
- ricerca termini tramite **Ahmia** come pivot clearnet (nessuno scraping);
- checklist di sicurezza in UI: Tor Browser aggiornato, niente login personali, niente download, niente pagamenti/acquisti, niente credenziali o fughe dati, finalità registrata nelle note del caso;
- connettore Tor lato server **predisposto ma disattivato**: su installazione self-hosted con Tor locale, `ENABLE_DARKWEB=true` e `TOR_SOCKS_PROXY=socks5h://127.0.0.1:9050` abilitano la sola verifica di raggiungibilità e titolo della home .onion (limiti stretti, nessun download, nessun login). Su Render resta spento e l'UI lo dichiara. Nessun fetch .onion in chiaro, nessun gateway pubblico, nessun elenco di marketplace/forum illeciti.

## Cento Occhi: webcam pubbliche, posizioni e intreccio

Pannello «Webcam pubbliche»: catalogo curato di webcam pensate per la visione pubblica (turismo, traffico ufficiale, meteo, città) con URL verificati, filtri per testo/categoria/Paese, ricerca vicino a te (geolocalizzazione browser, solo su tuo clic), vicino all'ultimo risultato geolocalizzato o a una notizia, marker su mappa, salvataggio nel caso e audit locale. Le anteprime/embed sono quelli dei gestori/aggregatori secondo i loro termini; altrimenti pulsante «Apri visione» sul loro sito.

Per la copertura mondiale imposta `WINDY_WEBCAMS_API_KEY` (chiave gratuita da [api.windy.com/keys](https://api.windy.com/keys), su Render: Environment). La ricerca Windy usa coordinate/raggio e Paese; le anteprime hanno token a scadenza breve e vanno ricaricate. Senza chiave l'UI lo dichiara e restano catalogo e pivot SkylineWebcams/EarthCam/Windy. **Mai** raccolte di telecamere insicure/private, credenziali di default o stream non destinati al pubblico.

**Ultime posizioni note**: schede salvate e ultima scansione con coordinate (indirizzi, IP approssimativi dichiarati, eventi USGS, webcam) alimentano timeline posizioni con data/fonte/confidenza, deduplica, distanze haversine e percorso su mappa. Dopo una ricerca con luogo, il pannello **Intreccio** mostra posizioni note vicine, webcam entro raggio configurabile (1/5/25/100 km) e notizie recenti da incrociare, con punteggio di rilevanza spiegato (distanza/recenza/confidenza). Sono **ipotesi da verificare**: la vicinanza non prova relazione né presenza di una persona. Posizioni, intrecci e webcam suggerite entrano nell'export report.

**Suggerimenti sulle notizie**: nel briefing, le notizie recenti con parole chiave emergenza/traffico/meteo/eventi e luogo riconoscibile ricevono un badge «webcam pubbliche entro 25 km» (geocodifica Nominatim con cache e limiti, disattivabile). È un suggerimento nella dashboard, mai un allarme automatico invasivo.

## Difesa IP: IDS/IPS preliminare

Modulo difensivo e preliminare, senza scansioni intrusive di terzi, exploit o traffico attivo verso l'IP analizzato:

- **Analisi IP**: Shodan InternetDB (porte/servizi/CVE pubbliche note, snapshot settimanale, senza chiave), RDAP/ASN, reverse DNS, geolocalizzazione approssimativa RIPEstat dichiarata tale, DNSBL pubbliche (Spamhaus ZEN, SpamCop, SORBS, Barracuda — `unknown` se la lista rifiuta la query, mai spacciato per pulito), lista ufficiale Tor exit, AbuseIPDB/GreyNoise con chiavi gratuite opzionali. Punteggio rischio 0-100 spiegato voce per voce (porte sensibili, CVE, blacklist, Tor/VPN/hosting, reputazione): euristico, mai verdetto assoluto. Checklist hardening mirata per host proprio.
- **IDS preliminare**: incolla o carica un campione di log (max 400 KB, elaborato senza conservazione lato server): regole per brute force SSH/FTP, scansioni web 404/403, SQL injection, XSS, path traversal, user-agent scanner e picchi per IP; alert con severità, evidenza e IP collegabili ad analisi IP e regole IPS; regole esportabili.
- **IPS preliminare**: generatore di regole da applicare **manualmente** (iptables, nftables, pf macOS, Windows Firewall, fail2ban) con azione block/rate-limit/monitor, durata e whitelist; loopback/LAN esclusi con avviso esplicito. ARGUS non applica regole da solo, tantomeno su Render: testale sul tuo host conservando un accesso di emergenza.


## Esposizione lecita (difensiva)

Pannello «Esposizione lecita»: controlla **la tua** esposizione o quella di asset che gestisci con autorizzazione. Niente doxxing, niente fughe dati di terzi, niente credenziali rubate o identificazione di privati.

- **Email in violazioni note**: Have I Been Pwned API v3 (`breachedaccount`, header `hibp-api-key`, User-Agent ARGUS) con env opzionale `HIBP_API_KEY` (abbonamento HIBP). Solo metadati: nome violazione, data, tipi di dato esposti, descrizione ripulita. Senza chiave ARGUS dichiara «chiave non configurata» e mostra pivot gratuiti (haveibeenpwned.com, Mozilla Monitor, Google Risultati su di te): nessun risultato inventato. Errori onesti: 404 = nessuna violazione nota, 401/403 = chiave/permessi, 429 = limite.
- **Password compromessa (gratuita)**: k-anonymity Pwned Passwords. Il browser calcola SHA-1 in locale (Web Crypto) e invia al server solo il prefisso di 5 caratteri hex; il server valida il prefisso, interroga `api.pwnedpasswords.com/range/{prefix}` con `Add-Padding` e restituisce i suffissi; il confronto avviene nel browser. La password non lascia il dispositivo, non finisce in log/audit/localStorage/export (audit: solo «controllo eseguito, esito presente/assente»).
- **Dominio proprio**: igiene email anti-spoofing da DNS pubblico (SPF con policy, DMARC p/pct/rua, DKIM su selettori comuni, MX, CAA, DNSSEC via DoH) con punteggio 0-100 spiegato voce per voce e consigli (il caso classico: mittente falsificato perché manca DMARC forte). Con `HIBP_API_KEY` e dominio verificato sul tuo account HIBP (`breacheddomain`), aggregato delle caselle in violazioni note: conteggi per violazione, mai contenuti rubati. Senza chiave: pivot + checklist verifica proprietà.
- **Watchlist menzioni pubbliche**: brand/dominio/username tuoi, controllo on-demand su GDELT con fallback RSS, snapshot locale (localStorage) con conteggio novità rispetto al controllo precedente e controllo leggero opzionale a ogni accesso. Nessun monitoraggio continuo lato server: Render Free si addormenta, e l'UI lo dichiara.
- **Checklist rimozione/opt-out**: catalogo curato di pagine ufficiali (Google Risultati su di te, HIBP, Mozilla Monitor, Spokeo, BeenVerified, Whitepages verificate il 24/12/2026; Bing/Acxiom/LexisNexis/Truecaller marcate da riverificare), checkbox e note locali con progresso. Nessun invio automatico a tuo nome: apri la pagina ufficiale e compila tu.
- Integrazione: tipo ricerca «ESPOSIZIONE LECITA», scorciatoia dal pannello risultati per email/dominio/username, audit locale senza segreti, export Markdown/JSON con sezione esposizione (mai password), sintesi nel contesto IA locale se presente.


## Social pubblico e correlazione con evidenze

Pannello «Social pubblico»: ricerca per username, nome pubblico, brand, hashtag o parola chiave, con selettore piattaforme e filtri piattaforma/confidenza. Ogni scheda mostra piattaforma, URL, data di raccolta/pubblicazione, fonte/metodo, confidenza e motivo. Salvataggio nel caso e audit locale come le altre schede.

Limiti piattaforma per piattaforma, dichiarati in UI:

| Piattaforma | Metodo | Limite |
|---|---|---|
| GitHub | API pubblica (utenti/repo) | Rate limit pubblico per IP senza token (403 dichiarato + pivot); `GITHUB_TOKEN` opzionale lo alza; solo dati pubblici |
| Bluesky | API pubblica AT Protocol (profili/post) | Handle senza dominio provato come `*.bsky.social` |
| Mastodon | API pubblica istanza mastodon.social | Copertura istanza + federazione visibile; ricerca può essere limitata |
| YouTube | Data API v3 con `YOUTUBE_API_KEY` opzionale | Senza chiave: pivot di ricerca pubblica |
| Reddit | Endpoint pubblico JSON | Solo se risponde lecitamente; 403/429 = pivot dichiarato |
| X, Instagram, Facebook, Threads, LinkedIn, TikTok | **Solo pivot** di ricerca pubblica ufficiale | Niente scraping, niente login, niente profili privati: apri il link nel tuo browser |

Presenza username con esiti distinti **trovato pubblico / non trovato / non verificabile**. Lo stesso username su piattaforme diverse è un segnale debole (omonimia, impersonificazione): ARGUS non deduce identità privata.

**Correlazione con evidenze**: bacheca che collega schede social, caso salvato, ultima ricerca, posizioni, notizie ed esposizione tramite segnali espliciti (stesso username, stesso dominio/link pubblico in bio, stesso nome pubblico, hashtag/parole chiave condivisi, prossimità temporale, prossimità geografica dichiarata, menzioni reciproche pubbliche). Ogni collegamento mostra evidenze con link fonte, tipo di segnale, punti/confidenza calcolata e spiegata, data e avviso «correlazione non è identità né prova». Puoi confermare/scartare manualmente (stato locale), aggiungere note ed esportare in Markdown/JSON con evidenze; il grafo entità mostra nodi social e archi di correlazione (confermate in oro, scartate escluse). Il contesto IA locale include correlazioni confermate e segnali con confidenza, mai come fatti certi.


## Immagini & Privacy (tutto locale nel browser)

Pannello «Immagini & Privacy»: caricamento locale (drag&drop o selettore), anteprima Canvas, **nessun upload al server ARGUS** (Canvas/File API nel browser).

- **Oscuramento volti**: rilevamento generico tramite **FaceDetector API del browser** se disponibile (supporto principale: Chrome/Edge recenti su alcune piattaforme; Firefox/Safari in genere non la espongono) con conteggio e bounding box; fallback onesto con rettangoli manuali cliccabili e spostabili. Pulsante «Oscura tutti» con pixelate Canvas e download copia oscurata. **Nessun riconoscimento facciale identificativo, nessun template biometrico, nessun confronto volto-nome, nessuna conservazione.**
- **Metadati EXIF**: parser locale minimale senza dipendenze per JPEG APP1/TIFF (marca, modello, date, GPS se presente) con avvisi privacy; rimozione metadati tramite riesportazione Canvas (download copia pulita). Parsing fallito = dichiarato. Coordinate mai inviate al server; pivot mappa solo su clic esplicito con conferma; GPS escluse da export/contesto IA salvo checkbox esplicita.
- **Hash percettivo duplicati**: dHash 64 bit locale (miniatura 9x8), confronto con hash salvati nel caso locale, distanza di Hamming con soglia spiegata (0 identica, ≤10 molto simile, >20 diversa). Nel localStorage solo hash + nome file + data, mai l'immagine intera.
- **OCR**: non attivo di proposito. Tesseract.js da CDN richiederebbe worker/WASM e allargherebbe la CSP, rischiando di appesantire/rompere l'avvio: pulsante disabilitato con spiegazione, nessun blocco del boot (lezione splash: tutto lazy/async). 
- **Ricerca inversa**: pivot esterni (Google Lens, Yandex Images, Bing Visual Search, TinEye) marcati come tali; caricare l'immagine su servizi terzi è scelta dell'utente e può esporre dati, nessun invio automatico.
- Caso/audit/export registrano solo metadati non sensibili (hash, conteggio volti oscurati, EXIF presente/rimosso), mai l'immagine.


## ARGUS v1.0.0 — gli 8 moduli

### 1. Cyber intelligence
Pannello dedicato (`POST /api/cyber`): **crt.sh** per certificati/sottodomini di un dominio (deduplica e limiti), **CISA KEV** per vulnerabilità sfruttate note (ricerca CVE/vendor/prodotto), **NVD** per CVE/parola chiave (`NVD_API_KEY` opzionale; senza chiave uso pubblico limitato o errore dichiarato), passive DNS pubblico dove risponde lecitamente, reputazione URL solo con chiavi opzionali (`URLHAUS_AUTH_KEY`, `THREATFOX_AUTH_KEY`, `PHISHTANK_APP_KEY`, `GOOGLE_SAFE_BROWSING_API_KEY`): senza chiavi stato onesto e pivot, mai un falso «sicuro». Nessuna scansione attiva o exploit.

### 2. Aziende e registri
Pannello dedicato (`POST /api/companies`): **GLEIF LEI** pubblico, **TED EU** appalti dove l'API risponde, **OpenCorporates** con `OPENCORPORATES_API_KEY` opzionale (pivot senza), liste **sanzioni UE/OFAC** come pivot ufficiali con avviso omonimia (dataset pesanti/non API stabili: nessun esito inventato), ANAC pivot. Dossier salvabile nel caso con evidenze.

### 3. Geo intelligence
Pannello dedicato (`POST /api/geo`): luogo o coordinate, **Open-Meteo** gratuito, **OpenSky** voli pubblici ADS-B anonimo con limiti stretti (credenziali opzionali), marker/elenco coordinate, pivot dichiarati per navi AIS (nessuna API gratuita affidabile integrata: MarineTraffic/VesselFinder), satelliti Copernicus/NASA Worldview e allerte MeteoAM/Protezione Civile. Si intreccia con webcam/posizioni/notizie esistenti.

### 4. Casi veri
Multi-caso locale con migrazione automatica del caso v0.4, selettore caso attivo, entità, note, timeline/audit, allegati come soli metadati + hash SHA-256 locale (mai file interi in localStorage), **catena di custodia** con hash concatenato e verifica integrità, backup/import JSON validato, report HTML stampabile/PDF via stampa browser con copertina A.R.G.U.S., evidenze, confidenze, limiti e hash report. Export Markdown/JSON esistenti restano.

### 5. Allerte e watchlist evoluta
Watchlist unificata locale (menzioni, dominio/certificati, esposizione, social, geo) con snapshot, diff novità, storico allerte, soglie, silenziamento, badge e Notification API solo su consenso. Controllo on-demand e al login se attivato. **Limite Render Free**: niente monitoraggio continuo server; `scripts/check-health.example.sh` è un esempio cron senza segreti per self-hosting/controllo servizio, non un monitor watchlist server-side.

### 6. Verifica media
Pannello dedicato (`POST /api/media/verify`): storico **Wayback CDX**, Save Page Now solo pivot (ARGUS non innesca salvataggi server), **Google Fact Check Tools** con `FACTCHECK_API_KEY` opzionale (pivot senza), checklist trasparenza con punteggio spiegato, rilevamento locale presenza manifest **C2PA/JUMBF** in JPEG/PNG (presente/assente/non verificabile, nessuna prova di autenticità) e pivot verificatore ufficiale. L'URL utente non viene fetchato dal server (anti-SSRF).

### 7. Playbook guidati
Ricette per verifica azienda, dominio sospetto, evento/notizia, esposizione personale, profilo pubblico, luogo/webcam e IP difensivo: obiettivo, input, passi/moduli, criteri di stop, evidenze attese, avvisi legali, precompilazione moduli e progresso nel caso. Playbook personalizzati locali semplici.

### 8. Sicurezza d'accesso
Ruoli **admin/analyst/observer** con permessi UI/API: observer sola lettura/ricerca (niente IA chat/regole IPS), analyst operativo, admin completo. Compatibilità: `APP_PASSWORD` resta admin (`ARGUS_ADMIN_USERNAME` opzionale). Utenti aggiuntivi via `ARGUS_USERS_JSON` con soli hash scrypt generati da `node scripts/hash-password.js --stdin` (mai password in argv/repo). **2FA TOTP** admin opzionale via `ARGUS_TOTP_SECRET` (generazione: `node scripts/hash-password.js --totp-secret`), anti-replay in memoria. Sessioni firmate con scadenza (`ARGUS_SESSION_TTL_HOURS`, default 8), revoca al logout, cookie HttpOnly/SameSite/Secure su HTTPS, rate limit login, audit accessi senza segreti e pannello sicurezza con checklist hardening. Limiti: TOTP globale admin (non per-utente), replay/revoche in memoria singolo processo.

## Changelog

### v1.0.0 (24/12/2026)
- Aggiunti gli 8 moduli: cyber intelligence, aziende/registri, geo intelligence, casi veri multi-caso con catena di custodia/report stampabile, allerte/watchlist evoluta, verifica media/C2PA locale, playbook guidati, sicurezza ruoli/2FA.
- Ricontrollo bug: fetch fonti con redirect validati anti-SSRF e rimozione header sensibili cross-origin, lettura risposte in streaming con tetto 6 MB, risultati con confidenza/tipo/date normalizzati, geolocalizzazione webcam non più bloccata da Permissions-Policy, statici con realpath anti-symlink, email senza dominio senza crash, confidenze client clampate anti-XSS da storage.
- Test estesi: smoke principale, auth/ruoli/TOTP, connettori v1 con mock.


## Sicurezza

- Login a password con confronto timing-safe, rate limit (8 tentativi falliti / 10 minuti per IP; limiti anche su ricerche e IA).
- Cookie di sessione `HttpOnly`, `SameSite=Lax`, `Secure` su HTTPS, scadenza 8 ore, firma HMAC; cookie malformati gestiti senza errori 500.
- Tutte le API protette; `/healthz` pubblico e minimale; `/api/config` espone solo flag (mai valori env).
- Header di sicurezza e CSP (Leaflet da CDN con fallback; `connect-src` consente gli endpoint IA locali configurati dall'utente).
- Escape integrale dei contenuti da API/utente e URL schede validate (solo http/https): niente XSS da fonti.
- Statici con protezione path traversal; body con limiti di dimensione; risposte delle fonti con tetto di 6 MB.
- Segreti solo in variabili ambiente o nel localStorage dell'utente: mai nel repo, nei commit o nei file.

## Privacy e limiti legali

Il dato pubblico resta dato personale (GDPR): prima di cercare una persona registra finalità e base giuridica, raccogli il minimo necessario, conserva per il tempo strettamente utile e cancella. L'audit locale e il pulsante "Cancella dati locali" servono a questo. Le visure camerali/PRA complete sono servizi ufficiali a pagamento tramite InfoCamere/ACI: qui sono workflow guidati, non interrogazioni massive.

## Roadmap

- Connettori a pagamento autorizzati (Registro Imprese, visure PRA in workflow documentale).
- Entity resolution assistita con cluster omonimi e conferma umana.
- Database persistente e monitoraggio continuo solo con piano a pagamento o self-hosted (Render Free resta locale/on-demand).
- TOTP per-utente con store utenti vero, se ARGUS verrà condiviso oltre il singolo amministratore.


## ARGUS v1.3.0 — Demo pubblica, Docker/GHCR, CI con screenshot, Parti comuni, ultrawide 49" e multi-schermo

### Pagina Parti comuni (`/common`)
Pulsante **PARTI COMUNI** in topbar (o Omni: `apri parti comuni`). Pagina separata dietro login, deep link/refresh dal server, ritorno alla dashboard. Sede completa delle parti trasversali: caso attivo/multi-caso, entita', evidenze e allegati (solo hash), note, timeline del caso, grafo, catena di custodia con verifica, watchlist/allerte, decisioni manuali sulle correlazioni, report Markdown/JSON/stampabile. Stesse chiavi localStorage della dashboard (`argus.cases.v1`, `osint.*`, watchlist/allerte): sincronizzazione tra finestre via eventi storage + BroadcastChannel, nessuna copia parallela. In dashboard restano gli accessi rapidi esistenti (pannello caso, grafo, casi/allerte v1) per non rompere i flussi di salvataggio dalle schede.

### Layout ultrawide 49" e multi-schermo (2 pulsanti in topbar)
- **ULTRAWIDE 49″**: griglia 12 colonne per 32:9 (es. 5120x1440), mappa/grafo/timeline allargati, pannelli affiancati senza overflow orizzontale. Si attiva da solo su schermi molto larghi (≥2560px e rapporto ≥2.2); il pulsante forza/uscita e la scelta resta salvata nel browser (`argus.layout.v1`).
- **MULTI-SCHERMO**: apre la finestra compagna (Parti comuni se sei in dashboard, dashboard se sei in Parti comuni). Con Window Management API (`getScreenDetails`, permesso del browser) la posiziona sul secondo monitor rilevato; senza API o con permesso negato apre un popup da trascinare, con messaggio esplicito. Stato caso sincronizzato tra le finestre.
- Omni: `apri parti comuni`, `layout ultrawide`, `multi schermo`.

## ARGUS v1.2.1 — manuale PDF, barra Omni, back office e database

### Manuale PDF
Bottone **Scarica manuale PDF** in topbar, barra Omni e back office. Il PDF (9 pagine A4, testo selezionabile) viene generato in build da `docs/manuale.md` con `node scripts/build-manual.js` (incluso nel buildCommand Render; localmente `npm run build-manual`), senza dipendenze di generazione. Download protetto da login: `GET /api/manual.pdf`.

### Barra Omni
Input in linguaggio naturale in cima alla dashboard. Parser locale deterministico per comandi frequenti italiani (`cerca example.com`, `webcam vicino a Roma`, `crea caso ...`, `apri back office`, `scarica manuale`); per richieste libere l'IA locale configurata propone un piano JSON validato contro un'allowlist chiusa di azioni. Niente codice arbitrario, shell, SQL libero o fetch arbitrari. Azioni mutative/sensibili solo dopo conferma esplicita; ruoli rispettati; audit senza segreti; cronologia locale senza comandi contenenti segreti.

### Back office (solo admin, pagina separata)
Pagina dedicata `/backoffice`, aperta dalla **ruota dentata** in topbar dashboard (SVG, visibile solo agli admin) o dal comando Omni `apri back office`; deep link e refresh gestiti dal server (senza login redirect al login con ritorno, non-admin 403 con messaggio, `/backoffice.html` canonizza su `/backoffice`). La dashboard non mostra più il pannello inline. In pagina: intestazione A.R.G.U.S., pulsante **Torna alla dashboard**, manuale PDF e tutte le sezioni seguenti.
- **Chiavi API**: catalogo completo con scopo, costo indicativo, link ufficiale, stato/origine/maschera; salva/elimina/test. Valori runtime attivi subito, precedenza su env, mai riesposti.
- **Utenti**: creazione con password iniziale forte e cambio obbligatorio al primo accesso, ruoli admin/analyst/observer, disabilita/riabilita, reset con temporanea mostrata una volta, eliminazione, 2FA TOTP per-utente con verifica prima dell'attivazione. Protezione ultimo admin e auto-blocco; revoca sessioni a ogni modifica sensibile. Utenti env in sola lettura.
- **Database PostgreSQL/MySQL**: campi o connection string, test, salva e collega, inizializza schema, disconnetti/elimina config. Driver ufficiali `pg`/`mysql2`, query parametrizzate, schema versionato (metadati, chiavi cifrate, utenti, audit, casi), chiavi/secret cifrati AES-256-GCM (`ARGUS_ENCRYPTION_KEY` dedicata consigliata). Precedenza env `DATABASE_URL`/`ARGUS_DB_*` sul runtime. Host metadata cloud bloccati; DB locale/LAN è scelta consapevole dell'admin; SSL `require` verifica il certificato.
- **Persistenza onesta**: senza database e senza disco, su Render Free chiavi/utenti runtime vivono in memoria e si perdono al riavvio. Alternative permanenti: database esterno (es. provider con piani gratuiti/economici tipo Neon/Supabase/Railway, condizioni da verificare) oppure export configurazione da incollare in Render Environment (contiene segreti, solo hash per gli utenti). Import configurazione validato. Mutazioni back office protette da CSRF legato alla sessione e rate limit; audit senza valori.

### Changelog
#### v1.2.1 (24/12/2026)
Back office spostato in pagina separata `/backoffice` aperta dalla ruota dentata in topbar (solo admin), deep link/refresh con redirect login e 403 non-admin, comando Omni `apri back office` verso la pagina dedicata, manuale aggiornato.
#### v1.2.0 (24/12/2026)
Manuale PDF scaricabile, barra Omni con parser locale + piano IA locale a allowlist e conferme, back office admin completo (chiavi API runtime, utenti con cambio password obbligatorio e 2FA per-utente, database PostgreSQL/MySQL con persistenza cifrata, export/import per Render), ricontrollo sicurezza authz/CSRF/segreti.
