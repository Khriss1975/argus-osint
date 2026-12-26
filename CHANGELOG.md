# Changelog

Tutte le modifiche rilevanti di A.R.G.U.S. sono documentate qui.

## [1.3.1] - 2026-12-26

- Bug & stability fix: ricontrollo completo ricerche verificato online (demo libera, fonti parallele, notizie RSS, RDAP pivot, tile CARTO).

- Ricontrollo completo ricerche: demo con ricerche pubbliche libere (rate limit, mutazioni/back office sempre bloccati) invece dei soli esempi guidati.
- Fonti in parallelo e timeout ridotti (GDELT 8s, deep/Common Crawl paralleli): ricerche nome/azienda/oggetto/notizie/deep molto piu rapide, niente timeout UI.
- Notizie: feed RSS Google News in parallelo a GDELT e fallback dashboard Google News Italia.
- RDAP: se il registro rifiuta il server (es. .org 403), scheda esplicativa con pivot invece di errore secco.
- Mappa: tile CARTO basemaps con attribuzione OSM/CARTO (tile.openstreetmap.org rispondeva 403 dai cloud).

## [1.3.0] - 2026-12-25

- Demo pubblica sola lettura (`ARGUS_DEMO=1`, servizio Render separato `argus-osint-demo` predisposto): banner demo, caso fittizio, ricerche guidate, mutazioni/back office/chiavi bloccati server-side, rate limit stretto.
- Docker multi-stage non-root con healthcheck, `docker-compose.yml` ARGUS + PostgreSQL (variante MySQL), workflow GHCR `ghcr.io/khriss1975/argus-osint` con tag latest/versione/sha.
- CI GitHub Actions: test completi e screenshot automatici dashboard/Omni/back office/demo/mobile come artefatti.

- Pagina dedicata `/common` per le parti comuni trasversali: multi-caso, entita', evidenze/allegati (hash), note, timeline, grafo, catena di custodia, watchlist/allerte, correlazioni manuali e report/export, sincronizzata con la dashboard (localStorage + BroadcastChannel).
- Layout ultrawide 49" (32:9, es. 5120x1440): griglia multi-colonna reale, auto-attivazione su schermi molto larghi e pulsante dedicato in topbar con scelta persistita.
- Layout multi-schermo con pulsante dedicato: Window Management API (`getScreenDetails`) per la finestra compagna sul secondo monitor, fallback popup posizionabile con messaggio chiaro; comando Omni per parti comuni/ultrawide/multi-schermo.

## [1.2.1] - 2026-12-24

- Back office spostato in pagina separata `/backoffice`, aperta dalla ruota dentata in topbar e visibile solo agli admin.
- Gate server-side per ruolo, deep link e refresh funzionanti, comando Omni aggiornato.
- Manuale PDF aggiornato alla versione 1.2.1.

## [1.2.0] - 2026-12-24

- Manuale d'istruzioni PDF scaricabile dietro login.
- Barra Omni in linguaggio naturale con parser locale e piano IA locale validato su allowlist chiusa; conferme per le mutazioni.
- Back office admin per chiavi API runtime, utenti, ruoli, reset e 2FA TOTP per-utente.
- Database PostgreSQL/MySQL opzionale per persistenza di utenti, chiavi cifrate e audit.
- Export/import configurazione e avvisi espliciti sui limiti di persistenza su Render Free.

## [1.0.0] - 2026-12-24

- Cyber intelligence: certificate transparency, CISA KEV, NVD e reputazione URL con chiavi opzionali.
- Aziende e registri: GLEIF, TED, OpenCorporates opzionale e pivot ufficiali per sanzioni/ANAC.
- Geo intelligence: Open-Meteo, OpenSky e pivot per AIS, satelliti e allerte.
- Casi multipli locali, allegati con hash, catena di custodia e report stampabile.
- Allerte/watchlist, verifica media, playbook guidati.
- Ruoli admin/analyst/observer, utenti con hash scrypt e 2FA TOTP admin opzionale.
- Ricontrollo bug su redirect/SSRF, limiti di risposta, confidenze, permessi e statici.

## [0.4.0] - 2026-12-24

- Titolo A.R.G.U.S. puntato con acronimo in login, topbar e hero.
- Modulo Esposizione lecita: HIBP opzionale, password compromesse via k-anonymity, igiene DNS, watchlist e checklist opt-out.
- Social pubblico tramite API ufficiali/pivot e correlazione di elementi con evidenze linkate.
- Immagini & Privacy tutto locale: oscuramento volti, EXIF/GPS, hash duplicati e pivot di ricerca inversa.

## [0.3.0] - 2026-12-24

- Correzione splash bloccata: caricamento indipendente dalle CDN e watchdog di avvio.
- Webcam pubbliche lecite, intreccio delle ultime posizioni note e suggerimenti su notizie rilevanti.
- Difesa IP con IDS/IPS preliminare, analisi log e generatore di regole manuali.

## [0.2.0] - 2026-12-24

- Nome ARGUS, grafica HUD Stark senza riferimenti ad altri progetti.
- IA locale LM Studio/MLX/Ollama, deep web pubblico e dark web predisposto ma spento di default.
- Ricontrollo e correzione di 13 bug.

## [0.1.0] - 2026-12-24

- MVP OSINT lecito e verificabile con ricerca unificata, notizie, Wikipedia/Wikidata, Nominatim, DNS/RDAP/RIPEstat, USGS, mappa, grafo, timeline e caso locale.
