# F.R.I.D.A.Y. OSINT Workbench

Workstation OSINT **lecita e verificabile** in stile HUD futuristico (pioggia di codice, radar, anelli luminosi): notizie ed eventi dal mondo, ricerca unificata su nome, azienda, telefono, indirizzo, targa, dominio, email, IP, username, oggetto e notizie — solo da **fonti pubbliche, ufficiali o autorizzate**, con fonte, data di raccolta, tipo (fatto / inferenza / pivot) e confidenza dichiarata per ogni scheda.

> Non è uno strumento di doxxing. Il titolare privato di un numero di telefono o di una targa **non** viene ricavato: per la targa il percorso è la visura PRA ufficiale a pagamento, caso per caso; per il telefono solo analisi formale e presenze pubbliche. Niente fughe dati, profili privati, aggiramento di login/paywall/CAPTCHA, riconoscimento facciale o scraping selvaggio.

## Avvio locale

Requisiti: Node.js >= 20. Nessuna dipendenza da installare.

```bash
APP_PASSWORD='scegli-una-password-forte' SESSION_SECRET='segreto-lungo-casuale' npm start
# http://127.0.0.1:3000  (HOST=127.0.0.1 per limitare alla macchina locale)
```

Variabili ambiente (vedi `.env.example`):

| Variabile | Uso |
|---|---|
| `APP_PASSWORD` | Password di accesso al sito. Mai nel repo. |
| `SESSION_SECRET` | Firma dei cookie di sessione. Su Render generata automaticamente. |
| `PORT` / `HOST` | Porta e interfaccia (Render li imposta da sé; `HOST=0.0.0.0` nel Blueprint). |

## Test

```bash
npm run check   # controllo sintassi
npm test        # smoke test: avvia il server su porta effimera e verifica auth/API
```

## Deploy su Render (Free, nessuna carta)

Il file `render.yaml` è un Blueprint: servizio web Node, regione Frankfurt, piano **free**, health check `/healthz`, `APP_PASSWORD` chiesta alla creazione (`sync: false`), `SESSION_SECRET` generata da Render.

Limiti del piano Free, dichiarati anche in UI:

- il servizio si addormenta dopo ~15 minuti senza traffico (riavvio circa 1 minuto);
- nessun disco persistente: caso, note e audit vivono nel **localStorage del browser** e si esportano in report Markdown/JSON.

## Fonti e connettori

| Ambito | Fonte | Note |
|---|---|---|
| Notizie/eventi | GDELT DOC API + RSS ANSA/BBC | GDELT ultimi 7 giorni; se limita (429) fallback ai feed RSS ufficiali delle testate |
| Terremoti | USGS GeoJSON M4.5+ | Ultime 24 ore |
| Entità pubbliche | Wikipedia (IT), Wikidata | Possibili omonimi: verifica manuale |
| Indirizzi | OpenStreetMap / Nominatim | Uso leggero, cache 5 minuti, User-Agent identificabile |
| Domini/email | DNS pubblico, RDAP, crt.sh (pivot) | Contatti personali spesso redatti |
| IP | RDAP, RIPEstat (ASN/prefisso) | Un IP è una rete, non una persona |
| Telefono | Analisi formale + pivot su elenchi pubblici | Operatore indicativo (portabilità); titolare privato non ricavabile |
| Targa IT | Validazione formato + pivot ufficiali ACI/PRA, Portale Automobilista, IVASS | Intestatario solo con visura PRA ufficiale |
| Nome/azienda/username/oggetto | API sopra + pivot mirati marcati | I pivot sono link da verificare, non fatti |

Ogni risposta dei connettori è in cache 5 minuti lato server, con timeout e stato dichiarato in UI. Nessun risultato inventato: se una fonte non risponde, l'errore viene mostrato.

## Sicurezza

- Login a password con confronto timing-safe, rate limit (8 tentativi falliti / 10 minuti per IP).
- Cookie di sessione `HttpOnly`, `SameSite=Lax`, `Secure` su HTTPS, scadenza 8 ore, firma HMAC.
- Tutte le API protette; `/healthz` pubblico e minimale.
- Header di sicurezza e CSP restrittiva (CDN ammessa solo per Leaflet; fallback se irraggiungibile).
- Segreti solo in variabili ambiente: mai nel repo, nei commit o nei file.

## Privacy e limiti legali

Il dato pubblico resta dato personale (GDPR): prima di cercare una persona registra finalità e base giuridica, raccogli il minimo necessario, conserva per il tempo strettamente utile e cancella. L'audit locale e il pulsante "Cancella dati locali" servono a questo. Le visure camerali/PRA complete sono servizi ufficiali a pagamento tramite InfoCamere/ACI: qui sono workflow guidati, non interrogazioni massive.

## Roadmap

- Connettori a pagamento autorizzati (Registro Imprese, visure PRA in workflow documentale).
- Entity resolution assistita con cluster omonimi e conferma umana.
- Alert su nomi/aziende/domini/aree; collaborazione multiutente con ruoli e MFA.
- Archivio prove con hash SHA-256 e database persistente (piano a pagamento o self-hosted).
- Integrazione con F.R.I.D.A.Y. / AI locale vincolata alle citazioni.
