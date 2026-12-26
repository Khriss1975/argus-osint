# A.R.G.U.S. — Manuale d'istruzioni
## Advanced Research & Global Understanding System · Versione 1.3.1 · 25 dicembre 2026

Workstation OSINT lecita e verificabile. Solo fonti pubbliche, ufficiali o autorizzate. Ogni scheda dichiara fonte, data di raccolta, tipo (fatto, inferenza o pivot) e confidenza con motivo.

# Indice
- 1. Accesso, ruoli e 2FA
- 2. Barra Omni: comandi in linguaggio naturale
- 3. Dashboard e ricerca unificata
- 4. Notizie, mappa, grafo e timeline
- 5. Webcam pubbliche e intreccio posizioni
- 6. Difesa IP: IDS/IPS preliminare
- 7. Esposizione lecita
- 8. Social pubblico e correlazioni con evidenze
- 9. Immagini e privacy
- 10. Deep web e dark web in modalita sicura
- 11. IA locale
- 12. Cyber intelligence
- 13. Aziende e registri
- 14. Geo intelligence
- 15. Casi, catena di custodia e report
- 16. Allerte e watchlist
- 17. Verifica media
- 18. Playbook guidati
- 19. Back office: chiavi API
- 20. Back office: utenti
- 21. Back office: database PostgreSQL/MySQL
- 22. Chiavi opzionali: tabella completa
- 23. Sicurezza, perimetro lecito e divieti
- 24. Risoluzione problemi
- 25. Limiti noti
- 26. Glossario
- 27. Demo pubblica, Docker e CI

# 1. Accesso, ruoli e 2FA
Apri il sito ARGUS e inserisci utente e password. Se lasci l'utente vuoto accedi come admin principale. Se per il tuo account e attiva la verifica in due passaggi, premi HO UN CODICE 2FA e inserisci il codice a 6 cifre dell'app authenticator.
Ruoli: admin ha accesso completo incluso il back office; analyst puo lavorare su ricerche, casi e moduli operativi ma non sul back office; observer e in sola lettura e ricerca.
Gli utenti creati nel back office ricevono una password temporanea e al primo accesso devono cambiarla: finche non lo fanno, ARGUS resta bloccato sulla schermata di cambio password.
La sessione scade automaticamente. Usa LOGOUT quando hai finito, soprattutto su computer condivisi. I tentativi di login falliti sono limitati per indirizzo IP.

# 2. Barra Omni: comandi in linguaggio naturale
In cima alla dashboard trovi la barra Omni: scrivi cosa vuoi fare in italiano e premi ESEGUI.
Esempi che il parser locale capisce subito:
- cerca example.com
- cerca dominio wikipedia.org
- webcam vicino a Roma
- analizza ip 8.8.8.8 difesa
- crea caso Verifica fornitore
- aggiungi in watchlist il nome del brand
- esporta report
- apri back office
- scarica manuale
- crea utente mario.rossi come analyst (solo admin, con conferma)
Per richieste libere non riconosciute dal parser, ARGUS chiede un piano all'IA locale configurata. L'IA puo proporre solo azioni da una lista chiusa di strumenti ARGUS: non puo eseguire codice, comandi di sistema, SQL libero o chiamate a indirizzi arbitrari. Il piano viene validato prima dell'esecuzione.
Le azioni di sola lettura partono subito. Le azioni che modificano qualcosa (creare o eliminare utenti, eliminare chiavi, cancellare dati locali, generare regole firewall) richiedono sempre una conferma esplicita con il riepilogo esatto. I ruoli sono rispettati: un observer non puo eseguire azioni da admin nemmeno dalla barra Omni.
La cronologia dei comandi resta nel browser; i comandi che contengono parole come password o chiave non vengono salvati. Se l'IA locale non e collegata, il parser locale continua a funzionare e ARGUS ti spiega come collegare il motore dal pannello IA locale.

# 3. Dashboard e ricerca unificata
La ricerca unificata riconosce automaticamente nome o persona pubblica, azienda, telefono, indirizzo, targa italiana, dominio, email, IP, username, oggetto o seriale, notizie, deep web, dark web sicuro, esposizione e social pubblico. Puoi anche forzare il tipo dal menu.
Leggi sempre le schede con attenzione: fatto significa dato da fonte pubblica; inferenza significa deduzione dichiarata; pivot significa link di approfondimento da verificare, non una prova. La confidenza e spiegata in ogni scheda.
Limiti da ricordare: dal numero di telefono o dalla targa ARGUS non ricava il titolare privato. Per il telefono fa analisi formale e cerca presenze pubbliche; per la targa valida il formato e propone i canali ufficiali caso per caso.

# 4. Notizie, mappa, grafo e timeline
Il briefing raccoglie notizie ed eventi da fonti pubbliche con fallback quando una fonte limita le richieste. La mappa mostra i luoghi collegati ai risultati. Il grafo entita collega gli elementi salvati nel caso e dell'ultima scansione: un collegamento nel grafo significa stessa ricerca o segnale condiviso, non prova di relazione reale. La timeline ordina eventi e posizioni note con data, fonte e confidenza.

# 5. Webcam pubbliche e intreccio posizioni
Il modulo webcam mostra solo telecamere destinate alla visione pubblica: servizi ufficiali di traffico, meteo e turismo e aggregatori leciti. Con la chiave gratuita Windy la copertura diventa mondiale per coordinate e Paese.
L'intreccio posizioni confronta le ultime posizioni note con webcam vicine, notizie nella stessa area e distanze calcolate. Le correlazioni sono ipotesi da verificare, mai conclusioni automatiche su persone. Sulle notizie rilevanti ARGUS puo suggerire le webcam pubbliche entro un raggio scelto.

# 6. Difesa IP: IDS/IPS preliminare
Inserisci un indirizzo IP per ottenere reputazione da fonti pubbliche, porte e servizi noti, vulnerabilita pubbliche associate, liste di blocco e un punteggio di rischio spiegato voce per voce. ARGUS non scansiona e non attacca l'IP: interroga solo servizi pubblici di reputazione.
L'analizzatore log riconosce pattern comuni come tentativi di accesso ripetuti, scansioni, iniezioni SQL e XSS nei log che incolli o carichi. Il generatore regole produce regole manuali per iptables, nftables, pf, Windows Firewall e fail2ban: ARGUS le genera soltanto, applicarle resta una tua decisione consapevole.

# 7. Esposizione lecita
Modulo difensivo per controllare la tua esposizione o quella di asset che gestisci con autorizzazione.
- Password compromesse: controllo gratuito con k-anonymity. La password non lascia mai il browser; viene inviato solo un prefisso anonimo dell'hash.
- Email e dominio in violazioni note: richiede la chiave Have I Been Pwned con abbonamento; senza chiave ARGUS lo dichiara e propone pivot gratuiti.
- Igiene DNS del dominio: SPF, DMARC, DKIM, MX, CAA e DNSSEC con punteggio e consigli anti-spoofing.
- Watchlist menzioni e checklist di rimozione dai broker di dati con link ufficiali di opt-out.

# 8. Social pubblico e correlazioni con evidenze
Ricerche solo su profili e contenuti pubblici. GitHub, Bluesky, Mastodon e Reddit rispondono via API pubbliche; YouTube via API con chiave gratuita opzionale; X, Instagram, Facebook, Threads, LinkedIn e TikTok sono pivot di ricerca pubblica da aprire nel tuo browser, perche non offrono accesso automatico lecito equivalente.
Il motore di correlazione collega elementi con segnali espliciti: stesso username, dominio in bio pubblica, hashtag, menzioni, prossimita temporale o geografica. Ogni collegamento mostra evidenze con link, forza e confidenza spiegate. Uno username uguale e un segnale debole: correlazione non significa identita ne prova. Puoi confermare o scartare manualmente ogni collegamento.

# 9. Immagini e privacy
Le immagini vengono elaborate solo nel browser, senza upload al server ARGUS.
- Rilevamento volti per oscurarli prima di condividere una foto; dove il browser non supporta il rilevamento, rettangoli manuali. Nessun riconoscimento facciale identificativo e nessun template biometrico.
- Lettura e rimozione dei metadati EXIF, inclusa la posizione GPS.
- Hash percettivo per riconoscere duplicati o versioni della stessa immagine nel caso.
- Pivot di ricerca inversa per immagini gia pubbliche, senza invii automatici: caricare l'immagine su servizi terzi e una tua scelta.

# 10. Deep web e dark web in modalita sicura
Deep web significa archivi e database pubblici non indicizzati dai motori comuni: Internet Archive, OpenAlex, Crossref e Common Crawl, con pivot ufficiali.
Il dark web e predisposto ma spento di default sull'hosting gratuito: validazione degli indirizzi .onion, indice Ahmia come pivot e checklist di sicurezza. Niente marketplace illeciti, acquisti, download, login personali, credenziali o fughe dati. Il connettore Tor funziona solo su installazione self-hosted con Tor locale.

# 11. IA locale
ARGUS puo collegarsi a un motore IA sul tuo computer: LM Studio, MLX oppure Ollama, in modalita browser-diretta oppure proxy server su installazione self-hosted. Impostazioni e chiave opzionale restano nel browser o nelle variabili del server.
L'IA riceve solo il contesto che selezioni. Il prompt di sistema impone citazioni delle fonti, distinzione tra fatti e inferenze e divieto di inventare identita. La barra Omni usa lo stesso motore per interpretare comandi liberi, sempre entro la lista chiusa di azioni.
Se il browser blocca la connessione verso il motore locale, controlla CORS e contenuto misto HTTPS verso HTTP locale nelle impostazioni del motore.

# 12. Cyber intelligence
Certificate Transparency per sottodomini e certificati, catalogo CISA delle vulnerabilita sfruttate note, NVD per le CVE, DNS passivo pubblico quando disponibile. La reputazione di URL malevoli usa servizi come URLhaus, ThreatFox, PhishTank e Google Safe Browsing con chiavi opzionali: senza chiave ARGUS dichiara lo stato e propone pivot, non dice mai che un URL e sicuro senza evidenza. Nessuna scansione attiva, nessun exploit.

# 13. Aziende e registri
GLEIF per gli identificativi LEI delle entita, TED per gli appalti pubblici europei, OpenCorporates con chiave opzionale. Le liste sanzioni di Unione Europea e OFAC e il portale ANAC sono pivot ufficiali con avviso di possibile omonimia: un nome simile non basta per accusare nessuno. Le schede aziendali si salvano nel caso con fonte, data e confidenza.

# 14. Geo intelligence
Meteo Open-Meteo, voli pubblici ADS-B da OpenSky con limiti dichiarati, pivot per navi AIS, immagini satellitari Copernicus e NASA, allerte MeteoAM e Protezione Civile. I risultati si intrecciano con webcam, posizioni note e notizie. Le coordinate derivate da IP sono approssimative e vengono dichiarate tali.

# 15. Casi, catena di custodia e report
Puoi gestire piu casi locali con nome, descrizione, stato, entita, note e timeline. Gli allegati vengono registrati come nome, dimensione e hash SHA-256 calcolato localmente. La catena di custodia collega ogni evento all'hash del precedente e puo essere verificata.
Export in Markdown e JSON, report HTML stampabile in PDF dal browser con copertina, evidenze, confidenze, limiti e hash del report. Backup e import del caso in JSON locale. Senza database collegato, i casi vivono nel browser: esporta regolarmente i backup.

# 16. Allerte e watchlist
Watchlist unificata per menzioni, domini e certificati, esposizione, social e geo, con confronto delle novita rispetto al controllo precedente, storico allerte, soglie e silenziamento. Controllo su richiesta e al login; notifiche del browser solo dopo tuo consenso. Sull'hosting gratuito non esiste monitoraggio continuo sul server: ARGUS lo dichiara e non finge sorveglianza permanente.

# 17. Verifica media
Storico URL da Wayback Machine, controllo affermazioni con Google Fact Check Tools con chiave opzionale o pivot, rilevamento locale della presenza di manifest di provenienza C2PA in JPEG e PNG, checklist di trasparenza con punteggio spiegato. La presenza di un manifest non dimostra da sola che un contenuto sia autentico.

# 18. Playbook guidati
Ricette passo passo: verifica azienda, dominio sospetto, evento o notizia, esposizione personale, profilo pubblico, luogo e webcam, IP difensivo. Ogni playbook dichiara obiettivo, input, passi, criteri di stop, evidenze attese e avvisi legali, precompila i moduli e salva il progresso nel caso. Puoi anche creare playbook personalizzati locali.

# 19. Back office: chiavi API
Il back office sta in una pagina separata: dalla dashboard premi la ruota dentata in alto a destra (visibile solo agli admin) oppure scrivi nella barra Omni apri back office. La pagina si apre all indirizzo /backoffice e con Torna alla dashboard rientri nella schermata principale. Il back office e accessibile solo agli admin: analyst e observer non vedono la ruota dentata e vengono respinti. Nella sezione chiavi API trovi ogni chiave supportata con servizio, scopo, costo indicativo, link ufficiale per ottenerla, stato e origine.
Inserisci il valore e premi SALVA: la chiave diventa attiva subito per i connettori, senza riavvio, e ha precedenza sulla variabile d'ambiente. Il valore non viene mai riesposto: vedi solo una maschera. ELIMINA RUNTIME rimuove il valore del back office e riattiva l'eventuale valore env. TEST verifica le chiavi testabili senza consumare quote rilevanti; per le altre ARGUS dichiara che il test live non viene eseguito.
Persistenza: senza database collegato e senza disco persistente, su Render Free le chiavi inserite vivono nella memoria del processo e si perdono a riavvio o deploy. Per renderle permanenti hai due strade: collega un database PostgreSQL o MySQL dal back office, oppure usa ESPORTA CONFIGURAZIONE PER RENDER e incolla il contenuto in Render Dashboard, Environment. L'export contiene segreti: trattalo come una password e cancella il file dopo l'uso.

# 20. Back office: utenti
Crea utenti con username, password iniziale di almeno 12 caratteri (puoi generarla localmente) e ruolo admin, analyst o observer. La password viene salvata solo come hash scrypt. Al primo accesso l'utente deve cambiarla.
Per ogni utente runtime puoi cambiare ruolo, disabilitare o riabilitare, resettare la password (temporanea mostrata una sola volta), eliminare l'utente e attivare la 2FA personale: il setup mostra secret e URI otpauth una sola volta, poi verifichi con un codice dell'app authenticator prima dell'attivazione.
Protezioni: non puoi eliminare, disabilitare o retrocedere l'ultimo admin attivo ne bloccare te stesso. Disabilitazione, eliminazione, reset e cambio ruolo revocano le sessioni dell'utente. Gli utenti definiti da variabili d'ambiente si modificano solo su Render e nel back office sono in sola lettura.
Anche gli utenti runtime seguono la stessa persistenza delle chiavi: permanenti con database collegato o export su Render, effimeri altrimenti. L'export utenti contiene solo hash, mai password in chiaro; stato disabilitato, cambio password obbligatorio e 2FA personale non viaggiano nell'export verso le variabili env.

# 21. Back office: database PostgreSQL/MySQL
Nella sezione Database colleghi PostgreSQL o MySQL, locale o in hosting. Puoi inserire tipo, host, porta, database, utente, password e modalita SSL, oppure incollare una connection string postgres o mysql che ARGUS interpreta.
TESTA CONNESSIONE verifica senza salvare. SALVA E COLLEGA salva la configurazione, si collega, inizializza lo schema e sincronizza utenti e chiavi. INIZIALIZZA SCHEMA ricrea le tabelle se mancano e risincronizza. DISCONNETTI elimina la configurazione runtime; i dati gia nel database restano li.
Schema versionato con tabelle per metadati, chiavi API cifrate, utenti con hash e secret 2FA cifrato, audit e casi. Le query sono sempre parametrizzate. Chiavi e secret vengono cifrati AES-256-GCM prima di arrivare al database: imposta la variabile ARGUS_ENCRYPTION_KEY sul server per una chiave di cifratura dedicata; senza, viene derivata dal segreto del server e cambiarlo rende illeggibili i valori cifrati.
Precedenza: la variabile DATABASE_URL o le ARGUS_DB sul server hanno precedenza sulla configurazione runtime del back office. Su Render Free serve un database esterno raggiungibile via rete, per esempio i piani gratuiti o economici di provider come Neon, Supabase o Railway, verificando sempre condizioni e limiti attuali del provider. Per i database in hosting usa SSL require con verifica del certificato; disable solo per database locale di prova.
Backup: esporta regolarmente dump dal provider o con gli strumenti del database e conserva anche l'export di configurazione ARGUS in luogo sicuro. Se il database diventa irraggiungibile, ARGUS dichiara l'errore e torna al funzionamento runtime effimero senza perdere in silenzio le modifiche gia sincronizzate.

# 22. Chiavi opzionali: tabella completa
- HIBP_API_KEY, Have I Been Pwned, email e dominio in violazioni, abbonamento a pagamento, haveibeenpwned.com/API/Key
- WINDY_WEBCAMS_API_KEY, Windy, webcam mondiali, gratuita, api.windy.com/keys
- ABUSEIPDB_API_KEY, AbuseIPDB, reputazione IP, gratuita con limiti, abuseipdb.com/account/api
- GREYNOISE_API_KEY, GreyNoise, classificazione IP, gratuita con limiti, viz.greynoise.io
- OPENALEX_API_KEY, OpenAlex, deep accademico, gratuita, openalex.org
- YOUTUBE_API_KEY, YouTube Data API, ricerca social, gratuita con quota, console.cloud.google.com
- GITHUB_TOKEN, GitHub, rate limit API pubblica, gratuita, github.com/settings/tokens
- NVD_API_KEY, NVD NIST, CVE, gratuita, nvd.nist.gov/developers
- URLHAUS_AUTH_KEY e THREATFOX_AUTH_KEY, abuse.ch, URL e indicatori malevoli, gratuite con registrazione, auth.abuse.ch
- PHISHTANK_APP_KEY, PhishTank, phishing noti, gratuita, phishtank.org
- GOOGLE_SAFE_BROWSING_API_KEY, Google, URL pericolosi, gratuita con quota, console.cloud.google.com
- OPENCORPORATES_API_KEY, OpenCorporates, registri societari, piani limitati o a pagamento, opencorporates.com
- OPENSKY_USERNAME e OPENSKY_PASSWORD, OpenSky, voli ADS-B, gratuite con registrazione, opensky-network.org
- FACTCHECK_API_KEY, Google Fact Check Tools, verifica affermazioni, gratuita con quota, console.cloud.google.com
- LOCAL_AI_BASE_URL, LOCAL_AI_MODEL e LOCAL_AI_API_KEY, IA locale via proxy server, solo self-hosted
Tutte le chiavi sono opzionali: senza, ARGUS usa le fonti gratuite e dichiara i limiti o propone pivot. Inseriscile dal back office oppure come variabili d'ambiente su Render.

# 23. Sicurezza, perimetro lecito e divieti
ARGUS usa solo fonti pubbliche, ufficiali o autorizzate. Restano fuori: doxxing, fughe di dati e credenziali rubate, profili privati, aggiramento di login, paywall e CAPTCHA, riconoscimento facciale identificativo, scansioni intrusive ed exploit, marketplace illeciti.
Il dato pubblico resta dato personale: definisci finalita e base giuridica, raccogli il minimo necessario, conserva per il tempo strettamente utile e proteggi report ed export. Le correlazioni vanno verificate prima di trarre conclusioni su persone o aziende.
Password e chiavi non vanno mai in chat, email o documenti condivisi. Usa password uniche, attiva la 2FA per gli admin, assegna il ruolo observer a chi deve solo consultare e ruota le chiavi se sospetti un'esposizione.

# 24. Risoluzione problemi
- Splash o caricamento lento: sull'hosting gratuito il servizio si addormenta dopo inattivita e il primo risveglio puo richiedere circa un minuto.
- Login rifiutato: controlla username, password e codice 2FA; dopo tentativi falliti ripeti dopo qualche minuto.
- Una fonte risponde con limite o errore: e dichiarato nella scheda; riprova piu tardi o aggiungi la chiave opzionale del servizio.
- Chiavi o utenti spariti dopo un riavvio: senza database o export su Render la configurazione runtime e effimera, come avvisato nel back office.
- Database non raggiungibile: verifica host, porta, SSL e regole di rete del provider; da Render Free il database deve accettare connessioni esterne.
- IA locale non raggiungibile: motore acceso, endpoint corretto, CORS e contenuto misto; in alternativa modalita proxy su self-hosted.
- Barra Omni: se il comando libero fallisce, riformula con i verbi cerca, apri, crea, analizza oppure collega l'IA locale.

# 25. Limiti noti
Hosting gratuito: niente disco persistente ne monitoraggio continuo, risveglio lento, limiti delle fonti gratuite condivise. Casi e watchlist vivono nel browser finche non colleghi un database o esporti backup. Alcune piattaforme social restano pivot. Sanzioni e navi AIS sono pivot ufficiali, non interrogazioni complete. Il riconoscimento volti per oscuramento dipende dal browser; OCR locale non attivo. La 2FA globale da variabile env vale per gli admin env; gli utenti runtime hanno 2FA personale dal back office.

# 26. Glossario
- OSINT: intelligence da fonti aperte e pubbliche.
- Pivot: link di approfondimento da verificare, non una prova.
- Confidenza: stima dichiarata di affidabilita della scheda, con motivo.
- K-anonymity: tecnica che invia solo un prefisso anonimo per controllare una password senza rivelarla.
- TOTP: codice temporaneo a 6 cifre generato da un'app authenticator.
- Certificate Transparency: registri pubblici dei certificati TLS, utili per scoprire sottodomini.
- ADS-B: segnali pubblici di posizione trasmessi dagli aeromobili.
- Catena di custodia: registro collegato da hash che rende evidenti le alterazioni.
- Allowlist: elenco chiuso di azioni consentite; tutto il resto viene rifiutato.


# 22. Parti comuni, ultrawide 49 pollici e multi-schermo
Dalla dashboard premi PARTI COMUNI in alto (oppure scrivi nella barra Omni apri parti comuni): si apre la pagina dedicata /common con caso attivo e multi-caso, entita, evidenze e allegati registrati per hash, note, timeline del caso, grafo, catena di custodia con verifica di integrita, watchlist e allerte, decisioni manuali sulle correlazioni e report Markdown, JSON o stampabile. Sono gli stessi dati della dashboard, sincronizzati tra finestre: quello che salvi in una finestra compare nell altra senza ricaricare.
Il pulsante ULTRAWIDE 49 attiva la griglia multi-colonna per monitor 32:9 come i 49 pollici 5120x1440: su schermi molto larghi parte da sola, col pulsante la forzi o la spegni e la scelta resta salvata nel browser.
Il pulsante MULTI-SCHERMO apre la finestra compagna: Parti comuni se sei in dashboard, dashboard se sei nelle Parti comuni. Se il browser concede la Window Management API la finestra va sul secondo monitor rilevato; altrimenti si apre un popup da trascinare a mano, e ARGUS te lo dice chiaramente. Comandi Omni equivalenti: layout ultrawide, multi schermo.

# 27. Demo pubblica, Docker e CI
La demo pubblica e una vetrina sola lettura: entri senza password, vedi un caso interamente fittizio e puoi eseguire solo ricerche guidate su fonti pubbliche. Banner DEMO sempre visibile; back office, utenti, chiavi, database e modifiche sono bloccati dal server, anche dalla barra Omni. Nessuna chiave API reale viene usata in demo.
Con Docker puoi installare ARGUS in pochi minuti: scarica l'immagine da GitHub Container Registry (ghcr.io/khriss1975/argus-osint) oppure usa docker compose dal repository, che avvia ARGUS e PostgreSQL con volume persistente. Imposta sempre APP_PASSWORD e SESSION_SECRET nel file .env locale, mai nel codice.
La CI su GitHub esegue test completi e genera screenshot automatici di dashboard, barra Omni, back office, demo e mobile a ogni aggiornamento: se una modifica rompe l'interfaccia, si vede subito dagli artefatti del workflow.
