# Contribuire ad A.R.G.U.S.

Grazie per l'interesse. A.R.G.U.S. è uno strumento OSINT **lecito e verificabile**: accettiamo contributi che rafforzano fonti pubbliche/ufficiali, evidenze, sicurezza difensiva e qualità del codice.

## Perimetro non negoziabile

Non saranno accettati contributi che introducano:

- doxxing o identificazione di privati da telefono, targa, volto o altri identificatori;
- fughe di dati, credenziali rubate, database illeciti o contenuti ottenuti violando termini e accessi;
- profili privati, aggiramento di login, paywall, CAPTCHA o impostazioni di privacy;
- riconoscimento facciale identificativo o template biometrici;
- scraping in violazione dei termini delle piattaforme;
- scansioni intrusive, exploit o traffico attivo non autorizzato verso terzi;
- marketplace illeciti, acquisti o download da servizi dark web.

Ogni risultato deve indicare fonte/URL, data di raccolta, tipo (fatto, inferenza o pivot), confidenza e motivo. Se una fonte richiede una chiave, senza chiave l'interfaccia deve dichiararlo: mai risultati inventati.

## Prima di aprire una pull request

1. Apri o commenta una issue per cambiamenti sostanziali o nuove fonti.
2. Mantieni il runtime leggero: Node.js >= 20; nuove dipendenze vanno motivate.
3. Non committare segreti, `.env`, dati di caso, audit, export personali o credenziali. Usa `.env.example` solo con placeholder.
4. Aggiorna README/manuale quando cambiano moduli, variabili d'ambiente o limiti.
5. Esegui:

```bash
npm run check
npm test
```

6. Descrivi nella pull request: problema, soluzione, fonti usate e loro termini, test eseguiti, limiti noti.

## Proporre una nuova fonte OSINT

Usa il template issue dedicato e indica: URL ufficiale/documentazione API, tipo di accesso, chiave richiesta, rate limit, dati restituiti, licenza/termini, perché è lecita e come ARGUS dovrebbe mostrare confidenza ed errori.

## Stile

Interfaccia in italiano, grafica HUD sobria e leggibile, accessibilità e responsive non sono optional. Niente loghi o asset coperti da copyright senza licenza compatibile.
