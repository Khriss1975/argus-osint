# Security Policy

## Versioni supportate

| Versione | Supporto |
| --- | --- |
| 1.2.x | Sì |
| < 1.2 | No |

## Segnalare una vulnerabilità

Non aprire una issue pubblica con dettagli sfruttabili, segreti o dati personali.

Usa la segnalazione privata di GitHub per questo repository, se disponibile (**Security → Report a vulnerability**). Includi:

- versione/commit interessato;
- descrizione e impatto;
- passi di riproduzione su una tua installazione o su dati sintetici;
- eventuali log ripuliti da password, token, chiavi API e dati personali;
- mitigazione proposta, se nota.

Non testare in modo intrusivo installazioni altrui. Qualsiasi test di sicurezza su sistemi di terzi richiede autorizzazione scritta, perimetro e finestra concordati.

## Perimetro del progetto

A.R.G.U.S. usa solo fonti pubbliche, ufficiali o autorizzate. Non supporta doxxing, fughe di dati, profili privati, riconoscimento facciale identificativo, aggiramento di protezioni o scansioni intrusive. Le segnalazioni che chiedono queste funzioni saranno chiuse come fuori perimetro.

## Gestione dei segreti

- `APP_PASSWORD`, chiavi API, credenziali database e secret TOTP vanno solo in variabili d'ambiente o nel back office admin.
- Non committare mai `.env` o valori reali in issue, pull request, screenshot o log.
- Se un segreto è stato esposto, ruotalo immediatamente e poi segnala l'esposizione in privato.
