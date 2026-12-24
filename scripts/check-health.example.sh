#!/bin/sh
# Esempio controllo programmato ARGUS self-hosted (nessun segreto in questo file).
# Render Free si addormenta e la watchlist vive nel browser: questo script puo'
# solo verificare che il servizio risponda. Le allerte vere richiedono apertura
# dell'app (controllo al login/on-demand) oppure un job esterno proprio che
# interroghi fonti pubbliche e notifichi l'utente fuori da ARGUS.
# Uso cron esempio: */30 * * * * ARGUS_URL=https://tuo-host /percorso/check-health.example.sh
set -eu
URL="${ARGUS_URL:-http://127.0.0.1:3000}/api/health"
curl --fail --silent --show-error --max-time 20 "$URL" >/dev/null
