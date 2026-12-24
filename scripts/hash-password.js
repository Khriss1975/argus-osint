#!/usr/bin/env node
'use strict';

/**
 * Strumenti CLI per la configurazione auth di ARGUS. Zero dipendenze.
 *
 *   node scripts/hash-password.js --stdin [--username nome] [--role analyst]
 *       Legge la password da stdin (MAI da argv: finirebbe nella history
 *       della shell e nella lista dei processi) e stampa l'hash scrypt e
 *       un esempio di voce JSON per ARGUS_USERS_JSON, senza la password.
 *       Esempio senza lasciare la password in history (bash):
 *         read -rsp 'Password: ' P; echo
 *         printf %s "$P" | node scripts/hash-password.js --stdin --username mario --role analyst
 *         unset P
 *
 *   node scripts/hash-password.js --totp-secret [--account admin] [--issuer ARGUS]
 *       Genera un secret TOTP base32 e l'URL otpauth:// da inquadrare con
 *       l'app authenticator. Il secret va in ARGUS_TOTP_SECRET; l'URL lo
 *       contiene, quindi va trattato come un segreto.
 *
 * Le due modalita' possono essere combinate in una sola esecuzione.
 */

const {
  ROLES,
  hashPassword,
  normalizeUsername,
  generateTotpSecret,
  otpauthUrl,
} = require('../lib/auth');

const USAGE = `Uso:
  node scripts/hash-password.js --stdin [--username nome] [--role ${ROLES.join('|')}]
      Legge la password da stdin e stampa hash scrypt + esempio JSON
      per ARGUS_USERS_JSON. La password NON va passata come argomento:
      resterebbe nella history della shell. Esempio (bash):
        read -rsp 'Password: ' P; echo
        printf %s "$P" | node scripts/hash-password.js --stdin --username mario --role analyst
        unset P

  node scripts/hash-password.js --totp-secret [--account admin] [--issuer ARGUS]
      Genera un secret TOTP base32 (da mettere in ARGUS_TOTP_SECRET)
      e l'URL otpauth:// per l'app authenticator.

  node scripts/hash-password.js --help
      Mostra questo aiuto.`;

function fail(message) {
  console.error(`Errore: ${message}\n\n${USAGE}`);
  process.exitCode = 2;
}

function parseArgs(argv) {
  const options = {
    stdin: false,
    totpSecret: false,
    help: false,
    username: 'utente',
    role: 'analyst',
    account: 'admin',
    issuer: 'ARGUS',
  };
  const valueFlags = {
    '--username': 'username',
    '--role': 'role',
    '--account': 'account',
    '--issuer': 'issuer',
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--stdin') options.stdin = true;
    else if (arg === '--totp-secret') options.totpSecret = true;
    else if (arg === '--help' || arg === '-h') options.help = true;
    else if (Object.prototype.hasOwnProperty.call(valueFlags, arg)) {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith('--')) {
        // Non riecheggiare mai il valore: potrebbe essere una password
        // passata per errore come argomento.
        return { error: `manca il valore per ${arg}` };
      }
      options[valueFlags[arg]] = value;
      i += 1;
    } else {
      return {
        error:
          'argomento non riconosciuto (la password va letta da stdin con --stdin, mai da riga di comando)',
      };
    }
  }
  return { options };
}

function readStdin() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    process.stdin.on('data', (chunk) => {
      total += chunk.length;
      if (total > 8192) {
        reject(new Error('input stdin troppo lungo'));
        process.stdin.destroy();
        return;
      }
      chunks.push(chunk);
    });
    process.stdin.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    process.stdin.on('error', reject);
  });
}

async function main() {
  const { options, error } = parseArgs(process.argv.slice(2));
  if (error) return fail(error);
  if (options.help || (!options.stdin && !options.totpSecret)) {
    console.log(USAGE);
    if (!options.help) process.exitCode = 2;
    return undefined;
  }

  const username = normalizeUsername(options.username);
  if (options.stdin && !username) {
    return fail('--username non valido (minuscole, cifre, . _ -, max 64 caratteri)');
  }
  const role = options.role.trim().toLowerCase();
  if (options.stdin && !ROLES.includes(role)) {
    return fail(`--role deve essere uno di: ${ROLES.join(', ')}`);
  }
  if (options.totpSecret && options.account.trim() === '') {
    return fail('--account non puo\' essere vuoto');
  }

  if (options.stdin) {
    let raw;
    try {
      raw = await readStdin();
    } catch (err) {
      return fail(err.message);
    }
    // Via solo il newline finale aggiunto da echo/terminale: gli spazi
    // fanno parte della password e non vengono toccati.
    const password = raw.replace(/\r?\n$/, '');
    if (password.includes('\n') || password.includes('\r')) {
      return fail('la password da stdin deve essere una sola riga');
    }
    if (password.length === 0) return fail('password vuota da stdin');
    if (password.length < 12) {
      console.error('Attenzione: password sotto i 12 caratteri, valuta una passphrase piu\' lunga.');
    }
    let passwordHash;
    try {
      passwordHash = hashPassword(password);
    } catch (err) {
      return fail(err.message);
    }
    console.log(passwordHash);
    console.log(JSON.stringify({ username, role, passwordHash }));
  }

  if (options.totpSecret) {
    const secret = generateTotpSecret();
    console.log(secret);
    console.log(otpauthUrl({ issuer: options.issuer, account: options.account, secret }));
    console.error(
      'Attenzione: secret e URL otpauth sono segreti. Metti il secret in ARGUS_TOTP_SECRET e non condividerli.'
    );
  }
  return undefined;
}

main().catch((err) => {
  console.error(`Errore: ${err.message}`);
  process.exitCode = 1;
});
