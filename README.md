# Marketing Backend · MV TechCore

API Node.js/Express e MySQL per il gestionale marketing MV TechCore.

## Avvio locale

```sh
npm ci
cp .env.example .env
```

Completa `.env` con le credenziali del tuo MySQL. Il server crea automaticamente il database e applica le migrazioni.

```sh
npm run db:init
npm run dev
```

API: http://localhost:3000/api/health. Il frontend locale usa http://localhost:4200. Le origini autorizzate sono configurate in `src/server.js`.

```sh
npm test
```

I test richiedono MySQL e creano un database temporaneo dedicato. L’utente MySQL di test deve poter creare ed eliminare quel database.

## Accessi e dati

La registrazione pubblica è disabilitata. Gli amministratori della piattaforma creano i titolari, che possono creare dipendenti con permessi individuali. L’amministratore iniziale deve essere predisposto tramite un processo di bootstrap riservato: questo repository non include account o password già configurati. `npm run admin:promote -- email` promuove esclusivamente un titolare già esistente.

Le sessioni sono conservate in MySQL con cookie HttpOnly. I permessi vengono verificati dalle API; gli importi non vengono inviati ai dipendenti senza autorizzazione. Clienti e calendari sono separati per organizzazione.

I loghi sono salvati in `uploads/`. Per conservare i dati occorre includere database e loghi nei backup. `.env`, `uploads/`, `backups/` e dipendenze non vengono versionati. Non caricare credenziali o dati reali nel repository.

Prima di un utilizzo online configura HTTPS, variabili di produzione e un processo riservato per il recupero degli account; completa inoltre i dati operativi dell’informativa privacy.
