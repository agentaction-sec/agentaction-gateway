# AgentAction Gateway — Licensing & Distribution Server

Server per la distribuzione protetta di **AgentAction Gateway** tramite **Token Monouso (One-Time Installation Tokens)** crittograficamente collegati a sessioni di pagamento verificate su **Stripe**.

---

## Architettura e Flusso di Distribuzione

```
┌──────────────────┐           ┌───────────────────────────────────────────────┐
│   Cliente B2B    │           │            Stripe Checkout / API              │
└────────┬─────────┘           └───────────────────────┬───────────────────────┘
         │ 1. Completa il pagamento                    │
         │    (Abbonamento / Licenza)                  │ 2. Webhook crittografato (HMAC-SHA256)
         ▼                                             │    checkout.session.completed
┌──────────────────────────────────────────────────────┴───────────────────────┐
│                          Licensing Server (FastAPI)                          │
│                                                                              │
│   [POST /webhook/stripe]                                                     │
│   ├── 1. Verifica firma con stripe.Webhook.construct_event (STRIPE_WEBHOOK_SECRET)
│   ├── 2. Controllo idempotenza su stripe_session_id (evita doppioni)         │
│   ├── 3. Generazione token monouso sicuro: aa_tok_<secrets.token_urlsafe(32)>│
│   └── 4. Salvataggio atomico su SQLite (tokens.db) con used = False          │
│                                                                              │
│   [Stampa / Log comando di onboarding cliente:]                              │
│   curl -fsSL https://licensing.agentaction.io/install?token=aa_tok_... | bash│
└──────────────────────────────────────┬───────────────────────────────────────┘
                                       │
                                       │ 3. Esecuzione comando installazione
                                       ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│                    Endpoint Installatore [GET /install]                      │
│                                                                              │
│   1. Verifica atomica nel database SQLite:                                   │
│      UPDATE install_tokens SET used=1, used_at=now()                         │
│      WHERE token = :token AND used = 0;                                      │
│                                                                              │
│   ┌─────────────────────────────┐        ┌─────────────────────────────┐     │
│   │   Se used == 0 (Primo Uso)  │        │ Se non esiste o used == 1   │     │
│   └──────────────┬──────────────┘        └──────────────┬──────────────┘     │
│                  │                                      │                    │
│                  ▼                                      ▼                    │
│         HTTP 200 OK                            HTTP 403 Forbidden            │
│     Script Bash Installatore               "Token già consumato o invalido"  │
│  (Crea venv, pip install, init)                                              │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## Requisiti

- **Python 3.11+**
- Dipendenze installate nel virtualenv: `fastapi`, `uvicorn`, `stripe`, `pydantic`

---

## Configurazione delle Variabili d'Ambiente

| Variabile | Descrizione | Default | Obbligatoria |
|---|---|---|---|
| `STRIPE_WEBHOOK_SECRET` | Signing secret del webhook Stripe (`whsec_...`) | Nessuno | **Sì (in produzione)** |
| `ENV` | Ambiente (`development` o `production`) | `development` | No |
| `BASE_URL` | URL pubblico del licensing server | `http://localhost:8080` | No |
| `LICENSING_DB_PATH` | Percorso del database SQLite | `./tokens.db` | No |

---

## 1. Avvio Rapido in Locale

Dalla root del repository, attiva il virtualenv e avvia il server su porta 8080:

```bash
# Attiva il virtualenv del progetto
source .venv/bin/activate

# Esporta le variabili d'ambiente per sviluppo locale
export ENV=development
export BASE_URL=http://localhost:8080
export STRIPE_WEBHOOK_SECRET=whsec_test_local_secret

# Avvia il licensing server con Uvicorn
uvicorn licensing_server.app:app --host 127.0.0.1 --port 8080 --reload
```

---

## 2. Test Locale con il Simulatore (`/dev/generate-test-token`)

In ambiente `ENV=development` è disponibile un endpoint per generare token di prova senza effettuare pagamenti reali su Stripe.

### Passo 1: Genera il token monouso
```bash
curl -s -X POST http://127.0.0.1:8080/dev/generate-test-token \
  -H "Content-Type: application/json" \
  -d '{"email": "cto@azienda-test.it"}'
```

Risposta:
```json
{
  "status": "success",
  "environment": "development",
  "token": "aa_tok_xYz123...",
  "customer_email": "cto@azienda-test.it",
  "stripe_session_id": "cs_test_abc123",
  "install_command": "curl -fsSL http://127.0.0.1:8080/install?token=aa_tok_xYz123... | bash"
}
```

### Passo 2: Verifica l'installazione monouso (Primo accesso)
```bash
# Il primo accesso restituisce lo script bash (HTTP 200 OK) e brucia il token
curl -fsSL "http://127.0.0.1:8080/install?token=aa_tok_xYz123..."
```

### Passo 3: Verifica il blocco anti-riuso (Secondo accesso)
```bash
# Il secondo tentativo con lo stesso token viene respinto immediatamente
curl -i "http://127.0.0.1:8080/install?token=aa_tok_xYz123..."
```
Output:
```http
HTTP/1.1 403 Forbidden
content-type: application/json

{"detail":"Forbidden: Installation token has already been consumed. Each token is strictly single-use. (Token was already consumed at ...)"}
```

---

## 3. Configurazione del Webhook Stripe

### A. In Locale con Stripe CLI
Il modo più veloce per testare i webhook reali in ambiente locale:

1. **Installa ed effettua il login su Stripe CLI:**
   ```bash
   stripe login
   ```

2. **Inoltra gli eventi al server locale:**
   ```bash
   stripe listen --forward-to localhost:8080/webhook/stripe
   ```
   Stripe CLI mostrerà il signing secret locale:
   ```text
   > Ready! Your webhook signing secret is whsec_xxxxxxxxxxxxxxxxxxxxxx
   ```

3. **Imposta il secret e riavvia il server:**
   ```bash
   export STRIPE_WEBHOOK_SECRET=whsec_xxxxxxxxxxxxxxxxxxxxxx
   uvicorn licensing_server.app:app --port 8080 --reload
   ```

4. **Simula un pagamento completato:**
   ```bash
   stripe trigger checkout.session.completed
   ```
   Nel terminale del licensing server apparirà immediatamente il banner di onboarding con il comando generato:
   ```text
   ======================================================================
   [STRIPE WEBHOOK] Checkout session completed successfully!
   Customer Email:     customer@example.com
   Stripe Session ID:  cs_test_...
   Installation Token: aa_tok_...
   Install Command:    curl -fsSL http://localhost:8080/install?token=aa_tok_... | bash
   ======================================================================
   ```

---

### B. In Produzione (Stripe Dashboard)

1. Vai su [Stripe Dashboard > Developers > Webhooks](https://dashboard.stripe.com/webhooks).
2. Clicca su **Add endpoint**.
3. **Endpoint URL:** `https://licensing.tuodominio.com/webhook/stripe`
4. **Events to send:** Seleziona `checkout.session.completed`.
5. Clicca su **Add endpoint** e copia il **Signing secret** (`whsec_...`).
6. Configura la variabile `STRIPE_WEBHOOK_SECRET` sul server di produzione e imposta `ENV=production`.

> [!NOTE]
> Quando `ENV=production`, l'endpoint `/dev/generate-test-token` è disabilitato a livello applicativo e risponde `403 Forbidden` per prevenire generazione non autorizzata di licenze.

---

## Schema Database SQLite (`tokens.db`)

```sql
CREATE TABLE IF NOT EXISTS install_tokens (
    token TEXT PRIMARY KEY,
    customer_email TEXT NOT NULL,
    stripe_session_id TEXT UNIQUE NOT NULL,
    created_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    used_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_tokens_session_id ON install_tokens (stripe_session_id);
```

### Garanzie di Concorrenza e Atomicità
- Connessioni SQLite in modalità **WAL (Write-Ahead Logging)** con `PRAGMA busy_timeout = 30000`.
- Transazione atomica `BEGIN IMMEDIATE` e update condizionale (`WHERE token = ? AND used = 0`) per escludere qualsiasi race condition in caso di accessi concorrenti contemporanei con lo stesso token.
