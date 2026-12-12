# AgentAction Gateway

**AgentAction Gateway** is a high-assurance, tenant-isolated, zero-trust Policy Enforcement Point (PEP) designed for autonomous AI agents. Positioned between agentic reasoning systems (e.g., LLM agents, planning loops, autonomous workers) and action-capable downstream infrastructure (e.g., payments, cloud APIs, database executors), AgentAction Gateway intercepts outbound tool-call payloads, verifies the calling Non-Human Identity (NHI), enforces deterministic security policies, cryptographically signs approved actions with tenant-isolated asymmetric keys, and commits an immutable, tamper-evident audit record.

> **CRITICAL ARCHITECTURAL BOUNDARY:**  
> AgentAction Gateway **authorizes, signs, and audits** agent actions—it **does NOT execute** downstream actions directly. Downstream execution adapters must independently verify the signed approval token before performing the action.

---

## Architecture and Request Flow

```
┌────────────────────────┐
│ Autonomous AI Agent    │
└───────────┬────────────┘
            │ 1. Outbound Tool-Call Request + Signed Caller JWT
            ▼
┌────────────────────────────────────────────────────────┐
│               AgentAction Gateway (PEP)                │
│                                                        │
│  [1] Authenticate Caller (RS256, Tenant Isolated)      │
│  [2] Validate Payload Schema (Pydantic v2, extra=forbid)│
│  [3] Canonical Action Normalization & SHA-256 Hashing  │
│  [4] Deterministic Rules Engine (No LLMs, No Scores)   │
│  [5] Replay Protection Check (Sliding Window)          │
│                                                        │
│   ┌─────────────────────┐    ┌─────────────────────┐   │
│   │   Policy DENIED     │    │   Policy APPROVED   │   │
│   └──────────┬──────────┘    └──────────┬──────────┘   │
│              │                          │              │
│     Write Denied Audit         Sign RS256 Token with   │
│     Record (tenant JSONL)      Tenant Gateway Private  │
│              │                 Key                     │
│              ▼                          │              │
│       HTTP 403 Forbidden                ▼              │
│       Structured Error         Write Signed Audit      │
│                                Record (Fail-Closed)    │
│                                         │              │
│                                         ▼              │
│                                HTTP 200 OK + Signed    │
│                                Action Approval Token   │
└─────────────────────────────────────────┬──────────────┘
                                          │
                                          │ 2. Signed Approval Token
                                          ▼
                         ┌─────────────────────────────────┐
                         │  Downstream Execution Adapter   │
                         │                                 │
                         │  [Independent Verification via  │
                         │   POST /v1/agent-actions/verify]│
                         └────────────────┬────────────────┘
                                          │
                                          │ 3. Execute Validated Action
                                          ▼
                         ┌─────────────────────────────────┐
                         │ Downstream Infrastructure / API │
                         └─────────────────────────────────┘
```

---

## Core Security Capabilities

1. **Non-Human Identity (NHI) Authentication & Tenant Boundary:**
   - Callers present RS256 asymmetric JWTs.
   - Algorithms are strictly pinned to `RS256`; `alg=none`, `HS256`, and symmetric keys are rejected.
   - Verification public keys are strictly segregated by tenant (`/keys/<tenant_id>/agent_public.pem`).
   - Cross-tenant requests or spoofed identities are denied at the boundary.

2. **Deterministic Runtime Policy Engine:**
   - **Zero probabilistic scoring or LLM hallucination risk.**
   - Rules execute in deterministic, fixed order.
   - Rule `AGENT_ACTION_MAX_WALLET_SPEND_100`: Financial transactions (`wallet_spend`) are strictly capped at the operator-configured `ACTION_SPEND_LIMIT` using `Decimal` arithmetic. Any attempt to spend > `ACTION_SPEND_LIMIT` yields an immediate HTTP 403 Forbidden without revealing internal thresholds.
   - Scope-based access control (`action:wallet_spend`, `action:cloud_mutation`, `action:api_call`, `action:data_export`, `action:resource_delete`).
   - Destination host allowlists and cross-tenant target filtering.
   - Temporal drift window protection (anti-stale request replay).

3. **Tamper-Evident Action Approval Tokens:**
   - Approved actions receive a short-lived (default 300s) RS256 JWT signed by the gateway's tenant private key.
   - Tokens cryptographically bind the action type, destination API, actor, request ID, policy version, and canonical action SHA-256 fingerprint.
   - Replay protection guarantees that single-use approval token JTIs cannot be executed multiple times.

4. **Immutable Append-Only Audit Trail:**
   - Every request (approved or denied) generates a structured JSON audit event.
   - Every record contains a tenant-isolated HMAC-SHA256 signature calculated over the canonical audit fields.
   - Approved actions require durable persistence before releasing the approval token (**fail-closed security posture**).

---

## Dynamic Wallet-Spend Limit

The runtime parameter `ACTION_SPEND_LIMIT` replaces the former hardcoded $100.00 limit with a dynamic, tenant-safe configuration ceiling.

The value is:
- **Operator-controlled:** Set exclusively via validated environment variables or `.env`.
- **Startup-validated:** Verified strictly by Pydantic V2 BaseSettings at application launch.
- **Decimal-based:** Evaluated with Python's standard `Decimal` type to prevent binary floating-point precision vulnerabilities.
- **Tenant-safe:** Centrally applied across all tenant operations without cross-tenant leakage.
- **Immutable during a running process:** The settings instance is frozen (`frozen=True`) to prevent runtime tampering.
- **Never client-controllable:** The gateway strictly forbids overriding the limit via request bodies, query parameters, headers, or JWT claims.

Configuration example:

```bash
ACTION_SPEND_LIMIT=100.00
```

Boundary enforcement matrix:

| Proposed amount | Configured limit | Policy decision | HTTP status |
|---:|---:|---|---:|
| 100.00 | 100.00 | APPROVE | 200 |
| 100.01 | 100.00 | DENY | 403 |
| 250.00 | 250.00 | APPROVE | 200 |
| 250.01 | 250.00 | DENY | 403 |

The configured limit value is never disclosed in denial error responses or error messages to prevent reconnaissance by untrusted agents.

---

## Local Setup & Quickstart

### Prerequisites
- Python 3.11+
- OpenSSL (for generating test cryptographic keypairs)

### 1. Installation
```bash
git clone <repo-url> agent-action-gateway
cd agent-action-gateway

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Generate Tenant RSA Keypairs
Create local key directories for tenant `tenant-alpha`:

```bash
mkdir -p keys/tenant-alpha audit_logs/tenant-alpha

# 1. Generate Agent Identity Keypair (used by agent to sign caller JWTs)
openssl genpkey -algorithm RSA -out keys/tenant-alpha/agent_private.pem -pkeyopt rsa_keygen_bits:2048
openssl rsa -pubout -in keys/tenant-alpha/agent_private.pem -out keys/tenant-alpha/agent_public.pem

# 2. Generate Gateway Signing Keypair (used by gateway to sign approval tokens)
openssl genpkey -algorithm RSA -out keys/tenant-alpha/gateway_private.pem -pkeyopt rsa_keygen_bits:2048
openssl rsa -pubout -in keys/tenant-alpha/gateway_private.pem -out keys/tenant-alpha/gateway_public.pem

# 3. Generate Tenant Audit HMAC Secret
openssl rand -hex 32 > keys/tenant-alpha/audit_hmac.key
```

### 3. Configure Environment Variables
Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

Export the configuration:
```bash
export ENVIRONMENT=production
export AUDIT_DIR=$(pwd)/audit_logs
export JWT_ISSUER=agentaction
export JWT_AUDIENCE=enterprise
export KEY_DIR=$(pwd)/keys
export MAX_BODY_BYTES=1048576
export ACTION_SPEND_LIMIT=100.00
```

### 4. Run the Service
```bash
uvicorn main:app --host 0.0.0.0 --port 8080 --reload
```

---

## Running with Docker Compose

Build and launch the containerized service:

```bash
docker-compose up --build -d
```

Check health:
```bash
curl -s http://127.0.0.1:8080/healthz | jq .
```

---

## Running the Test Suite

Execute the entire test suite with quiet reporting:

```bash
pytest -q
```

All 34 tests execute completely offline, generating ephemeral in-memory RSA keypairs and temporary directories.

---

## API Usage and Examples

### Generating a Valid Agent JWT
In Python, an autonomous agent signs its caller identity token:

```python
import time, jwt

with open("keys/tenant-alpha/agent_private.pem", "rb") as f:
    agent_private_key = f.read()

payload = {
    "iss": "agentaction",
    "aud": "enterprise",
    "sub": "agent-autonomous-001",
    "tenant_id": "tenant-alpha",
    "agent_id": "agent-autonomous-001",
    "iat": int(time.time()),
    "exp": int(time.time()) + 3600,
    "jti": "jwt-token-id-12345",
    "scopes": ["action:wallet_spend", "action:api_call"]
}

agent_jwt = jwt.encode(
    payload,
    key=agent_private_key,
    algorithm="RS256",
    headers={"kid": "tenant-alpha-agent-key", "alg": "RS256", "typ": "JWT"}
)
print(agent_jwt)
```

---

### Example 1: Authorize Wallet Spend (Approved)

#### Request:
```bash
curl -X POST http://127.0.0.1:8080/v1/agent-actions/authorize \
  -H "Authorization: Bearer <AGENT_JWT>" \
  -H "Content-Type: application/json" \
  -H "X-Request-ID: req-001-example" \
  -d '{
    "agent_id": "agent-autonomous-001",
    "action_type": "wallet_spend",
    "amount": "100.00",
    "currency": "USD",
    "destination_api": "https://payments.internal.corp/settlement",
    "idempotency_key": "idemp-txn-987654",
    "requested_at": "'$(date -u +"%Y-%m-%dT%H:%M:%SZ")'",
    "metadata": {
      "transaction_purpose": "Compute capacity reservation",
      "cluster_id": "us-east-cluster-04"
    }
  }'
```

#### Response (HTTP 200 OK):
```json
{
  "decision": "approved",
  "request_id": "req-001-example",
  "action_fingerprint": "7c98b68a8553489813ddc4cfb879308e7b952f4400cf9d6e4d5fbfa5f0f391dc",
  "approval_token": "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlbmFudC1hbHBoYS1rZXktdjEiLCJ0eXAiOiJKV1QifQ.eyJpc3MiOiJhZ2VudC1hY3Rpb24tZ2F0ZXdheSIsImF1ZCI6ImRvd25zdHJlYW0tZXhlY3V0aW9uLWFkYXB0ZXJzIiwic3ViIjoiYWdlbnQtYXV0b25vbW91cy0wMDEiLCJ0ZW5hbnRfaWQiOiJ0ZW5hbnQtYWxwaGEifQ.SIGNATURE_PLACEHOLDER_STRING",
  "approval_token_expires_at": "2026-10-17T15:43:00Z",
  "policy_version": "2026.1",
  "policy_rule_ids_evaluated": [
    "AGENT_ACTION_AGENT_IDENTITY_MATCH",
    "AGENT_ACTION_TIMESTAMP_WINDOW",
    "AGENT_ACTION_SCOPE_REQUIREMENT",
    "AGENT_ACTION_DESTINATION_TENANT_ISOLATION",
    "AGENT_ACTION_DESTINATION_ALLOWLIST",
    "AGENT_ACTION_MAX_WALLET_SPEND_100"
  ],
  "audit_id": "4b6ecff6-f6eb-42f8-98e7-0130dfb0bce6",
  "audit_record_hash": "2f61a15deaa8bf9776fba94d21cf56b82a39a8c62b2fc3777556f8f55333f218"
}
```

---

### Example 2: Exceed Spend Limit (Denied)

#### Request ($100.01 Spend Attempt against $100.00 Limit):
```bash
curl -X POST http://127.0.0.1:8080/v1/agent-actions/authorize \
  -H "Authorization: Bearer <AGENT_JWT>" \
  -H "Content-Type: application/json" \
  -H "X-Request-ID: req-002-denied" \
  -d '{
    "agent_id": "agent-autonomous-001",
    "action_type": "wallet_spend",
    "amount": "100.01",
    "currency": "USD",
    "destination_api": "https://payments.internal.corp/settlement",
    "idempotency_key": "idemp-txn-987655",
    "requested_at": "'$(date -u +"%Y-%m-%dT%H:%M:%SZ")'"
  }'
```

#### Response (HTTP 403 Forbidden):
```json
{
  "error": {
    "code": "wallet_spend_limit_exceeded",
    "message": "Wallet spend exceeds the maximum permitted amount for this agent action.",
    "policy_rule_id": "AGENT_ACTION_MAX_WALLET_SPEND_100",
    "policy_version": "2026.1",
    "action_type": "wallet_spend",
    "agent_id": "agent-autonomous-001",
    "tenant_id": "tenant-alpha",
    "request_id": "req-002-denied"
  }
}
```

---

### Example 3: Downstream Execution Adapter Verification

Downstream adapters verify the issued approval token prior to executing:

#### Request:
```bash
curl -X POST http://127.0.0.1:8080/v1/agent-actions/verify \
  -H "Authorization: Bearer <AGENT_JWT>" \
  -H "Content-Type: application/json" \
  -d '{
    "approval_token": "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlbmFudC1hbHBoYS1rZXktdjEiLCJ0eXAiOiJKV1QifQ.eyJpc3MiOiJhZ2VudC1hY3Rpb24tZ2F0ZXdheSIsImF1ZCI6ImRvd25zdHJlYW0tZXhlY3V0aW9uLWFkYXB0ZXJzIiwic3ViIjoiYWdlbnQtYXV0b25vbW91cy0wMDEiLCJ0ZW5hbnRfaWQiOiJ0ZW5hbnQtYWxwaGEifQ.SIGNATURE_PLACEHOLDER_STRING",
    "expected_action_fingerprint": "7c98b68a8553489813ddc4cfb879308e7b952f4400cf9d6e4d5fbfa5f0f391dc"
  }'
```

#### Response (HTTP 200 OK):
```json
{
  "valid": true,
  "tenant_id": "tenant-alpha",
  "agent_id": "agent-autonomous-001",
  "action_type": "wallet_spend",
  "destination_api": "https://payments.internal.corp/settlement",
  "action_fingerprint": "7c98b68a8553489813ddc4cfb879308e7b952f4400cf9d6e4d5fbfa5f0f391dc",
  "policy_decision": "approved",
  "policy_version": "2026.1",
  "jti": "0981e626788b43f9a715a39775f0a05a",
  "expires_at": "2026-10-17T15:43:00Z",
  "amount": 100.0,
  "currency": "USD"
}
```

---

## Infrastructure Protection License

Select your deployment tier below to unlock full secure repository access. Payments are processed securely via Stripe.

* **Growth Tier ($499/month):** Secure access key for up to 5 active autonomous agents. Local integration pipeline.  
  [Unlock Growth Tier License Key](https://buy.stripe.com/test_6oU7sLa73dJQ8893xVdfG03)

* **Fortress Tier ($9,999/month):** Unlimited agents, enterprise database protection, dedicated sub-millisecond inspection architecture.  
  [Unlock Fortress Tier License Key](https://buy.stripe.com/test_3cI9AT92Z49gewx5G3dfG04)

---

## License
Proprietary Enterprise Cybersecurity Engine. All Rights Reserved.
