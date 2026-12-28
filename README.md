# V-Chip Sentinel — Air-Gapped Edge Network Threat Detection & Containment Appliance

V-Chip Sentinel is an on-premises / air-gapped edge security controller designed for high-integrity industrial/OT networks (ModbusTCP, DNP3, OPC-UA, V-Link, gRPC) and isolated control planes.

## Architecture

- **Unified Detection Engine (`backend/detector.py`):** Exact full-frame & sliding-window Shannon entropy $H(X)$, Pearson $\chi^2$ uniformity, per-protocol EWMA baselines, bounded nonce-replay tracking, signature-to-payload SHA-256 collision detection, and decaying cumulative risk scoring with low-confidence analyst hold.
- **Local Loopback LLM Client (`backend/llm_client.py`):** Connects to local Ollama / `llama.cpp` endpoints (`127.0.0.1`, `localhost`, `::1` enforced) with an honest deterministic statistical fallback when no local LLM daemon is running.
- **Process-Safe Containment (`backend/containment.py`):** Pluggable `SHADOW` (default passive pilot mode), `WEBHOOK` (HMAC-SHA256 signed SOAR/PLC gateway), and `FIREWALL` (`nftables` / Windows Firewall) drivers.
- **Append-Only Encrypted Audit Vault (`backend/vault.py`):** SQLite + JSONL mirror sealed with `AES-256-GCM` (600,000 PBKDF2-HMAC-SHA256 iterations, per-vault random salt) and full `SHA-256` hash chaining.
- **Real Telemetry Ingestion (`backend/ingest.py`):** Live HTTP JSON (`POST /api/v1/ingest`), Suricata EVE JSON (`POST /api/v1/ingest/suricata`), and classic `.pcap` capture upload (`POST /api/v1/ingest/pcap`).
- **RBAC Operator Console (`src/`):** React 19 + TypeScript live WebSocket console with `VIEWER`, `ANALYST`, and `OPERATOR` token roles.

## Quick Start (Hardened Shadow-Safe Mode)

1. Generate a cryptographically random `.env` (vault key + `VIEWER` / `ANALYST` / `OPERATOR` RBAC tokens, `SHADOW` mode):
   ```powershell
   # Windows PowerShell
   .\scripts\bootstrap.ps1

   # Linux / macOS
   ./scripts/bootstrap.sh
   ```

2. Start the FastAPI edge appliance (automatically loads `.env` and serves the built UI on locked port **8200**):
   ```powershell
   .\.venv\Scripts\uvicorn.exe backend.server:create_app --factory --host 127.0.0.1 --port 8200
   ```

3. *(Optional for frontend hot-reload dev on port 8201)* Run the Vite dev server:
   ```powershell
   npm run dev
   ```

## Docker Appliance Deployment

```bash
cp .env.example .env
# Edit .env with strong SENTINEL_VAULT_PASSPHRASE and RBAC tokens
docker compose up -d --build
```

Open `http://127.0.0.1:8200` (single-container mode serves both API/WebSocket and built UI; locked clear of `:8000–8099` and `:8100`).

## Running Tests

```powershell
# Backend unit + integration + RBAC + PCAP + vault tamper tests
.\.venv\Scripts\python.exe -m pytest backend\tests\test_backend.py -v

# Frontend TypeScript check & production bundle
npm run lint
npm run build
```
