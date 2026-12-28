# V-Chip Sentinel — Architecture & Production Readiness Boundaries

## 1. The vGPU Raft Slab Doctrine

V-Chip Sentinel is engineered on the **vGPU Structural Raft Slab** architecture:

- **vGPU Fabric (Structural Raft Slab):** One canonical Pydantic/TypeScript contract (`backend/models.py` ↔ `src/api/sentinelClient.ts`) over REST + WebSocket (`/ws/telemetry`) so ingest adapters, detection engines, containment drivers, audit vaults, and UI surfaces plug in without glue hacks or duplicated schemas.
- **CPU Plane (Deterministic Control Plane):** Authoritative sequential state—RBAC (`VIEWER` / `ANALYST` / `OPERATOR`), fail-closed production checks, weighted cumulative risk gating, process-safe containment state machine, SQLite policy/triage persistence (`backend/state_store.py`), and append-only `AES-256-GCM + SHA-256` hash-chained forensics (`backend/vault.py`).
- **GPU / Parallel Plane (High-Throughput Math & Inference):** Byte-level Shannon entropy $H(X)$, sliding-window peak scans, Pearson $\chi^2$ uniformity, PCAP frame decoding (`backend/ingest.py`), and local loopback LLM inference (`backend/llm_client.py` → Ollama / `llama.cpp`) feeding scored signals cleanly into the control plane.
- **Strict Front vs. Back Separation:** The React console (`src/`) contains zero mock generators, zero hardcoded passphrases, and zero client-side enforcement logic. All computation, secrets, and storage live server-side.

## 2. Phase 1 Production Readiness (Safe for Real Users Today)

**Shippable Mode: Sentinel Edge — Passive / Shadow Pilot Appliance**

| Capability | Status | Safety Guarantee |
| :--- | :--- | :--- |
| Real `.pcap`, Suricata EVE, & HTTP JSON ingestion | **Ready & Tested** | Pure-Python parser + 25 MB upload cap; zero kernel modification. |
| Full-frame & sliding-window Shannon entropy, $\chi^2$, replay, & signature collision | **Ready & Tested** | Deterministic math; EWMA baselines resist poisoning from extreme frames. |
| Local Loopback LLM (Ollama / `llama.cpp`) + Deterministic Fallback | **Ready & Tested** | Loopback-only SSRF guard (`127.0.0.1` / `localhost` / `::1`); zero cloud data egress. |
| Process-Safe `SHADOW` Containment Mode (Default) | **Ready & Tested** | Logs exact containment decisions & audit seals without ever dropping live OT/PLC traffic. |
| Restart-Safe Policy & Analyst Triage Queue | **Ready & Tested** | Persisted in SQLite (`sentinel_state.sqlite3`) with full actor attribution. |
| Append-Only `AES-256-GCM` + `SHA-256` Audit Vault | **Ready & Tested** | 600k PBKDF2-SHA256, per-vault random salt, full-chain tamper verification past 120+ records. |
| RBAC Fail-Closed Production Mode & Security Headers | **Ready & Tested** | `SENTINEL_ENV=production` refuses startup without RBAC tokens; CSP + `X-Frame-Options: DENY`. |

### Explicitly Gated for Phase 2 (Do Not Enable Unattended on Live OT Yet)
- `SENTINEL_CONTAINMENT_DRIVER=FIREWALL` (`nftables` / Windows `netsh`) and `autonomous_containment_armed=true` are intentionally **disabled by default** and require explicit Operator opt-in after completing a 30-day Shadow Pilot.
