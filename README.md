<div align="center">

<img src="./assets/veklom-logo.svg" alt="VEKLOM" width="240">

# V-Chip Sentinel

### Local-first edge network threat detection, weighted risk accumulation, and AES-256-GCM hash-chained audit controller

**A VEKLOM Technology Product**

[Website](https://veklom.com/) | [Documentation](#05-system-architecture) | [Releases](https://github.com/veklom-dev/v-chip-sentinel/releases) | [Security](#10-security--privacy) | [Manifest](./veklom.yaml)

</div>

---

# 01. Corporate & Product Identity

| Field | Value |
|---|---|
| Legal Entity | Veklom Inc. |
| Jurisdiction | Canada |
| Corporate Statute | Canada Business Corporations Act (CBCA) |
| Product | V-Chip Sentinel |
| Product ID | `VKLM-SNT-001` |
| Division | Edge Security & OT Containment |
| Repository Type | Source & Distribution |
| Product Version | `1.0.0` |
| Documentation Version | `1.0.0-draft` (VGS-004) |
| Development Status | `IMPLEMENTED` |
| Verification Status | `DEVELOPER_VERIFIED` (independent verification `PENDING`) |
| Ownership Status | `PENDING_VERIFICATION` |
| License | `PENDING_REVIEW` (commercial licensing via veklom.com) |
| Maintainer | `veklom-dev` |
| Last Reviewed | `2026-12-28` |

Corporate identity verification:
- Legal name: Veklom Inc.
- Incorporation number: Not disclosed / verification pending
- Corporate record reference: Internal registry (`PENDING`)
- Verification date: `PENDING`

Corporate identity does not establish ownership of every asset contained in this repository.

## Verification Status & Open Gates

| Surface | Status | Scope |
|---|---|---|
| TypeScript check, Vite build & Python backend tests | `VERIFIED_LOCAL` | Reproducible via `npm run lint`, `npm run build`, `python -m pytest backend/tests/test_backend.py` |
| Hosted CI workflows | `CI_CONFIGURED` | `.github/workflows/vgs004.yml` and `.github/workflows/vgs-004.yml` |
| Physical OT/ICS hardware interlocks | `OPEN_HARDWARE_GATE` | Classical software cryptography only; certified hardware relays remain external |
| Legal IP & commercial license review | `OPEN_LEGAL_GATE` | `approved_for_publication: false` in `veklom.yaml` pending counsel sign-off |

---

# 02. Executive Overview

## What is V-Chip Sentinel?

V-Chip Sentinel is a local-first edge network threat-detection and tamper-evident audit controller built for high-integrity and air-gapped operational technology (OT/ICS) environments. It ingests real PCAP captures, Suricata EVE JSON, and structured HTTP telemetry on locked port `8200`, computes exact byte-level Shannon entropy, sliding-window entropy spikes, replay/signature-collision signals, and weighted cumulative risk scores, routes sub-threshold anomalies to a human manual review queue, and seals events inside an append-only AES-256-GCM + SHA-256 hash-chained audit vault. Containment defaults to safe `SHADOW` mode with opt-in webhook and firewall drivers. Optional local LLM inference connects to loopback Ollama or `llama.cpp`, with an explicit `statistical:deterministic-v1` fallback.

## Who is it for?
- Industrial OT/ICS and air-gapped security teams evaluating sub-millisecond local telemetry.
- Security engineers who want entropy, replay, and hash-chained forensics without cloud data egress.
- Enterprise evaluators running safe `SHADOW`-mode pilots with human-in-the-loop triage.

## Who is it not for?
- Unattended physical safety-relay replacement without certified hardware interlocks.
- Anyone seeking a physical quantum chip (V-Chip Sentinel runs on classical hardware with software cryptography).

---

# 03. Problem, Solution & Differentiation

| Capability | VEKLOM Approach | Evidence |
|---|---|---|
| Obfuscated Payload Detection | Exact byte-level Shannon entropy, sliding-window spikes, Pearson χ², replay & collision checks | `VKLM-EVD-001` |
| False-Alarm Suppression | Time-decayed Weighted Risk Accumulator + Manual Review Queue; `SHADOW` mode by default | `VKLM-EVD-001` |
| Tamper-Evident Forensics | Server-side SQLite + JSONL vault encrypted with AES-256-GCM (600,000 PBKDF2-SHA256 iterations) & SHA-256 chain | `VKLM-EVD-001` |
| Lean-Inspired Math Primitives | `FareyRational`, three-valued constructive margin triage, and overlapping-window sumset timing correlation | `VKLM-EVD-002`, `VKLM-EVD-003` |

No competitive superiority is implied without documented comparative testing.

---

# 04. Capabilities & Maturity

| ID | Capability | Status | Evidence |
|---|---|---|---|
| `VKLM-CAP-001` | Exact Shannon Entropy & Sliding-Window Spike Detection | `VERIFIED` | [`backend/tests/test_backend.py`](./backend/tests/test_backend.py) |
| `VKLM-CAP-002` | Weighted Risk Accumulator & Manual Triage Queue | `VERIFIED` | [`backend/tests/test_backend.py`](./backend/tests/test_backend.py) |
| `VKLM-CAP-003` | AES-256-GCM + SHA-256 Hash-Chained Audit Vault | `VERIFIED` | [`backend/tests/test_backend.py`](./backend/tests/test_backend.py) |
| `VKLM-CAP-004` | Lean-Inspired Math Primitives (Farey, Constructive Margin, Sumset Timing) | `VERIFIED` | [`evidence/math_proof_receipt.json`](./evidence/math_proof_receipt.json), [`evidence/falsification_receipt.json`](./evidence/falsification_receipt.json) |
| `VKLM-CAP-005` | Optional On-Chain Head-Hash Anchoring (Base Sepolia testnet `84532`) | `IMPLEMENTED` | Disabled by default for air-gapped OT |
| `VKLM-CAP-006` | Automated Stripe Checkout to Signed License Issuance | `PLANNED` | N/A |

A `VERIFIED` designation reflects developer-reported reproducible evidence within the specified test scope, not independent certification or production readiness.

---

# 05. System Architecture

| Component | Responsibility | Interface |
|---|---|---|
| `backend/server.py` | FastAPI + WebSocket control plane | Locked port `:8200` |
| `backend/detector.py` | Shannon entropy, replay, collision, conformal scoring | Internal Python module |
| `backend/math_primitives.py` | `FareyRational`, constructive margin, sumset timing correlation | Internal Python module |
| `backend/vault.py` | AES-256-GCM + SHA-256 append-only SQLite & JSONL vault | Server-side only |
| `backend/containment.py` | `SHADOW` (default), HMAC `WEBHOOK`, opt-in `FIREWALL` drivers | Token / RBAC gated |
| `backend/chain_anchor.py` | Opt-in air-gap-safe anchor (`OFFLINE_RECEIPT` / `EVM_BASE` / `SOLANA_RPC` / `VEKLOM_NEXUS`) | `POST /api/v1/vault/anchor` |
| `src/` | React 19 + TypeScript operator console (`en-CA` / `fr-CA`) | Served from `dist/` on `:8200` |

## Trust Boundaries
- **Public:** `GET /`, `GET /api/v1/health`
- **Authenticated:** `POST /api/v1/ingest`, `POST /api/v1/vault/anchor`, `WS /ws/telemetry`
- **Restricted:** Active containment drivers (token/RBAC gated; disabled in `SHADOW` mode)

---

# 06. Product Boundaries & Limitations

| ID | Limitation | Impact | Mitigation |
|---|---|---|---|
| `VKLM-LIM-001` | `sentinel.veklom.com` currently depends on a local host running `:8200` | Returns HTTP `502` when host process stops or sleeps | Deploy to an always-on host, VPS, or container with restart policy |
| `VKLM-LIM-002` | Local LLM defaults to `statistical:deterministic-v1` | No generative LLM reasoning by default | Point `LOCAL_LLM_ENDPOINT` to loopback Ollama / `llama.cpp` |
| `VKLM-LIM-003` | No independent third-party audit or IEC 62443 / NERC CIP certification | Preview/pilot status only | Run in `SHADOW` mode behind existing controls |

---

# 07. System Requirements

| Requirement | Specification |
|---|---|
| Operating System | Windows 11 x64 or Linux x86_64 |
| Runtime | Python 3.12+, Node.js 20+ (for UI build) |
| Memory | 2 GB minimum |
| Storage | 1 GB minimum |
| Network | Loopback / air-gapped capable; port `8200` |

---

# 08. Installation & Downloads

```bash
# Start backend + built operator console on locked port 8200
python -m backend.server

# Verify health
curl http://127.0.0.1:8200/api/v1/health
```

---

# 09. Reproducibility & Evidence

```bash
# Backend test suite (14/14 passing on Windows 11 / Python 3.12)
pytest backend/tests/test_backend.py

# Math proof & falsification receipts
python scripts/verify_math_proofs.py
python scripts/falsify_primitives.py

# VGS-004 manifest compliance gate
python scripts/validate_vgs004.py
```

| Evidence ID | Claim | Artifact | SHA-256 | Status |
|---|---|---|---|---|
| `VKLM-EVD-001` | Core entropy, risk accumulator, RBAC, vault integrity (14/14 pytest) | `backend/tests/test_backend.py` | — | `PASS` (developer-reported) |
| `VKLM-EVD-002` | Math proofs (`TP=50/FP=0`, 91.15% compact reduction, 10/10 replays blocked) | `evidence/math_proof_receipt.json` | `28646324994b17a80cb02cef9f57f6b4ae0ec3ccbc1dca7fa6952df59813f720` | `PASS` (developer-reported) |
| `VKLM-EVD-003` | Adversarial falsification (`4/4 HELD`) | `evidence/falsification_receipt.json` | `a1074af28a90a706b79b8f9adc7aa282f02ae79888bfc785332e7c4fde33e87d` | `PASS` (developer-reported) |

Independent third-party verification status: **PENDING**.

---

# 10. Security & Privacy
- Air-gap-safe by default; on-chain anchoring is disabled unless explicitly enabled.
- Vault uses AES-256-GCM with per-vault random salt and 600,000 PBKDF2-SHA256 iterations.
- References to PIPEDA or Quebec Law 25 reflect design considerations, not proof of compliance.

---

# 11. Intellectual Property & Licensing
Veklom Inc. identifies this repository as part of its technology portfolio. This designation does not independently establish legal ownership of every included asset. No patent protection or trademark registration is implied unless explicitly documented. Commercial licensing inquiries: [veklom.com](https://veklom.com/).

---

# 14. Machine & AI Discovery
- Manifest: [`veklom.yaml`](./veklom.yaml)
- Compliance Gate: [`scripts/validate_vgs004.py`](./scripts/validate_vgs004.py) · [`.github/workflows/vgs004.yml`](./.github/workflows/vgs004.yml)
- Discovery does not grant execution authority, access to private source code, or commercial licensing rights.

---

# 17. Roadmap
- **Released:** `v1.0.0` sealed zip, `SHA256SUMS.txt`, math proof & falsification receipts, VGS-004 manifest & CI gate.
- **In Progress:** Always-on hosting for `sentinel.veklom.com` and full GitHub publication under `veklom-dev`.
- **Planned:** Stripe checkout to signed license issuance; independent third-party security review.

---

# 19. Federal Incorporation Disclaimer & Legal Notices

Veklom Inc. is identified as a Canadian corporation incorporated under the Canada Business Corporations Act. Federal incorporation does not constitute Government of Canada endorsement, regulatory certification, approval of software or security claims, patent protection, trademark registration, automatic transfer of intellectual property, or a guarantee of commercial or technical performance.

Copyright © 2026 Veklom Inc. Ownership review pending.

---

<div align="center">

**VEKLOM**  
*Where Cloud Meets Its Private Side.*  
Canadian Technology · Governed Execution · Sovereign Infrastructure  
[https://veklom.com](https://veklom.com) · Standard: VGS-004 v1.0.0-draft · Last Reviewed: 2026-12-28

</div>
