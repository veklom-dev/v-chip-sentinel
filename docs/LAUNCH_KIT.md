# V-Chip Sentinel by VEKLOM — Public Launch, Market-Test & Investor Kit

> **Golden Rule:** Never publish dead URLs. Verify `https://veklom.com` (live HTTP 200) or your GitHub Release / Docker repo before posting. Keep speculative token talk completely off enterprise channels.

---

## 1. 45-Second "Proof, Not Pitch" Demo Video Shot List

1. **0:00–0:10 (The Hook):** Show `docker compose up` booting V-Chip Sentinel on `127.0.0.1:8200` — zero cloud keys, zero internet required.
2. **0:10–0:22 (The Catch):** Upload a real `.pcap` containing plaintext ModbusTCP/gRPC traffic with an embedded high-entropy obfuscated block + nonce replay. Show the sliding-window Shannon entropy spike and cumulative risk bar climbing.
3. **0:22–0:34 (Process-Safe Containment):** Show `SHADOW` mode logging the exact containment decision without halting live OT/validator traffic, while low-confidence anomalies route to the Analyst Triage Queue.
4. **0:34–0:45 (Tamper-Evident Forensics & Export):** Open Encrypted Vault → click **Verify Full Chain** (`AES-256-GCM` + `SHA-256` verified) → click **FR-CA** toggle → click **Export Pilot Report** (bilingual executive report downloads instantly). End card: `veklom.com`.

---

## 2. X / Twitter Launch Post (Infra, DevSecOps & Validator/RPC Rails)

> Cloud SIEMs take 500ms+ and ship your raw packet payloads off-premise.
>
> Static Snort/Suricata rules miss zero-day obfuscated streams smuggled inside plaintext gRPC, ModbusTCP, or validator control planes.
>
> So we built **V-Chip Sentinel** (part of the VEKLOM suite) — a zero-cloud, air-gapped edge appliance you can boot in 60 seconds:
>
> - Full-frame + sliding-window Shannon entropy H(X) & Pearson chi-square
> - Stateful nonce-replay & signature-collision detection
> - Decaying cumulative risk accumulator (no hair-trigger false-alarm shutdowns)
> - Process-safe `SHADOW` mode by default + HTTP 423 fail-closed Raft Slab interlock
> - Append-only `AES-256-GCM` (600k PBKDF2) + `SHA-256` hash-chained forensic vault
> - Optional loopback-only Ollama / `llama.cpp` inference
>
> Free Community Edition out now. Drop a `.pcap` in and test it yourself:
> https://veklom.com

---

## 3. Show HN / Reddit (`r/cybersecurity`, `r/netsec`) Post

**Title:** Show HN: V-Chip Sentinel – Air-gapped edge appliance for sliding-window entropy, replay detection, and AES-256-GCM hash-chained forensics

**Body:**
I built V-Chip Sentinel to solve a specific problem in industrial/OT and isolated control-plane networks: signature-based IDS tools miss zero-day obfuscated payloads smuggled inside plaintext protocols (ModbusTCP, DNP3, gRPC), while cloud SIEMs add too much latency and violate air-gap/data-residency requirements.

Instead of a hair-trigger single-packet IPS kill switch (which OT operators rightly hate), Sentinel uses a decaying weighted risk accumulator:
1. Computes exact full-frame & 64B sliding-window Shannon entropy, printable ASCII ratio, Pearson chi-square, and EWMA baselines per protocol.
2. Tracks bounded nonce-replay and signature-to-payload SHA-256 collisions.
3. Routes sub-threshold or low-confidence anomalies to an RBAC-protected Manual Review Queue.
4. Runs in `SHADOW` containment mode by default so you can evaluate false-positive rates safely on real `.pcap` captures or `tcpdump` ring buffers before ever arming active containment.
5. Seals every alert and containment decision into an append-only SQLite + JSONL `AES-256-GCM` (600,000 PBKDF2 iterations) + `SHA-256` hash-chained vault.

Stack: Python FastAPI + WebSockets + React 19 + optional loopback-only Ollama (`127.0.0.1` enforced). Zero mock data, single-container Docker deployment, 8/8 automated integration tests.

Would love brutal technical feedback on the sliding-window thresholds and containment driver design.

---

## 4. LinkedIn Launch Post (Canadian OT, CISOs & Regulated Enterprise)

**Headline:** Why OT security teams refuse to put hair-trigger AI kill switches in front of live PLCs—and what we built instead.

42% of industrial organizations have suffered revenue-hitting OT outages, and 52% now place OT security directly under the CISO. Yet most teams are stuck between two bad options: passive monitors that alert 15 minutes too late, or cloud AI tools that can't touch air-gapped networks.

Today we're releasing **V-Chip Sentinel** (from the VEKLOM Sovereign Stack):
- **Air-gapped by design:** Runs locally with zero cloud egress—helping Canadian regulated teams meet **Quebec Law 25**, **IEC 62443**, **NERC CIP**, and upcoming **OSFI E-23** expectations.
- **Process-safe 30-Day Shadow Pilot:** Deploys passively in `SHADOW` mode on real traffic, proving exact detection accuracy and zero false-alarm shutdowns before active containment is ever armed.
- **Tamper-evident forensics:** Every alert is sealed in an append-only `AES-256-GCM + SHA-256` hash-chained ledger with 1-click **bilingual (`en-CA` / `fr-CA`) Executive Pilot Reports**.

Try the free Community Edition or DM me to schedule a 30-day Shadow Pilot: https://veklom.com

---

## 5. Investor & Design-Partner 1-Page Market Thesis

- **Wedge:** Free, zero-friction **Community Edition** (`5 MB` PCAP, `SHADOW` mode, zero cloud) spreads organically across security engineers, OT admins, and bare-metal/validator infra teams.
- **Conversion Trigger:** Teams hitting the 5 MB PCAP limit or needing continuous SPAN/TAP `tcpdump` capture, local Ollama LLM, encrypted Splunk/Wazuh SIEM forwarding, or active containment upgrade to a **\$15k 30-Day Shadow Pilot** → **\$24k–\$36k/yr Edge** or **\$55k–\$185k/yr Enterprise Interlock (HaaS)**—undercutting incumbent passive-only OT bundles (e.g., Nozomi T5K at \$218.8k/yr).
- **Moat:** Built on the **VEKLOM Raft Slab** shared architecture (native Rust offload + HTTP 423 fail-closed E-Stop + offline signed air-gap licensing + authentic `en-CA`/`fr-CA` compliance readiness).
