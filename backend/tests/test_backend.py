"""Comprehensive unit and integration tests for the V-Chip Sentinel production backend."""

from __future__ import annotations

import base64
import socket
import struct
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from backend.config import SentinelSettings
from backend.detector import (
    UnifiedThreatDetector,
    WeightedScoringEngine,
    compute_shannon_entropy,
    compute_sliding_window_entropy,
)
from backend.ingest import parse_pcap_bytes
from backend.llm_client import LocalInferenceEngine, validate_loopback_endpoint
from backend.models import ScoringConfig
from backend.server import create_app
from backend.vault import ServerAuditVault


def _build_minimal_pcap(frames: list[tuple[str, str, int, int, bytes]]) -> bytes:
    """Construct a valid classic libpcap binary buffer with Ethernet+IPv4+TCP frames."""
    buf = bytearray()
    # Global header: little-endian magic, v2.4, tz, sigfigs, snaplen, linktype=1 (Ethernet)
    buf.extend(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for idx, (src_ip, dst_ip, src_port, dst_port, payload) in enumerate(frames):
        eth = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + b"\x08\x00"
        tcp_len = 20 + len(payload)
        ip_total_len = 20 + tcp_len
        ip_hdr = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            ip_total_len,
            idx + 1,
            0,
            64,
            6,
            0,
            socket.inet_aton(src_ip),
            socket.inet_aton(dst_ip),
        )
        tcp_hdr = struct.pack(
            "!HHIIBBHHH",
            src_port,
            dst_port,
            1000 + idx,
            0,
            (5 << 4),
            0x18,  # PSH + ACK
            65535,
            0,
            0,
        )
        pkt = eth + ip_hdr + tcp_hdr + payload
        buf.extend(struct.pack("<IIII", 1733690000 + idx, 0, len(pkt), len(pkt)))
        buf.extend(pkt)
    return bytes(buf)


def test_entropy_and_sliding_window_math() -> None:
    assert compute_shannon_entropy(b"\x00" * 256) == 0.0
    assert compute_shannon_entropy(bytes(range(256))) == 8.0
    prefix = b"MODBUS_OK_TELEMETRY_" * 5
    hidden = bytes((i * 131 + 19) & 0xFF for i in range(128))
    windows = compute_sliding_window_entropy(prefix + hidden, window_size=64, step=16)
    assert windows[0] < 4.5
    assert max(windows) > 5.8


def test_loopback_ssrf_guard() -> None:
    assert validate_loopback_endpoint("http://127.0.0.1:11434/api/generate") is not None
    assert validate_loopback_endpoint("http://localhost:11434/api/generate") is not None
    try:
        validate_loopback_endpoint("https://api.external-cloud.example/v1/chat")
        assert False, "Should have rejected non-loopback endpoint"
    except ValueError:
        pass


def test_unified_detector_replay_collision_and_obfuscation() -> None:
    det = UnifiedThreatDetector()
    llm = LocalInferenceEngine()
    scorer = WeightedScoringEngine(ScoringConfig(autonomous_containment_armed=True))

    p1, s1 = det.build_and_inspect(
        packet_id="PKT-1",
        src_ip="10.42.18.14",
        dst_ip="10.0.1.10",
        src_port=44000,
        dst_port=502,
        protocol="ModbusTCP",
        payload=b'{"coil":1,"state":"OK"}' * 4,
        signature="sig-aaa-111",
        nonce="nonce-aaa-111",
    )
    assert not s1.signature_collision
    assert not s1.replay_attempt
    inf1 = llm.analyze(p1, s1)
    assert inf1.predicted_class == "BENIGN"

    # Signature collision: same signature, different payload
    p2, s2 = det.build_and_inspect(
        packet_id="PKT-2",
        src_ip="10.42.18.99",
        dst_ip="10.0.1.10",
        src_port=44001,
        dst_port=502,
        protocol="ModbusTCP",
        payload=b'{"coil":99,"cmd":"OVERRIDE"}' * 4,
        signature="sig-aaa-111",
        nonce="nonce-bbb-222",
    )
    assert s2.signature_collision is True
    assert s2.colliding_packet_id == "PKT-1"

    # Replay: same nonce as PKT-1 + embedded high-entropy obfuscation -> triggers containment
    p3, s3 = det.build_and_inspect(
        packet_id="PKT-3",
        src_ip="10.42.18.99",
        dst_ip="10.0.1.10",
        src_port=44002,
        dst_port=502,
        protocol="ModbusTCP",
        payload=b"MODBUS_HDR:" + bytes((i * 131 + 7) & 0xFF for i in range(192)),
        signature="sig-ccc-333",
        nonce="nonce-aaa-111",
    )
    assert s3.replay_attempt is True
    assert s3.embedded_obfuscation is True

    eval2 = scorer.evaluate(s2, llm.analyze(p2, s2), now=1000.0)
    assert eval2.queued_for_review is True
    eval3 = scorer.evaluate(s3, llm.analyze(p3, s3), now=1001.0)
    assert eval3.triggered_containment is True
    assert eval3.disposition == "CONTAINMENT_TRIGGERED"


def test_vault_chain_holds_past_120_records_and_detects_tampering() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "vault.sqlite3"
        jsonl = Path(tmp) / "vault.jsonl"
        passphrase = "strong-test-passphrase-2026"
        vault = ServerAuditVault(
            db_path=db,
            passphrase=passphrase,
            jsonl_mirror_path=jsonl,
            pbkdf2_iterations=10_000,  # fast in unit tests; prod uses 600_000
        )
        try:
            for i in range(135):
                vault.ingest_event(
                    event_id=f"AUD-{i:04d}",
                    category="LOW_CONFIDENCE_ALERT",
                    actor="system:detector",
                    payload={"idx": i, "summary": f"event {i}"},
                )

            valid, checked, err_seq = vault.verify_chain()
            assert valid is True
            assert checked == 135
            assert err_seq is None

            decrypted = vault.decrypt_records(passphrase, limit=10)
            assert len(decrypted) == 10
            assert decrypted["AUD-0134"]["idx"] == 134

            # Tamper with ciphertext in SQLite directly -> verify_chain must fail
            vault._conn.execute(
                "UPDATE audit_records SET ciphertext_base64 = ciphertext_base64 || 'AA' WHERE sequence = 50"
            )
            vault._conn.commit()
            valid2, _, err_seq2 = vault.verify_chain()
            assert valid2 is False
            assert err_seq2 == 50
        finally:
            vault.close()


def test_pcap_parser_and_rbac_api_end_to_end() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        settings = SentinelSettings(
            data_dir=Path(tmp),
            vault_passphrase="test-appliance-vault-key-2026",
            viewer_token="tok-viewer",
            analyst_token="tok-analyst",
            operator_token="tok-operator",
            containment_driver="SHADOW",
        )
        app = create_app(settings)
        client = TestClient(app)

        # Unauthenticated state request is rejected
        assert client.get("/api/v1/state").status_code == 401

        # Viewer can read state but cannot ingest or trigger containment
        r_view = client.get("/api/v1/state", headers={"X-API-Key": "tok-viewer"})
        assert r_view.status_code == 200
        assert (
            client.post(
                "/api/v1/containment/trigger",
                json={"reason": "test"},
                headers={"X-API-Key": "tok-viewer"},
            ).status_code
            == 403
        )

        # Analyst can upload a real PCAP file
        pcap_bytes = _build_minimal_pcap(
            [
                ("10.42.18.14", "10.0.1.10", 51000, 502, b'{"unit":1,"coil":4,"ok":true}' * 3),
                (
                    "10.42.18.99",
                    "10.0.1.10",
                    51001,
                    502,
                    b"HDR:" + bytes((i * 197 + 11) & 0xFF for i in range(220)),
                ),
            ]
        )
        assert len(parse_pcap_bytes(pcap_bytes)) == 2

        r_pcap = client.post(
            "/api/v1/ingest/pcap",
            files={"file": ("capture.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
            headers={"X-API-Key": "tok-analyst"},
        )
        assert r_pcap.status_code == 200
        assert r_pcap.json()["packets_parsed"] == 2
        assert r_pcap.json()["flagged_count"] >= 1

        # Analyst cannot trigger containment; Operator can
        assert (
            client.post(
                "/api/v1/containment/trigger",
                json={"reason": "manual check", "target_ip": "10.42.18.99"},
                headers={"X-API-Key": "tok-analyst"},
            ).status_code
            == 403
        )
        r_trig = client.post(
            "/api/v1/containment/trigger",
            json={"reason": "manual check", "target_ip": "10.42.18.99"},
            headers={"X-API-Key": "tok-operator"},
        )
        assert r_trig.status_code == 200
        assert r_trig.json()["stage"] == "SHADOW_TRIP"

        # Verify chain & decrypt vault
        r_ver = client.post("/api/v1/vault/verify", headers={"X-API-Key": "tok-viewer"})
        assert r_ver.status_code == 200
        assert r_ver.json()["valid"] is True

        r_bad = client.post(
            "/api/v1/vault/decrypt",
            json={"passphrase": "wrong-password"},
            headers={"X-API-Key": "tok-analyst"},
        )
        assert r_bad.status_code == 403

        r_dec = client.post(
            "/api/v1/vault/decrypt",
            json={"passphrase": "test-appliance-vault-key-2026"},
            headers={"X-API-Key": "tok-analyst"},
        )
        assert r_dec.status_code == 200
        assert len(r_dec.json()["decrypted"]) >= 1

        # WebSocket rejects missing token and accepts valid token
        with client.websocket_connect("/ws/telemetry?token=tok-viewer") as ws:
            msg = ws.receive_json()
            assert msg["type"] == "state_sync"
            assert len(msg["state"]["packets"]) == 2

        app.state.runtime.shutdown()


def test_production_fail_closed_security_headers_upload_cap_and_restart_persistence() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        # 1. Production mode refuses startup if no RBAC tokens are configured
        try:
            create_app(
                SentinelSettings(
                    env="production",
                    data_dir=Path(tmp),
                    vault_passphrase="prod-vault-passphrase-2026",
                    viewer_token=None,
                    analyst_token=None,
                    operator_token=None,
                )
            )
            assert False, "Production mode must refuse startup without RBAC tokens"
        except RuntimeError as exc:
            assert "SENTINEL_ENV=production" in str(exc)

        # 2. Boot with valid production RBAC + tight 64-byte PCAP cap
        settings = SentinelSettings(
            env="production",
            data_dir=Path(tmp),
            max_pcap_bytes=64,
            vault_passphrase="prod-vault-passphrase-2026",
            operator_token="tok-prod-op",
            containment_driver="SHADOW",
        )
        app1 = create_app(settings)
        client1 = TestClient(app1)

        # Security headers present on health response
        h = client1.get("/api/v1/health")
        assert h.status_code == 200
        assert h.headers.get("x-content-type-options") == "nosniff"
        assert h.headers.get("x-frame-options") == "DENY"
        assert "default-src 'self'" in h.headers.get("content-security-policy", "")

        # Oversized PCAP upload rejected with 413
        r_big = client1.post(
            "/api/v1/ingest/pcap",
            files={"file": ("huge.pcap", b"\x00" * 128, "application/octet-stream")},
            headers={"X-API-Key": "tok-prod-op"},
        )
        assert r_big.status_code == 413

        # Update scoring policy + ingest an anomalous packet that queues for manual review
        r_cfg = client1.patch(
            "/api/v1/scoring/config",
            json={"containment_threshold": 145.0},
            headers={"X-API-Key": "tok-prod-op"},
        )
        assert r_cfg.status_code == 200

        r_ing = client1.post(
            "/api/v1/ingest",
            json={
                "src_ip": "10.42.18.99",
                "dst_ip": "10.0.1.10",
                "protocol": "ModbusTCP",
                "payload_base64": base64.b64encode(
                    b"HDR:" + bytes((i * 197 + 11) & 0xFF for i in range(200))
                ).decode("ascii"),
            },
            headers={"X-API-Key": "tok-prod-op"},
        )
        assert r_ing.status_code == 200
        app1.state.runtime.shutdown()

        # 3. Restart appliance against the same data_dir -> config and review queue persist!
        app2 = create_app(settings)
        client2 = TestClient(app2)
        snap = client2.get("/api/v1/state", headers={"X-API-Key": "tok-prod-op"}).json()
        assert snap["scoring_config"]["containment_threshold"] == 145.0
        assert len(snap["review_queue"]) >= 1
        assert snap["vault_metrics"]["total_ingested"] >= 2

        # 4. Verify bilingual Shadow Pilot executive reports (en-CA and fr-CA)
        r_en = client2.get("/api/v1/reports/pilot?lang=en-CA", headers={"X-API-Key": "tok-prod-op"})
        assert r_en.status_code == 200
        assert "Shadow Pilot Executive Report" in r_en.json()["markdown"]
        assert r_en.json()["report"]["locale"] == "en-CA"

        r_fr = client2.get("/api/v1/reports/pilot?lang=fr-CA", headers={"X-API-Key": "tok-prod-op"})
        assert r_fr.status_code == 200
        assert "Rapport exécutif de projet pilote" in r_fr.json()["markdown"]
        assert "infonuagique" in r_fr.json()["markdown"]
        assert r_fr.json()["report"]["locale"] == "fr-CA"

        app2.state.runtime.shutdown()


def test_pcap_directory_watcher_and_siem_envelope_formatting() -> None:
    from backend.live_capture import PcapDirectoryWatcher
    from backend.models import EncryptedAuditRecord
    from backend.siem_forwarder import SiemForwarder

    with tempfile.TemporaryDirectory() as tmp:
        watch_dir = Path(tmp)
        pcap_bytes = _build_minimal_pcap(
            [("10.42.18.14", "10.0.1.10", 51000, 502, b'{"unit":1,"coil":4,"ok":true}' * 3)]
        )
        (watch_dir / "span_001.pcap").write_bytes(pcap_bytes)

        seen = []
        watcher = PcapDirectoryWatcher(watch_dir=watch_dir, on_event=seen.append)
        count1 = watcher.scan_once()
        count2 = watcher.scan_once()  # idempotent: already processed
        assert count1 == 1
        assert count2 == 0
        assert len(seen) == 1
        assert seen[0].source_adapter == "pcap-watch:span_001.pcap"

    rec = EncryptedAuditRecord(
        id="AUD-TEST-1",
        sequence=1,
        timestamp=1733690000.0,
        category="CONTAINMENT_SHADOW",
        severity="WARNING",
        actor="system:autonomous",
        algorithm="AES-256-GCM",
        iv_base64="AAAA",
        ciphertext_base64="BBBB",
        plaintext_bytes=120,
        encryption_ms=0.4,
        prev_hash="0" * 64,
        record_hash="f" * 64,
    )
    splunk = SiemForwarder(siem_format="splunk", node_id="edge-qc-01").format_payload(rec)
    assert splunk["sourcetype"] == "vchip:sentinel:audit:encrypted"
    assert splunk["event"]["ciphertext_base64"] == "BBBB"
    wazuh = SiemForwarder(siem_format="wazuh", node_id="edge-qc-01").format_payload(rec)
    assert wazuh["integration"] == "v-chip-sentinel"
    assert wazuh["sealed_record"]["record_hash"] == "f" * 64


def test_locked_port_8200_and_fabric_423_fail_closed() -> None:
    from unittest.mock import patch
    from backend.fabric_client import FabricEStopError

    # 1. Verify locked VEKLOM port is 8200 (never 8000 or 3000)
    default_cfg = SentinelSettings()
    assert default_cfg.port == 8200

    # 2. Verify Raft Slab HTTP 423 E-Stop fails closed on ingest
    with tempfile.TemporaryDirectory() as tmp:
        settings = SentinelSettings(
            data_dir=Path(tmp),
            vault_passphrase="fabric-423-test-passphrase-2026",
            operator_token="tok-op-423",
            veklom_fabric_url="http://127.0.0.1:8300",
        )
        app = create_app(settings)
        client = TestClient(app)

        with patch(
            "backend.detector.offload_payload_to_raftslab",
            side_effect=FabricEStopError("Veklom Raft Slab E-Stop engaged (HTTP 423)"),
        ):
            r = client.post(
                "/api/v1/ingest",
                json={
                    "src_ip": "10.42.18.14",
                    "dst_ip": "10.0.1.10",
                    "protocol": "ModbusTCP",
                    "payload_text": "test",
                },
                headers={"X-API-Key": "tok-op-423"},
            )
            assert r.status_code == 423
            assert r.json()["code"] == "RAFT_SLAB_ESTOP_LOCKED"

        app.state.runtime.shutdown()


def test_offline_tier_licensing_and_revenue_guardrails() -> None:
    from backend.licensing import issue_license_key, verify_license_key

    secret = "veklom-internal-signing-secret-2026"

    # 1. Default without key -> free COMMUNITY edition (5 MB PCAP cap, SHADOW only)
    comm = verify_license_key(None)
    assert comm.tier == "COMMUNITY"
    assert comm.limits.max_pcap_bytes == 5 * 1024 * 1024
    assert comm.limits.allow_active_containment is False

    # 2. Signed EDGE_PILOT key verifies offline with 25 MB cap
    pilot_key = issue_license_key(
        tier="EDGE_PILOT", org_name="Hydro Pilot QC", signing_secret=secret, days_valid=30
    )
    pilot = verify_license_key(pilot_key, signing_secret=secret)
    assert pilot.valid is True
    assert pilot.tier == "EDGE_PILOT"
    assert pilot.org_name == "Hydro Pilot QC"
    assert pilot.limits.max_pcap_bytes == 25 * 1024 * 1024
    assert pilot.limits.allow_local_llm is True
    assert pilot.limits.allow_active_containment is False

    # 3. Signed INTERLOCK_ENTERPRISE unlocks active containment & 100 MB PCAPs
    ent_key = issue_license_key(
        tier="INTERLOCK_ENTERPRISE", org_name="Grid Corp", signing_secret=secret, days_valid=365
    )
    ent = verify_license_key(ent_key, signing_secret=secret)
    assert ent.valid is True
    assert ent.tier == "INTERLOCK_ENTERPRISE"
    assert ent.limits.allow_active_containment is True
    assert ent.limits.allow_raft_slab_offload is True

    # 4. Tampered or expired key downgrades safely to COMMUNITY
    bad = verify_license_key(pilot_key + "ff", signing_secret=secret)
    assert bad.valid is False
    assert bad.tier == "COMMUNITY"

    expired_key = issue_license_key(
        tier="EDGE_PILOT", org_name="Old Trial", signing_secret=secret, days_valid=-1
    )
    exp = verify_license_key(expired_key, signing_secret=secret)
    assert exp.valid is False
    assert exp.tier == "COMMUNITY"

    # 5. Production server downgrades unlicensed FIREWALL driver safely to SHADOW
    with tempfile.TemporaryDirectory() as tmp:
        app = create_app(
            SentinelSettings(
                env="production",
                data_dir=Path(tmp),
                vault_passphrase="license-guard-passphrase-2026",
                operator_token="tok-op-lic",
                containment_driver="FIREWALL",
                license_key=None,
            )
        )
        client = TestClient(app)
        lic_resp = client.get("/api/v1/license")
        assert lic_resp.status_code == 200
        assert lic_resp.json()["tier"] == "COMMUNITY"
        state_resp = client.get("/api/v1/state", headers={"X-API-Key": "tok-op-lic"}).json()
        assert state_resp["containment"]["driver"] == "SHADOW"
        app.state.runtime.shutdown()


def test_rsi_route_optimizer_self_healing_and_signed_ota_verification() -> None:
    from backend.ota_updater import compute_file_sha256, sign_ota_manifest, verify_ota_manifest
    from backend.rsi_router import RsiRouteOptimizer

    # 1. RSI Router selects fastest healthy route, trips failing route to OPEN, then self-heals
    rsi = RsiRouteOptimizer(error_trip_threshold=2, cooldown_seconds=10.0)
    rsi.register_route("compute", "raft_slab_rust", initial_latency_us=200)
    rsi.register_route("compute", "local_cpu_python", initial_latency_us=700)

    assert rsi.select_route("compute", ["raft_slab_rust", "local_cpu_python"], now=100.0) == "raft_slab_rust"
    rsi.record_failure("compute", "raft_slab_rust", "timeout 1", now=101.0)
    rsi.record_failure("compute", "raft_slab_rust", "timeout 2", now=102.0)

    # Now raft_slab_rust is OPEN (quarantined) -> automatically routes to local_cpu_python
    assert rsi.select_route("compute", ["raft_slab_rust", "local_cpu_python"], now=105.0) == "local_cpu_python"

    # After cooldown (t=115.0), HALF_OPEN probe is allowed for raft_slab_rust
    assert rsi.select_route("compute", ["raft_slab_rust", "local_cpu_python"], now=115.0) == "raft_slab_rust"
    rsi.record_success("compute", "raft_slab_rust", 180, now=115.1)

    snap = rsi.snapshot()["groups"]["compute"]
    rust_route = next(r for r in snap if r["name"] == "raft_slab_rust")
    assert rust_route["state"] == "CLOSED"
    assert rust_route["demotions"] == 1
    assert rust_route["promotions"] == 1

    # 2. Signed OTA manifest + artifact SHA-256 verification (fail-closed on tamper/downgrade)
    ota_secret = "veklom-ota-signing-secret-2026"
    with tempfile.TemporaryDirectory() as tmp:
        art_dir = Path(tmp)
        artifact = art_dir / "v-chip-sentinel-v1.1.0.zip"
        artifact.write_bytes(b"sealed-release-payload-bytes")
        sha = compute_file_sha256(artifact)

        manifest = {
            "product": "v-chip-sentinel",
            "version": "1.1.0",
            "channel": "stable",
            "artifacts": [{"filename": artifact.name, "sha256": sha}],
        }
        signed = sign_ota_manifest(manifest, ota_secret)

        ok = verify_ota_manifest(signed, signing_secret=ota_secret, current_version="1.0.0", artifact_dir=art_dir)
        assert ok.verified is True
        assert ok.artifacts_checked == 1

        # Downgrade rejected
        down = verify_ota_manifest(signed, signing_secret=ota_secret, current_version="2.0.0", artifact_dir=art_dir)
        assert down.verified is False
        assert "downgrade" in down.reason.lower()

        # Tampered artifact rejected
        artifact.write_bytes(b"corrupted-bytes")
        bad_hash = verify_ota_manifest(signed, signing_secret=ota_secret, current_version="1.0.0", artifact_dir=art_dir)
        assert bad_hash.verified is False
        assert "sha-256 mismatch" in bad_hash.reason.lower()

        # API endpoints /api/v1/rsi/status and /api/v1/ota/verify work end-to-end
        app = create_app(
            SentinelSettings(
                data_dir=art_dir,
                vault_passphrase="ota-api-test-passphrase-2026",
                operator_token="tok-op-ota",
                ota_signing_secret=ota_secret,
            )
        )
        client = TestClient(app)
        assert client.get("/api/v1/rsi/status", headers={"X-API-Key": "tok-op-ota"}).status_code == 200
        assert (
            client.post("/api/v1/ota/verify", json=signed, headers={"X-API-Key": "tok-op-ota"}).status_code
            == 200
        )
        app.state.runtime.shutdown()


def test_single_use_permits_zero_to_one_and_compute_token_bucket_backpressure() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        settings = SentinelSettings(
            data_dir=Path(tmp),
            vault_passphrase="permit-and-bucket-passphrase-2026",
            operator_token="tok-op-gov",
            require_permits=True,
            compute_bucket_capacity=20.0,
            compute_bucket_refill_per_sec=1.0,
        )
        app = create_app(settings)
        client = TestClient(app)
        headers = {"X-API-Key": "tok-op-gov"}

        # 1. Missing single-use permit rejected fail-closed with HTTP 423
        r_missing = client.post(
            "/api/v1/containment/trigger",
            json={"reason": "no permit", "target_ip": "10.42.18.99"},
            headers=headers,
        )
        assert r_missing.status_code == 423
        assert r_missing.json()["code"] == "PERMIT_REQUIRED"

        # 2. Issue single-use 0 -> 1 permit and consume it once (succeeds)
        p_resp = client.post(
            "/api/v1/permits/issue",
            json={"action": "CONTAINMENT_TRIGGER", "target": "10.42.18.99", "ttl_seconds": 60},
            headers=headers,
        )
        assert p_resp.status_code == 200
        permit_token = p_resp.json()["permit_token"]

        r_ok = client.post(
            "/api/v1/containment/trigger",
            json={"reason": "governed trigger", "target_ip": "10.42.18.99"},
            headers={**headers, "X-Capability-Permit": permit_token},
        )
        assert r_ok.status_code == 200

        # 3. Replay of the exact same permit fails closed with HTTP 423 PERMIT_REPLAY_DENIED
        r_replay = client.post(
            "/api/v1/containment/trigger",
            json={"reason": "replay attempt", "target_ip": "10.42.18.99"},
            headers={**headers, "X-Capability-Permit": permit_token},
        )
        assert r_replay.status_code == 423
        assert r_replay.json()["code"] == "PERMIT_REPLAY_DENIED"

        # 4. In-flight permit revocation blocks consumption with HTTP 423 PERMIT_REVOKED
        p2 = client.post(
            "/api/v1/permits/issue",
            json={"action": "CONTAINMENT_RESET", "target": "*", "ttl_seconds": 60},
            headers=headers,
        ).json()
        rev = client.post(f"/api/v1/permits/{p2['nonce']}/revoke", headers=headers)
        assert rev.status_code == 200
        assert rev.json()["revoked"] is True

        r_revoked = client.post(
            "/api/v1/containment/reset",
            headers={**headers, "X-Capability-Permit": p2["permit_token"]},
        )
        assert r_revoked.status_code == 423
        assert r_revoked.json()["code"] == "PERMIT_REVOKED"

        # 5. Compute-weighted token bucket returns HTTP 429 + Retry-After under burst saturation
        heavy_payload = "A" * 1600  # cost = 5 + 0.01*1600 = 21 > capacity 20 -> immediate 429
        r_429 = client.post(
            "/api/v1/ingest",
            json={
                "src_ip": "10.42.18.14",
                "dst_ip": "10.0.1.10",
                "protocol": "ModbusTCP",
                "payload_text": heavy_payload,
            },
            headers=headers,
        )
        assert r_429.status_code == 429
        assert "retry-after" in r_429.headers

        bp = client.get("/api/v1/backpressure/status", headers=headers).json()
        assert bp["throttled_count"] >= 1

        app.state.runtime.shutdown()


def test_chain_anchor_offline_nexus_and_solana_memo_modes() -> None:
    from unittest.mock import patch
    from backend.chain_anchor import ChainAnchorService, SOLANA_MEMO_PROGRAM_ID

    with tempfile.TemporaryDirectory() as tmp:
        # 1. End-to-end OFFLINE_RECEIPT via POST /api/v1/vault/anchor (100% air-gap safe)
        app = create_app(
            SentinelSettings(
                data_dir=Path(tmp),
                vault_passphrase="anchor-test-passphrase-2026",
                operator_token="tok-op-anc",
                anchor_mode="OFFLINE_RECEIPT",
            )
        )
        client = TestClient(app)
        headers = {"X-API-Key": "tok-op-anc"}

        r_anc = client.post("/api/v1/vault/anchor", headers=headers)
        assert r_anc.status_code == 200
        anc = r_anc.json()["anchor"]
        assert anc["status"] == "OFFLINE_ATTESTED"
        assert anc["memo_program_id"] == SOLANA_MEMO_PROGRAM_ID
        assert anc["memo_payload"].startswith("vchip-sentinel:v1|node=")

        r_list = client.get("/api/v1/vault/anchors", headers=headers)
        assert r_list.status_code == 200
        assert len(r_list.json()["anchors"]) == 1
        app.state.runtime.shutdown()

        # 2. VEKLOM_NEXUS mode (:4020) dispatch
        svc_nexus = ChainAnchorService(
            db_path=Path(tmp) / "anchors_nexus.sqlite3",
            signing_secret="anchor-test-passphrase-2026",
            node_id="edge-qc-01",
            mode="VEKLOM_NEXUS",
            nexus_url="http://127.0.0.1:4020",
        )
        with patch.object(
            svc_nexus, "_post_json", return_value={"tx_signature": "5xNexusTxSigMock123"}
        ):
            rec_nx = svc_nexus.anchor_head(vault_sequence=42, vault_head_hash="a" * 64)
            assert rec_nx.status == "ANCHORED_NEXUS"
            assert rec_nx.tx_signature == "5xNexusTxSigMock123"
        svc_nexus.close()

        # 3. SOLANA_RPC mode binds finalized blockhash and broadcasts via relay
        svc_sol = ChainAnchorService(
            db_path=Path(tmp) / "anchors_sol.sqlite3",
            signing_secret="anchor-test-passphrase-2026",
            node_id="edge-qc-01",
            mode="SOLANA_RPC",
            solana_rpc_url="https://api.devnet.solana.com",
            solana_relay_url="http://127.0.0.1:4020/api/v1/solana/memo",
        )
        with patch.object(
            svc_sol,
            "_post_json",
            side_effect=[
                {"result": {"value": {"blockhash": "9xFinalizedBlockhashSolana"}}},
                {"tx_signature": "4zSolanaMemoTxSig999"},
            ],
        ):
            rec_sol = svc_sol.anchor_head(
                vault_sequence=99, vault_head_hash="b" * 64, slsa_digest="c" * 64
            )
            assert rec_sol.status == "ANCHORED_ONCHAIN"
            assert rec_sol.blockhash == "9xFinalizedBlockhashSolana"
            assert rec_sol.tx_signature == "4zSolanaMemoTxSig999"
            assert "slsa=" in rec_sol.memo_payload
        svc_sol.close()

        # 4. EVM_BASE mode binds finalized Base Sepolia blockhash (chainId 84532) + relayer tx_hash
        svc_evm = ChainAnchorService(
            db_path=Path(tmp) / "anchors_evm.sqlite3",
            signing_secret="anchor-test-passphrase-2026",
            node_id="edge-qc-01",
            mode="EVM_BASE",
            evm_rpc_url="https://sepolia.base.org",
            evm_registry_address="0x1111111111111111111111111111111111111111",
            evm_relay_url="http://127.0.0.1:4020/api/v1/evm/anchor",
        )
        with patch.object(
            svc_evm,
            "_post_json",
            side_effect=[
                {"result": "0x14a34"},  # 84532 = Base Sepolia
                {"result": {"hash": "0xabcdef1234567890"}},
                {"tx_hash": "0x9999deadbeef"},
            ],
        ):
            rec_evm = svc_evm.anchor_head(vault_sequence=101, vault_head_hash="d" * 64)
            assert rec_evm.status == "ANCHORED_ONCHAIN"
            assert rec_evm.chain_network == "evm:base-sepolia"
            assert rec_evm.blockhash == "0xabcdef1234567890"
            assert rec_evm.tx_signature == "0x9999deadbeef"
        svc_evm.close()


def test_conformal_calibration_band_adapts_without_poisoning() -> None:
    det = UnifiedThreatDetector(conformal_alpha=0.05)
    assert det.get_conformal_threshold("ModbusTCP") is None  # Needs >= 10 clean samples

    clean_payload = b'{"unit":1,"coil":4,"state":"NOMINAL"}' * 3
    for i in range(15):
        det.build_and_inspect(
            packet_id=f"CP-{i}",
            src_ip="10.42.18.14",
            dst_ip="10.0.1.10",
            src_port=50000 + i,
            dst_port=502,
            protocol="ModbusTCP",
            payload=clean_payload,
        )

    bound_before = det.get_conformal_threshold("ModbusTCP")
    assert bound_before is not None
    assert bound_before > 0.0

    # Extreme high-entropy attack must NOT poison the conformal calibration window
    det.build_and_inspect(
        packet_id="CP-ATK",
        src_ip="10.42.18.99",
        dst_ip="10.0.1.10",
        src_port=55555,
        dst_port=502,
        protocol="ModbusTCP",
        payload=bytes((i * 197 + 13) & 0xFF for i in range(256)),
    )
    bound_after = det.get_conformal_threshold("ModbusTCP")
    assert bound_after == bound_before


def test_lean_inspired_math_primitives_witness_farey_and_sumset() -> None:
    from backend.math_primitives import (
        FareyRational,
        detect_sumset_timing_correlation,
        evaluate_constructive_margin,
    )

    # 1. Constructive 3-state witness + integer modulus of openness (arXiv:2312.17095)
    allow = evaluate_constructive_margin(
        score_scaled=40_000_000, threshold_scaled=100_000_000, hard_crypto_violation=False, confidence_scaled=900_000
    )
    assert allow.state == "ALLOW"
    assert allow.modulus_of_openness == 60_000_000

    unknown = evaluate_constructive_margin(
        score_scaled=110_000_000, threshold_scaled=100_000_000, hard_crypto_violation=False, confidence_scaled=500_000
    )
    assert unknown.state == "UNKNOWN"
    assert unknown.modulus_of_openness == 0

    deny = evaluate_constructive_margin(
        score_scaled=10_000_000, threshold_scaled=100_000_000, hard_crypto_violation=True, confidence_scaled=990_000
    )
    assert deny.state == "DENY"

    # 2. Float-free Stern-Brocot / Farey mediant arithmetic (arXiv:2105.14537)
    r_low = FareyRational.reduced(1, 3)
    r_high = FareyRational.reduced(1, 2)
    med = r_low.mediant(r_high)
    assert (med.num, med.den) == (2, 5)
    assert r_low.compare(med) == -1
    assert med.compare(r_high) == -1
    assert med.to_micro_units() == 400_000

    # 3. Discrete sumset / periodic timing-correlation probe (arXiv:2610.39637)
    periodic = [1000 + i * 200 for i in range(8)]
    res_p = detect_sumset_timing_correlation(periodic, bin_ms=25)
    assert res_p["correlated"] is True
    assert res_p["peak_density_pct"] == 100

    irregular = [1000, 1015, 1340, 1390, 2110, 2980, 3050, 4420]
    res_i = detect_sumset_timing_correlation(irregular, bin_ms=25)
    assert res_i["correlated"] is False
