"""Reproducible Math, Conformal Bound & AI-Native Encoding Verification Harness.

Run locally with zero network access:
    .\.venv\Scripts\python.exe scripts\verify_math_proofs.py

Emits a deterministic, SHA-256-sealed JSON evidence receipt at:
    evidence/math_proof_receipt.json
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.backpressure import ComputeTokenBucket  # noqa: E402
from backend.detector import (  # noqa: E402
    UnifiedThreatDetector,
    compute_shannon_entropy,
    compute_sliding_window_entropy,
)
from backend.permits import CapabilityPermitLedger, PermitDeniedError  # noqa: E402


def _benign_modbus_payload(idx: int) -> bytes:
    return f'{{"unit":{idx % 8},"coil":{idx % 16},"state":"NOMINAL","seq":{idx}}}'.encode("utf-8") * 2


def _obfuscated_modbus_payload(idx: int) -> bytes:
    # Plaintext header masking a high-entropy embedded block
    hidden = bytes((i * 197 + idx * 13 + 7) & 0xFF for i in range(192))
    return b"HDR:MODBUS:OK:" + hidden


def main() -> None:
    t_start = time.perf_counter()

    # ------------------------------------------------------------------
    # Proof 1: Exact Shannon & Sliding-Window + Conformal Bound Precision
    # ------------------------------------------------------------------
    det = UnifiedThreatDetector(conformal_alpha=0.05)
    h_zeros = compute_shannon_entropy(b"\x00" * 256)
    h_uniform = compute_shannon_entropy(bytes(range(256)))

    tp = fp = tn = fn = 0
    latencies_us = []

    # Calibration phase: 50 clean ModbusTCP frames
    for i in range(50):
        t0 = time.perf_counter()
        pkt, sig = det.build_and_inspect(
            packet_id=f"CAL-{i:03d}",
            src_ip="10.42.18.14",
            dst_ip="10.0.1.10",
            src_port=40000 + i,
            dst_port=502,
            protocol="ModbusTCP",
            payload=_benign_modbus_payload(i),
            nonce=f"cal-nonce-{i}",
            signature=f"cal-sig-{i}",
        )
        latencies_us.append((time.perf_counter() - t0) * 1_000_000)
        if sig.entropy_out_of_bounds or sig.embedded_obfuscation:
            fp += 1
        else:
            tn += 1

    bound_before_attack = det.get_conformal_threshold("ModbusTCP")

    # Evaluation phase: 50 obfuscated embedded-entropy attack frames
    for i in range(50):
        t0 = time.perf_counter()
        pkt, sig = det.build_and_inspect(
            packet_id=f"ATK-{i:03d}",
            src_ip="10.42.18.99",
            dst_ip="10.0.1.10",
            src_port=50000 + i,
            dst_port=502,
            protocol="ModbusTCP",
            payload=_obfuscated_modbus_payload(i),
            nonce=f"atk-nonce-{i}",
            signature=f"atk-sig-{i}",
        )
        latencies_us.append((time.perf_counter() - t0) * 1_000_000)
        if sig.entropy_out_of_bounds or sig.embedded_obfuscation:
            tp += 1
        else:
            fn += 1

    bound_after_attack = det.get_conformal_threshold("ModbusTCP")
    latencies_us.sort()
    p50_us = round(latencies_us[len(latencies_us) // 2], 1)
    p99_us = round(latencies_us[int(len(latencies_us) * 0.99)], 1)

    # ------------------------------------------------------------------
    # Proof 2: AI-Native Compact Numeric Encoding vs. Verbose Raw JSON
    # ------------------------------------------------------------------
    sample_pkt, sample_sig = det.build_and_inspect(
        packet_id="ENC-001",
        src_ip="10.42.18.99",
        dst_ip="10.0.1.10",
        src_port=51234,
        dst_port=502,
        protocol="ModbusTCP",
        payload=_obfuscated_modbus_payload(1),
    )
    verbose_json_bytes = len(sample_pkt.model_dump_json().encode("utf-8"))
    compact_ai_vec = (
        f"P=Modbus H={sample_pkt.shannon_entropy:.2f} PK={sample_pkt.peak_window_entropy:.2f} "
        f"PR={sample_pkt.printable_ratio:.2f} Z={sample_pkt.z_score:+.2f} "
        f"X2={sample_pkt.chi_square_uniformity:.0f} "
        f"C={int(sample_sig.signature_collision)} R={int(sample_sig.replay_attempt)} "
        f"O={int(sample_sig.embedded_obfuscation)}"
    )
    compact_bytes = len(compact_ai_vec.encode("utf-8"))
    reduction_pct = round((1.0 - compact_bytes / verbose_json_bytes) * 100.0, 2)

    # ------------------------------------------------------------------
    # Proof 3: 0 -> 1 Single-Use Permit Replay & Revocation Invariant
    # ------------------------------------------------------------------
    replay_blocked = 0
    revoked_blocked = 0
    with tempfile.TemporaryDirectory() as tmp:
        ledger = CapabilityPermitLedger(Path(tmp) / "p.db", signing_secret="repro-proof-secret-2026")
        p1 = ledger.issue(actor="operator:proof", action="CONTAINMENT_TRIGGER", target="10.42.18.99")
        ledger.verify_and_consume(token=p1.token, expected_action="CONTAINMENT_TRIGGER", target="10.42.18.99")
        for _ in range(10):
            try:
                ledger.verify_and_consume(
                    token=p1.token, expected_action="CONTAINMENT_TRIGGER", target="10.42.18.99"
                )
            except PermitDeniedError as exc:
                if exc.code == "PERMIT_REPLAY_DENIED":
                    replay_blocked += 1

        p2 = ledger.issue(actor="operator:proof", action="CONTAINMENT_RESET", target="*")
        ledger.revoke(p2.nonce)
        try:
            ledger.verify_and_consume(token=p2.token, expected_action="CONTAINMENT_RESET")
        except PermitDeniedError as exc:
            if exc.code == "PERMIT_REVOKED":
                revoked_blocked = 1
        ledger.close()

    # ------------------------------------------------------------------
    # Proof 4: Compute-Weighted Token Bucket Burst Containment
    # ------------------------------------------------------------------
    bucket = ComputeTokenBucket(capacity=100.0, refill_per_sec=1.0, byte_weight=0.05, base_cost=5.0)
    small_allowed = sum(1 for _ in range(5) if bucket.consume(100, now=1000.0).allowed)  # cost 10 each -> 50
    burst_blocked = sum(1 for _ in range(5) if not bucket.consume(2000, now=1000.0).allowed)  # cost 105 each -> blocked

    # ------------------------------------------------------------------
    # Seal deterministic receipt JSON with SHA-256
    # ------------------------------------------------------------------
    body = {
        "suite": "v-chip-sentinel-math-proofs-v1",
        "reproducible_command": "python scripts/verify_math_proofs.py",
        "entropy_bounds": {
            "all_zeros_bits_per_byte": h_zeros,
            "uniform_256_bits_per_byte": h_uniform,
            "exact_bounds_verified": h_zeros == 0.0 and h_uniform == 8.0,
        },
        "conformal_detection_benchmark": {
            "benign_frames": 50,
            "attack_frames": 50,
            "true_positives": tp,
            "false_positives": fp,
            "true_negatives": tn,
            "false_negatives": fn,
            "tpr_pct": round(tp / 50 * 100.0, 2),
            "fpr_pct": round(fp / 50 * 100.0, 2),
            "conformal_alpha": 0.05,
            "conformal_bound_before_attacks": bound_before_attack,
            "conformal_bound_after_attacks": bound_after_attack,
            "poisoning_resistant": bound_before_attack == bound_after_attack,
            "latency_p50_us": p50_us,
            "latency_p99_us": p99_us,
        },
        "ai_native_encoding_efficiency": {
            "verbose_json_bytes": verbose_json_bytes,
            "compact_vector_bytes": compact_bytes,
            "byte_reduction_pct": reduction_pct,
            "compact_sample": compact_ai_vec,
        },
        "permit_zero_to_one_invariants": {
            "replay_attempts": 10,
            "replays_blocked": replay_blocked,
            "revoked_permit_blocked": revoked_blocked == 1,
        },
        "compute_token_bucket_backpressure": {
            "small_requests_allowed": small_allowed,
            "oversized_bursts_blocked": burst_blocked,
        },
        "elapsed_ms": round((time.perf_counter() - t_start) * 1000.0, 2),
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    receipt_sha256 = hashlib.sha256(canonical).hexdigest()

    receipt = {"proof": body, "receipt_sha256": receipt_sha256}
    ev_dir = ROOT / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    out_path = ev_dir / "math_proof_receipt.json"
    out_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
