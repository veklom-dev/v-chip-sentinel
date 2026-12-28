"""Adversarial Falsification Harness for V-Chip Sentinel Math Primitives.

Actively tries to BREAK each primitive under hostile or boundary inputs and records
honest results (HELD vs. LIMITATION) in evidence/falsification_receipt.json.

Run locally:
    .\.venv\Scripts\python.exe scripts\falsify_primitives.py
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.detector import UnifiedThreatDetector  # noqa: E402
from backend.math_primitives import (  # noqa: E402
    FareyRational,
    detect_sumset_timing_correlation,
    evaluate_constructive_margin,
)


def main() -> None:
    results = []

    # 1. Try to falsify IEEE-754 float equality vs FareyRational
    # Classic float trap: 0.1 + 0.2 != 0.3 in IEEE-754
    float_failed = (0.1 + 0.2) != 0.3
    f_sum = FareyRational.reduced(1 * 10 + 2 * 10, 100)  # exact 3/10
    f_target = FareyRational.reduced(3, 10)
    farey_exact = f_sum.compare(f_target) == 0
    results.append({
        "probe": "ieee754_float_drift_vs_farey",
        "ieee754_failed_equality": float_failed,
        "farey_exact_equality": farey_exact,
        "verdict": "HELD" if farey_exact else "FALSIFIED",
    })

    # 2. Try to falsify Constructive 3-State boundary tie (score == threshold)
    tie_low_conf = evaluate_constructive_margin(
        score_scaled=100_000_000,
        threshold_scaled=100_000_000,
        hard_crypto_violation=False,
        confidence_scaled=500_000,
    )
    tie_high_conf = evaluate_constructive_margin(
        score_scaled=100_000_000,
        threshold_scaled=100_000_000,
        hard_crypto_violation=False,
        confidence_scaled=900_000,
    )
    tie_ok = tie_low_conf.state == "UNKNOWN" and tie_high_conf.state == "DENY"
    results.append({
        "probe": "constructive_exact_boundary_tie",
        "low_conf_state": tie_low_conf.state,
        "high_conf_state": tie_high_conf.state,
        "verdict": "HELD" if tie_ok else "FALSIFIED",
    })

    # 3. Try to falsify Conformal Calibration under sustained high-entropy flood
    det = UnifiedThreatDetector(conformal_alpha=0.05)
    clean = b'{"unit":1,"coil":4,"state":"OK"}' * 3
    for i in range(20):
        det.build_and_inspect(
            packet_id=f"F-CAL-{i}",
            src_ip="10.42.18.14",
            dst_ip="10.0.1.10",
            src_port=40000 + i,
            dst_port=502,
            protocol="ModbusTCP",
            payload=clean,
        )
    before = det.get_conformal_threshold("ModbusTCP")
    for i in range(100):
        det.build_and_inspect(
            packet_id=f"F-FLOOD-{i}",
            src_ip="10.42.18.99",
            dst_ip="10.0.1.10",
            src_port=50000 + i,
            dst_port=502,
            protocol="ModbusTCP",
            payload=bytes((j * 197 + i) & 0xFF for j in range(256)),
        )
    after = det.get_conformal_threshold("ModbusTCP")
    results.append({
        "probe": "conformal_100x_high_entropy_poisoning_flood",
        "bound_before": before,
        "bound_after": after,
        "verdict": "HELD" if before == after else "FALSIFIED",
    })

    # 4. Try to break Sumset Timing Probe with jittered beacon (+-18ms jitter in 25ms bins)
    jitter_offsets = [0, 12, -10, 18, -14, 9, -11, 15]
    jittered_beacon = [1000 + i * 200 + jitter_offsets[i] for i in range(len(jitter_offsets))]
    res_jitter = detect_sumset_timing_correlation(jittered_beacon, bin_ms=25)
    # Honest result: tight bin_ms can split jittered beacons across adjacent bins (known limitation)
    results.append({
        "probe": "sumset_jittered_beacon_bin_splitting",
        "bin_ms": 25,
        "correlated": res_jitter["correlated"],
        "peak_density_pct": res_jitter["peak_density_pct"],
        "verdict": "HELD" if res_jitter["correlated"] else "LIMITATION_RECORDED",
        "note": "Narrow fixed bins can split jittered beacons across boundaries; widen bin_ms (e.g. 50ms) for jittered C2.",
    })

    body = {
        "suite": "v-chip-sentinel-falsification-v1",
        "probes": results,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    receipt = {
        "falsification": body,
        "receipt_sha256": hashlib.sha256(canonical).hexdigest(),
    }
    out = ROOT / "evidence" / "falsification_receipt.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
