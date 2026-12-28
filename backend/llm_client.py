"""Local LLM loopback client (Ollama / llama.cpp) with honest deterministic statistical fallback.

Enforces loopback-only endpoints (127.0.0.1, localhost, ::1) to guarantee air-gap
compliance and prevent SSRF or off-premise telemetry leakage.
"""

from __future__ import annotations

import json
import math
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

from .models import (
    DetectorSignals,
    InferenceFeatureWeight,
    InferenceResult,
    PacketRecord,
    ThreatClass,
)
from .rsi_router import RsiRouteOptimizer

CLASSES: Tuple[ThreatClass, ...] = (
    "BENIGN",
    "SIGNATURE_COLLISION",
    "REPLAY_ATTEMPT",
    "OBFUSCATED_STREAM",
    "ENTROPY_ANOMALY",
    "NOP_PADDING",
    "HEADER_DRIFT",
)


def validate_loopback_endpoint(endpoint: Optional[str]) -> Optional[str]:
    """Allow only loopback HTTP/HTTPS endpoints so packet telemetry never leaves the host."""
    if not endpoint:
        return None
    parsed = urllib.parse.urlparse(endpoint)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("LOCAL_LLM_ENDPOINT must use http or https scheme.")
    if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(
            f"Refusing non-loopback LLM endpoint '{parsed.hostname}'; air-gap policy requires loopback."
        )
    return endpoint


def _softmax(logits: List[float], temperature: float = 0.85) -> List[float]:
    t = max(0.15, temperature)
    scaled = [v / t for v in logits]
    m = max(scaled)
    exps = [math.exp(v - m) for v in scaled]
    s = sum(exps) or 1.0
    return [e / s for e in exps]


class LocalInferenceEngine:
    """Queries a real local LLM runtime (Ollama/llama.cpp) when configured and reachable,
    falling back transparently to a deterministic statistical classifier.
    """

    def __init__(
        self,
        endpoint: Optional[str] = None,
        model_name: str = "llama3.2:3b",
        timeout_s: float = 0.5,
        rsi_router: Optional[RsiRouteOptimizer] = None,
    ) -> None:
        self.endpoint = validate_loopback_endpoint(endpoint)
        self.model_name = model_name
        self.timeout_s = timeout_s
        self.rsi_router = rsi_router
        if self.rsi_router is not None:
            self.rsi_router.register_route("inference", "local_ollama", initial_latency_us=25_000, priority_bias_us=-20_000)
            self.rsi_router.register_route("inference", "statistical_v1", initial_latency_us=400)
        self.last_backend_used: str = (
            f"local-llm:{model_name}" if self.endpoint else "statistical:deterministic-v1"
        )

    def _build_prompt(self, packet: PacketRecord, signals: DetectorSignals) -> str:
        return (
            "Classify this network packet into one JSON object: "
            '{"label":"BENIGN|SIGNATURE_COLLISION|REPLAY_ATTEMPT|OBFUSCATED_STREAM|'
            'ENTROPY_ANOMALY|NOP_PADDING|HEADER_DRIFT","confidence":0.0..1.0,"rationale":"..."}.\n'
            f"PROTO={packet.protocol} SRC={packet.src_ip}:{packet.src_port} "
            f"DST={packet.dst_ip}:{packet.dst_port} LEN={packet.payload_length}B TTL={packet.ttl} "
            f"SKEW={packet.clock_skew_ms}ms H={packet.shannon_entropy:.3f} "
            f"PEAK_H={packet.peak_window_entropy:.3f} BASE={packet.baseline_mean:.3f} "
            f"Z={packet.z_score:+.2f} PRINTABLE={packet.printable_ratio:.2f} "
            f"CHI2={packet.chi_square_uniformity} SIG_COLLISION={signals.signature_collision} "
            f"REPLAY={signals.replay_attempt} EMBEDDED_OBF={signals.embedded_obfuscation}"
        )

    def _query_http(self, prompt: str) -> Optional[Tuple[ThreatClass, float, str]]:
        if not self.endpoint:
            return None
        payload = json.dumps(
            {
                "model": self.model_name,
                "prompt": prompt,
                "stream": False,
                "format": "json",
                "options": {"temperature": 0.1, "num_predict": 120},
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self.endpoint,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            raw_text = body.get("response") or (
                body.get("choices", [{}])[0].get("message", {}).get("content", "")
            )
            parsed = json.loads(raw_text)
            label = str(parsed.get("label", "BENIGN")).upper()
            if label not in CLASSES:
                return None
            conf = max(0.0, min(1.0, float(parsed.get("confidence", 0.5))))
            rationale = str(parsed.get("rationale", "Local LLM classification completed."))
            return label, round(conf, 4), rationale  # type: ignore[return-value]
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError, OSError):
            return None

    def _extract_feature_weights(
        self, packet: PacketRecord, signals: DetectorSignals
    ) -> List[InferenceFeatureWeight]:
        raw: List[Tuple[str, str, float]] = [
            (f"PROTO:{packet.protocol}", "HEADER", 0.35),
            (f"H(X):{packet.shannon_entropy:.2f}b", "ENTROPY", 0.4 + min(1.6, signals.entropy_deviation * 0.8)),
            (
                f"PEAK_WIN:{packet.peak_window_entropy:.2f}b",
                "ENTROPY",
                1.8 if signals.embedded_obfuscation else 0.35,
            ),
            (
                "SIG:COLLISION" if signals.signature_collision else "SIG:OK",
                "CRYPTO",
                2.5 if signals.signature_collision else 0.2,
            ),
            (
                "NONCE:REPLAY" if signals.replay_attempt else "NONCE:OK",
                "CRYPTO",
                2.3 if signals.replay_attempt else 0.2,
            ),
            (
                f"SKEW:{packet.clock_skew_ms:+d}ms",
                "TEMPORAL",
                1.4 if signals.header_drift else 0.25,
            ),
        ]
        total = sum(v for _, _, v in raw) or 1.0
        return [
            InferenceFeatureWeight(
                feature=name,
                category=cat,  # type: ignore[arg-type]
                weight=round(val / total, 4),
            )
            for name, cat, val in raw
        ]

    def _classify_statistical(
        self, packet: PacketRecord, signals: DetectorSignals
    ) -> Tuple[ThreatClass, float, Dict[str, float], str]:
        sig_col = 1.0 if signals.signature_collision else 0.0
        replay = 1.0 if signals.replay_attempt else 0.0
        obf = 1.0 if signals.embedded_obfuscation else 0.0
        low_ent = 1.0 if signals.low_entropy_padding else 0.0
        hi_ent = 1.0 if (signals.entropy_out_of_bounds and not obf and not low_ent) else 0.0
        drift = 1.0 if signals.header_drift else 0.0
        non_print = max(0.0, min(1.0, (0.65 - packet.printable_ratio) / 0.55))

        logits = [
            # BENIGN
            2.6 - 4.0 * sig_col - 3.8 * replay - 3.4 * obf - 3.2 * hi_ent - 3.2 * low_ent - 1.4 * drift,
            # SIGNATURE_COLLISION
            -1.4 + 6.0 * sig_col + 0.3 * replay,
            # REPLAY_ATTEMPT
            -1.4 + 5.8 * replay + 0.6 * drift,
            # OBFUSCATED_STREAM
            -1.5 + 5.4 * obf + 1.4 * non_print + 0.6 * hi_ent,
            # ENTROPY_ANOMALY
            -1.5 + 5.2 * hi_ent + 0.8 * non_print,
            # NOP_PADDING
            -1.6 + 5.8 * low_ent,
            # HEADER_DRIFT
            -1.3 + 3.4 * drift + 0.4 * replay,
        ]
        probs_list = _softmax(logits, temperature=0.85)
        probs = {cls: round(p, 4) for cls, p in zip(CLASSES, probs_list)}
        best_idx = max(range(len(probs_list)), key=lambda i: probs_list[i])
        best_cls = CLASSES[best_idx]
        best_conf = round(probs_list[best_idx], 4)

        pct = best_conf * 100.0
        if best_cls == "SIGNATURE_COLLISION":
            rationale = (
                f"Signature {packet.signature[:10]} collided with "
                f"{signals.colliding_packet_id or 'prior frame'} on distinct payload SHA-256 ({pct:.1f}%)."
            )
        elif best_cls == "REPLAY_ATTEMPT":
            rationale = (
                f"Duplicate nonce {packet.nonce[:10]} replayed from "
                f"{signals.replayed_packet_id or 'window cache'} (skew {packet.clock_skew_ms}ms, {pct:.1f}%)."
            )
        elif best_cls == "OBFUSCATED_STREAM":
            rationale = (
                f"Embedded high-entropy block on {packet.protocol} "
                f"(peak window {packet.peak_window_entropy:.2f} b/B vs overall {packet.shannon_entropy:.2f} b/B, "
                f"printable {packet.printable_ratio * 100:.0f}%, {pct:.1f}%)."
            )
        elif best_cls == "ENTROPY_ANOMALY":
            rationale = (
                f"Payload Shannon entropy {packet.shannon_entropy:.2f} b/B breached {packet.protocol} "
                f"baseline ({packet.baseline_mean:.2f} b/B, z={packet.z_score:+.2f}, {pct:.1f}%)."
            )
        elif best_cls == "NOP_PADDING":
            rationale = (
                f"Anomalously low entropy ({packet.shannon_entropy:.2f} b/B across {packet.payload_length} B) "
                f"consistent with NOP-sled or repetitive padding ({pct:.1f}%)."
            )
        elif best_cls == "HEADER_DRIFT":
            rationale = (
                f"Header/temporal drift on {packet.protocol} (TTL={packet.ttl}, "
                f"skew={packet.clock_skew_ms}ms); flagged for review ({pct:.1f}%)."
            )
        else:
            rationale = (
                f"Entropy {packet.shannon_entropy:.2f} b/B (peak {packet.peak_window_entropy:.2f} b/B) "
                f"and header metadata conform to {packet.protocol} baseline ({pct:.1f}%)."
            )

        return best_cls, best_conf, probs, rationale

    def analyze(self, packet: PacketRecord, signals: DetectorSignals) -> InferenceResult:
        t0 = time.perf_counter()
        features = self._extract_feature_weights(packet, signals)

        try_ollama = bool(self.endpoint)
        if try_ollama and self.rsi_router is not None:
            chosen = self.rsi_router.select_route("inference", ["local_ollama", "statistical_v1"])
            try_ollama = chosen == "local_ollama"

        llm_out = None
        if try_ollama:
            t_llm = time.perf_counter()
            llm_out = self._query_http(self._build_prompt(packet, signals))
            llm_us = int((time.perf_counter() - t_llm) * 1_000_000)
            if self.rsi_router is not None:
                if llm_out is not None:
                    self.rsi_router.record_success("inference", "local_ollama", llm_us)
                else:
                    self.rsi_router.record_failure("inference", "local_ollama", "Local LLM timeout or error")

        if llm_out is not None:
            label, confidence, rationale = llm_out
            residual = round((1.0 - confidence) / max(1, len(CLASSES) - 1), 4)
            probs = {cls: (confidence if cls == label else residual) for cls in CLASSES}
            backend = f"ollama:{self.model_name}"
        else:
            t_stat = time.perf_counter()
            label, confidence, probs, rationale = self._classify_statistical(packet, signals)
            backend = "statistical:deterministic-v1"
            if self.rsi_router is not None:
                stat_us = int((time.perf_counter() - t_stat) * 1_000_000)
                self.rsi_router.record_success("inference", "statistical_v1", stat_us)

        self.last_backend_used = backend
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        return InferenceResult(
            backend=backend,
            predicted_class=label,
            confidence=confidence,
            probabilities=probs,
            features=features,
            latency_ms=elapsed_ms,
            rationale=rationale,
        )
