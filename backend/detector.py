"""Unified real-time network threat detection & weighted cumulative risk scoring engine.

Combines:
  1. Exact Shannon entropy H(X), sliding-window peak entropy, 16-bucket byte histogram,
     printable ASCII ratio, Pearson chi-square uniformity, and per-protocol EWMA baselines.
  2. Bounded stateful nonce-replay and signature-to-payload-digest collision tracking.
  3. Header/TTL/clock-skew drift detection.
  4. Weighted cumulative risk accumulator with time-based decay and manual-review vs.
     containment threshold gating.
"""

from __future__ import annotations

import hashlib
import math
import time
from collections import Counter, OrderedDict, deque
from typing import Deque, Dict, List, Optional, Tuple

from .fabric_client import offload_payload_to_raftslab
from .rsi_router import RsiRouteOptimizer
from .models import (
    DetectorSignals,
    InferenceResult,
    PacketRecord,
    PacketScoreEvaluation,
    ScoreComponent,
    ScoringConfig,
    ScoringConfigPatch,
    ThreatDisposition,
)


def compute_shannon_entropy(payload: bytes) -> float:
    """Exact Shannon entropy H(X) in bits/byte over [0.0, 8.0]."""
    length = len(payload)
    if length == 0:
        return 0.0
    counts = Counter(payload)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def compute_sliding_window_entropy(
    payload: bytes, window_size: int = 64, step: int = 16
) -> List[float]:
    """Sliding-window Shannon entropy to expose obfuscated blocks inside plaintext frames."""
    if not payload:
        return [0.0]
    if len(payload) <= window_size:
        return [compute_shannon_entropy(payload)]
    windows: List[float] = []
    limit = len(payload) - window_size + 1
    stride = max(1, step)
    for start in range(0, limit, stride):
        windows.append(compute_shannon_entropy(payload[start : start + window_size]))
    if (len(payload) - window_size) % stride != 0:
        windows.append(compute_shannon_entropy(payload[-window_size:]))
    return windows


def compute_entropy_histogram(payload: bytes) -> List[float]:
    """Normalized 16-bucket high-nibble byte distribution histogram."""
    buckets = [0] * 16
    if not payload:
        return [0.0] * 16
    for b in payload:
        buckets[b >> 4] += 1
    max_val = max(buckets) or 1
    return [round(b / max_val, 3) for b in buckets]


def printable_ascii_ratio(payload: bytes) -> float:
    """Fraction of bytes in printable ASCII + whitespace range (0.0..1.0)."""
    if not payload:
        return 1.0
    printable = sum(1 for b in payload if 32 <= b <= 126 or b in (9, 10, 13))
    return round(printable / len(payload), 4)


def byte_uniformity_chi_square(payload: bytes) -> float:
    """Pearson chi-square statistic against uniform 256-byte distribution."""
    length = len(payload)
    if length == 0:
        return 0.0
    expected = length / 256.0
    counts = Counter(payload)
    chi_sq = 0.0
    for byte_val in range(256):
        diff = counts.get(byte_val, 0) - expected
        chi_sq += (diff * diff) / expected
    return round(chi_sq, 2)


def bytes_to_hex_preview(payload: bytes, limit: int = 24) -> str:
    return " ".join(f"{b:02x}" for b in payload[:limit])


def payload_sha256_short(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()[:16]


class UnifiedThreatDetector:
    """Stateful real-time detector for entropy, obfuscation, replay, collision, and drift."""

    DEFAULT_BASELINES: Dict[str, float] = {
        "ModbusTCP": 4.65,
        "V-Link": 4.80,
        "DNP3": 4.70,
        "OPC-UA": 5.05,
        "gRPC": 5.15,
        "SSH": 5.60,
        "TLS-1.3": 5.80,
        "QUIC": 5.80,
    }

    def __init__(
        self,
        window_size: int = 64,
        window_step: int = 16,
        history_size: int = 128,
        ewma_alpha: float = 0.08,
        max_state_entries: int = 4096,
        fabric_url: Optional[str] = None,
        rsi_router: Optional[RsiRouteOptimizer] = None,
        conformal_alpha: float = 0.05,
    ) -> None:
        self.window_size = window_size
        self.window_step = window_step
        self.ewma_alpha = ewma_alpha
        self.max_state_entries = max_state_entries
        self.conformal_alpha = max(0.005, min(0.25, conformal_alpha))
        self._nonconformity_scores: Dict[str, Deque[float]] = {}
        self.fabric_url = fabric_url
        self.rsi_router = rsi_router
        if self.rsi_router is not None:
            self.rsi_router.register_route("compute", "raft_slab_rust", initial_latency_us=250)
            self.rsi_router.register_route("compute", "local_cpu_python", initial_latency_us=600)
        self._protocol_means: Dict[str, float] = dict(self.DEFAULT_BASELINES)
        self._protocol_history: Dict[str, Deque[float]] = {}
        self._history_size = history_size
        self._seen_signatures: OrderedDict[str, Tuple[str, str, float]] = OrderedDict()
        self._seen_nonces: OrderedDict[str, Tuple[str, float]] = OrderedDict()

    def reset_state(self) -> None:
        self._seen_signatures.clear()
        self._seen_nonces.clear()
        self._protocol_means = dict(self.DEFAULT_BASELINES)
        self._protocol_history.clear()
        self._nonconformity_scores.clear()

    def get_conformal_threshold(self, protocol: str) -> Optional[float]:
        """Split-conformal upper quantile bound for |H(X) - baseline| at coverage (1 - alpha)."""
        scores = self._nonconformity_scores.get(protocol)
        if not scores or len(scores) < 10:
            return None
        ordered = sorted(scores)
        n = len(ordered)
        # Finite-sample conformal quantile: ceil((n + 1) * (1 - alpha)) / n
        idx = min(n - 1, max(0, math.ceil((n + 1) * (1.0 - self.conformal_alpha)) - 1))
        return round(ordered[idx], 4)

    def build_and_inspect(
        self,
        *,
        packet_id: str,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        protocol: str,
        payload: bytes,
        signature: str = "",
        nonce: str = "",
        ttl: int = 64,
        clock_skew_ms: int = 0,
        flags: Optional[List[str]] = None,
        timestamp: Optional[float] = None,
        source_adapter: str = "http-ingest",
        entropy_ceiling: float = 7.25,
    ) -> Tuple[PacketRecord, DetectorSignals]:
        ts = timestamp if timestamp is not None else time.time()
        use_fabric = bool(self.fabric_url)
        if use_fabric and self.rsi_router is not None:
            chosen = self.rsi_router.select_route("compute", ["raft_slab_rust", "local_cpu_python"])
            use_fabric = chosen == "raft_slab_rust"

        offloaded = None
        if use_fabric and self.fabric_url:
            t_fab = time.perf_counter()
            offloaded = offload_payload_to_raftslab(
                self.fabric_url,
                payload,
                packet_id=packet_id,
                window_size=self.window_size,
            )
            fab_us = int((time.perf_counter() - t_fab) * 1_000_000)
            if self.rsi_router is not None:
                if offloaded is not None:
                    self.rsi_router.record_success("compute", "raft_slab_rust", fab_us)
                else:
                    self.rsi_router.record_failure("compute", "raft_slab_rust", "Raft Slab offload unreachable")

        if offloaded is not None:
            h_total = offloaded.shannon_entropy
            peak_h = offloaded.peak_window_entropy
            printable = offloaded.printable_ratio
            chi_sq = offloaded.chi_square_uniformity
            histogram = offloaded.histogram_16
            digest = offloaded.payload_digest[:16]
        else:
            t_cpu = time.perf_counter()
            h_total = compute_shannon_entropy(payload)
            windows = compute_sliding_window_entropy(payload, self.window_size, self.window_step)
            peak_h = max(windows) if windows else h_total
            printable = printable_ascii_ratio(payload)
            chi_sq = byte_uniformity_chi_square(payload)
            histogram = compute_entropy_histogram(payload)
            digest = payload_sha256_short(payload)
            if self.rsi_router is not None:
                cpu_us = int((time.perf_counter() - t_cpu) * 1_000_000)
                self.rsi_router.record_success("compute", "local_cpu_python", cpu_us)

        baseline = self._protocol_means.get(protocol, 5.10)
        hist = self._protocol_history.setdefault(protocol, deque(maxlen=self._history_size))
        if len(hist) >= 4:
            mean = sum(hist) / len(hist)
            variance = sum((x - mean) ** 2 for x in hist) / len(hist)
            std_dev = max(0.28, math.sqrt(variance))
        else:
            std_dev = 0.45

        z_score = round((max(h_total, peak_h) - baseline) / std_dev, 3)

        # Adapt rolling baseline & conformal nonconformity scores only on clean samples
        nonconformity = abs(max(h_total, peak_h) - baseline)
        conformal_bound = self.get_conformal_threshold(protocol)
        if 2.0 <= h_total <= 6.8 and len(payload) >= 16:
            hist.append(h_total)
            self._protocol_means[protocol] = round(
                (1.0 - self.ewma_alpha) * baseline + self.ewma_alpha * h_total, 4
            )
            nc_deque = self._nonconformity_scores.setdefault(
                protocol, deque(maxlen=self._history_size)
            )
            nc_deque.append(round(nonconformity, 4))

        packet = PacketRecord(
            id=packet_id,
            timestamp=ts,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            nonce=nonce,
            ttl=ttl,
            flags=list(flags or []),
            signature=signature,
            payload_digest=digest,
            payload_length=len(payload),
            payload_hex_preview=bytes_to_hex_preview(payload),
            shannon_entropy=h_total,
            peak_window_entropy=peak_h,
            printable_ratio=printable,
            chi_square_uniformity=chi_sq,
            baseline_mean=baseline,
            z_score=z_score,
            entropy_histogram=histogram,
            clock_skew_ms=clock_skew_ms,
            source_adapter=source_adapter,
        )

        # 1. Signature collision (same non-empty signature across different payload digests)
        signature_collision = False
        colliding_packet_id: Optional[str] = None
        if signature:
            existing_sig = self._seen_signatures.get(signature)
            if existing_sig is not None:
                prev_id, prev_digest, _ = existing_sig
                if prev_digest != digest:
                    signature_collision = True
                    colliding_packet_id = prev_id
            else:
                self._seen_signatures[signature] = (packet_id, digest, ts)
                if len(self._seen_signatures) > self.max_state_entries:
                    self._seen_signatures.popitem(last=False)

        # 2. Replay attempt (non-empty nonce reused across distinct packet IDs)
        replay_attempt = False
        replayed_packet_id: Optional[str] = None
        if nonce:
            existing_nonce = self._seen_nonces.get(nonce)
            if existing_nonce is not None:
                prev_id, _ = existing_nonce
                if prev_id != packet_id:
                    replay_attempt = True
                    replayed_packet_id = prev_id
            else:
                self._seen_nonces[nonce] = (packet_id, ts)
                if len(self._seen_nonces) > self.max_state_entries:
                    self._seen_nonces.popitem(last=False)

        # 3. Entropy & embedded obfuscation analysis
        is_plaintext_ot = protocol in ("ModbusTCP", "V-Link", "DNP3", "OPC-UA", "gRPC")
        effective_ceiling = min(entropy_ceiling, 7.05) if is_plaintext_ot else entropy_ceiling
        high_entropy_breach = h_total > effective_ceiling
        low_entropy_padding = len(payload) >= 64 and h_total < 1.85
        window_gap = peak_h - h_total
        embedded_obfuscation = (
            len(payload) >= self.window_size
            and peak_h > max(baseline + 1.0, 5.85)
            and (window_gap >= 0.45 or (is_plaintext_ot and printable < 0.55 and peak_h > 5.85))
        )
        entropy_out_of_bounds = high_entropy_breach or low_entropy_padding or embedded_obfuscation
        entropy_deviation = round(max(0.0, max(h_total, peak_h) - baseline), 3)

        # 4. Header / clock drift
        header_drift = (
            abs(clock_skew_ms) > 1500
            or (0 < ttl < 24)
            or ("TTL-WARN" in packet.flags)
        )

        signals = DetectorSignals(
            signature_collision=signature_collision,
            colliding_packet_id=colliding_packet_id,
            replay_attempt=replay_attempt,
            replayed_packet_id=replayed_packet_id,
            entropy_out_of_bounds=entropy_out_of_bounds,
            embedded_obfuscation=embedded_obfuscation,
            low_entropy_padding=low_entropy_padding,
            entropy_deviation=entropy_deviation,
            header_drift=header_drift,
        )
        return packet, signals


class WeightedScoringEngine:
    """Decaying cumulative risk accumulator with manual-review and containment gating."""

    THREAT_KEYS = (
        "SIGNATURE_COLLISION",
        "REPLAY_ATTEMPT",
        "OBFUSCATED_STREAM",
        "ENTROPY_ANOMALY",
        "NOP_PADDING",
        "HEADER_DRIFT",
    )

    def __init__(self, config: Optional[ScoringConfig] = None, now: Optional[float] = None) -> None:
        self._config = config or ScoringConfig()
        self._cumulative_score: float = 0.0
        self._last_updated_at: float = now if now is not None else time.time()

    def get_config(self) -> ScoringConfig:
        return self._config.model_copy(deep=True)

    def update_config(self, patch: ScoringConfigPatch) -> ScoringConfig:
        data = self._config.model_dump()
        patch_data = patch.model_dump(exclude_none=True)
        for key, value in patch_data.items():
            data[key] = value
        self._config = ScoringConfig(**data)
        return self.get_config()

    def _apply_decay(self, now: float) -> None:
        dt = max(0.0, now - self._last_updated_at)
        if dt > 0.0 and self._cumulative_score > 0.0:
            self._cumulative_score = max(
                0.0, self._cumulative_score - dt * self._config.decay_per_second
            )
        self._last_updated_at = now

    def get_cumulative_score(self, now: Optional[float] = None) -> float:
        self._apply_decay(now if now is not None else time.time())
        return round(self._cumulative_score, 1)

    def reset_cumulative_score(self, now: Optional[float] = None) -> None:
        self._cumulative_score = 0.0
        self._last_updated_at = now if now is not None else time.time()

    def evaluate(
        self,
        signals: DetectorSignals,
        inference: InferenceResult,
        now: Optional[float] = None,
    ) -> PacketScoreEvaluation:
        ts = now if now is not None else time.time()
        self._apply_decay(ts)
        previous_cumulative = round(self._cumulative_score, 1)

        weights_map = self._config.weights.model_dump()
        components: List[ScoreComponent] = []

        signal_flags = {
            "SIGNATURE_COLLISION": signals.signature_collision,
            "REPLAY_ATTEMPT": signals.replay_attempt,
            "OBFUSCATED_STREAM": signals.embedded_obfuscation,
            "ENTROPY_ANOMALY": signals.entropy_out_of_bounds
            and not signals.embedded_obfuscation
            and not signals.low_entropy_padding,
            "NOP_PADDING": signals.low_entropy_padding,
            "HEADER_DRIFT": signals.header_drift,
        }

        for threat_type in self.THREAT_KEYS:
            prob = float(inference.probabilities.get(threat_type, 0.0))
            signal_active = signal_flags[threat_type]
            if signal_active or (inference.predicted_class == threat_type and prob >= 0.35):
                base_weight = float(weights_map[threat_type])
                confidence_factor = max(prob, 0.55) if signal_active else prob
                weighted_score = round(base_weight * confidence_factor, 1)
                if weighted_score >= 4.0:
                    components.append(
                        ScoreComponent(
                            threat_type=threat_type,
                            base_weight=base_weight,
                            confidence_factor=round(confidence_factor, 3),
                            weighted_score=weighted_score,
                        )
                    )

        packet_score = round(sum(c.weighted_score for c in components), 1)
        new_cumulative = round(min(250.0, previous_cumulative + packet_score), 1)
        self._cumulative_score = new_cumulative

        exceeds_threshold = new_cumulative >= self._config.containment_threshold
        # Low-confidence protection: even if cumulative threshold is crossed, if the
        # triggering classification itself is below low_confidence_max and no hard crypto
        # signal fired, route to manual review instead of tripping autonomous containment.
        hard_crypto_signal = signals.signature_collision or signals.replay_attempt
        low_confidence_hold = (
            exceeds_threshold
            and not hard_crypto_signal
            and inference.confidence < self._config.low_confidence_max
        )

        triggered_containment = (
            exceeds_threshold
            and self._config.autonomous_containment_armed
            and not low_confidence_hold
        )

        queued_for_review = (
            not triggered_containment
            and packet_score >= self._config.manual_review_floor
        )

        disposition: ThreatDisposition = "CLEAR"
        summary = "Nominal traffic; cumulative risk remains within safe operating envelope."

        if triggered_containment:
            disposition = "CONTAINMENT_TRIGGERED"
            summary = (
                f"Cumulative risk {new_cumulative:.1f} exceeded containment threshold "
                f"({self._config.containment_threshold:.0f}); containment interlock triggered."
            )
        elif queued_for_review:
            disposition = "MANUAL_REVIEW"
            if low_confidence_hold:
                summary = (
                    f"Cumulative risk {new_cumulative:.1f} crossed threshold but classifier "
                    f"confidence ({inference.confidence:.2f}) < {self._config.low_confidence_max:.2f}; "
                    f"held for analyst verification."
                )
            elif exceeds_threshold and not self._config.autonomous_containment_armed:
                summary = (
                    f"Cumulative risk {new_cumulative:.1f} exceeded threshold while autonomous "
                    f"containment is in Shadow/Monitor mode; queued for analyst review."
                )
            else:
                summary = (
                    f"Sub-threshold anomaly (+{packet_score:.1f} pts, cumulative "
                    f"{new_cumulative:.1f}/{self._config.containment_threshold:.0f}); "
                    f"queued for analyst triage."
                )

        return PacketScoreEvaluation(
            packet_score=packet_score,
            previous_cumulative=previous_cumulative,
            new_cumulative=new_cumulative,
            containment_threshold=self._config.containment_threshold,
            components=components,
            disposition=disposition,
            triggered_containment=triggered_containment,
            queued_for_review=queued_for_review,
            summary=summary,
        )
