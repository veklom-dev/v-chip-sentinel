"""Bounded Two-Tier Tool-Level RSI Route Optimizer & Self-Healing Circuit Breaker.

Design invariants (VEKLOM RCPT-1329/1330/1344):
  - RSI operates strictly on deterministic tool/route selection (NEVER modifying model weights
    or bypassing fail-closed safety interlocks such as HTTP 423 E-Stop).
  - Tier 1 (Fast Selection): O(K) microsecond scoring using fixed-point scaled EWMA latency
    and reliability score to pick the fastest, cleanest healthy route.
  - Tier 2 (Verification & Self-Healing): Degraded routes trip to OPEN (quarantined) for a
    bounded cooldown, then transition to HALF_OPEN for a controlled single-probe revival;
    only verified clean probes promote the route back to CLOSED.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Literal, Optional

CircuitState = Literal["CLOSED", "HALF_OPEN", "OPEN"]


@dataclass
class RouteMetrics:
    name: str
    group: str
    priority_bias_us: int = 0  # Lower bias prefers higher-fidelity route when latencies tie
    state: CircuitState = "CLOSED"
    ewma_latency_us: int = 500  # Fixed-point integer microseconds
    success_count: int = 0
    error_count: int = 0
    consecutive_errors: int = 0
    consecutive_successes: int = 0
    last_error: Optional[str] = None
    last_checked_at: float = 0.0
    cooldown_until: float = 0.0
    promotions: int = 0
    demotions: int = 0

    def score_us(self) -> int:
        """Deterministic lower-is-better fixed-point route cost in microseconds."""
        error_penalty = self.consecutive_errors * 50_000
        return self.ewma_latency_us + self.priority_bias_us + error_penalty

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "group": self.group,
            "state": self.state,
            "ewma_latency_us": self.ewma_latency_us,
            "score_us": self.score_us(),
            "success_count": self.success_count,
            "error_count": self.error_count,
            "consecutive_errors": self.consecutive_errors,
            "last_error": self.last_error,
            "promotions": self.promotions,
            "demotions": self.demotions,
        }


class RsiRouteOptimizer:
    """Self-healing, bounded-budget route selector for edge tools (compute, LLM, SIEM)."""

    def __init__(
        self,
        error_trip_threshold: int = 3,
        cooldown_seconds: float = 15.0,
        latency_ceiling_us: int = 250_000,
    ) -> None:
        self._lock = threading.Lock()
        self.error_trip_threshold = max(1, error_trip_threshold)
        self.cooldown_seconds = max(1.0, cooldown_seconds)
        self.latency_ceiling_us = max(10_000, latency_ceiling_us)
        self._routes: Dict[str, Dict[str, RouteMetrics]] = {}

    def register_route(
        self,
        group: str,
        name: str,
        *,
        initial_latency_us: int = 500,
        priority_bias_us: int = 0,
    ) -> None:
        with self._lock:
            grp = self._routes.setdefault(group, {})
            if name not in grp:
                grp[name] = RouteMetrics(
                    name=name,
                    group=group,
                    ewma_latency_us=max(1, int(initial_latency_us)),
                    priority_bias_us=int(priority_bias_us),
                )

    def select_route(self, group: str, candidates: List[str], now: Optional[float] = None) -> str:
        """Select the fastest healthy route, or a HALF_OPEN revival probe if cooldown elapsed."""
        if not candidates:
            raise ValueError(f"No candidate routes provided for group '{group}'.")
        ts = now if now is not None else time.time()
        with self._lock:
            grp = self._routes.setdefault(group, {})
            for c in candidates:
                if c not in grp:
                    grp[c] = RouteMetrics(name=c, group=group)

            # Check if any OPEN route has finished cooldown and is eligible for HALF_OPEN probe
            for c in candidates:
                m = grp[c]
                if m.state == "OPEN" and ts >= m.cooldown_until:
                    m.state = "HALF_OPEN"
                    m.last_checked_at = ts
                    return c

            healthy = [grp[c] for c in candidates if grp[c].state == "CLOSED"]
            if healthy:
                best = min(healthy, key=lambda r: r.score_us())
                return best.name

            # If all routes are OPEN/HALF_OPEN, fall back to the last candidate (safe local baseline)
            return candidates[-1]

    def record_success(
        self, group: str, name: str, elapsed_us: int, now: Optional[float] = None
    ) -> None:
        ts = now if now is not None else time.time()
        clamped_us = max(1, int(elapsed_us))
        with self._lock:
            m = self._routes.setdefault(group, {}).setdefault(
                name, RouteMetrics(name=name, group=group)
            )
            # Deterministic fixed-point EWMA: 7/8 old + 1/8 new
            m.ewma_latency_us = (m.ewma_latency_us * 7 + clamped_us) // 8
            m.success_count += 1
            m.consecutive_successes += 1
            m.consecutive_errors = 0
            m.last_error = None
            m.last_checked_at = ts

            if m.state in ("HALF_OPEN", "OPEN"):
                m.state = "CLOSED"
                m.promotions += 1

            # Demote routes that consistently breach the latency envelope
            if m.ewma_latency_us > self.latency_ceiling_us and m.state == "CLOSED":
                m.state = "OPEN"
                m.cooldown_until = ts + self.cooldown_seconds
                m.demotions += 1
                m.last_error = f"Latency envelope breached ({m.ewma_latency_us} us > {self.latency_ceiling_us} us)"

    def record_failure(
        self, group: str, name: str, error: str, now: Optional[float] = None
    ) -> None:
        ts = now if now is not None else time.time()
        with self._lock:
            m = self._routes.setdefault(group, {}).setdefault(
                name, RouteMetrics(name=name, group=group)
            )
            m.error_count += 1
            m.consecutive_errors += 1
            m.consecutive_successes = 0
            m.last_error = error[:256]
            m.last_checked_at = ts

            if m.state == "HALF_OPEN" or m.consecutive_errors >= self.error_trip_threshold:
                if m.state != "OPEN":
                    m.demotions += 1
                m.state = "OPEN"
                m.cooldown_until = ts + self.cooldown_seconds

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "policy": {
                    "error_trip_threshold": self.error_trip_threshold,
                    "cooldown_seconds": self.cooldown_seconds,
                    "latency_ceiling_us": self.latency_ceiling_us,
                },
                "groups": {
                    grp: [m.to_dict() for m in routes.values()]
                    for grp, routes in self._routes.items()
                },
            }
