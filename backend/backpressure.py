"""Compute-Weighted Token Bucket Backpressure controller for high-velocity ingest pipelines.

Implements dynamic cost metering:
    C(a_i) = w_bytes * payload_bytes + gamma_base
    B(t)   = min(B_max, B(t_0) + R * (t - t_0))

Returns structured jittered Retry-After backpressure instead of letting burst payloads
exhaust edge CPU/memory or starve critical control-plane routes.
"""

from __future__ import annotations

import random
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass(frozen=True)
class BackpressureDecision:
    allowed: bool
    cost: float
    remaining: float
    capacity: float
    retry_after_s: float


class ComputeTokenBucket:
    """Thread-safe compute-weighted token bucket with exponential jittered backpressure."""

    def __init__(
        self,
        *,
        capacity: float = 5000.0,
        refill_per_sec: float = 1000.0,
        byte_weight: float = 0.01,
        base_cost: float = 5.0,
    ) -> None:
        self._lock = threading.Lock()
        self.capacity = max(10.0, float(capacity))
        self.refill_per_sec = max(1.0, float(refill_per_sec))
        self.byte_weight = max(0.0, float(byte_weight))
        self.base_cost = max(0.1, float(base_cost))
        self._balance = self.capacity
        self._last_refill = time.time()
        self._throttled_count = 0
        self._accepted_count = 0

    def estimate_cost(self, payload_bytes: int, multiplier: float = 1.0) -> float:
        return round((self.base_cost + self.byte_weight * max(0, payload_bytes)) * max(0.1, multiplier), 2)

    def _refill(self, now: float) -> None:
        dt = max(0.0, now - self._last_refill)
        if dt > 0.0:
            self._balance = min(self.capacity, self._balance + dt * self.refill_per_sec)
            self._last_refill = now

    def consume(
        self, payload_bytes: int, *, multiplier: float = 1.0, now: Optional[float] = None
    ) -> BackpressureDecision:
        ts = now if now is not None else time.time()
        cost = self.estimate_cost(payload_bytes, multiplier=multiplier)
        with self._lock:
            self._refill(ts)
            if self._balance >= cost:
                self._balance -= cost
                self._accepted_count += 1
                return BackpressureDecision(
                    allowed=True,
                    cost=cost,
                    remaining=round(self._balance, 2),
                    capacity=self.capacity,
                    retry_after_s=0.0,
                )

            self._throttled_count += 1
            deficit = max(0.0, cost - self._balance)
            base_wait = deficit / self.refill_per_sec
            jitter = random.uniform(0.05, 0.25)
            retry_after = round(min(30.0, base_wait + jitter), 2)
            return BackpressureDecision(
                allowed=False,
                cost=cost,
                remaining=round(self._balance, 2),
                capacity=self.capacity,
                retry_after_s=retry_after,
            )

    def snapshot(self, now: Optional[float] = None) -> Dict[str, Any]:
        ts = now if now is not None else time.time()
        with self._lock:
            self._refill(ts)
            return {
                "remaining_tokens": round(self._balance, 2),
                "capacity_tokens": self.capacity,
                "refill_per_sec": self.refill_per_sec,
                "accepted_count": self._accepted_count,
                "throttled_count": self._throttled_count,
            }
