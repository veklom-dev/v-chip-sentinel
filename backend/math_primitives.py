"""Executable Machine Primitives Extracted from Lean-Formalized arXiv Literature.

Three zero-dependency, deterministic operators aligned with V-Chip Sentinel:
  1. Constructive 3-State Safety Margin (inspired by arXiv:2312.17095 — Petrakis):
     Strongly disjoint (ALLOW, DENY) witnesses with an honest uncollapsed UNKNOWN gap
     and a quantitative `modulus_of_openness` distance from the containment boundary.
  2. Float-Free Stern-Brocot / Farey Mediant Rational (inspired by arXiv:2105.14537 — Haran):
     Exact integer-only rational arithmetic (a/b + c/d mediant = (a+c)/(b+d)) ensuring
     bit-identical risk ratios across Windows, Linux, Rust, and Base L2 with zero IEEE-754 drift.
  3. Discrete Sumset / Timing-Correlation Probe (inspired by arXiv:2610.39637 — Li & Su):
     Detects covert periodic / coordinated arrival timing clusters (B + B density spikes)
     even when individual packet Shannon entropy appears benign.
"""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass
from typing import Dict, Literal, Sequence, Tuple

EpistemicState = Literal["ALLOW", "DENY", "UNKNOWN"]


@dataclass(frozen=True)
class ConstructiveWitness:
    """Constructive complemented pair witness with quantitative safety margin."""

    state: EpistemicState
    modulus_of_openness: int  # Scaled micro-units (1_000_000 = 1.0); > 0 strictly inside safe zone
    reason: str


def evaluate_constructive_margin(
    *,
    score_scaled: int,
    threshold_scaled: int,
    hard_crypto_violation: bool,
    confidence_scaled: int,
    min_confidence_scaled: int = 780_000,
) -> ConstructiveWitness:
    """Three-state constructive decision with integer modulus of openness (no boolean defaults)."""
    margin = threshold_scaled - score_scaled
    if hard_crypto_violation or (margin <= 0 and confidence_scaled >= min_confidence_scaled):
        return ConstructiveWitness(
            state="DENY",
            modulus_of_openness=min(0, margin),
            reason="Explicit DENY witness: hard crypto violation or high-confidence threshold breach.",
        )
    if margin <= 0 and confidence_scaled < min_confidence_scaled:
        return ConstructiveWitness(
            state="UNKNOWN",
            modulus_of_openness=0,
            reason="Uncollapsed UNKNOWN witness: threshold crossed with sub-threshold confidence.",
        )
    return ConstructiveWitness(
        state="ALLOW",
        modulus_of_openness=margin,
        reason="Explicit ALLOW witness strictly inside the safe interior.",
    )


@dataclass(frozen=True)
class FareyRational:
    """Exact float-free reduced rational number (numerator / denominator) with denominator >= 1."""

    num: int
    den: int

    def __post_init__(self) -> None:
        if self.den <= 0:
            raise ValueError("FareyRational denominator must be strictly positive.")

    @classmethod
    def reduced(cls, num: int, den: int) -> "FareyRational":
        if den <= 0:
            raise ValueError("Denominator must be positive.")
        g = math.gcd(abs(num), den) or 1
        return cls(num // g, den // g)

    def mediant(self, other: "FareyRational") -> "FareyRational":
        """Stern-Brocot / Farey mediant: (a/b) ⊕ (c/d) = (a + c) / (b + d)."""
        return FareyRational(self.num + other.num, self.den + other.den)

    def to_micro_units(self) -> int:
        """Exact integer floor scaling to 1e6 micro-units with zero float arithmetic."""
        return (self.num * 1_000_000) // self.den

    def compare(self, other: "FareyRational") -> int:
        """Exact cross-multiplication comparison (-1, 0, +1) with zero rounding error."""
        lhs = self.num * other.den
        rhs = other.num * self.den
        return -1 if lhs < rhs else (1 if lhs > rhs else 0)


def detect_sumset_timing_correlation(
    timestamps_ms: Sequence[int],
    *,
    bin_ms: int = 25,
    min_events: int = 6,
    density_threshold_pct: int = 45,
) -> Dict[str, object]:
    """Detect covert periodic / coordinated arrival spacing via binned pairwise difference density."""
    if len(timestamps_ms) < min_events:
        return {
            "correlated": False,
            "peak_bin_ms": None,
            "peak_density_pct": 0,
            "pairs_checked": 0,
        }
    ordered = sorted(int(t) for t in timestamps_ms)
    diffs = Counter()
    pairs = 0
    for i in range(len(ordered)):
        for j in range(i + 1, len(ordered)):
            delta = ordered[j] - ordered[i]
            if delta > 0:
                diffs[(delta // max(1, bin_ms)) * max(1, bin_ms)] += 1
                pairs += 1
    if pairs == 0:
        return {
            "correlated": False,
            "peak_bin_ms": None,
            "peak_density_pct": 0,
            "pairs_checked": 0,
        }
    peak_bin, peak_count = diffs.most_common(1)[0]
    # Check nearest-neighbor spacing with overlapping half-step shifted bins + +/-1 neighbor
    # smoothing so jittered periodic beacons cannot split across fixed bin boundaries.
    adj_deltas = [
        ordered[i + 1] - ordered[i]
        for i in range(len(ordered) - 1)
        if ordered[i + 1] > ordered[i]
    ]
    step = max(1, bin_ms)
    half_step = max(1, step // 2)
    adj_density_pct = 0
    adj_peak_bin = 0
    if adj_deltas:
        total_adj = len(adj_deltas)
        for center in adj_deltas:
            in_window = sum(1 for d in adj_deltas if abs(d - center) <= step)
            pct = (in_window * 100) // total_adj
            if pct > adj_density_pct:
                adj_density_pct = pct
                adj_peak_bin = (center // half_step) * half_step

    pair_density_pct = (peak_count * 100) // pairs
    best_pct = max(adj_density_pct, pair_density_pct)
    best_bin: Tuple[int, int] = (
        (adj_peak_bin, adj_density_pct)
        if adj_density_pct >= pair_density_pct
        else (peak_bin, pair_density_pct)
    )
    return {
        "correlated": best_pct >= density_threshold_pct,
        "peak_bin_ms": best_bin[0],
        "peak_density_pct": best_bin[1],
        "pairs_checked": pairs,
    }
