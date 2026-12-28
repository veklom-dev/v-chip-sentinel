"""Drop-in Veklom Raft Slab (vgpu-fabric-os) Parallel-Plane Offload Client.

Allows V-Chip Sentinel to offload Shannon entropy, sliding-window peak entropy,
chi-square uniformity, printable ASCII ratio, and 16-bin histograms to
`POST /api/v1/fabric/offload` (backed by compiled Rust `veklom-native` + 64B `ArefRingBridge`)
without rewriting Sentinel's detection or containment control plane.
"""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import List, Optional


class FabricEStopError(RuntimeError):
    """Raised when the Veklom Raft Slab returns HTTP 423 (fail-closed E-Stop engaged)."""


@dataclass(frozen=True)
class FabricOffloadResult:
    shannon_entropy: float
    peak_window_entropy: float
    printable_ratio: float
    chi_square_uniformity: float
    histogram_16: List[float]
    payload_digest: str
    execution_mode: str
    elapsed_us: float


def offload_payload_to_raftslab(
    fabric_url: str,
    payload: bytes,
    packet_id: str = "sentinel-pkt",
    window_size: int = 64,
    timeout_s: float = 0.5,
) -> Optional[FabricOffloadResult]:
    """Offload a single packet payload to vgpu-fabric-os.

    Returns None on transient network error so Sentinel can fall back cleanly to local CPU math.
    Raises FabricEStopError on HTTP 423 so containment/operator surfaces know the slab is fenced.
    """
    endpoint = f"{fabric_url.rstrip('/')}/api/v1/fabric/offload"
    body = json.dumps(
        {
            "items": [
                {
                    "id": packet_id,
                    "payloadBase64": base64.b64encode(payload).decode("ascii"),
                    "windowSize": window_size,
                }
            ]
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            item = data["results"][0]
            return FabricOffloadResult(
                shannon_entropy=round(float(item["shannonEntropy"]), 4),
                peak_window_entropy=round(float(item["peakWindowEntropy"]), 4),
                printable_ratio=round(float(item["printableRatio"]), 4),
                chi_square_uniformity=round(float(item["chiSquareUniformity"]), 2),
                histogram_16=[float(v) for v in item["histogram16"]],
                payload_digest=str(item["payloadDigest"]),
                execution_mode=str(data.get("executionMode", "UNKNOWN")),
                elapsed_us=float(data.get("elapsedUs", 0.0)),
            )
    except urllib.error.HTTPError as exc:
        if exc.code == 423:
            raise FabricEStopError("Veklom Raft Slab E-Stop engaged (HTTP 423)") from exc
        return None
    except Exception:
        return None
