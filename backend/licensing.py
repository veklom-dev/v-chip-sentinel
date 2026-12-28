"""Air-gap-safe offline tier licensing & revenue guardrails for V-Chip Sentinel.

Tiers:
  - COMMUNITY (Free / Viral Wedge):
      Real-time detection, PCAP upload (up to 5 MB), HTTP/Suricata ingest, SHADOW containment,
      local AES-256-GCM audit vault, bilingual en-CA/fr-CA UI.
  - EDGE_PILOT ($24k-$36k/yr or 30-day Shadow Pilot):
      25 MB PCAPs, continuous PCAP watch directory, local Ollama LLM, encrypted SIEM forwarding,
      Executive Shadow Pilot Report export.
  - INTERLOCK_ENTERPRISE ($55k-$185k/yr):
      Active containment drivers (WEBHOOK / FIREWALL), Raft Slab HTTP 423 offload,
      100 MB PCAPs, full enterprise SLA.

Licenses are signed offline with HMAC-SHA256 (format: base64url(json).hex_sig) so they
verify locally in air-gapped environments with zero phone-home.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from typing import Any, Dict, Literal, Optional

LicenseTier = Literal["COMMUNITY", "EDGE_PILOT", "INTERLOCK_ENTERPRISE"]

TIER_RANK: Dict[LicenseTier, int] = {
    "COMMUNITY": 1,
    "EDGE_PILOT": 2,
    "INTERLOCK_ENTERPRISE": 3,
}


@dataclass(frozen=True)
class TierLimits:
    tier: LicenseTier
    max_pcap_bytes: int
    allow_local_llm: bool
    allow_siem_forwarding: bool
    allow_pcap_watcher: bool
    allow_pilot_report: bool
    allow_active_containment: bool
    allow_raft_slab_offload: bool


TIER_LIMITS: Dict[LicenseTier, TierLimits] = {
    "COMMUNITY": TierLimits(
        tier="COMMUNITY",
        max_pcap_bytes=5 * 1024 * 1024,
        allow_local_llm=False,
        allow_siem_forwarding=False,
        allow_pcap_watcher=False,
        allow_pilot_report=True,  # Free sample report drives pilot conversion
        allow_active_containment=False,
        allow_raft_slab_offload=False,
    ),
    "EDGE_PILOT": TierLimits(
        tier="EDGE_PILOT",
        max_pcap_bytes=25 * 1024 * 1024,
        allow_local_llm=True,
        allow_siem_forwarding=True,
        allow_pcap_watcher=True,
        allow_pilot_report=True,
        allow_active_containment=False,
        allow_raft_slab_offload=False,
    ),
    "INTERLOCK_ENTERPRISE": TierLimits(
        tier="INTERLOCK_ENTERPRISE",
        max_pcap_bytes=100 * 1024 * 1024,
        allow_local_llm=True,
        allow_siem_forwarding=True,
        allow_pcap_watcher=True,
        allow_pilot_report=True,
        allow_active_containment=True,
        allow_raft_slab_offload=True,
    ),
}


@dataclass(frozen=True)
class LicenseStatus:
    tier: LicenseTier
    org_name: str
    valid: bool
    expires_at: Optional[float]
    limits: TierLimits
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tier": self.tier,
            "org_name": self.org_name,
            "valid": self.valid,
            "expires_at": self.expires_at,
            "reason": self.reason,
            "limits": {
                "max_pcap_bytes": self.limits.max_pcap_bytes,
                "allow_local_llm": self.limits.allow_local_llm,
                "allow_siem_forwarding": self.limits.allow_siem_forwarding,
                "allow_pcap_watcher": self.limits.allow_pcap_watcher,
                "allow_pilot_report": self.limits.allow_pilot_report,
                "allow_active_containment": self.limits.allow_active_containment,
                "allow_raft_slab_offload": self.limits.allow_raft_slab_offload,
            },
        }


def issue_license_key(
    *,
    tier: LicenseTier,
    org_name: str,
    signing_secret: str,
    days_valid: int = 365,
) -> str:
    """Issue a signed offline license key (internal VEKLOM provisioning use)."""
    payload = {
        "tier": tier,
        "org": org_name.strip(),
        "iat": int(time.time()),
        "exp": int(time.time() + days_valid * 86400),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(signing_secret.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def verify_license_key(
    license_key: Optional[str],
    signing_secret: Optional[str] = None,
    now: Optional[float] = None,
) -> LicenseStatus:
    """Verify an offline license key; defaults safely to COMMUNITY if absent or invalid."""
    if not license_key:
        return LicenseStatus(
            tier="COMMUNITY",
            org_name="Community Edition",
            valid=True,
            expires_at=None,
            limits=TIER_LIMITS["COMMUNITY"],
            reason="Running free Community Edition (SHADOW mode, 5 MB PCAP limit).",
        )

    secret = signing_secret or os.environ.get("SENTINEL_LICENSE_SIGNING_SECRET") or ""
    if not secret:
        return LicenseStatus(
            tier="COMMUNITY",
            org_name="Community Edition",
            valid=False,
            expires_at=None,
            limits=TIER_LIMITS["COMMUNITY"],
            reason="License key present but SENTINEL_LICENSE_SIGNING_SECRET is not configured.",
        )

    try:
        b64, provided_sig = license_key.strip().split(".", 1)
        expected_sig = hmac.new(
            secret.encode("utf-8"), b64.encode("ascii"), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(provided_sig, expected_sig):
            raise ValueError("Invalid license signature.")

        padded = b64 + "=" * (-len(b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        tier = str(payload.get("tier", "COMMUNITY")).upper()
        if tier not in TIER_LIMITS:
            raise ValueError(f"Unknown license tier '{tier}'.")
        exp = float(payload.get("exp", 0))
        ts_now = now if now is not None else time.time()
        if exp and ts_now > exp:
            return LicenseStatus(
                tier="COMMUNITY",
                org_name=str(payload.get("org", "Expired License")),
                valid=False,
                expires_at=exp,
                limits=TIER_LIMITS["COMMUNITY"],
                reason="License expired; downgraded safely to Community Edition.",
            )
        return LicenseStatus(
            tier=tier,  # type: ignore[arg-type]
            org_name=str(payload.get("org", "Licensed Site")),
            valid=True,
            expires_at=exp if exp else None,
            limits=TIER_LIMITS[tier],  # type: ignore[index]
            reason=f"Active {tier} license verified offline.",
        )
    except Exception as exc:
        return LicenseStatus(
            tier="COMMUNITY",
            org_name="Community Edition",
            valid=False,
            expires_at=None,
            limits=TIER_LIMITS["COMMUNITY"],
            reason=f"Invalid license key ({exc}); downgraded to Community Edition.",
        )
