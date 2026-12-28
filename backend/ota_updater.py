"""Fail-closed cryptographically verified Over-The-Air (OTA) update verifier.

Enforces two-tier release promotion:
  1. Verifies HMAC-SHA256 signature over canonical release manifest JSON.
  2. Verifies SHA-256 digest of every staged artifact (.zip / .exe / wheel) on disk.
  3. Refuses promotion on version downgrade, missing signature, or hash mismatch.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


@dataclass(frozen=True)
class OtaVerificationResult:
    verified: bool
    version: str
    channel: str
    artifacts_checked: int
    reason: str
    verified_at: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verified": self.verified,
            "version": self.version,
            "channel": self.channel,
            "artifacts_checked": self.artifacts_checked,
            "reason": self.reason,
            "verified_at": self.verified_at,
        }


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sign_ota_manifest(manifest_body: Dict[str, Any], signing_secret: str) -> Dict[str, Any]:
    """Produce a signed OTA manifest envelope (used by the VEKLOM release packager)."""
    canonical = json.dumps(manifest_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(signing_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return {
        "manifest": manifest_body,
        "signature_alg": "HMAC-SHA256",
        "signature_hex": sig,
    }


def _parse_semver(version: str) -> Tuple[int, int, int]:
    clean = version.lstrip("v").split("-", 1)[0]
    parts = [int(p) for p in clean.split(".")[:3]]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def verify_ota_manifest(
    envelope: Dict[str, Any],
    *,
    signing_secret: str,
    current_version: str = "1.0.0",
    artifact_dir: Optional[Path] = None,
) -> OtaVerificationResult:
    """Fail-closed verification of a signed OTA manifest and optional staged artifacts."""
    now = time.time()
    if not signing_secret or len(signing_secret) < 16:
        return OtaVerificationResult(
            verified=False,
            version="unknown",
            channel="unknown",
            artifacts_checked=0,
            reason="OTA signing secret not configured (>= 16 chars required); fail-closed.",
            verified_at=now,
        )

    manifest = envelope.get("manifest")
    provided_sig = str(envelope.get("signature_hex") or "")
    if not isinstance(manifest, dict) or not provided_sig:
        return OtaVerificationResult(
            verified=False,
            version="unknown",
            channel="unknown",
            artifacts_checked=0,
            reason="Malformed OTA manifest envelope or missing signature.",
            verified_at=now,
        )

    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected_sig = hmac.new(signing_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        return OtaVerificationResult(
            verified=False,
            version=str(manifest.get("version", "unknown")),
            channel=str(manifest.get("channel", "unknown")),
            artifacts_checked=0,
            reason="OTA manifest HMAC-SHA256 signature mismatch; rejected.",
            verified_at=now,
        )

    target_version = str(manifest.get("version", "0.0.0"))
    channel = str(manifest.get("channel", "stable"))
    try:
        if _parse_semver(target_version) < _parse_semver(current_version):
            return OtaVerificationResult(
                verified=False,
                version=target_version,
                channel=channel,
                artifacts_checked=0,
                reason=f"Rollback/downgrade rejected ({target_version} < {current_version}).",
                verified_at=now,
            )
    except ValueError:
        return OtaVerificationResult(
            verified=False,
            version=target_version,
            channel=channel,
            artifacts_checked=0,
            reason=f"Invalid semantic version '{target_version}'.",
            verified_at=now,
        )

    artifacts: List[Dict[str, Any]] = list(manifest.get("artifacts") or [])
    checked = 0
    if artifact_dir is not None:
        for art in artifacts:
            fname = str(art.get("filename") or "")
            expected_hash = str(art.get("sha256") or "").lower()
            if not fname or "/" in fname or "\\" in fname or ".." in fname:
                return OtaVerificationResult(
                    verified=False,
                    version=target_version,
                    channel=channel,
                    artifacts_checked=checked,
                    reason=f"Unsafe artifact filename '{fname}' rejected.",
                    verified_at=now,
                )
            fpath = artifact_dir / fname
            if not fpath.exists():
                return OtaVerificationResult(
                    verified=False,
                    version=target_version,
                    channel=channel,
                    artifacts_checked=checked,
                    reason=f"Staged artifact '{fname}' missing from {artifact_dir}.",
                    verified_at=now,
                )
            actual_hash = compute_file_sha256(fpath)
            if not hmac.compare_digest(actual_hash, expected_hash):
                return OtaVerificationResult(
                    verified=False,
                    version=target_version,
                    channel=channel,
                    artifacts_checked=checked,
                    reason=f"SHA-256 mismatch on '{fname}'; artifact tampered or corrupted.",
                    verified_at=now,
                )
            checked += 1

    return OtaVerificationResult(
        verified=True,
        version=target_version,
        channel=channel,
        artifacts_checked=checked,
        reason="OTA manifest signature and artifact SHA-256 digests verified.",
        verified_at=now,
    )
