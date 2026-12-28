"""Environment-driven configuration for V-Chip Sentinel edge node."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional

from dotenv import load_dotenv

# Automatically load .env from working directory if present (never overrides explicit env vars)
load_dotenv(override=False)


@dataclass(frozen=True)
class SentinelSettings:
    """Runtime settings loaded strictly from environment variables.

    No production secrets or vault passphrases are hardcoded in source code.
    """

    env: str = field(default_factory=lambda: os.environ.get("SENTINEL_ENV", "development").lower())
    port: int = field(default_factory=lambda: int(os.environ.get("SENTINEL_PORT", "8200")))
    node_id: str = field(default_factory=lambda: os.environ.get("SENTINEL_NODE_ID", "sentinel-edge-01"))
    site_name: str = field(default_factory=lambda: os.environ.get("SENTINEL_SITE_NAME", "Primary OT Enclave"))
    data_dir: Path = field(
        default_factory=lambda: Path(os.environ.get("SENTINEL_DATA_DIR", "./data")).resolve()
    )

    # Max PCAP upload size in bytes (default 25 MB)
    max_pcap_bytes: int = field(
        default_factory=lambda: int(os.environ.get("SENTINEL_MAX_PCAP_BYTES", str(25 * 1024 * 1024)))
    )

    # Optional Veklom Raft Slab (vgpu-fabric-os) offload URL (e.g., http://127.0.0.1:8300 - locked vgpu-fabric-os port; 8100 is RaftSlab)
    veklom_fabric_url: Optional[str] = field(
        default_factory=lambda: os.environ.get("VEKLOM_FABRIC_URL") or None
    )

    # Local LLM loopback endpoint (e.g., http://127.0.0.1:11434/api/generate)
    local_llm_endpoint: Optional[str] = field(
        default_factory=lambda: os.environ.get("LOCAL_LLM_ENDPOINT") or None
    )
    local_llm_model: str = field(
        default_factory=lambda: os.environ.get("LOCAL_LLM_MODEL", "llama3.2:3b")
    )
    local_llm_timeout_s: float = field(
        default_factory=lambda: float(os.environ.get("LOCAL_LLM_TIMEOUT_S", "0.5"))
    )

    # Containment driver: SHADOW (safe default) | WEBHOOK | FIREWALL
    containment_driver: str = field(
        default_factory=lambda: os.environ.get("SENTINEL_CONTAINMENT_DRIVER", "SHADOW").upper()
    )
    containment_webhook_url: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_CONTAINMENT_WEBHOOK_URL") or None
    )
    containment_webhook_secret: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_CONTAINMENT_WEBHOOK_SECRET") or None
    )

    # Encrypted Audit Vault passphrase (MUST be provided via env/KMS/TPM)
    vault_passphrase: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_VAULT_PASSPHRASE") or None
    )

    # RBAC API tokens (Viewer, Analyst, Operator). Required in production mode.
    viewer_token: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_VIEWER_TOKEN") or None
    )
    analyst_token: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_ANALYST_TOKEN") or None
    )
    operator_token: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_OPERATOR_TOKEN") or None
    )

    # Optional SIEM/SOAR encrypted envelope forwarder
    siem_webhook_url: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_SIEM_WEBHOOK_URL") or None
    )
    siem_api_key: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_SIEM_API_KEY") or None
    )
    siem_format: str = field(
        default_factory=lambda: os.environ.get("SENTINEL_SIEM_FORMAT", "generic").lower()
    )

    # Optional continuous PCAP capture watch directory (e.g. tcpdump -G 30 -w /captures/...)
    pcap_watch_dir: Optional[Path] = field(
        default_factory=lambda: (
            Path(os.environ["SENTINEL_PCAP_WATCH_DIR"]).resolve()
            if os.environ.get("SENTINEL_PCAP_WATCH_DIR")
            else None
        )
    )

    # Optional air-gap-safe offline license key (defaults to free COMMUNITY tier)
    license_key: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_LICENSE_KEY") or None
    )
    license_signing_secret: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_LICENSE_SIGNING_SECRET") or None
    )

    # Optional OTA manifest verification secret (HMAC-SHA256, >= 16 chars)
    ota_signing_secret: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_OTA_SIGNING_SECRET") or None
    )

    # Single-use 0->1 capability permits & compute-weighted token bucket
    require_permits: bool = field(
        default_factory=lambda: os.environ.get("SENTINEL_REQUIRE_PERMITS", "false").lower() == "true"
    )
    compute_bucket_capacity: float = field(
        default_factory=lambda: float(os.environ.get("SENTINEL_BUCKET_CAPACITY", "5000.0"))
    )
    compute_bucket_refill_per_sec: float = field(
        default_factory=lambda: float(os.environ.get("SENTINEL_BUCKET_REFILL_PER_SEC", "1000.0"))
    )

    # Optional opt-in On-Chain Audit Head-Hash Anchor (OFFLINE_RECEIPT | VEKLOM_NEXUS | SOLANA_RPC | EVM_BASE)
    anchor_mode: str = field(
        default_factory=lambda: os.environ.get("SENTINEL_ANCHOR_MODE", "OFFLINE_RECEIPT").upper()
    )
    nexus_anchor_url: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_NEXUS_URL") or None
    )
    solana_rpc_url: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_SOLANA_RPC_URL") or None
    )
    solana_relay_url: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_SOLANA_RELAY_URL") or None
    )
    evm_rpc_url: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_EVM_RPC_URL") or None
    )
    evm_registry_address: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_EVM_REGISTRY_ADDRESS") or None
    )
    evm_relay_url: Optional[str] = field(
        default_factory=lambda: os.environ.get("SENTINEL_EVM_RELAY_URL") or None
    )

    # CORS origins for local dev UI (:8201) and production domain (sentinel.veklom.com)
    cors_origins: str = field(
        default_factory=lambda: os.environ.get(
            "SENTINEL_CORS_ORIGINS",
            "http://localhost:8201,http://127.0.0.1:8201,https://sentinel.veklom.com",
        )
    )

    def role_tokens(self) -> Dict[str, str]:
        tokens: Dict[str, str] = {}
        if self.viewer_token:
            tokens[self.viewer_token] = "VIEWER"
        if self.analyst_token:
            tokens[self.analyst_token] = "ANALYST"
        if self.operator_token:
            tokens[self.operator_token] = "OPERATOR"
        return tokens
