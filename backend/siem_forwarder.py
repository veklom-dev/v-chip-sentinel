"""Non-blocking SIEM/SOAR forwarder for sealed encrypted audit envelopes (Splunk HEC / Wazuh / Generic).

Security invariant: ONLY sealed AES-256-GCM envelopes (ciphertext + metadata + SHA-256 chain hashes)
are forwarded—plaintext forensic payloads never leave the edge appliance.
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from typing import Any, Dict, Optional

from .models import EncryptedAuditRecord


class SiemForwarder:
    """Dispatches sealed audit envelopes to an external SIEM/SOAR endpoint asynchronously."""

    def __init__(
        self,
        endpoint_url: Optional[str] = None,
        api_key: Optional[str] = None,
        siem_format: str = "generic",
        node_id: str = "sentinel-edge-01",
        timeout_s: float = 3.0,
    ) -> None:
        self.endpoint_url = endpoint_url
        self.api_key = api_key or ""
        self.siem_format = siem_format.lower()
        self.node_id = node_id
        self.timeout_s = timeout_s
        self._lock = threading.Lock()
        self.forwarded_count = 0
        self.failed_count = 0
        self.last_error: Optional[str] = None

    @property
    def enabled(self) -> bool:
        return bool(self.endpoint_url)

    def format_payload(self, record: EncryptedAuditRecord) -> Dict[str, Any]:
        """Format a sealed EncryptedAuditRecord for the configured SIEM target."""
        envelope = record.model_dump()
        if self.siem_format == "splunk":
            return {
                "time": record.timestamp,
                "host": self.node_id,
                "source": "v-chip-sentinel",
                "sourcetype": "vchip:sentinel:audit:encrypted",
                "event": envelope,
            }
        if self.siem_format == "wazuh":
            return {
                "integration": "v-chip-sentinel",
                "node_id": self.node_id,
                "severity": record.severity,
                "sealed_record": envelope,
            }
        return {
            "node_id": self.node_id,
            "sealed_record": envelope,
        }

    def forward_sync(self, record: EncryptedAuditRecord) -> bool:
        if not self.endpoint_url:
            return False
        body = json.dumps(self.format_payload(record), separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            if self.siem_format == "splunk":
                headers["Authorization"] = f"Splunk {self.api_key}"
            else:
                headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(
            self.endpoint_url, data=body, headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                ok = 200 <= resp.status < 300
            with self._lock:
                if ok:
                    self.forwarded_count += 1
                    self.last_error = None
                else:
                    self.failed_count += 1
                    self.last_error = f"SIEM returned HTTP {resp.status}"
            return ok
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            with self._lock:
                self.failed_count += 1
                self.last_error = str(exc)
            return False

    def forward_async(self, record: EncryptedAuditRecord) -> None:
        if not self.enabled:
            return
        thread = threading.Thread(
            target=self.forward_sync,
            args=(record,),
            daemon=True,
            name=f"siem-fwd-{record.sequence}",
        )
        thread.start()

    def status_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "format": self.siem_format,
                "forwarded_count": self.forwarded_count,
                "failed_count": self.failed_count,
                "last_error": self.last_error,
            }
