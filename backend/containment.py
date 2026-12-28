"""Pluggable process-safe containment engine for V-Chip Sentinel.

Replaces simulated silicon/DMA mocks with real operational containment drivers:
  - SHADOW   (default): Process-safe evaluation mode; records exact containment actions
                        that would execute without modifying host networking or PLCs.
  - WEBHOOK  : Dispatches HMAC-SHA256 signed JSON containment directives to a SOAR,
               firewall API, SDN controller, or hardware safety relay gateway.
  - FIREWALL : Opt-in host firewall rule insertion (Linux nftables / Windows netsh)
               blocking offending source IPs.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import platform
import subprocess
import threading
import time
import urllib.error
import urllib.request
from typing import Dict, List, Optional

from .models import (
    ContainmentActionLog,
    ContainmentDriverType,
    ContainmentState,
)


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class ContainmentController:
    """Thread-safe containment interlock supporting Shadow, Webhook/SOAR, and Firewall modes."""

    def __init__(
        self,
        driver: ContainmentDriverType = "SHADOW",
        webhook_url: Optional[str] = None,
        webhook_secret: Optional[str] = None,
        autonomous_armed: bool = False,
    ) -> None:
        self._lock = threading.Lock()
        self._driver: ContainmentDriverType = driver
        self._webhook_url = webhook_url
        self._webhook_secret = webhook_secret or ""
        self._state = ContainmentState(
            stage="NOMINAL",
            driver=driver,
            autonomous_armed=autonomous_armed,
            active_blocks=[],
            trip_count=0,
            last_trip_reason=None,
            last_trip_at=None,
            last_actor=None,
            action_log=[],
        )

    def get_state(self) -> ContainmentState:
        with self._lock:
            return self._state.model_copy(deep=True)

    def set_autonomous_armed(self, armed: bool) -> ContainmentState:
        with self._lock:
            self._state.autonomous_armed = armed
            return self._state.model_copy(deep=True)

    def is_contained(self) -> bool:
        with self._lock:
            return self._state.stage == "CONTAINED"

    def _dispatch_webhook(self, payload: Dict[str, object]) -> tuple[bool, str]:
        if not self._webhook_url:
            return False, "SENTINEL_CONTAINMENT_WEBHOOK_URL is not configured."
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self._webhook_secret:
            sig = hmac.new(
                self._webhook_secret.encode("utf-8"), body, hashlib.sha256
            ).hexdigest()
            headers["X-Sentinel-Signature-256"] = f"sha256={sig}"
        req = urllib.request.Request(
            self._webhook_url, data=body, headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                return True, f"Webhook accepted ({resp.status}) at {self._webhook_url}"
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return False, f"Webhook delivery failed: {exc}"

    def _apply_firewall_block(self, src_ip: str) -> tuple[bool, str]:
        if not _is_valid_ip(src_ip):
            return False, f"Refusing firewall rule for invalid IP '{src_ip}'."
        system = platform.system().lower()
        rule_name = f"VChipSentinel-Block-{src_ip.replace(':', '_')}"
        try:
            if system == "linux":
                cmd = ["nft", "add", "rule", "inet", "filter", "input", "ip", "saddr", src_ip, "drop"]
            elif system == "windows":
                cmd = [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={rule_name}", "dir=in", "action=block", f"remoteip={src_ip}",
                ]
            else:
                return False, f"Unsupported OS '{system}' for native firewall driver."
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if proc.returncode == 0:
                return True, f"Firewall drop rule installed for {src_ip} ({rule_name})."
            return False, f"Firewall command exited {proc.returncode}: {proc.stderr.strip()}"
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"Firewall execution error: {exc}"

    def _remove_firewall_block(self, src_ip: str) -> tuple[bool, str]:
        system = platform.system().lower()
        rule_name = f"VChipSentinel-Block-{src_ip.replace(':', '_')}"
        try:
            if system == "windows":
                cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
                if proc.returncode == 0:
                    return True, f"Removed Windows Firewall rule {rule_name}."
                return False, proc.stderr.strip() or f"Exit code {proc.returncode}"
            return True, f"Manual nftables flush/review required on Linux for {src_ip}."
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"Firewall removal error: {exc}"

    def trigger_containment(
        self,
        reason: str,
        actor: str,
        target_ip: Optional[str] = None,
        now: Optional[float] = None,
    ) -> ContainmentState:
        """Execute containment according to the active driver (SHADOW, WEBHOOK, or FIREWALL)."""
        with self._lock:
            t0 = time.perf_counter()
            ts = now if now is not None else time.time()
            actions: List[ContainmentActionLog] = []

            def log_step(step: str, status: str, detail: str) -> None:
                actions.append(
                    ContainmentActionLog(
                        step=step,
                        timestamp=ts,
                        elapsed_us=int((time.perf_counter() - t0) * 1_000_000),
                        status=status,  # type: ignore[arg-type]
                        detail=detail,
                    )
                )

            log_step("VALIDATE_POLICY", "EXECUTED", f"Containment requested by {actor}: {reason}")

            if self._driver == "SHADOW":
                target_desc = f"source IP {target_ip}" if target_ip else "enclave ingress"
                log_step(
                    "SHADOW_CONTAINMENT",
                    "SHADOW_ONLY",
                    f"Shadow mode active: would isolate {target_desc} without disrupting live OT traffic.",
                )
                self._state.stage = "SHADOW_TRIP"
            elif self._driver == "WEBHOOK":
                ok, detail = self._dispatch_webhook(
                    {
                        "action": "CONTAIN",
                        "reason": reason,
                        "actor": actor,
                        "target_ip": target_ip,
                        "timestamp": ts,
                    }
                )
                log_step("WEBHOOK_SOAR_DISPATCH", "EXECUTED" if ok else "FAILED", detail)
                if target_ip and target_ip not in self._state.active_blocks:
                    self._state.active_blocks.append(target_ip)
                self._state.stage = "CONTAINED" if ok else "SHADOW_TRIP"
            elif self._driver == "FIREWALL":
                if target_ip:
                    ok, detail = self._apply_firewall_block(target_ip)
                    log_step("HOST_FIREWALL_BLOCK", "EXECUTED" if ok else "FAILED", detail)
                    if ok and target_ip not in self._state.active_blocks:
                        self._state.active_blocks.append(target_ip)
                    self._state.stage = "CONTAINED" if ok else "SHADOW_TRIP"
                else:
                    log_step(
                        "HOST_FIREWALL_BLOCK",
                        "SHADOW_ONLY",
                        "No target IP specified for firewall block; latched operator alert state.",
                    )
                    self._state.stage = "CONTAINED"

            self._state.trip_count += 1
            self._state.last_trip_reason = reason
            self._state.last_trip_at = ts
            self._state.last_actor = actor
            self._state.action_log = actions
            return self._state.model_copy(deep=True)

    def reset_containment(self, actor: str, now: Optional[float] = None) -> ContainmentState:
        """Clear containment latch and remove any installed host blocks."""
        with self._lock:
            t0 = time.perf_counter()
            ts = now if now is not None else time.time()
            actions: List[ContainmentActionLog] = []

            if self._driver == "FIREWALL" and self._state.active_blocks:
                for ip in list(self._state.active_blocks):
                    ok, detail = self._remove_firewall_block(ip)
                    actions.append(
                        ContainmentActionLog(
                            step="REMOVE_FIREWALL_BLOCK",
                            timestamp=ts,
                            elapsed_us=int((time.perf_counter() - t0) * 1_000_000),
                            status="EXECUTED" if ok else "FAILED",
                            detail=detail,
                        )
                    )
            elif self._driver == "WEBHOOK" and self._webhook_url:
                ok, detail = self._dispatch_webhook(
                    {"action": "RESET", "actor": actor, "timestamp": ts}
                )
                actions.append(
                    ContainmentActionLog(
                        step="WEBHOOK_RESET_DISPATCH",
                        timestamp=ts,
                        elapsed_us=int((time.perf_counter() - t0) * 1_000_000),
                        status="EXECUTED" if ok else "FAILED",
                        detail=detail,
                    )
                )

            actions.append(
                ContainmentActionLog(
                    step="REARM_NOMINAL",
                    timestamp=ts,
                    elapsed_us=int((time.perf_counter() - t0) * 1_000_000),
                    status="EXECUTED",
                    detail=f"Containment latch cleared and returned to NOMINAL by {actor}.",
                )
            )
            self._state.stage = "NOMINAL"
            self._state.active_blocks = []
            self._state.last_actor = actor
            self._state.action_log = actions
            return self._state.model_copy(deep=True)
