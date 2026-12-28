"""Real edge node host & network interface telemetry using psutil (zero mock metrics)."""

from __future__ import annotations

import platform
import socket
import time
from collections import deque
from typing import Deque, List

import psutil

from .models import EdgeNodeHealth, NetworkInterfaceStat


class HostTelemetryCollector:
    """Collects authentic CPU, memory, NIC counters, and real ingest packet rates."""

    def __init__(self, node_id: str, site_name: str) -> None:
        self.node_id = node_id
        self.site_name = site_name
        self._started_at = time.time()
        self._total_ingested = 0
        self._recent_timestamps: Deque[float] = deque(maxlen=5000)

    def record_packet(self, now: float | None = None) -> None:
        ts = now if now is not None else time.time()
        self._total_ingested += 1
        self._recent_timestamps.append(ts)

    def current_pps(self, window_sec: float = 5.0) -> float:
        now = time.time()
        cutoff = now - window_sec
        while self._recent_timestamps and self._recent_timestamps[0] < cutoff:
            self._recent_timestamps.popleft()
        return round(len(self._recent_timestamps) / window_sec, 2)

    def snapshot(self, llm_mode: str, llm_endpoint_configured: bool) -> EdgeNodeHealth:
        vm = psutil.virtual_memory()
        nic_io = psutil.net_io_counters(pernic=True)
        nic_stats = psutil.net_if_stats()

        interfaces: List[NetworkInterfaceStat] = []
        for name, counters in list(nic_io.items())[:8]:
            st = nic_stats.get(name)
            interfaces.append(
                NetworkInterfaceStat(
                    name=name,
                    is_up=bool(st.isup) if st else False,
                    speed_mbps=int(st.speed) if st else 0,
                    bytes_recv=int(counters.bytes_recv),
                    bytes_sent=int(counters.bytes_sent),
                    packets_recv=int(counters.packets_recv),
                    packets_sent=int(counters.packets_sent),
                    dropin=int(counters.dropin),
                    dropout=int(counters.dropout),
                )
            )

        return EdgeNodeHealth(
            node_id=self.node_id,
            site_name=self.site_name,
            hostname=socket.gethostname(),
            platform=f"{platform.system()} {platform.release()}",
            uptime_seconds=round(time.time() - self._started_at, 1),
            cpu_percent=round(float(psutil.cpu_percent(interval=None)), 1),
            memory_percent=round(float(vm.percent), 1),
            memory_used_mb=round(vm.used / (1024 * 1024), 1),
            memory_total_mb=round(vm.total / (1024 * 1024), 1),
            llm_mode=llm_mode,
            llm_endpoint_configured=llm_endpoint_configured,
            ingest_packets_total=self._total_ingested,
            ingest_packets_per_sec=self.current_pps(),
            interfaces=interfaces,
        )
