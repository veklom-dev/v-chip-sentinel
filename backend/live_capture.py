"""Continuous PCAP dropbox / wire-capture watcher for SPAN/TAP edge appliances.

Pairs cleanly with `tcpdump -i eth0 -G 30 -w /captures/span_%Y%m%d_%H%M%S.pcap` or
`dumpcap` ring buffers so real wire traffic is automatically ingested without requiring
in-process raw-socket privileges inside the Python container.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Callable, List, Optional, Set

from .ingest import parse_pcap_bytes
from .models import IngestEventRequest


class PcapDirectoryWatcher:
    """Polls a directory for new .pcap/.cap files and feeds parsed frames into a callback."""

    def __init__(
        self,
        watch_dir: Path,
        on_event: Callable[[IngestEventRequest], object],
        poll_interval_s: float = 2.0,
        max_file_bytes: int = 25 * 1024 * 1024,
    ) -> None:
        self.watch_dir = watch_dir
        self.on_event = on_event
        self.poll_interval_s = max(0.2, poll_interval_s)
        self.max_file_bytes = max_file_bytes
        self._processed: Set[str] = set()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.files_processed = 0
        self.packets_ingested = 0

    def scan_once(self) -> int:
        """Scan watch_dir once for unseen .pcap/.cap files and ingest them. Returns packet count."""
        if not self.watch_dir.exists() or not self.watch_dir.is_dir():
            return 0
        ingested = 0
        candidates: List[Path] = sorted(
            [
                p
                for p in self.watch_dir.iterdir()
                if p.is_file() and p.suffix.lower() in (".pcap", ".cap")
            ],
            key=lambda p: p.stat().st_mtime,
        )
        for path in candidates:
            key = f"{path.name}:{path.stat().st_size}:{int(path.stat().st_mtime)}"
            if key in self._processed:
                continue
            if path.stat().st_size > self.max_file_bytes:
                self._processed.add(key)
                continue
            try:
                raw = path.read_bytes()
                events = parse_pcap_bytes(raw)
                for ev in events:
                    ev.source_adapter = f"pcap-watch:{path.name}"
                    self.on_event(ev)
                    ingested += 1
                self.files_processed += 1
                self.packets_ingested += len(events)
                self._processed.add(key)
            except Exception:
                # Skip partially written or malformed files until next poll
                continue
        return ingested

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self.scan_once()
            self._stop_event.wait(self.poll_interval_s)

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop, daemon=True, name="pcap-dir-watcher"
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
