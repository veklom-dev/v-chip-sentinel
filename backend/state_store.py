"""SQLite operational state store for restart-safe policy config and manual review queue."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import List, Optional

from .models import ManualReviewItem, ScoringConfig


class OperationalStateStore:
    """Persists scoring policy and analyst triage items across appliance restarts."""

    def __init__(self, db_path: Path) -> None:
        self._lock = threading.Lock()
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS policy_state (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS review_items (
                id TEXT PRIMARY KEY,
                created_at REAL NOT NULL,
                status TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def load_scoring_config(self) -> Optional[ScoringConfig]:
        with self._lock:
            row = self._conn.execute(
                "SELECT value_json FROM policy_state WHERE key = 'scoring_config'"
            ).fetchone()
            if not row:
                return None
            return ScoringConfig.model_validate_json(row[0])

    def save_scoring_config(self, config: ScoringConfig) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO policy_state(key, value_json) VALUES ('scoring_config', ?)
                ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json
                """,
                (config.model_dump_json(),),
            )
            self._conn.commit()

    def upsert_review_item(self, item: ManualReviewItem) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO review_items(id, created_at, status, payload_json)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    payload_json = excluded.payload_json
                """,
                (item.id, item.created_at, item.status, item.model_dump_json()),
            )
            self._conn.commit()

    def load_review_items(self, limit: int = 100) -> List[ManualReviewItem]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT payload_json FROM review_items
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (max(1, min(limit, 500)),),
            ).fetchall()
            return [ManualReviewItem.model_validate(json.loads(r[0])) for r in rows]
