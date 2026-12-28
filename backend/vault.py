"""Hardened server-side append-only encrypted audit vault (SQLite + JSONL mirror).

Security properties:
  - Requires `cryptography` AES-256-GCM (fails closed; no hand-rolled crypto fallback).
  - Random 16-byte per-vault salt persisted in SQLite metadata.
  - 600,000 PBKDF2-HMAC-SHA256 iterations (OWASP 2023+ recommendation).
  - Key derived once per unlock/session (never O(N) per record).
  - Append-only SQLite table with full SHA-256 hash chain from GENESIS_HASH
    (never silently truncates at 120 records and breaks verification).
  - No hardcoded passphrases and no silent ephemeral passphrase generation.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .models import AuditEventCategory, AuditVaultMetrics, EncryptedAuditRecord

GENESIS_HASH = "0" * 64
PBKDF2_ITERATIONS = 600_000


def _severity_for_category(category: AuditEventCategory) -> str:
    if category in ("CONTAINMENT_AUTONOMOUS", "CONTAINMENT_MANUAL", "CONTAINMENT_ESCALATED"):
        return "CRITICAL"
    if category in ("CONTAINMENT_SHADOW", "LOW_CONFIDENCE_ALERT"):
        return "WARNING"
    return "INFO"


def _is_containment_category(category: str) -> bool:
    return category in (
        "CONTAINMENT_AUTONOMOUS",
        "CONTAINMENT_MANUAL",
        "CONTAINMENT_ESCALATED",
        "CONTAINMENT_SHADOW",
    )


class ServerAuditVault:
    """Append-only AES-256-GCM + SHA-256 hash-chained audit ledger backed by SQLite."""

    def __init__(
        self,
        db_path: Path,
        passphrase: str,
        jsonl_mirror_path: Optional[Path] = None,
        key_source: str = "env:SENTINEL_VAULT_PASSPHRASE",
        pbkdf2_iterations: int = PBKDF2_ITERATIONS,
    ) -> None:
        if not passphrase or len(passphrase) < 12:
            raise ValueError(
                "Vault passphrase must be provided (>= 12 chars) via SENTINEL_VAULT_PASSPHRASE or KMS/TPM."
            )
        self._lock = threading.Lock()
        self.db_path = db_path
        self.jsonl_mirror_path = jsonl_mirror_path
        self.key_source = key_source
        self._iterations = pbkdf2_iterations

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._init_schema()

        self._salt = self._load_or_create_salt()
        self._active_key = self._derive_key(passphrase)
        self._chain_verified = True
        self._chain_error_sequence: Optional[int] = None

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS vault_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_records (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE,
                timestamp REAL NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                actor TEXT NOT NULL,
                algorithm TEXT NOT NULL,
                iv_base64 TEXT NOT NULL,
                ciphertext_base64 TEXT NOT NULL,
                plaintext_bytes INTEGER NOT NULL,
                encryption_ms REAL NOT NULL,
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def _load_or_create_salt(self) -> bytes:
        row = self._conn.execute(
            "SELECT value FROM vault_meta WHERE key = 'kdf_salt_b64'"
        ).fetchone()
        if row:
            return base64.b64decode(row[0])
        salt = secrets.token_bytes(16)
        self._conn.execute(
            "INSERT INTO vault_meta(key, value) VALUES ('kdf_salt_b64', ?)",
            (base64.b64encode(salt).decode("ascii"),),
        )
        self._conn.commit()
        return salt

    def _derive_key(self, passphrase: str) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256",
            passphrase.encode("utf-8"),
            self._salt,
            self._iterations,
            dklen=32,
        )

    @staticmethod
    def _compute_record_hash(
        sequence: int,
        timestamp: float,
        category: str,
        actor: str,
        iv_b64: str,
        ciphertext_b64: str,
        prev_hash: str,
    ) -> str:
        preimage = (
            f"{sequence}|{timestamp:.6f}|{category}|{actor}|{iv_b64}|{ciphertext_b64}|{prev_hash}"
        )
        return hashlib.sha256(preimage.encode("utf-8")).hexdigest()

    def ingest_event(
        self,
        *,
        event_id: str,
        category: AuditEventCategory,
        actor: str,
        payload: Dict[str, Any],
        timestamp: Optional[float] = None,
    ) -> EncryptedAuditRecord:
        with self._lock:
            t0 = time.perf_counter()
            ts = round(timestamp if timestamp is not None else time.time(), 6)
            plaintext = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

            iv = secrets.token_bytes(12)
            aad = f"{event_id}|{category}|{actor}".encode("utf-8")
            ciphertext = AESGCM(self._active_key).encrypt(iv, plaintext, associated_data=aad)
            iv_b64 = base64.b64encode(iv).decode("ascii")
            ciphertext_b64 = base64.b64encode(ciphertext).decode("ascii")

            last_row = self._conn.execute(
                "SELECT sequence, record_hash FROM audit_records ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            next_seq = (last_row[0] + 1) if last_row else 1
            prev_hash = last_row[1] if last_row else GENESIS_HASH

            record_hash = self._compute_record_hash(
                next_seq, ts, category, actor, iv_b64, ciphertext_b64, prev_hash
            )
            enc_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            severity = _severity_for_category(category)

            self._conn.execute(
                """
                INSERT INTO audit_records (
                    sequence, id, timestamp, category, severity, actor, algorithm,
                    iv_base64, ciphertext_base64, plaintext_bytes, encryption_ms,
                    prev_hash, record_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_seq,
                    event_id,
                    ts,
                    category,
                    severity,
                    actor,
                    "AES-256-GCM",
                    iv_b64,
                    ciphertext_b64,
                    len(plaintext),
                    enc_ms,
                    prev_hash,
                    record_hash,
                ),
            )
            self._conn.commit()

            record = EncryptedAuditRecord(
                id=event_id,
                sequence=next_seq,
                timestamp=ts,
                category=category,
                severity=severity,  # type: ignore[arg-type]
                actor=actor,
                algorithm="AES-256-GCM",
                iv_base64=iv_b64,
                ciphertext_base64=ciphertext_b64,
                plaintext_bytes=len(plaintext),
                encryption_ms=enc_ms,
                prev_hash=prev_hash,
                record_hash=record_hash,
            )

            if self.jsonl_mirror_path is not None:
                self.jsonl_mirror_path.parent.mkdir(parents=True, exist_ok=True)
                flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
                fd = os.open(str(self.jsonl_mirror_path), flags, 0o600)
                try:
                    os.write(fd, (record.model_dump_json() + "\n").encode("utf-8"))
                    os.fsync(fd)
                finally:
                    os.close(fd)

            return record

    def list_records(self, limit: int = 200) -> List[EncryptedAuditRecord]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, sequence, timestamp, category, severity, actor, algorithm,
                       iv_base64, ciphertext_base64, plaintext_bytes, encryption_ms,
                       prev_hash, record_hash
                FROM audit_records
                ORDER BY sequence DESC
                LIMIT ?
                """,
                (max(1, min(limit, 1000)),),
            ).fetchall()
            return [
                EncryptedAuditRecord(
                    id=r[0],
                    sequence=r[1],
                    timestamp=r[2],
                    category=r[3],
                    severity=r[4],
                    actor=r[5],
                    algorithm=r[6],
                    iv_base64=r[7],
                    ciphertext_base64=r[8],
                    plaintext_bytes=r[9],
                    encryption_ms=r[10],
                    prev_hash=r[11],
                    record_hash=r[12],
                )
                for r in rows
            ]

    def decrypt_records(
        self, passphrase: str, limit: int = 200
    ) -> Dict[str, Dict[str, Any]]:
        """Derives the AES-256-GCM key ONCE and decrypts requested records in memory."""
        records = self.list_records(limit=limit)
        key = self._derive_key(passphrase)
        aesgcm = AESGCM(key)
        decrypted: Dict[str, Dict[str, Any]] = {}
        for rec in records:
            iv = base64.b64decode(rec.iv_base64)
            ct = base64.b64decode(rec.ciphertext_base64)
            aad = f"{rec.id}|{rec.category}|{rec.actor}".encode("utf-8")
            plain = aesgcm.decrypt(iv, ct, associated_data=aad)
            decrypted[rec.id] = json.loads(plain.decode("utf-8"))
        return decrypted

    def verify_chain(self) -> Tuple[bool, int, Optional[int]]:
        """Verify the ENTIRE SHA-256 hash chain chronologically from GENESIS_HASH."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT sequence, timestamp, category, actor, iv_base64,
                       ciphertext_base64, prev_hash, record_hash
                FROM audit_records
                ORDER BY sequence ASC
                """
            ).fetchall()
            expected_prev = GENESIS_HASH
            checked = 0
            for r in rows:
                seq, ts, cat, actor, iv_b64, ct_b64, prev_hash, rec_hash = r
                if not hmac.compare_digest(prev_hash, expected_prev):
                    self._chain_verified = False
                    self._chain_error_sequence = seq
                    return False, checked, seq
                recomputed = self._compute_record_hash(
                    seq, ts, cat, actor, iv_b64, ct_b64, prev_hash
                )
                if not hmac.compare_digest(recomputed, rec_hash):
                    self._chain_verified = False
                    self._chain_error_sequence = seq
                    return False, checked, seq
                expected_prev = rec_hash
                checked += 1

            self._chain_verified = True
            self._chain_error_sequence = None
            return True, checked, None

    def get_metrics(self) -> AuditVaultMetrics:
        with self._lock:
            agg = self._conn.execute(
                """
                SELECT COUNT(*), COALESCE(SUM(plaintext_bytes), 0), COALESCE(AVG(encryption_ms), 0.0)
                FROM audit_records
                """
            ).fetchone()
            total = int(agg[0])
            total_bytes = int(agg[1])
            avg_ms = round(float(agg[2]), 3)

            cat_rows = self._conn.execute(
                "SELECT category, COUNT(*) FROM audit_records GROUP BY category"
            ).fetchall()
            containment_count = sum(c for cat, c in cat_rows if _is_containment_category(cat))
            review_count = sum(c for cat, c in cat_rows if cat == "LOW_CONFIDENCE_ALERT")

            last_row = self._conn.execute(
                "SELECT record_hash FROM audit_records ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            last_hash = last_row[0] if last_row else GENESIS_HASH

            return AuditVaultMetrics(
                total_ingested=total,
                total_containment_events=containment_count,
                total_review_alerts=review_count,
                total_bytes_sealed=total_bytes,
                avg_encryption_ms=avg_ms,
                last_record_hash=last_hash,
                chain_verified=self._chain_verified,
                chain_error_sequence=self._chain_error_sequence,
                storage_backend=f"sqlite:{self.db_path.name}",
                key_source=self.key_source,
            )
