"""Ephemeral Single-Use Capability Permits (0 -> 1 deterministic state transition).

Implements the VEKLOM Governed Compute action-injection invariant:
  P = HMAC-SHA256(secret, actor | action | target | nonce | exp)

Every permit transitions deterministically from 0 (ISSUED) -> 1 (CONSUMED) in SQLite.
Re-submitting a consumed permit, using a revoked permit, or presenting an expired/tampered
permit fails closed with PermitDeniedError (mapped to HTTP 423 Locked).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Literal, Optional

PermitAction = Literal["CONTAINMENT_TRIGGER", "CONTAINMENT_RESET", "OTA_VERIFY", "VAULT_ANCHOR"]


class PermitDeniedError(RuntimeError):
    """Raised when a capability permit is missing, invalid, revoked, expired, or replayed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class IssuedPermit:
    token: str
    nonce: str
    actor: str
    action: PermitAction
    target: str
    issued_at: float
    expires_at: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "permit_token": self.token,
            "nonce": self.nonce,
            "actor": self.actor,
            "action": self.action,
            "target": self.target,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }


class CapabilityPermitLedger:
    """SQLite-backed 0 -> 1 single-use permit ledger with in-flight revocation."""

    def __init__(self, db_path: Path, signing_secret: str) -> None:
        if not signing_secret or len(signing_secret) < 12:
            raise ValueError("Permit signing secret must be >= 12 characters.")
        self._lock = threading.Lock()
        self._secret = signing_secret.encode("utf-8")
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS capability_permits (
                nonce TEXT PRIMARY KEY,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                issued_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0,
                revoked INTEGER NOT NULL DEFAULT 0,
                consumed_at REAL
            )
            """
        )
        self._conn.commit()

    def _sign(self, b64_payload: str) -> str:
        return hmac.new(self._secret, b64_payload.encode("ascii"), hashlib.sha256).hexdigest()

    def issue(
        self,
        *,
        actor: str,
        action: PermitAction,
        target: str = "*",
        ttl_seconds: float = 60.0,
        now: Optional[float] = None,
    ) -> IssuedPermit:
        ts = now if now is not None else time.time()
        ttl = max(5.0, min(float(ttl_seconds), 600.0))
        exp = round(ts + ttl, 3)
        nonce = secrets.token_hex(16)

        payload = {
            "actor": actor,
            "action": action,
            "target": target,
            "nonce": nonce,
            "iat": round(ts, 3),
            "exp": exp,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        token = f"{b64}.{self._sign(b64)}"

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO capability_permits(
                    nonce, actor, action, target, issued_at, expires_at, consumed, revoked
                ) VALUES (?, ?, ?, ?, ?, ?, 0, 0)
                """,
                (nonce, actor, action, target, ts, exp),
            )
            self._conn.commit()

        return IssuedPermit(
            token=token,
            nonce=nonce,
            actor=actor,
            action=action,
            target=target,
            issued_at=ts,
            expires_at=exp,
        )

    def revoke(self, nonce: str) -> bool:
        """Revoke an unconsumed permit in flight before execution."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE capability_permits SET revoked = 1 WHERE nonce = ? AND consumed = 0",
                (nonce,),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def verify_and_consume(
        self,
        *,
        token: str,
        expected_action: PermitAction,
        target: str = "*",
        now: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Atomically verify signature, scope, expiry, and transition state 0 -> 1."""
        ts = now if now is not None else time.time()
        try:
            b64, provided_sig = token.strip().split(".", 1)
        except ValueError as exc:
            raise PermitDeniedError("PERMIT_MALFORMED", "Malformed capability permit token.") from exc

        expected_sig = self._sign(b64)
        if not hmac.compare_digest(provided_sig, expected_sig):
            raise PermitDeniedError("PERMIT_INVALID_SIGNATURE", "Capability permit signature mismatch.")

        try:
            padded = b64 + "=" * (-len(b64) % 4)
            payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        except Exception as exc:
            raise PermitDeniedError("PERMIT_MALFORMED", "Unable to decode capability permit payload.") from exc

        if payload.get("action") != expected_action:
            raise PermitDeniedError(
                "PERMIT_SCOPE_MISMATCH",
                f"Permit action '{payload.get('action')}' does not match '{expected_action}'.",
            )

        permit_target = str(payload.get("target") or "*")
        if permit_target != "*" and permit_target != target:
            raise PermitDeniedError(
                "PERMIT_TARGET_MISMATCH",
                f"Permit target '{permit_target}' does not authorize '{target}'.",
            )

        if ts > float(payload.get("exp", 0)):
            raise PermitDeniedError("PERMIT_EXPIRED", "Capability permit has expired.")

        nonce = str(payload.get("nonce") or "")
        with self._lock:
            row = self._conn.execute(
                "SELECT consumed, revoked, expires_at FROM capability_permits WHERE nonce = ?",
                (nonce,),
            ).fetchone()
            if row is None:
                raise PermitDeniedError("PERMIT_UNKNOWN", "Capability permit not registered in ledger.")
            consumed, revoked, db_exp = row
            if revoked:
                raise PermitDeniedError("PERMIT_REVOKED", "Capability permit was revoked in flight.")
            if consumed:
                raise PermitDeniedError(
                    "PERMIT_REPLAY_DENIED",
                    "Idempotency replay denial: single-use permit already transitioned 0 -> 1.",
                )
            if ts > float(db_exp):
                raise PermitDeniedError("PERMIT_EXPIRED", "Capability permit has expired.")

            cur = self._conn.execute(
                """
                UPDATE capability_permits
                SET consumed = 1, consumed_at = ?
                WHERE nonce = ? AND consumed = 0 AND revoked = 0
                """,
                (ts, nonce),
            )
            self._conn.commit()
            if cur.rowcount != 1:
                raise PermitDeniedError(
                    "PERMIT_REPLAY_DENIED",
                    "Concurrent single-use permit replay denied.",
                )

        return payload
