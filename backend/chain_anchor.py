"""Opt-in, air-gap-safe On-Chain Audit Head-Hash & SLSA Provenance Anchor.

Security invariant: ONLY the 64-char SHA-256 vault head hash, record sequence, node ID,
and optional SLSA release digest are anchored. Zero plaintext payloads or PII ever leave
the edge appliance.

Supported modes (SENTINEL_ANCHOR_MODE):
  - OFFLINE_RECEIPT (default, 100% air-gapped):
      Generates a signed canonical Solana Memo v2 payload and persists an offline
      attestation receipt in SQLite for sneakernet or CLI submission.
  - VEKLOM_NEXUS:
      Submits the canonical anchor payload to Veklom Nexus (locked port :4020).
  - SOLANA_RPC:
      Binds the vault head hash to a live finalized Solana blockhash via JSON-RPC
      (`getLatestBlockhash`) and optionally submits via a configured Solana Memo relayer.
  - EVM_BASE:
      Binds the vault head hash to a live Base / Base Sepolia finalized block via EVM JSON-RPC
      (`eth_chainId` + `eth_getBlockByNumber`) and optionally submits to a configured
      `VeklomSafetyRegistry` / `AuthorityGate` relayer endpoint.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

AnchorMode = Literal["OFFLINE_RECEIPT", "VEKLOM_NEXUS", "SOLANA_RPC", "EVM_BASE"]

SOLANA_MEMO_PROGRAM_ID = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"


@dataclass(frozen=True)
class AnchorReceipt:
    anchor_id: str
    mode: AnchorMode
    node_id: str
    vault_sequence: int
    vault_head_hash: str
    slsa_digest: Optional[str]
    memo_payload: str
    receipt_hmac: str
    status: Literal["ANCHORED_ONCHAIN", "ANCHORED_NEXUS", "OFFLINE_ATTESTED", "RELAY_FAILED"]
    chain_network: str
    blockhash: Optional[str]
    tx_signature: Optional[str]
    anchored_at: float
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "anchor_id": self.anchor_id,
            "mode": self.mode,
            "node_id": self.node_id,
            "vault_sequence": self.vault_sequence,
            "vault_head_hash": self.vault_head_hash,
            "slsa_digest": self.slsa_digest,
            "memo_program_id": SOLANA_MEMO_PROGRAM_ID,
            "memo_payload": self.memo_payload,
            "receipt_hmac": self.receipt_hmac,
            "status": self.status,
            "chain_network": self.chain_network,
            "blockhash": self.blockhash,
            "tx_signature": self.tx_signature,
            "anchored_at": self.anchored_at,
            "detail": self.detail,
        }


class ChainAnchorService:
    """Persists and dispatches tamper-evident SHA-256 head-hash anchors."""

    def __init__(
        self,
        *,
        db_path: Path,
        signing_secret: str,
        node_id: str,
        mode: str = "OFFLINE_RECEIPT",
        nexus_url: Optional[str] = None,
        solana_rpc_url: Optional[str] = None,
        solana_relay_url: Optional[str] = None,
        evm_rpc_url: Optional[str] = None,
        evm_registry_address: Optional[str] = None,
        evm_relay_url: Optional[str] = None,
        timeout_s: float = 4.0,
    ) -> None:
        self._lock = threading.Lock()
        self.db_path = db_path
        self._secret = signing_secret.encode("utf-8")
        self.node_id = node_id
        normalized = mode.upper()
        self.mode: AnchorMode = (
            normalized
            if normalized in ("OFFLINE_RECEIPT", "VEKLOM_NEXUS", "SOLANA_RPC", "EVM_BASE")
            else "OFFLINE_RECEIPT"
        )  # type: ignore[assignment]
        self.nexus_url = nexus_url
        self.solana_rpc_url = solana_rpc_url
        self.solana_relay_url = solana_relay_url
        self.evm_rpc_url = evm_rpc_url
        self.evm_registry_address = evm_registry_address
        self.evm_relay_url = evm_relay_url
        self.timeout_s = timeout_s

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS chain_anchors (
                anchor_id TEXT PRIMARY KEY,
                anchored_at REAL NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    @staticmethod
    def build_memo_payload(
        *,
        node_id: str,
        vault_sequence: int,
        vault_head_hash: str,
        slsa_digest: Optional[str] = None,
    ) -> str:
        """Compact, deterministic Solana Memo v2 UTF-8 string (zero PII)."""
        parts = [
            "vchip-sentinel:v1",
            f"node={node_id}",
            f"seq={vault_sequence}",
            f"head={vault_head_hash}",
        ]
        if slsa_digest:
            parts.append(f"slsa={slsa_digest[:32]}")
        return "|".join(parts)

    def _sign_memo(self, memo: str) -> str:
        return hmac.new(self._secret, memo.encode("utf-8"), hashlib.sha256).hexdigest()

    def _post_json(self, url: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "V-Chip-Sentinel/1.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def anchor_head(
        self,
        *,
        vault_sequence: int,
        vault_head_hash: str,
        slsa_digest: Optional[str] = None,
        now: Optional[float] = None,
    ) -> AnchorReceipt:
        ts = round(now if now is not None else time.time(), 6)
        anchor_id = f"ANC-{int(ts)}-{secrets.token_hex(3).upper()}"
        memo = self.build_memo_payload(
            node_id=self.node_id,
            vault_sequence=vault_sequence,
            vault_head_hash=vault_head_hash,
            slsa_digest=slsa_digest,
        )
        receipt_hmac = self._sign_memo(memo)

        status_val: Literal["ANCHORED_ONCHAIN", "ANCHORED_NEXUS", "OFFLINE_ATTESTED", "RELAY_FAILED"] = "OFFLINE_ATTESTED"
        chain_network = "offline:air-gap"
        blockhash: Optional[str] = None
        tx_signature: Optional[str] = None
        detail = (
            "Air-gap offline anchor receipt generated. Ready for Solana Memo v2 CLI or Nexus submission."
        )

        if self.mode == "VEKLOM_NEXUS" and self.nexus_url:
            chain_network = "veklom-nexus:4020"
            endpoint = f"{self.nexus_url.rstrip('/')}/api/v1/anchor"
            try:
                resp = self._post_json(
                    endpoint,
                    {
                        "anchor_id": anchor_id,
                        "node_id": self.node_id,
                        "vault_sequence": vault_sequence,
                        "vault_head_hash": vault_head_hash,
                        "slsa_digest": slsa_digest,
                        "memo_program_id": SOLANA_MEMO_PROGRAM_ID,
                        "memo_payload": memo,
                        "receipt_hmac": receipt_hmac,
                    },
                )
                tx_signature = str(resp.get("tx_signature") or resp.get("receipt_id") or anchor_id)
                blockhash = resp.get("blockhash")
                status_val = "ANCHORED_NEXUS"
                detail = f"Anchored to Veklom Nexus ({endpoint}); reference={tx_signature}."
            except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
                status_val = "RELAY_FAILED"
                detail = f"Veklom Nexus anchor unreachable ({exc}); offline HMAC receipt preserved."

        elif self.mode == "SOLANA_RPC" and self.solana_rpc_url:
            chain_network = "solana:memo-v2"
            try:
                rpc_resp = self._post_json(
                    self.solana_rpc_url,
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "getLatestBlockhash",
                        "params": [{"commitment": "finalized"}],
                    },
                )
                blockhash = (
                    rpc_resp.get("result", {}).get("value", {}).get("blockhash")
                )
                if self.solana_relay_url:
                    relay_resp = self._post_json(
                        self.solana_relay_url,
                        {
                            "memo_program_id": SOLANA_MEMO_PROGRAM_ID,
                            "memo_payload": memo,
                            "recent_blockhash": blockhash,
                            "receipt_hmac": receipt_hmac,
                        },
                    )
                    tx_signature = str(relay_resp.get("tx_signature") or relay_resp.get("signature") or "")
                    status_val = "ANCHORED_ONCHAIN" if tx_signature else "OFFLINE_ATTESTED"
                    detail = (
                        f"Submitted Solana Memo v2 transaction {tx_signature} (blockhash {blockhash})."
                        if tx_signature
                        else f"Bound to finalized Solana blockhash {blockhash}; awaiting signer relay."
                    )
                else:
                    status_val = "OFFLINE_ATTESTED"
                    detail = (
                        f"Bound to finalized Solana blockhash {blockhash}; "
                        f"set SENTINEL_SOLANA_RELAY_URL to broadcast signed Memo v2 transactions."
                    )
            except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
                status_val = "RELAY_FAILED"
                detail = f"Solana RPC unreachable ({exc}); offline HMAC receipt preserved."

        elif self.mode == "EVM_BASE" and self.evm_rpc_url:
            chain_network = "evm:base-sepolia"
            try:
                cid_resp = self._post_json(
                    self.evm_rpc_url,
                    {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []},
                )
                chain_id_int = int(str(cid_resp.get("result") or "0x14a34"), 16)
                chain_network = (
                    "evm:base-mainnet"
                    if chain_id_int == 8453
                    else "evm:base-sepolia"
                    if chain_id_int == 84532
                    else f"evm:chain-{chain_id_int}"
                )
                blk_resp = self._post_json(
                    self.evm_rpc_url,
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "eth_getBlockByNumber",
                        "params": ["finalized", False],
                    },
                )
                blk = blk_resp.get("result") or {}
                blockhash = blk.get("hash")
                if self.evm_relay_url:
                    relay_resp = self._post_json(
                        self.evm_relay_url,
                        {
                            "chain_id": chain_id_int,
                            "registry_address": self.evm_registry_address,
                            "vault_sequence": vault_sequence,
                            "vault_head_hash": f"0x{vault_head_hash}",
                            "slsa_digest": f"0x{slsa_digest}" if slsa_digest else None,
                            "memo_payload": memo,
                            "finalized_blockhash": blockhash,
                            "receipt_hmac": receipt_hmac,
                        },
                    )
                    tx_signature = str(relay_resp.get("tx_hash") or relay_resp.get("tx_signature") or "")
                    status_val = "ANCHORED_ONCHAIN" if tx_signature else "OFFLINE_ATTESTED"
                    detail = (
                        f"Anchored to {chain_network} ({self.evm_registry_address or 'relayer'}) tx={tx_signature}."
                        if tx_signature
                        else f"Bound to {chain_network} finalized block {blockhash}; awaiting EVM signer relay."
                    )
                else:
                    status_val = "OFFLINE_ATTESTED"
                    detail = (
                        f"Bound to {chain_network} finalized block {blockhash} "
                        f"(registry={self.evm_registry_address or 'unset'}); set SENTINEL_EVM_RELAY_URL to broadcast."
                    )
            except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
                status_val = "RELAY_FAILED"
                detail = f"Base EVM RPC unreachable ({exc}); offline HMAC receipt preserved."

        receipt = AnchorReceipt(
            anchor_id=anchor_id,
            mode=self.mode,
            node_id=self.node_id,
            vault_sequence=vault_sequence,
            vault_head_hash=vault_head_hash,
            slsa_digest=slsa_digest,
            memo_payload=memo,
            receipt_hmac=receipt_hmac,
            status=status_val,
            chain_network=chain_network,
            blockhash=blockhash,
            tx_signature=tx_signature,
            anchored_at=ts,
            detail=detail,
        )

        with self._lock:
            self._conn.execute(
                "INSERT INTO chain_anchors(anchor_id, anchored_at, payload_json) VALUES (?, ?, ?)",
                (anchor_id, ts, json.dumps(receipt.to_dict(), separators=(",", ":"))),
            )
            self._conn.commit()

        return receipt

    def list_anchors(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM chain_anchors ORDER BY anchored_at DESC LIMIT ?",
                (max(1, min(limit, 100)),),
            ).fetchall()
            return [json.loads(r[0]) for r in rows]
