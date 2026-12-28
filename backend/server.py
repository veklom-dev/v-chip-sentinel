"""V-Chip Sentinel FastAPI + WebSocket Edge Control Plane.

Provides:
  - Real telemetry ingestion (HTTP JSON, Suricata EVE JSON, PCAP upload)
  - Unified entropy + replay + signature + local LLM detection pipeline
  - RBAC-protected triage queue, scoring policy, containment controls, and encrypted audit vault
  - Real-time WebSocket stream (/ws/telemetry) for the client-facing React console
  - Static SPA hosting of built `dist/` when deployed as an edge appliance
"""

from __future__ import annotations

import asyncio
import hmac
import secrets
import time
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from cryptography.exceptions import InvalidTag
from fastapi import (
    Depends,
    FastAPI,
    File,
    Header,
    HTTPException,
    Request,
    Response,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .backpressure import ComputeTokenBucket
from .chain_anchor import ChainAnchorService
from .config import SentinelSettings
from .containment import ContainmentController
from .detector import UnifiedThreatDetector, WeightedScoringEngine
from .fabric_client import FabricEStopError
from .ingest import decode_ingest_payload, parse_pcap_bytes, parse_suricata_eve_record
from .licensing import verify_license_key
from .live_capture import PcapDirectoryWatcher
from .llm_client import LocalInferenceEngine
from .models import (
    AnalyzedPacket,
    ContainmentState,
    EdgeNodeHealth,
    IngestEventRequest,
    ManualReviewItem,
    ScoringConfig,
    ScoringConfigPatch,
    UserRole,
)
from .ota_updater import verify_ota_manifest
from .permits import CapabilityPermitLedger, PermitAction, PermitDeniedError
from .reporting import build_pilot_report
from .rsi_router import RsiRouteOptimizer
from .siem_forwarder import SiemForwarder
from .state_store import OperationalStateStore
from .telemetry import HostTelemetryCollector
from .vault import ServerAuditVault

ROLE_RANK: Dict[UserRole, int] = {"VIEWER": 1, "ANALYST": 2, "OPERATOR": 3}


class DismissReviewRequest(BaseModel):
    note: str = Field(default="Verified benign variance during analyst review.", max_length=512)


class ManualContainmentRequest(BaseModel):
    reason: str = Field(default="Operator manual containment asserted via console", max_length=512)
    target_ip: Optional[str] = Field(default=None, max_length=64)


class VaultDecryptRequest(BaseModel):
    passphrase: str = Field(..., min_length=1)
    limit: int = Field(default=200, ge=1, le=1000)


class IssuePermitRequest(BaseModel):
    action: PermitAction
    target: str = Field(default="*", max_length=128)
    ttl_seconds: float = Field(default=60.0, ge=5.0, le=600.0)


class ConnectionManager:
    """Broadcasts live analyzed packets and state updates to connected WebSocket clients."""

    def __init__(self) -> None:
        self._connections: Set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._connections.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._connections.discard(ws)

    async def broadcast(self, message: Dict[str, Any]) -> None:
        stale: List[WebSocket] = []
        for ws in list(self._connections):
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self._connections.discard(ws)


class SentinelRuntime:
    """Stateful orchestrator uniting detector, LLM, containment, vault, and host telemetry."""

    def __init__(self, settings: SentinelSettings) -> None:
        self.settings = settings
        if settings.env == "production" and not settings.role_tokens():
            raise RuntimeError(
                "SENTINEL_ENV=production requires at least SENTINEL_OPERATOR_TOKEN to be configured."
            )
        if not settings.vault_passphrase:
            raise RuntimeError(
                "SENTINEL_VAULT_PASSPHRASE must be set (>= 12 chars) before starting V-Chip Sentinel."
            )

        self.state_store = OperationalStateStore(settings.data_dir / "sentinel_state.sqlite3")
        saved_config = self.state_store.load_scoring_config()
        self.license = verify_license_key(
            settings.license_key, signing_secret=settings.license_signing_secret
        )
        self.effective_max_pcap_bytes = min(
            settings.max_pcap_bytes, self.license.limits.max_pcap_bytes
        )
        effective_driver = settings.containment_driver
        if (
            settings.env == "production"
            and effective_driver != "SHADOW"
            and not self.license.limits.allow_active_containment
        ):
            effective_driver = "SHADOW"

        self.rsi_router = RsiRouteOptimizer()
        self.detector = UnifiedThreatDetector(
            fabric_url=settings.veklom_fabric_url,
            rsi_router=self.rsi_router,
        )
        self.inference = LocalInferenceEngine(
            endpoint=settings.local_llm_endpoint,
            model_name=settings.local_llm_model,
            timeout_s=settings.local_llm_timeout_s,
            rsi_router=self.rsi_router,
        )
        self.scorer = WeightedScoringEngine(saved_config or ScoringConfig())
        self.containment = ContainmentController(
            driver=effective_driver,  # type: ignore[arg-type]
            webhook_url=settings.containment_webhook_url,
            webhook_secret=settings.containment_webhook_secret,
            autonomous_armed=self.scorer.get_config().autonomous_containment_armed,
        )
        self.telemetry = HostTelemetryCollector(settings.node_id, settings.site_name)

        self.vault = ServerAuditVault(
            db_path=settings.data_dir / "audit_vault.sqlite3",
            passphrase=settings.vault_passphrase,
            jsonl_mirror_path=settings.data_dir / "audit_vault.jsonl",
            key_source="env:SENTINEL_VAULT_PASSPHRASE",
        )
        self.permits = CapabilityPermitLedger(
            db_path=settings.data_dir / "permits.sqlite3",
            signing_secret=settings.vault_passphrase,
        )
        self.backpressure = ComputeTokenBucket(
            capacity=settings.compute_bucket_capacity,
            refill_per_sec=settings.compute_bucket_refill_per_sec,
        )
        self.anchor_service = ChainAnchorService(
            db_path=settings.data_dir / "anchors.sqlite3",
            signing_secret=settings.vault_passphrase,
            node_id=settings.node_id,
            mode=settings.anchor_mode,
            nexus_url=settings.nexus_anchor_url,
            solana_rpc_url=settings.solana_rpc_url,
            solana_relay_url=settings.solana_relay_url,
            evm_rpc_url=settings.evm_rpc_url,
            evm_registry_address=settings.evm_registry_address,
            evm_relay_url=settings.evm_relay_url,
        )
        self.siem = SiemForwarder(
            endpoint_url=settings.siem_webhook_url,
            api_key=settings.siem_api_key,
            siem_format=settings.siem_format,
            node_id=settings.node_id,
        )
        self.pcap_watcher: Optional[PcapDirectoryWatcher] = None
        if settings.pcap_watch_dir is not None:
            self.pcap_watcher = PcapDirectoryWatcher(
                watch_dir=settings.pcap_watch_dir,
                on_event=self.process_ingest,
                max_file_bytes=settings.max_pcap_bytes,
            )
            self.pcap_watcher.start()
        self.ws_manager = ConnectionManager()

        self._packet_seq = 0
        self._event_seq = 0
        self.recent_packets: Deque[AnalyzedPacket] = deque(maxlen=100)
        self.review_queue: List[ManualReviewItem] = self.state_store.load_review_items(limit=100)
        self.threat_totals: Dict[str, int] = {
            "SIGNATURE_COLLISION": 0,
            "REPLAY_ATTEMPT": 0,
            "OBFUSCATED_STREAM": 0,
            "ENTROPY_ANOMALY": 0,
            "NOP_PADDING": 0,
            "HEADER_DRIFT": 0,
        }
        self.traffic_samples: Deque[Dict[str, Any]] = deque(maxlen=40)

    def _next_packet_id(self, provided: Optional[str]) -> str:
        if provided:
            return provided
        self._packet_seq += 1
        return f"PKT-{self._packet_seq:06X}"

    def _next_event_id(self) -> str:
        self._event_seq += 1
        return f"AUD-{int(time.time())}-{self._event_seq:04d}-{secrets.token_hex(2).upper()}"

    def seal_and_forward_audit(
        self,
        *,
        category: str,
        actor: str,
        payload: Dict[str, Any],
        timestamp: Optional[float] = None,
    ) -> None:
        rec = self.vault.ingest_event(
            event_id=self._next_event_id(),
            category=category,  # type: ignore[arg-type]
            actor=actor,
            timestamp=timestamp,
            payload=payload,
        )
        self.siem.forward_async(rec)

    def shutdown(self) -> None:
        if self.pcap_watcher is not None:
            self.pcap_watcher.stop()
        self.anchor_service.close()
        self.permits.close()
        self.vault.close()
        self.state_store.close()

    def process_ingest(self, req: IngestEventRequest) -> AnalyzedPacket:
        now = req.timestamp if req.timestamp is not None else time.time()
        payload = decode_ingest_payload(req)
        cfg = self.scorer.get_config()
        pkt_id = self._next_packet_id(req.packet_id)

        packet, signals = self.detector.build_and_inspect(
            packet_id=pkt_id,
            src_ip=req.src_ip,
            dst_ip=req.dst_ip,
            src_port=req.src_port,
            dst_port=req.dst_port,
            protocol=req.protocol,
            payload=payload,
            signature=req.signature,
            nonce=req.nonce,
            ttl=req.ttl,
            clock_skew_ms=req.clock_skew_ms,
            flags=req.flags,
            timestamp=now,
            source_adapter=req.source_adapter,
            entropy_ceiling=cfg.entropy_ceiling,
        )
        inference = self.inference.analyze(packet, signals)
        scoring = self.scorer.evaluate(signals, inference, now=now)
        self.telemetry.record_packet(now)

        analyzed = AnalyzedPacket(
            packet=packet,
            signals=signals,
            inference=inference,
            scoring=scoring,
        )
        self.recent_packets.appendleft(analyzed)

        for comp in scoring.components:
            if comp.threat_type in self.threat_totals:
                self.threat_totals[comp.threat_type] += 1

        self.traffic_samples.append(
            {
                "timestamp": now,
                "packets_per_sec": self.telemetry.current_pps(),
                "mean_entropy": packet.shannon_entropy,
                "peak_window_entropy": packet.peak_window_entropy,
                "cumulative_score": scoring.new_cumulative,
                "containment_threshold": scoring.containment_threshold,
                "anomaly_triggered": scoring.packet_score > 0,
                "containment_tripped": scoring.triggered_containment,
            }
        )

        if scoring.triggered_containment:
            reason = (
                f"{inference.predicted_class} ({packet.id} from {packet.src_ip}) "
                f"pushed cumulative risk to {scoring.new_cumulative:.1f}/{scoring.containment_threshold:.0f}"
            )
            state = self.containment.trigger_containment(
                reason=reason, actor="system:autonomous", target_ip=packet.src_ip, now=now
            )
            category = (
                "CONTAINMENT_SHADOW" if state.stage == "SHADOW_TRIP" else "CONTAINMENT_AUTONOMOUS"
            )
            self.seal_and_forward_audit(
                category=category,
                actor="system:autonomous",
                timestamp=now,
                payload={
                    "summary": reason,
                    "packet": packet.model_dump(),
                    "signals": signals.model_dump(),
                    "inference": inference.model_dump(),
                    "scoring": scoring.model_dump(),
                    "containment": state.model_dump(),
                },
            )
        elif scoring.queued_for_review:
            review_item = ManualReviewItem(
                id=f"REV-{packet.id}",
                created_at=now,
                packet=packet,
                signals=signals,
                inference=inference,
                scoring=scoring,
                status="PENDING",
            )
            self.review_queue.insert(0, review_item)
            self.review_queue = self.review_queue[:100]
            self.state_store.upsert_review_item(review_item)

            self.seal_and_forward_audit(
                category="LOW_CONFIDENCE_ALERT",
                actor="system:detector",
                timestamp=now,
                payload={
                    "summary": (
                        f"Manual review queued for {packet.id}: {inference.predicted_class} "
                        f"(+{scoring.packet_score:.1f} pts, cumulative {scoring.new_cumulative:.1f}/"
                        f"{scoring.containment_threshold:.0f})."
                    ),
                    "packet": packet.model_dump(),
                    "inference": inference.model_dump(),
                    "scoring": scoring.model_dump(),
                },
            )

        return analyzed

    def snapshot_state(self) -> Dict[str, Any]:
        return {
            "health": self.telemetry.snapshot(
                llm_mode=self.inference.last_backend_used,
                llm_endpoint_configured=bool(self.inference.endpoint),
            ).model_dump(),
            "containment": self.containment.get_state().model_dump(),
            "scoring_config": self.scorer.get_config().model_dump(),
            "cumulative_score": self.scorer.get_cumulative_score(),
            "packets": [p.model_dump() for p in self.recent_packets],
            "review_queue": [r.model_dump() for r in self.review_queue],
            "threat_totals": dict(self.threat_totals),
            "traffic_samples": list(self.traffic_samples),
            "audit_records": [r.model_dump() for r in self.vault.list_records(limit=200)],
            "vault_metrics": self.vault.get_metrics().model_dump(),
            "license": self.license.to_dict(),
            "rsi_routes": self.rsi_router.snapshot(),
            "backpressure": self.backpressure.snapshot(),
            "anchors": self.anchor_service.list_anchors(limit=10),
        }


def create_app(settings: Optional[SentinelSettings] = None) -> FastAPI:
    cfg = settings or SentinelSettings()
    runtime = SentinelRuntime(cfg)

    app = FastAPI(
        title="V-Chip Sentinel Edge API",
        version="1.0.0",
        description="Air-gapped edge network threat detection, process-safe containment, and AES-256-GCM audit ledger.",
    )
    app.state.runtime = runtime

    origins = [o.strip() for o in cfg.cors_origins.split(",") if o.strip()]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(FabricEStopError)
    async def handle_fabric_estop(_: Request, exc: FabricEStopError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_423_LOCKED,
            content={"detail": str(exc), "code": "RAFT_SLAB_ESTOP_LOCKED"},
        )

    @app.exception_handler(PermitDeniedError)
    async def handle_permit_denied(_: Request, exc: PermitDeniedError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_423_LOCKED,
            content={"detail": exc.message, "code": exc.code},
        )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next) -> Response:
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'"
        )
        return response

    role_tokens = cfg.role_tokens()

    def authenticate(
        authorization: Optional[str] = Header(default=None),
        x_api_key: Optional[str] = Header(default=None),
    ) -> Tuple[UserRole, str]:
        if not role_tokens:
            # Explicit dev/local single-user mode when no tokens are configured
            return "OPERATOR", "local:unauthenticated-dev"
        raw = x_api_key or ""
        if not raw and authorization and authorization.lower().startswith("bearer "):
            raw = authorization[7:].strip()
        for token, role in role_tokens.items():
            if hmac.compare_digest(raw, token):
                return role, f"token:{role.lower()}"  # type: ignore[return-value]
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Valid RBAC Bearer token or X-API-Key header required.",
        )

    def require_role(min_role: UserRole):
        def _dep(auth: Tuple[UserRole, str] = Depends(authenticate)) -> Tuple[UserRole, str]:
            role, actor = auth
            if ROLE_RANK[role] < ROLE_RANK[min_role]:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Role '{role}' cannot perform this action; '{min_role}' required.",
                )
            return role, actor

        return _dep

    @app.get("/api/v1/license")
    async def get_license() -> Dict[str, Any]:
        return runtime.license.to_dict()

    @app.get("/api/v1/rsi/status")
    async def get_rsi_status(
        _: Tuple[UserRole, str] = Depends(require_role("VIEWER")),
    ) -> Dict[str, Any]:
        return runtime.rsi_router.snapshot()

    @app.get("/api/v1/backpressure/status")
    async def get_backpressure_status(
        _: Tuple[UserRole, str] = Depends(require_role("VIEWER")),
    ) -> Dict[str, Any]:
        return runtime.backpressure.snapshot()

    @app.post("/api/v1/permits/issue")
    async def issue_capability_permit(
        body: IssuePermitRequest,
        auth: Tuple[UserRole, str] = Depends(require_role("OPERATOR")),
    ) -> Dict[str, Any]:
        _, actor = auth
        permit = runtime.permits.issue(
            actor=actor,
            action=body.action,
            target=body.target,
            ttl_seconds=body.ttl_seconds,
        )
        return permit.to_dict()

    @app.post("/api/v1/permits/{nonce}/revoke")
    async def revoke_capability_permit(
        nonce: str,
        _: Tuple[UserRole, str] = Depends(require_role("OPERATOR")),
    ) -> Dict[str, Any]:
        revoked = runtime.permits.revoke(nonce)
        return {"nonce": nonce, "revoked": revoked}

    def enforce_permit(
        action: PermitAction,
        permit_header: Optional[str],
        target: str = "*",
    ) -> None:
        if permit_header:
            runtime.permits.verify_and_consume(
                token=permit_header,
                expected_action=action,
                target=target,
            )
        elif cfg.require_permits:
            raise PermitDeniedError(
                "PERMIT_REQUIRED",
                f"Single-use capability permit (X-Capability-Permit) required for {action}.",
            )

    def enforce_backpressure(payload_bytes: int, multiplier: float = 1.0) -> None:
        decision = runtime.backpressure.consume(payload_bytes, multiplier=multiplier)
        if not decision.allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    f"Compute token bucket saturated (cost={decision.cost}, "
                    f"remaining={decision.remaining}/{decision.capacity})."
                ),
                headers={
                    "Retry-After": str(decision.retry_after_s),
                    "X-Compute-Bucket-Remaining": str(decision.remaining),
                },
            )

    @app.post("/api/v1/ota/verify")
    async def verify_ota(
        envelope: Dict[str, Any],
        x_capability_permit: Optional[str] = Header(default=None),
        _: Tuple[UserRole, str] = Depends(require_role("OPERATOR")),
    ) -> Dict[str, Any]:
        enforce_permit("OTA_VERIFY", x_capability_permit)
        res = verify_ota_manifest(
            envelope,
            signing_secret=cfg.ota_signing_secret or "",
            current_version="1.0.0",
        )
        if not res.verified:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=res.to_dict())
        return res.to_dict()

    @app.get("/api/v1/health", response_model=EdgeNodeHealth)
    async def get_health() -> EdgeNodeHealth:
        return runtime.telemetry.snapshot(
            llm_mode=runtime.inference.last_backend_used,
            llm_endpoint_configured=bool(runtime.inference.endpoint),
        )

    @app.get("/api/v1/auth/me")
    async def auth_me(auth: Tuple[UserRole, str] = Depends(authenticate)) -> Dict[str, Any]:
        role, actor = auth
        return {"role": role, "actor": actor, "rbac_enforced": bool(role_tokens)}

    @app.get("/api/v1/state")
    async def get_state(_: Tuple[UserRole, str] = Depends(require_role("VIEWER"))) -> Dict[str, Any]:
        return runtime.snapshot_state()

    @app.post("/api/v1/ingest")
    async def ingest_packet(
        req: IngestEventRequest,
        _: Tuple[UserRole, str] = Depends(require_role("ANALYST")),
    ) -> Dict[str, Any]:
        raw_len = len(req.payload_base64 or req.payload_text or "")
        enforce_backpressure(raw_len)
        analyzed = runtime.process_ingest(req)
        await runtime.ws_manager.broadcast(
            {"type": "packet_analyzed", "data": analyzed.model_dump(), "state": runtime.snapshot_state()}
        )
        return {"analyzed": analyzed.model_dump()}

    @app.post("/api/v1/ingest/suricata")
    async def ingest_suricata_eve(
        eve: Dict[str, Any],
        _: Tuple[UserRole, str] = Depends(require_role("ANALYST")),
    ) -> Dict[str, Any]:
        req = parse_suricata_eve_record(eve)
        enforce_backpressure(len(req.payload_base64 or req.payload_text or ""))
        analyzed = runtime.process_ingest(req)
        await runtime.ws_manager.broadcast(
            {"type": "packet_analyzed", "data": analyzed.model_dump(), "state": runtime.snapshot_state()}
        )
        return {"analyzed": analyzed.model_dump()}

    @app.post("/api/v1/ingest/pcap")
    async def ingest_pcap(
        file: UploadFile = File(...),
        _: Tuple[UserRole, str] = Depends(require_role("ANALYST")),
    ) -> Dict[str, Any]:
        raw = await file.read(runtime.effective_max_pcap_bytes + 1)
        if len(raw) > runtime.effective_max_pcap_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=(
                    f"PCAP exceeds {runtime.license.tier} tier limit "
                    f"({runtime.effective_max_pcap_bytes} bytes). Upgrade to EDGE_PILOT or INTERLOCK_ENTERPRISE for larger captures."
                ),
            )
        enforce_backpressure(len(raw), multiplier=1.2)
        try:
            events = parse_pcap_bytes(raw)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        results = [runtime.process_ingest(ev) for ev in events]
        await runtime.ws_manager.broadcast({"type": "state_sync", "state": runtime.snapshot_state()})
        return {
            "filename": file.filename,
            "packets_parsed": len(events),
            "flagged_count": sum(1 for r in results if r.scoring.disposition != "CLEAR"),
        }

    @app.patch("/api/v1/scoring/config", response_model=ScoringConfig)
    async def update_scoring_config(
        patch: ScoringConfigPatch,
        auth: Tuple[UserRole, str] = Depends(require_role("OPERATOR")),
    ) -> ScoringConfig:
        _, actor = auth
        updated = runtime.scorer.update_config(patch)
        runtime.state_store.save_scoring_config(updated)
        runtime.containment.set_autonomous_armed(updated.autonomous_containment_armed)
        runtime.vault.ingest_event(
            event_id=runtime._next_event_id(),
            category="CONFIG_UPDATED",
            actor=actor,
            payload={"summary": f"Scoring policy updated by {actor}.", "config": updated.model_dump()},
        )
        await runtime.ws_manager.broadcast({"type": "state_sync", "state": runtime.snapshot_state()})
        return updated

    @app.post("/api/v1/scoring/reset")
    async def reset_cumulative_score(
        _: Tuple[UserRole, str] = Depends(require_role("OPERATOR")),
    ) -> Dict[str, Any]:
        runtime.scorer.reset_cumulative_score()
        await runtime.ws_manager.broadcast({"type": "state_sync", "state": runtime.snapshot_state()})
        return {"cumulative_score": 0.0}

    @app.post("/api/v1/reviews/{review_id}/dismiss")
    async def dismiss_review(
        review_id: str,
        body: DismissReviewRequest,
        auth: Tuple[UserRole, str] = Depends(require_role("ANALYST")),
    ) -> Dict[str, Any]:
        _, actor = auth
        target = next((r for r in runtime.review_queue if r.id == review_id), None)
        if not target:
            raise HTTPException(status_code=404, detail=f"Review item '{review_id}' not found.")
        now = time.time()
        target.status = "DISMISSED"
        target.resolved_at = now
        target.resolved_by = actor
        target.analyst_note = body.note
        runtime.state_store.upsert_review_item(target)

        runtime.vault.ingest_event(
            event_id=runtime._next_event_id(),
            category="REVIEW_DISMISSED",
            actor=actor,
            timestamp=now,
            payload={
                "summary": f"Analyst ({actor}) dismissed review alert {target.packet.id}.",
                "packet_id": target.packet.id,
                "analyst_note": body.note,
            },
        )
        await runtime.ws_manager.broadcast({"type": "state_sync", "state": runtime.snapshot_state()})
        return {"review": target.model_dump()}

    @app.post("/api/v1/reviews/{review_id}/escalate")
    async def escalate_review(
        review_id: str,
        auth: Tuple[UserRole, str] = Depends(require_role("OPERATOR")),
    ) -> Dict[str, Any]:
        _, actor = auth
        target = next((r for r in runtime.review_queue if r.id == review_id), None)
        if not target:
            raise HTTPException(status_code=404, detail=f"Review item '{review_id}' not found.")
        now = time.time()
        target.status = "ESCALATED"
        target.resolved_at = now
        target.resolved_by = actor
        target.analyst_note = f"Escalated to containment by {actor}."
        runtime.state_store.upsert_review_item(target)

        reason = f"Operator ({actor}) escalated review alert {target.packet.id} ({target.packet.src_ip})"
        state = runtime.containment.trigger_containment(
            reason=reason, actor=actor, target_ip=target.packet.src_ip, now=now
        )
        runtime.vault.ingest_event(
            event_id=runtime._next_event_id(),
            category="CONTAINMENT_ESCALATED",
            actor=actor,
            timestamp=now,
            payload={
                "summary": reason,
                "packet": target.packet.model_dump(),
                "containment": state.model_dump(),
            },
        )
        await runtime.ws_manager.broadcast({"type": "state_sync", "state": runtime.snapshot_state()})
        return {"review": target.model_dump(), "containment": state.model_dump()}

    @app.post("/api/v1/containment/trigger", response_model=ContainmentState)
    async def trigger_manual_containment(
        body: ManualContainmentRequest,
        x_capability_permit: Optional[str] = Header(default=None),
        auth: Tuple[UserRole, str] = Depends(require_role("OPERATOR")),
    ) -> ContainmentState:
        enforce_permit("CONTAINMENT_TRIGGER", x_capability_permit, target=body.target_ip or "*")
        _, actor = auth
        now = time.time()
        state = runtime.containment.trigger_containment(
            reason=body.reason, actor=actor, target_ip=body.target_ip, now=now
        )
        runtime.vault.ingest_event(
            event_id=runtime._next_event_id(),
            category="CONTAINMENT_MANUAL",
            actor=actor,
            timestamp=now,
            payload={"summary": body.reason, "containment": state.model_dump()},
        )
        await runtime.ws_manager.broadcast({"type": "state_sync", "state": runtime.snapshot_state()})
        return state

    @app.post("/api/v1/containment/reset", response_model=ContainmentState)
    async def reset_containment(
        x_capability_permit: Optional[str] = Header(default=None),
        auth: Tuple[UserRole, str] = Depends(require_role("OPERATOR")),
    ) -> ContainmentState:
        enforce_permit("CONTAINMENT_RESET", x_capability_permit)
        _, actor = auth
        now = time.time()
        state = runtime.containment.reset_containment(actor=actor, now=now)
        runtime.scorer.reset_cumulative_score(now)
        runtime.vault.ingest_event(
            event_id=runtime._next_event_id(),
            category="CONTAINMENT_RESET",
            actor=actor,
            timestamp=now,
            payload={
                "summary": f"Containment reset and risk accumulator cleared by {actor}.",
                "containment": state.model_dump(),
            },
        )
        await runtime.ws_manager.broadcast({"type": "state_sync", "state": runtime.snapshot_state()})
        return state

    @app.get("/api/v1/reports/pilot")
    async def get_pilot_report(
        lang: str = "en-CA",
        _: Tuple[UserRole, str] = Depends(require_role("VIEWER")),
    ) -> Dict[str, Any]:
        return build_pilot_report(
            lang=lang,
            health=runtime.telemetry.snapshot(
                llm_mode=runtime.inference.last_backend_used,
                llm_endpoint_configured=bool(runtime.inference.endpoint),
            ),
            containment=runtime.containment.get_state(),
            vault_metrics=runtime.vault.get_metrics(),
            threat_totals=runtime.threat_totals,
            review_queue=runtime.review_queue,
            siem_status=runtime.siem.status_dict(),
        )

    @app.post("/api/v1/vault/verify")
    async def verify_vault_chain(
        _: Tuple[UserRole, str] = Depends(require_role("VIEWER")),
    ) -> Dict[str, Any]:
        valid, checked, err_seq = runtime.vault.verify_chain()
        return {
            "valid": valid,
            "checked_count": checked,
            "error_sequence": err_seq,
            "metrics": runtime.vault.get_metrics().model_dump(),
        }

    @app.get("/api/v1/vault/anchors")
    async def list_vault_anchors(
        _: Tuple[UserRole, str] = Depends(require_role("VIEWER")),
    ) -> Dict[str, Any]:
        return {
            "mode": runtime.anchor_service.mode,
            "anchors": runtime.anchor_service.list_anchors(limit=25),
        }

    @app.post("/api/v1/vault/anchor")
    async def anchor_vault_head(
        x_capability_permit: Optional[str] = Header(default=None),
        _: Tuple[UserRole, str] = Depends(require_role("OPERATOR")),
    ) -> Dict[str, Any]:
        enforce_permit("VAULT_ANCHOR", x_capability_permit)
        metrics = runtime.vault.get_metrics()
        slsa_digest: Optional[str] = None
        slsa_path = Path(__file__).resolve().parent.parent / "releases" / "slsa-provenance-v1.1.json"
        if slsa_path.exists():
            try:
                import json as _json

                slsa_doc = _json.loads(slsa_path.read_text(encoding="utf-8"))
                subjects = slsa_doc.get("subject") or []
                if subjects:
                    slsa_digest = subjects[0].get("digest", {}).get("sha256")
            except Exception:
                slsa_digest = None

        receipt = runtime.anchor_service.anchor_head(
            vault_sequence=metrics.total_ingested,
            vault_head_hash=metrics.last_record_hash,
            slsa_digest=slsa_digest,
        )
        return {"anchor": receipt.to_dict()}

    @app.post("/api/v1/vault/decrypt")
    async def decrypt_vault(
        body: VaultDecryptRequest,
        _: Tuple[UserRole, str] = Depends(require_role("ANALYST")),
    ) -> Dict[str, Any]:
        try:
            records = runtime.vault.decrypt_records(body.passphrase, limit=body.limit)
            return {"decrypted": records}
        except InvalidTag as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="AES-256-GCM authentication failed. Invalid vault passphrase or tampered ciphertext.",
            ) from exc

    @app.websocket("/ws/telemetry")
    async def ws_telemetry(ws: WebSocket) -> None:
        if role_tokens:
            token = ws.query_params.get("token") or ""
            if not any(hmac.compare_digest(token, t) for t in role_tokens):
                await ws.close(code=1008, reason="Unauthorized")
                return
        await runtime.ws_manager.connect(ws)
        try:
            await ws.send_json({"type": "state_sync", "state": runtime.snapshot_state()})
            while True:
                # Periodic heartbeat / host health push every 3s while also accepting client pings
                try:
                    await asyncio.wait_for(ws.receive_text(), timeout=3.0)
                except asyncio.TimeoutError:
                    await ws.send_json(
                        {
                            "type": "health_tick",
                            "health": runtime.telemetry.snapshot(
                                llm_mode=runtime.inference.last_backend_used,
                                llm_endpoint_configured=bool(runtime.inference.endpoint),
                            ).model_dump(),
                            "cumulative_score": runtime.scorer.get_cumulative_score(),
                        }
                    )
        except WebSocketDisconnect:
            runtime.ws_manager.disconnect(ws)

    # Serve built React client UI in single-appliance production mode if dist/ exists
    dist_dir = Path(__file__).resolve().parent.parent / "dist"
    if dist_dir.exists():
        app.mount("/", StaticFiles(directory=str(dist_dir), html=True), name="frontend")

    return app


def main() -> None:
    import uvicorn

    cfg = SentinelSettings()
    uvicorn.run(create_app(cfg), host="127.0.0.1", port=cfg.port)


if __name__ == "__main__":
    main()
