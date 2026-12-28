"""Canonical Pydantic data models shared across detection, containment, vault, and API."""

from __future__ import annotations

from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field

ThreatClass = Literal[
    "BENIGN",
    "SIGNATURE_COLLISION",
    "REPLAY_ATTEMPT",
    "OBFUSCATED_STREAM",
    "ENTROPY_ANOMALY",
    "NOP_PADDING",
    "HEADER_DRIFT",
]

ThreatDisposition = Literal["CLEAR", "MANUAL_REVIEW", "CONTAINMENT_TRIGGERED"]
ContainmentStage = Literal["NOMINAL", "SHADOW_TRIP", "CONTAINED"]
ContainmentDriverType = Literal["SHADOW", "WEBHOOK", "FIREWALL"]
ReviewStatus = Literal["PENDING", "DISMISSED", "ESCALATED"]
UserRole = Literal["VIEWER", "ANALYST", "OPERATOR"]

AuditEventCategory = Literal[
    "CONTAINMENT_AUTONOMOUS",
    "CONTAINMENT_MANUAL",
    "CONTAINMENT_ESCALATED",
    "CONTAINMENT_SHADOW",
    "LOW_CONFIDENCE_ALERT",
    "CONTAINMENT_RESET",
    "REVIEW_DISMISSED",
    "CONFIG_UPDATED",
]


class IngestEventRequest(BaseModel):
    """Real telemetry/packet payload submitted via REST, Suricata/Zeek collector, or PCAP adapter."""

    packet_id: Optional[str] = Field(default=None, max_length=128)
    src_ip: str = Field(..., min_length=1, max_length=64)
    dst_ip: str = Field(..., min_length=1, max_length=64)
    src_port: int = Field(default=0, ge=0, le=65535)
    dst_port: int = Field(default=0, ge=0, le=65535)
    protocol: str = Field(default="ModbusTCP", min_length=1, max_length=32)
    payload_base64: Optional[str] = None
    payload_text: Optional[str] = None
    signature: str = Field(default="", max_length=128)
    nonce: str = Field(default="", max_length=128)
    ttl: int = Field(default=64, ge=0, le=255)
    clock_skew_ms: int = Field(default=0)
    flags: List[str] = Field(default_factory=list)
    timestamp: Optional[float] = None
    source_adapter: str = Field(default="http-ingest", max_length=64)


class PacketRecord(BaseModel):
    id: str
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    nonce: str
    ttl: int
    flags: List[str]
    signature: str
    payload_digest: str
    payload_length: int
    payload_hex_preview: str
    shannon_entropy: float
    peak_window_entropy: float
    printable_ratio: float
    chi_square_uniformity: float
    baseline_mean: float
    z_score: float
    entropy_histogram: List[float]
    clock_skew_ms: int
    source_adapter: str


class DetectorSignals(BaseModel):
    signature_collision: bool
    colliding_packet_id: Optional[str] = None
    replay_attempt: bool
    replayed_packet_id: Optional[str] = None
    entropy_out_of_bounds: bool
    embedded_obfuscation: bool
    low_entropy_padding: bool
    entropy_deviation: float
    header_drift: bool


class InferenceFeatureWeight(BaseModel):
    feature: str
    category: Literal["HEADER", "ENTROPY", "CRYPTO", "TEMPORAL"]
    weight: float


class InferenceResult(BaseModel):
    backend: str  # e.g., "ollama:llama3.2:3b" or "statistical:deterministic-v1"
    predicted_class: ThreatClass
    confidence: float
    probabilities: Dict[str, float]
    features: List[InferenceFeatureWeight]
    latency_ms: float
    rationale: str


class ThreatWeights(BaseModel):
    SIGNATURE_COLLISION: float = 72.0
    REPLAY_ATTEMPT: float = 60.0
    OBFUSCATED_STREAM: float = 58.0
    ENTROPY_ANOMALY: float = 48.0
    NOP_PADDING: float = 44.0
    HEADER_DRIFT: float = 28.0


class ScoringConfig(BaseModel):
    weights: ThreatWeights = Field(default_factory=ThreatWeights)
    containment_threshold: float = Field(default=100.0, ge=20.0, le=250.0)
    manual_review_floor: float = Field(default=15.0, ge=1.0, le=100.0)
    low_confidence_max: float = Field(default=0.78, ge=0.1, le=1.0)
    decay_per_second: float = Field(default=3.5, ge=0.0, le=50.0)
    autonomous_containment_armed: bool = False  # Safe default: Shadow / Operator-Gated
    entropy_ceiling: float = Field(default=7.25, ge=5.0, le=7.99)


class ScoringConfigPatch(BaseModel):
    weights: Optional[ThreatWeights] = None
    containment_threshold: Optional[float] = Field(default=None, ge=20.0, le=250.0)
    manual_review_floor: Optional[float] = Field(default=None, ge=1.0, le=100.0)
    low_confidence_max: Optional[float] = Field(default=None, ge=0.1, le=1.0)
    decay_per_second: Optional[float] = Field(default=None, ge=0.0, le=50.0)
    autonomous_containment_armed: Optional[bool] = None
    entropy_ceiling: Optional[float] = Field(default=None, ge=5.0, le=7.99)


class ScoreComponent(BaseModel):
    threat_type: str
    base_weight: float
    confidence_factor: float
    weighted_score: float


class PacketScoreEvaluation(BaseModel):
    packet_score: float
    previous_cumulative: float
    new_cumulative: float
    containment_threshold: float
    components: List[ScoreComponent]
    disposition: ThreatDisposition
    triggered_containment: bool
    queued_for_review: bool
    summary: str


class AnalyzedPacket(BaseModel):
    packet: PacketRecord
    signals: DetectorSignals
    inference: InferenceResult
    scoring: PacketScoreEvaluation


class ManualReviewItem(BaseModel):
    id: str
    created_at: float
    packet: PacketRecord
    signals: DetectorSignals
    inference: InferenceResult
    scoring: PacketScoreEvaluation
    status: ReviewStatus = "PENDING"
    resolved_at: Optional[float] = None
    resolved_by: Optional[str] = None
    analyst_note: Optional[str] = None


class ContainmentActionLog(BaseModel):
    step: str
    timestamp: float
    elapsed_us: int
    status: Literal["EXECUTED", "SHADOW_ONLY", "FAILED"]
    detail: str


class ContainmentState(BaseModel):
    stage: ContainmentStage
    driver: ContainmentDriverType
    autonomous_armed: bool
    active_blocks: List[str]
    trip_count: int
    last_trip_reason: Optional[str] = None
    last_trip_at: Optional[float] = None
    last_actor: Optional[str] = None
    action_log: List[ContainmentActionLog]


class NetworkInterfaceStat(BaseModel):
    name: str
    is_up: bool
    speed_mbps: int
    bytes_recv: int
    bytes_sent: int
    packets_recv: int
    packets_sent: int
    dropin: int
    dropout: int


class EdgeNodeHealth(BaseModel):
    node_id: str
    site_name: str
    hostname: str
    platform: str
    uptime_seconds: float
    cpu_percent: float
    memory_percent: float
    memory_used_mb: float
    memory_total_mb: float
    llm_mode: str
    llm_endpoint_configured: bool
    ingest_packets_total: int
    ingest_packets_per_sec: float
    interfaces: List[NetworkInterfaceStat]


class EncryptedAuditRecord(BaseModel):
    id: str
    sequence: int
    timestamp: float
    category: AuditEventCategory
    severity: Literal["INFO", "WARNING", "CRITICAL"]
    actor: str
    algorithm: Literal["AES-256-GCM"]
    iv_base64: str
    ciphertext_base64: str
    plaintext_bytes: int
    encryption_ms: float
    prev_hash: str
    record_hash: str


class AuditVaultMetrics(BaseModel):
    total_ingested: int
    total_containment_events: int
    total_review_alerts: int
    total_bytes_sealed: int
    avg_encryption_ms: float
    last_record_hash: str
    chain_verified: bool
    chain_error_sequence: Optional[int] = None
    storage_backend: str
    key_source: str
