/**
 * Live REST + WebSocket client for the V-Chip Sentinel FastAPI edge backend.
 * Zero synthetic/mock data: all telemetry, containment, and vault state come from the server.
 */

export type ThreatClass =
  | 'BENIGN'
  | 'SIGNATURE_COLLISION'
  | 'REPLAY_ATTEMPT'
  | 'OBFUSCATED_STREAM'
  | 'ENTROPY_ANOMALY'
  | 'NOP_PADDING'
  | 'HEADER_DRIFT';

export type ThreatDisposition = 'CLEAR' | 'MANUAL_REVIEW' | 'CONTAINMENT_TRIGGERED';
export type ContainmentStage = 'NOMINAL' | 'SHADOW_TRIP' | 'CONTAINED';
export type ContainmentDriverType = 'SHADOW' | 'WEBHOOK' | 'FIREWALL';
export type ReviewStatus = 'PENDING' | 'DISMISSED' | 'ESCALATED';
export type UserRole = 'VIEWER' | 'ANALYST' | 'OPERATOR';

export interface PacketRecord {
  id: string;
  timestamp: number;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  nonce: string;
  ttl: number;
  flags: string[];
  signature: string;
  payload_digest: string;
  payload_length: number;
  payload_hex_preview: string;
  shannon_entropy: number;
  peak_window_entropy: number;
  printable_ratio: number;
  chi_square_uniformity: number;
  baseline_mean: number;
  z_score: number;
  entropy_histogram: number[];
  clock_skew_ms: number;
  source_adapter: string;
}

export interface DetectorSignals {
  signature_collision: boolean;
  colliding_packet_id: string | null;
  replay_attempt: boolean;
  replayed_packet_id: string | null;
  entropy_out_of_bounds: boolean;
  embedded_obfuscation: boolean;
  low_entropy_padding: boolean;
  entropy_deviation: number;
  header_drift: boolean;
}

export interface InferenceFeatureWeight {
  feature: string;
  category: 'HEADER' | 'ENTROPY' | 'CRYPTO' | 'TEMPORAL';
  weight: number;
}

export interface InferenceResult {
  backend: string;
  predicted_class: ThreatClass;
  confidence: number;
  probabilities: Record<string, number>;
  features: InferenceFeatureWeight[];
  latency_ms: number;
  rationale: string;
}

export interface ThreatWeights {
  SIGNATURE_COLLISION: number;
  REPLAY_ATTEMPT: number;
  OBFUSCATED_STREAM: number;
  ENTROPY_ANOMALY: number;
  NOP_PADDING: number;
  HEADER_DRIFT: number;
}

export interface ScoringConfig {
  weights: ThreatWeights;
  containment_threshold: number;
  manual_review_floor: number;
  low_confidence_max: number;
  decay_per_second: number;
  autonomous_containment_armed: boolean;
  entropy_ceiling: number;
}

export interface ScoreComponent {
  threat_type: string;
  base_weight: number;
  confidence_factor: number;
  weighted_score: number;
}

export interface PacketScoreEvaluation {
  packet_score: number;
  previous_cumulative: number;
  new_cumulative: number;
  containment_threshold: number;
  components: ScoreComponent[];
  disposition: ThreatDisposition;
  triggered_containment: boolean;
  queued_for_review: boolean;
  summary: string;
}

export interface AnalyzedPacket {
  packet: PacketRecord;
  signals: DetectorSignals;
  inference: InferenceResult;
  scoring: PacketScoreEvaluation;
}

export interface ManualReviewItem {
  id: string;
  created_at: number;
  packet: PacketRecord;
  signals: DetectorSignals;
  inference: InferenceResult;
  scoring: PacketScoreEvaluation;
  status: ReviewStatus;
  resolved_at?: number | null;
  resolved_by?: string | null;
  analyst_note?: string | null;
}

export interface ContainmentActionLog {
  step: string;
  timestamp: number;
  elapsed_us: number;
  status: 'EXECUTED' | 'SHADOW_ONLY' | 'FAILED';
  detail: string;
}

export interface ContainmentState {
  stage: ContainmentStage;
  driver: ContainmentDriverType;
  autonomous_armed: boolean;
  active_blocks: string[];
  trip_count: number;
  last_trip_reason: string | null;
  last_trip_at: number | null;
  last_actor: string | null;
  action_log: ContainmentActionLog[];
}

export interface NetworkInterfaceStat {
  name: string;
  is_up: boolean;
  speed_mbps: number;
  bytes_recv: number;
  bytes_sent: number;
  packets_recv: number;
  packets_sent: number;
  dropin: number;
  dropout: number;
}

export interface EdgeNodeHealth {
  node_id: string;
  site_name: string;
  hostname: string;
  platform: string;
  uptime_seconds: number;
  cpu_percent: number;
  memory_percent: number;
  memory_used_mb: number;
  memory_total_mb: number;
  llm_mode: string;
  llm_endpoint_configured: boolean;
  ingest_packets_total: number;
  ingest_packets_per_sec: number;
  interfaces: NetworkInterfaceStat[];
}

export interface EncryptedAuditRecord {
  id: string;
  sequence: number;
  timestamp: number;
  category: string;
  severity: 'INFO' | 'WARNING' | 'CRITICAL';
  actor: string;
  algorithm: 'AES-256-GCM';
  iv_base64: string;
  ciphertext_base64: string;
  plaintext_bytes: number;
  encryption_ms: number;
  prev_hash: string;
  record_hash: string;
}

export interface AuditVaultMetrics {
  total_ingested: number;
  total_containment_events: number;
  total_review_alerts: number;
  total_bytes_sealed: number;
  avg_encryption_ms: number;
  last_record_hash: string;
  chain_verified: boolean;
  chain_error_sequence: number | null;
  storage_backend: string;
  key_source: string;
}

export interface TrafficSample {
  timestamp: number;
  packets_per_sec: number;
  mean_entropy: number;
  peak_window_entropy: number;
  cumulative_score: number;
  containment_threshold: number;
  anomaly_triggered: boolean;
  containment_tripped: boolean;
}

export interface LicenseInfo {
  tier: 'COMMUNITY' | 'EDGE_PILOT' | 'INTERLOCK_ENTERPRISE';
  org_name: string;
  valid: boolean;
  expires_at: number | null;
  reason: string;
  limits: {
    max_pcap_bytes: number;
    allow_local_llm: boolean;
    allow_siem_forwarding: boolean;
    allow_pcap_watcher: boolean;
    allow_pilot_report: boolean;
    allow_active_containment: boolean;
    allow_raft_slab_offload: boolean;
  };
}

export interface SentinelStateSnapshot {
  health: EdgeNodeHealth;
  containment: ContainmentState;
  scoring_config: ScoringConfig;
  cumulative_score: number;
  packets: AnalyzedPacket[];
  review_queue: ManualReviewItem[];
  threat_totals: Record<string, number>;
  traffic_samples: TrafficSample[];
  audit_records: EncryptedAuditRecord[];
  vault_metrics: AuditVaultMetrics;
  license?: LicenseInfo;
}

export interface AuthSession {
  role: UserRole;
  actor: string;
  rbac_enforced: boolean;
}

export interface IngestPayloadInput {
  src_ip: string;
  dst_ip: string;
  src_port?: number;
  dst_port?: number;
  protocol: string;
  payload_text?: string;
  payload_base64?: string;
  signature?: string;
  nonce?: string;
  ttl?: number;
  clock_skew_ms?: number;
}

export class SentinelApiClient {
  private token: string;

  constructor(token = '') {
    this.token = token;
  }

  public setToken(token: string): void {
    this.token = token.trim();
  }

  private headers(extra: Record<string, string> = {}): Record<string, string> {
    const h: Record<string, string> = { ...extra };
    if (this.token) {
      h['X-API-Key'] = this.token;
    }
    return h;
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const res = await fetch(path, {
      ...init,
      headers: this.headers(init.headers as Record<string, string> | undefined),
    });
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body?.detail) detail = String(body.detail);
      } catch {
        // fallback to status
      }
      throw new Error(detail);
    }
    return (await res.json()) as T;
  }

  public getAuthMe(): Promise<AuthSession> {
    return this.request<AuthSession>('/api/v1/auth/me');
  }

  public getState(): Promise<SentinelStateSnapshot> {
    return this.request<SentinelStateSnapshot>('/api/v1/state');
  }

  public ingestEvent(input: IngestPayloadInput): Promise<{ analyzed: AnalyzedPacket }> {
    return this.request('/api/v1/ingest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    });
  }

  public async uploadPcap(
    file: File
  ): Promise<{ filename: string; packets_parsed: number; flagged_count: number }> {
    const form = new FormData();
    form.append('file', file);
    return this.request('/api/v1/ingest/pcap', {
      method: 'POST',
      body: form,
    });
  }

  public updateScoringConfig(patch: Partial<ScoringConfig>): Promise<ScoringConfig> {
    return this.request('/api/v1/scoring/config', {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    });
  }

  public resetCumulativeScore(): Promise<{ cumulative_score: number }> {
    return this.request('/api/v1/scoring/reset', { method: 'POST' });
  }

  public dismissReview(reviewId: string, note: string): Promise<{ review: ManualReviewItem }> {
    return this.request(`/api/v1/reviews/${encodeURIComponent(reviewId)}/dismiss`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note }),
    });
  }

  public escalateReview(
    reviewId: string
  ): Promise<{ review: ManualReviewItem; containment: ContainmentState }> {
    return this.request(`/api/v1/reviews/${encodeURIComponent(reviewId)}/escalate`, {
      method: 'POST',
    });
  }

  public triggerContainment(reason: string, targetIp?: string): Promise<ContainmentState> {
    return this.request('/api/v1/containment/trigger', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason, target_ip: targetIp || null }),
    });
  }

  public resetContainment(): Promise<ContainmentState> {
    return this.request('/api/v1/containment/reset', { method: 'POST' });
  }

  public getPilotReport(
    lang: 'en-CA' | 'fr-CA' = 'en-CA'
  ): Promise<{ report: Record<string, unknown>; markdown: string }> {
    return this.request(`/api/v1/reports/pilot?lang=${encodeURIComponent(lang)}`);
  }

  public anchorVault(): Promise<{
    anchor: {
      anchor_id: string;
      mode: string;
      status: string;
      chain_network: string;
      memo_payload: string;
      tx_signature: string | null;
      blockhash: string | null;
      detail: string;
    };
  }> {
    return this.request('/api/v1/vault/anchor', { method: 'POST' });
  }

  public verifyVault(): Promise<{
    valid: boolean;
    checked_count: number;
    error_sequence: number | null;
    metrics: AuditVaultMetrics;
  }> {
    return this.request('/api/v1/vault/verify', { method: 'POST' });
  }

  public decryptVault(
    passphrase: string
  ): Promise<{ decrypted: Record<string, Record<string, unknown>> }> {
    return this.request('/api/v1/vault/decrypt', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passphrase }),
    });
  }

  public connectWebSocket(
    onMessage: (msg: {
      type: string;
      state?: SentinelStateSnapshot;
      health?: EdgeNodeHealth;
      cumulative_score?: number;
    }) => void,
    onStatusChange: (connected: boolean) => void
  ): WebSocket {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const query = this.token ? `?token=${encodeURIComponent(this.token)}` : '';
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/telemetry${query}`);
    ws.onopen = () => onStatusChange(true);
    ws.onclose = () => onStatusChange(false);
    ws.onerror = () => onStatusChange(false);
    ws.onmessage = (ev) => {
      try {
        onMessage(JSON.parse(ev.data));
      } catch {
        // ignore malformed frames
      }
    };
    return ws;
  }
}
