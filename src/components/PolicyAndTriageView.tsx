import React, { useState } from 'react';
import { Check, OctagonAlert, RotateCcw, Send, SlidersHorizontal, Upload } from 'lucide-react';
import type {
  IngestPayloadInput,
  ManualReviewItem,
  ReviewStatus,
  ScoringConfig,
  UserRole,
} from '../api/sentinelClient';

interface PolicyAndTriageViewProps {
  config: ScoringConfig;
  cumulativeScore: number;
  reviewQueue: ManualReviewItem[];
  role: UserRole;
  onUpdateConfig: (patch: Partial<ScoringConfig>) => Promise<void>;
  onResetCumulativeScore: () => Promise<void>;
  onIngestEvent: (input: IngestPayloadInput) => Promise<void>;
  onUploadPcap: (file: File) => Promise<{ filename: string; packets_parsed: number; flagged_count: number }>;
  onDismissReview: (id: string, note: string) => Promise<void>;
  onEscalateReview: (id: string) => Promise<void>;
}

export const PolicyAndTriageView: React.FC<PolicyAndTriageViewProps> = ({
  config,
  cumulativeScore,
  reviewQueue,
  role,
  onUpdateConfig,
  onResetCumulativeScore,
  onIngestEvent,
  onUploadPcap,
  onDismissReview,
  onEscalateReview,
}) => {
  const [reviewFilter, setReviewFilter] = useState<'ALL' | ReviewStatus>('PENDING');
  const [protocol, setProtocol] = useState('ModbusTCP');
  const [srcIp, setSrcIp] = useState('');
  const [dstIp, setDstIp] = useState('');
  const [signature, setSignature] = useState('');
  const [nonce, setNonce] = useState('');
  const [payloadText, setPayloadText] = useState('');
  const [ingestFeedback, setIngestFeedback] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const canAnalyze = role === 'ANALYST' || role === 'OPERATOR';
  const canOperate = role === 'OPERATOR';

  const filteredReviews = reviewQueue.filter((item) =>
    reviewFilter === 'ALL' ? true : item.status === reviewFilter
  );
  const pendingCount = reviewQueue.filter((i) => i.status === 'PENDING').length;

  const handleIngestSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!srcIp.trim() || !dstIp.trim()) return;
    setIsSubmitting(true);
    setIngestFeedback(null);
    try {
      await onIngestEvent({
        src_ip: srcIp.trim(),
        dst_ip: dstIp.trim(),
        protocol,
        payload_text: payloadText,
        signature: signature.trim(),
        nonce: nonce.trim(),
      });
      setIngestFeedback('Event submitted to edge detection pipeline.');
    } catch (err) {
      setIngestFeedback(err instanceof Error ? err.message : 'Ingest failed.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handlePcapChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setIsSubmitting(true);
    setIngestFeedback(null);
    try {
      const res = await onUploadPcap(file);
      setIngestFeedback(
        `Parsed ${res.packets_parsed} packets from ${res.filename} (${res.flagged_count} flagged).`
      );
    } catch (err) {
      setIngestFeedback(err instanceof Error ? err.message : 'PCAP upload failed.');
    } finally {
      setIsSubmitting(false);
      e.target.value = '';
    }
  };

  const weightFields: Array<{
    key: keyof ScoringConfig['weights'];
    label: string;
    description: string;
  }> = [
    {
      key: 'SIGNATURE_COLLISION',
      label: 'Signature Collision',
      description: 'Identical signature across divergent payload SHA-256 digests',
    },
    {
      key: 'REPLAY_ATTEMPT',
      label: 'Replay Attempt',
      description: 'Reused nonce across distinct frames',
    },
    {
      key: 'OBFUSCATED_STREAM',
      label: 'Embedded Obfuscation',
      description: 'Sliding-window entropy spike hidden inside plaintext frame',
    },
    {
      key: 'ENTROPY_ANOMALY',
      label: 'Full-Frame Entropy Anomaly',
      description: 'Overall Shannon entropy above protocol baseline ceiling',
    },
    {
      key: 'NOP_PADDING',
      label: 'NOP / Padding Sled',
      description: 'Anomalously low entropy (< 1.85 b/B) on >= 64B frames',
    },
    {
      key: 'HEADER_DRIFT',
      label: 'Header & Clock Drift',
      description: 'Abnormal TTL or timestamp skew outside tolerance',
    },
  ];

  const riskPercent = Math.min(
    100,
    Math.round((cumulativeScore / Math.max(1, config.containment_threshold)) * 100)
  );

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* Weighted Anomaly Scoring Policy */}
        <section className="lg:col-span-7 bg-[#111620] border border-[#1E2736] rounded-md p-5">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-[#1E2736]">
            <div>
              <h1 className="text-base font-semibold text-slate-100 flex items-center gap-2">
                <SlidersHorizontal className="w-4 h-4 text-sky-400" aria-hidden="true" />
                <span>Detection Policy &amp; Risk Accumulator</span>
              </h1>
              <p className="text-xs text-slate-400 mt-0.5">
                {canOperate
                  ? 'Changes are persisted to the edge node and recorded in the encrypted audit vault'
                  : 'Read-only view (OPERATOR role required to modify containment policy)'}
              </p>
            </div>
            <button
              type="button"
              disabled={!canOperate}
              onClick={() => void onResetCumulativeScore()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-[#1E2736] bg-[#0A0D12] text-slate-200 hover:bg-slate-800 disabled:opacity-45 transition-colors"
            >
              <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Reset Risk Score</span>
            </button>
          </div>

          <div className="mt-4 p-3 bg-[#0A0D12] border border-[#1E2736] rounded-sm">
            <div className="flex items-baseline justify-between text-xs mb-1.5">
              <span className="text-slate-300 font-medium">Live Cumulative Risk Accumulator</span>
              <span className="font-mono tabular-nums text-slate-100 font-semibold">
                {cumulativeScore.toFixed(1)} / {config.containment_threshold} pts ({riskPercent}%)
              </span>
            </div>
            <div className="h-2.5 bg-[#111620] rounded-xs overflow-hidden">
              <div
                className={`h-full transition-all duration-150 ${
                  riskPercent >= 100
                    ? 'bg-rose-500'
                    : riskPercent >= 60
                      ? 'bg-amber-400'
                      : 'bg-sky-400'
                }`}
                style={{ width: `${riskPercent}%` }}
              />
            </div>
            <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
              <span>Review Floor: ≥ {config.manual_review_floor} pts</span>
              <span>Confidence Hold: &lt; {(config.low_confidence_max * 100).toFixed(0)}%</span>
              <span>Decay: -{config.decay_per_second.toFixed(1)} pts/s</span>
            </div>
          </div>

          <div className="mt-4 grid grid-cols-1 sm:grid-cols-2 gap-4">
            {weightFields.map((field) => (
              <div key={field.key} className="space-y-1">
                <div className="flex items-baseline justify-between gap-2">
                  <label htmlFor={`w-${field.key}`} className="text-xs font-medium text-slate-200">
                    {field.label}
                  </label>
                  <span className="text-xs font-mono tabular-nums text-sky-400 font-semibold">
                    {config.weights[field.key]} pts
                  </span>
                </div>
                <input
                  id={`w-${field.key}`}
                  type="range"
                  disabled={!canOperate}
                  min={10}
                  max={100}
                  step={2}
                  value={config.weights[field.key]}
                  onChange={(e) =>
                    void onUpdateConfig({
                      weights: {
                        ...config.weights,
                        [field.key]: Number(e.target.value),
                      },
                    })
                  }
                  className="w-full accent-sky-400 disabled:opacity-45"
                />
                <p className="text-[11px] text-slate-500">{field.description}</p>
              </div>
            ))}
          </div>

          <div className="mt-5 pt-4 border-t border-[#1E2736] grid grid-cols-1 sm:grid-cols-3 gap-4">
            <div className="space-y-1">
              <div className="flex justify-between text-xs">
                <label htmlFor="c-thresh" className="text-slate-200 font-medium">
                  Containment Threshold
                </label>
                <span className="font-mono text-rose-400">{config.containment_threshold} pts</span>
              </div>
              <input
                id="c-thresh"
                type="range"
                disabled={!canOperate}
                min={40}
                max={220}
                step={5}
                value={config.containment_threshold}
                onChange={(e) =>
                  void onUpdateConfig({ containment_threshold: Number(e.target.value) })
                }
                className="w-full accent-rose-500 disabled:opacity-45"
              />
            </div>
            <div className="space-y-1">
              <div className="flex justify-between text-xs">
                <label htmlFor="c-ceil" className="text-slate-200 font-medium">
                  Entropy Ceiling
                </label>
                <span className="font-mono text-sky-400">{config.entropy_ceiling.toFixed(2)} b</span>
              </div>
              <input
                id="c-ceil"
                type="range"
                disabled={!canOperate}
                min={5.5}
                max={7.9}
                step={0.05}
                value={config.entropy_ceiling}
                onChange={(e) =>
                  void onUpdateConfig({ entropy_ceiling: Number(e.target.value) })
                }
                className="w-full accent-sky-400 disabled:opacity-45"
              />
            </div>
            <div className="space-y-1">
              <div className="flex justify-between text-xs">
                <label htmlFor="c-decay" className="text-slate-200 font-medium">
                  Decay Rate
                </label>
                <span className="font-mono text-slate-300">{config.decay_per_second.toFixed(1)}/s</span>
              </div>
              <input
                id="c-decay"
                type="range"
                disabled={!canOperate}
                min={0.5}
                max={12}
                step={0.5}
                value={config.decay_per_second}
                onChange={(e) =>
                  void onUpdateConfig({ decay_per_second: Number(e.target.value) })
                }
                className="w-full accent-slate-400 disabled:opacity-45"
              />
            </div>
          </div>

          <div className="mt-4 pt-3 border-t border-[#1E2736] flex items-center justify-between gap-4">
            <div>
              <span className="text-xs font-medium text-slate-200 block">
                Autonomous Containment Interlock
              </span>
              <span className="text-[11px] text-slate-400">
                Keep unchecked for process-safe Shadow / Operator-Gated mode (recommended for OT pilots).
              </span>
            </div>
            <label className="inline-flex items-center gap-2 text-xs font-mono text-slate-200 shrink-0">
              <input
                type="checkbox"
                disabled={!canOperate}
                checked={config.autonomous_containment_armed}
                onChange={(e) =>
                  void onUpdateConfig({ autonomous_containment_armed: e.target.checked })
                }
                className="w-4 h-4 accent-sky-400 disabled:opacity-45"
              />
              <span>{config.autonomous_containment_armed ? 'Armed' : 'Shadow / Gated'}</span>
            </label>
          </div>
        </section>

        {/* Real Telemetry & PCAP Ingestion Panel */}
        <section className="lg:col-span-5 bg-[#111620] border border-[#1E2736] rounded-md p-5 space-y-4">
          <div className="pb-3 border-b border-[#1E2736]">
            <h2 className="text-base font-semibold text-slate-100">
              Live Telemetry &amp; PCAP Ingestion
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Upload a real Wireshark/tcpdump <span className="font-mono">.pcap</span> capture or submit a live event to <span className="font-mono">POST /api/v1/ingest</span>
            </p>
          </div>

          {/* PCAP Upload */}
          <div className="p-3 bg-[#0A0D12] border border-[#1E2736] rounded-sm flex items-center justify-between gap-3">
            <div className="text-xs">
              <div className="font-medium text-slate-200">Analyze Real PCAP Capture</div>
              <div className="text-slate-500 mt-0.5">Parses Ethernet/IPv4/TCP/UDP payloads server-side</div>
            </div>
            <label
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-sky-500/40 bg-sky-500/10 text-sky-300 hover:bg-sky-500/20 cursor-pointer shrink-0 ${
                !canAnalyze || isSubmitting ? 'opacity-45 pointer-events-none' : ''
              }`}
            >
              <Upload className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Upload .pcap</span>
              <input
                type="file"
                accept=".pcap,.cap"
                onChange={handlePcapChange}
                className="sr-only"
              />
            </label>
          </div>

          {/* Manual Real Event Submission */}
          <form onSubmit={handleIngestSubmit} className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="ing-src" className="block text-xs text-slate-300 mb-1">
                  Source IP
                </label>
                <input
                  id="ing-src"
                  type="text"
                  required
                  value={srcIp}
                  onChange={(e) => setSrcIp(e.target.value)}
                  placeholder="e.g. 192.168.10.42"
                  className="w-full bg-[#0A0D12] border border-[#1E2736] rounded-md px-3 py-1.5 text-xs font-mono text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="ing-dst" className="block text-xs text-slate-300 mb-1">
                  Destination IP
                </label>
                <input
                  id="ing-dst"
                  type="text"
                  required
                  value={dstIp}
                  onChange={(e) => setDstIp(e.target.value)}
                  placeholder="e.g. 10.0.1.10"
                  className="w-full bg-[#0A0D12] border border-[#1E2736] rounded-md px-3 py-1.5 text-xs font-mono text-slate-100"
                />
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div>
                <label htmlFor="ing-proto" className="block text-xs text-slate-300 mb-1">
                  Protocol
                </label>
                <select
                  id="ing-proto"
                  value={protocol}
                  onChange={(e) => setProtocol(e.target.value)}
                  className="w-full bg-[#0A0D12] border border-[#1E2736] rounded-md px-2 py-1.5 text-xs font-mono text-slate-100"
                >
                  <option value="ModbusTCP">ModbusTCP</option>
                  <option value="DNP3">DNP3</option>
                  <option value="OPC-UA">OPC-UA</option>
                  <option value="V-Link">V-Link</option>
                  <option value="gRPC">gRPC</option>
                  <option value="TLS-1.3">TLS-1.3</option>
                  <option value="SSH">SSH</option>
                </select>
              </div>
              <div>
                <label htmlFor="ing-sig" className="block text-xs text-slate-300 mb-1">
                  Signature (opt)
                </label>
                <input
                  id="ing-sig"
                  type="text"
                  value={signature}
                  onChange={(e) => setSignature(e.target.value)}
                  placeholder="MAC / Sig"
                  className="w-full bg-[#0A0D12] border border-[#1E2736] rounded-md px-2 py-1.5 text-xs font-mono text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="ing-nonce" className="block text-xs text-slate-300 mb-1">
                  Nonce (opt)
                </label>
                <input
                  id="ing-nonce"
                  type="text"
                  value={nonce}
                  onChange={(e) => setNonce(e.target.value)}
                  placeholder="Nonce"
                  className="w-full bg-[#0A0D12] border border-[#1E2736] rounded-md px-2 py-1.5 text-xs font-mono text-slate-100"
                />
              </div>
            </div>

            <div>
              <label htmlFor="ing-payload" className="block text-xs text-slate-300 mb-1">
                Payload (UTF-8 text for real entropy &amp; sliding-window analysis)
              </label>
              <textarea
                id="ing-payload"
                rows={2}
                value={payloadText}
                onChange={(e) => setPayloadText(e.target.value)}
                placeholder="Paste raw frame text or JSON payload..."
                className="w-full bg-[#0A0D12] border border-[#1E2736] rounded-md px-3 py-1.5 text-xs font-mono text-slate-100"
              />
            </div>

            <button
              type="submit"
              disabled={!canAnalyze || isSubmitting}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium rounded-md bg-sky-500 text-slate-950 hover:bg-sky-400 disabled:opacity-45 transition-colors"
            >
              <Send className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{isSubmitting ? 'Submitting...' : 'Submit to Edge Pipeline'}</span>
            </button>
          </form>

          {ingestFeedback && (
            <p className="text-xs font-mono text-sky-300 bg-[#0A0D12] border border-[#1E2736] rounded-sm p-2">
              {ingestFeedback}
            </p>
          )}
        </section>
      </div>

      {/* Analyst Manual Review Queue */}
      <section className="bg-[#111620] border border-[#1E2736] rounded-md p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-[#1E2736]">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Manual Review Triage Queue</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Sub-threshold and low-confidence anomalies held for human verification
            </p>
          </div>
          <div className="flex items-center gap-1 p-1 bg-[#0A0D12] border border-[#1E2736] rounded-md">
            {(
              [
                { id: 'PENDING', label: `Pending (${pendingCount})` },
                { id: 'ESCALATED', label: 'Escalated' },
                { id: 'DISMISSED', label: 'Dismissed' },
                { id: 'ALL', label: `All (${reviewQueue.length})` },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setReviewFilter(tab.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-sm transition-colors ${
                  reviewFilter === tab.id
                    ? 'bg-[#1E2736] text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        {filteredReviews.length === 0 ? (
          <div className="py-10 text-center text-xs text-slate-500">
            No alerts in this triage filter.
          </div>
        ) : (
          <div className="divide-y divide-[#1E2736]">
            {filteredReviews.map((item) => (
              <div
                key={item.id}
                className="py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs font-mono tabular-nums">
                    <span className="text-slate-100 font-semibold">{item.packet.id}</span>
                    <span className="text-slate-300">
                      {item.packet.src_ip} → {item.packet.dst_ip} ({item.packet.protocol})
                    </span>
                    <span className="text-amber-400">+{item.scoring.packet_score.toFixed(1)} pts</span>
                    <span className="text-sky-400">
                      H(X) {item.packet.shannon_entropy.toFixed(2)} · Peak{' '}
                      {item.packet.peak_window_entropy.toFixed(2)} b/B
                    </span>
                  </div>
                  <p className="text-xs text-slate-300">{item.inference.rationale}</p>
                  <p className="text-[11px] font-mono text-slate-500">
                    {new Date(item.created_at * 1000).toLocaleTimeString()}
                    {item.resolved_by ? ` · Resolved by ${item.resolved_by}` : ''}
                  </p>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  {item.status === 'PENDING' ? (
                    <>
                      <button
                        type="button"
                        disabled={!canAnalyze}
                        onClick={() =>
                          void onDismissReview(
                            item.id,
                            'Verified benign variance during analyst review.'
                          )
                        }
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-[#1E2736] bg-[#0A0D12] text-slate-200 hover:bg-slate-800 disabled:opacity-45"
                      >
                        <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                        <span>Dismiss</span>
                      </button>
                      <button
                        type="button"
                        disabled={!canOperate}
                        onClick={() => void onEscalateReview(item.id)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-rose-600 text-white hover:bg-rose-500 disabled:opacity-45"
                      >
                        <OctagonAlert className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Escalate</span>
                      </button>
                    </>
                  ) : (
                    <span
                      className={`text-xs font-mono font-medium ${
                        item.status === 'ESCALATED' ? 'text-rose-400' : 'text-emerald-400'
                      }`}
                    >
                      {item.status === 'ESCALATED' ? '✖ Escalated' : '● Dismissed'}
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
};
