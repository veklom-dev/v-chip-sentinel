import React from 'react';
import type { AnalyzedPacket, ThreatClass } from '../api/sentinelClient';

interface PacketInspectorProps {
  selected: AnalyzedPacket | null;
}

const THREAT_LABELS: Record<ThreatClass, string> = {
  BENIGN: 'Benign',
  SIGNATURE_COLLISION: 'Signature Collision',
  REPLAY_ATTEMPT: 'Replay Attempt',
  OBFUSCATED_STREAM: 'Embedded Obfuscation',
  ENTROPY_ANOMALY: 'Entropy Anomaly',
  NOP_PADDING: 'NOP / Padding Sled',
  HEADER_DRIFT: 'Header / Clock Drift',
};

export const PacketInspector: React.FC<PacketInspectorProps> = ({ selected }) => {
  if (!selected) {
    return (
      <section className="bg-[#111620] border border-[#1E2736] rounded-md p-4">
        <h2 className="text-sm font-semibold text-slate-100">
          Packet &amp; Inference Inspector
        </h2>
        <p className="text-xs text-slate-400 mt-2">
          Ingest a live telemetry event or upload a PCAP capture, then select any frame to inspect Shannon entropy, sliding-window peak, and classification evidence.
        </p>
      </section>
    );
  }

  const { packet, inference, scoring, signals } = selected;
  const maxWeight = Math.max(...inference.features.map((f) => f.weight), 0.2);

  const dispositionColor =
    scoring.disposition === 'CONTAINMENT_TRIGGERED'
      ? 'text-rose-400'
      : scoring.disposition === 'MANUAL_REVIEW'
        ? 'text-amber-400'
        : 'text-emerald-400';

  const dispositionText =
    scoring.disposition === 'CONTAINMENT_TRIGGERED'
      ? '✖ Containment Triggered'
      : scoring.disposition === 'MANUAL_REVIEW'
        ? '▲ Queued for Triage'
        : '● Clear';

  return (
    <section className="bg-[#111620] border border-[#1E2736] rounded-md p-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2 pb-3 border-b border-[#1E2736]">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">
            Packet &amp; Inference Inspector
          </h2>
          <p className="text-xs text-slate-400 mt-0.5 font-mono tabular-nums">
            {inference.backend} · {inference.latency_ms.toFixed(2)} ms · {packet.source_adapter}
          </p>
        </div>
        <span className={`text-xs font-mono font-semibold ${dispositionColor}`}>
          {dispositionText}
        </span>
      </div>

      <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
        <div>
          <span className="text-slate-400 block">Packet ID</span>
          <span className="font-mono text-slate-100">{packet.id}</span>
        </div>
        <div>
          <span className="text-slate-400 block">Route &amp; Protocol</span>
          <span className="font-mono text-slate-100">
            {packet.src_ip} → {packet.dst_ip} · {packet.protocol}
          </span>
        </div>
        <div>
          <span className="text-slate-400 block">Payload SHA-256 (short)</span>
          <span className="font-mono text-slate-200">
            {packet.payload_digest} ({packet.payload_length} B)
          </span>
        </div>
        <div>
          <span className="text-slate-400 block">Peak Window / Printable</span>
          <span className="font-mono text-sky-400 tabular-nums">
            {packet.peak_window_entropy.toFixed(2)} b/B · {(packet.printable_ratio * 100).toFixed(0)}% ASCII
          </span>
        </div>
        <div>
          <span className="text-slate-400 block">Signature</span>
          <span
            className={`font-mono ${
              signals.signature_collision ? 'text-rose-400 font-semibold' : 'text-slate-300'
            }`}
          >
            {packet.signature || '—'}
            {signals.signature_collision ? ' (COLLISION)' : ''}
          </span>
        </div>
        <div>
          <span className="text-slate-400 block">Nonce</span>
          <span
            className={`font-mono ${
              signals.replay_attempt ? 'text-amber-400 font-semibold' : 'text-slate-300'
            }`}
          >
            {packet.nonce || '—'}
            {signals.replay_attempt ? ' (REPLAY)' : ''}
          </span>
        </div>
      </div>

      <div className="mt-3 pt-3 border-t border-[#1E2736]">
        <div className="text-xs font-medium text-slate-300 mb-1">
          Classification Rationale ({THREAT_LABELS[inference.predicted_class]} ·{' '}
          {(inference.confidence * 100).toFixed(1)}%)
        </div>
        <p className="text-xs leading-relaxed text-slate-300 font-mono bg-[#0A0D12] border border-[#1E2736] rounded-sm p-2.5">
          {inference.rationale}
        </p>
      </div>

      <div className="mt-3 pt-3 border-t border-[#1E2736]">
        <h3 className="text-xs font-medium text-slate-300 mb-2">
          Signal Feature Weights
        </h3>
        <div className="space-y-1.5">
          {inference.features.map((feat, idx) => {
            const pctWidth = Math.round((feat.weight / maxWeight) * 100);
            const barColor =
              feat.category === 'CRYPTO'
                ? 'bg-rose-500/80'
                : feat.category === 'ENTROPY'
                  ? 'bg-sky-400/80'
                  : feat.category === 'TEMPORAL'
                    ? 'bg-amber-400/80'
                    : 'bg-slate-500/80';
            return (
              <div key={`${feat.feature}-${idx}`} className="flex items-center gap-2 text-xs font-mono">
                <span className="w-36 truncate text-slate-300 shrink-0" title={feat.feature}>
                  {feat.feature}
                </span>
                <div className="flex-1 h-2 bg-[#0A0D12] rounded-xs overflow-hidden">
                  <div className={`h-full ${barColor}`} style={{ width: `${pctWidth}%` }} />
                </div>
                <span className="w-11 text-right tabular-nums text-slate-400 shrink-0">
                  {(feat.weight * 100).toFixed(1)}%
                </span>
              </div>
            );
          })}
        </div>
      </div>

      <div className="mt-3 pt-3 border-t border-[#1E2736] grid grid-cols-1 sm:grid-cols-2 gap-4">
        <div>
          <div className="flex items-baseline justify-between mb-1.5 text-xs">
            <span className="text-slate-300 font-medium">Byte Entropy H(X)</span>
            <span className="font-mono tabular-nums text-sky-400">
              {packet.shannon_entropy.toFixed(3)} / 8.000 b/B
            </span>
          </div>
          <div
            className="flex items-end gap-0.5 h-12 bg-[#0A0D12] border border-[#1E2736] rounded-sm p-1.5"
            aria-label="Payload 16-bucket byte entropy histogram"
          >
            {packet.entropy_histogram.map((v, i) => (
              <div
                key={i}
                className="flex-1 bg-sky-400/75 rounded-[1px]"
                style={{ height: `${Math.max(8, Math.round(v * 100))}%` }}
              />
            ))}
          </div>
        </div>

        <div>
          <div className="flex items-baseline justify-between mb-1.5 text-xs">
            <span className="text-slate-300 font-medium">Weighted Score Delta</span>
            <span className="font-mono tabular-nums text-amber-400">
              +{scoring.packet_score.toFixed(1)} → {scoring.new_cumulative.toFixed(1)}/
              {scoring.containment_threshold}
            </span>
          </div>
          {scoring.components.length === 0 ? (
            <p className="text-xs text-slate-500 font-mono">+0.0 pts (benign frame)</p>
          ) : (
            <ul className="space-y-1 text-xs font-mono tabular-nums">
              {scoring.components.map((comp) => (
                <li key={comp.threat_type} className="flex items-center justify-between text-slate-300">
                  <span className="truncate">{comp.threat_type}</span>
                  <span className="text-amber-400 shrink-0 ml-2">
                    +{comp.weighted_score.toFixed(1)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </section>
  );
};
