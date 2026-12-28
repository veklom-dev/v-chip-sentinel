import React, { useState } from 'react';
import type { TrafficSample } from '../api/sentinelClient';

interface TrafficChartsProps {
  samples: TrafficSample[];
  containmentThreshold: number;
  currentCumulativeScore: number;
  threatTotals: Record<string, number>;
}

export const TrafficCharts: React.FC<TrafficChartsProps> = ({
  samples,
  containmentThreshold,
  currentCumulativeScore,
  threatTotals,
}) => {
  const [hoveredIndex, setHoveredIndex] = useState<number | null>(null);

  const width = 620;
  const height = 188;
  const padL = 40;
  const padR = 40;
  const padT = 16;
  const padB = 26;
  const innerW = width - padL - padR;
  const innerH = height - padT - padB;

  const maxScoreY = Math.max(
    containmentThreshold * 1.25,
    130,
    ...samples.map((s) => s.cumulative_score)
  );
  const maxEntropyY = 8.0;

  const xFor = (idx: number, total: number) =>
    padL + (total <= 1 ? innerW / 2 : (idx / (total - 1)) * innerW);
  const yScore = (val: number) =>
    padT + innerH - Math.min(1, Math.max(0, val / maxScoreY)) * innerH;
  const yEntropy = (val: number) =>
    padT + innerH - Math.min(1, Math.max(0, val / maxEntropyY)) * innerH;

  const scorePoints = samples
    .map((s, i) => `${xFor(i, samples.length).toFixed(1)},${yScore(s.cumulative_score).toFixed(1)}`)
    .join(' ');
  const entropyPoints = samples
    .map((s, i) => `${xFor(i, samples.length).toFixed(1)},${yEntropy(s.mean_entropy).toFixed(1)}`)
    .join(' ');
  const peakPoints = samples
    .map(
      (s, i) =>
        `${xFor(i, samples.length).toFixed(1)},${yEntropy(s.peak_window_entropy).toFixed(1)}`
    )
    .join(' ');

  const thresholdY = yScore(containmentThreshold);
  const hoveredSample =
    hoveredIndex !== null && samples[hoveredIndex] ? samples[hoveredIndex] : null;

  const categoryStats = [
    { key: 'SIGNATURE_COLLISION', label: 'Signature Collision', color: '#EF4444' },
    { key: 'REPLAY_ATTEMPT', label: 'Replay Attempt', color: '#F59E0B' },
    { key: 'OBFUSCATED_STREAM', label: 'Embedded Obfuscation', color: '#A855F7' },
    { key: 'ENTROPY_ANOMALY', label: 'Entropy Anomaly', color: '#38BDF8' },
    { key: 'NOP_PADDING', label: 'NOP / Padding', color: '#2DD4BF' },
    { key: 'HEADER_DRIFT', label: 'Header / Clock Drift', color: '#94A3B8' },
  ];

  const totalDetections = categoryStats.reduce(
    (acc, c) => acc + (threatTotals[c.key] ?? 0),
    0
  );
  const maxCatCount = Math.max(1, ...categoryStats.map((c) => threatTotals[c.key] ?? 0));

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
      <section className="xl:col-span-7 bg-[#111620] border border-[#1E2736] rounded-md p-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2 mb-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Live Ingress Entropy &amp; Cumulative Risk
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Full-frame H(X), sliding-window peak, and decaying cumulative risk score
            </p>
          </div>
          <div className="flex items-center gap-4 text-xs font-mono tabular-nums text-slate-400">
            <span className="text-amber-400">
              Risk: {currentCumulativeScore.toFixed(1)} / {containmentThreshold}
            </span>
            <span className="text-sky-400">
              H(X): {(samples[samples.length - 1]?.mean_entropy ?? 0).toFixed(2)} b/B
            </span>
          </div>
        </div>

        {samples.length === 0 ? (
          <div className="h-[188px] flex items-center justify-center border border-dashed border-[#1E2736] rounded-sm text-xs text-slate-500 font-mono">
            Awaiting real telemetry — upload a PCAP capture or stream events to POST /api/v1/ingest
          </div>
        ) : (
          <div className="relative">
            <svg
              viewBox={`0 0 ${width} ${height}`}
              className="w-full h-[188px] cursor-crosshair select-none"
              role="img"
              aria-label="Real-time ingress payload entropy and cumulative risk chart"
              onMouseLeave={() => setHoveredIndex(null)}
            >
              {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                const y = padT + innerH * (1 - frac);
                return (
                  <g key={frac}>
                    <line x1={padL} x2={width - padR} y1={y} y2={y} stroke="#1E2736" strokeWidth="1" />
                    <text x={padL - 6} y={y + 3} textAnchor="end" className="fill-slate-500 text-[9px] font-mono">
                      {Math.round(maxScoreY * frac)}
                    </text>
                    <text x={width - padR + 6} y={y + 3} textAnchor="start" className="fill-slate-500 text-[9px] font-mono">
                      {(maxEntropyY * frac).toFixed(1)}b
                    </text>
                  </g>
                );
              })}

              <line
                x1={padL}
                x2={width - padR}
                y1={thresholdY}
                y2={thresholdY}
                stroke="#EF4444"
                strokeWidth="1.25"
                strokeDasharray="4 4"
              />
              <text
                x={width - padR - 4}
                y={Math.max(padT + 9, thresholdY - 4)}
                textAnchor="end"
                className="fill-rose-400 text-[9px] font-mono"
              >
                CONTAINMENT THRESHOLD ({containmentThreshold})
              </text>

              {samples.length > 1 && (
                <>
                  <polyline
                    fill="none"
                    stroke="#A855F7"
                    strokeWidth="1.25"
                    strokeDasharray="3 2"
                    points={peakPoints}
                  />
                  <polyline
                    fill="none"
                    stroke="#38BDF8"
                    strokeWidth="1.75"
                    strokeLinejoin="round"
                    points={entropyPoints}
                  />
                  <polyline
                    fill="none"
                    stroke="#F59E0B"
                    strokeWidth="2"
                    strokeLinejoin="round"
                    points={scorePoints}
                  />
                </>
              )}

              {samples.map((s, idx) => {
                const cx = xFor(idx, samples.length);
                const cy = yScore(s.cumulative_score);
                return (
                  <g key={`${s.timestamp}-${idx}`}>
                    {s.containment_tripped && (
                      <circle cx={cx} cy={cy} r="4.5" fill="#EF4444" stroke="#0A0D12" strokeWidth="1.5" />
                    )}
                    {!s.containment_tripped && s.anomaly_triggered && (
                      <circle cx={cx} cy={cy} r="3.2" fill="#F59E0B" stroke="#0A0D12" strokeWidth="1" />
                    )}
                    <rect
                      x={cx - innerW / Math.max(samples.length * 2, 20)}
                      y={padT}
                      width={innerW / Math.max(samples.length, 10)}
                      height={innerH}
                      fill="transparent"
                      onMouseEnter={() => setHoveredIndex(idx)}
                    />
                  </g>
                );
              })}

              <text x={padL} y={height - 6} className="fill-slate-500 text-[9px] font-mono">
                Left: Cumulative Risk · Right: Shannon Entropy &amp; Peak Window
              </text>
            </svg>

            {hoveredSample && (
              <div className="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-[#1E2736] pt-2 text-xs font-mono tabular-nums text-slate-300">
                <span>{new Date(hoveredSample.timestamp * 1000).toLocaleTimeString()}</span>
                <span>
                  H(X): {hoveredSample.mean_entropy.toFixed(2)} b/B · Peak:{' '}
                  {hoveredSample.peak_window_entropy.toFixed(2)} b/B · Risk:{' '}
                  {hoveredSample.cumulative_score.toFixed(1)}/{hoveredSample.containment_threshold}
                </span>
              </div>
            )}
          </div>
        )}
      </section>

      <section className="xl:col-span-5 bg-[#111620] border border-[#1E2736] rounded-md p-4 flex flex-col justify-between">
        <div>
          <div className="flex items-baseline justify-between gap-2 mb-3">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                Threat Detections by Class
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Cumulative real signal triggers across ingested frames
              </p>
            </div>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              Total: {totalDetections}
            </span>
          </div>

          <div className="space-y-2.5 mt-4">
            {categoryStats.map((cat) => {
              const count = threatTotals[cat.key] ?? 0;
              const pct = Math.round((count / maxCatCount) * 100);
              return (
                <div key={cat.key} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-slate-300">{cat.label}</span>
                    <span className="font-mono tabular-nums text-slate-100">{count}</span>
                  </div>
                  <div className="h-2 bg-[#0A0D12] rounded-xs overflow-hidden">
                    <div
                      className="h-full transition-all duration-200"
                      style={{ width: `${count > 0 ? Math.max(4, pct) : 0}%`, backgroundColor: cat.color }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </section>
    </div>
  );
};
