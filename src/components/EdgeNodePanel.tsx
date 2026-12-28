import React from 'react';
import { Activity, Cpu, Network, OctagonAlert, RotateCcw, Server, ShieldCheck } from 'lucide-react';
import type { ContainmentState, EdgeNodeHealth } from '../api/sentinelClient';

interface EdgeNodePanelProps {
  health: EdgeNodeHealth | null;
  containment: ContainmentState;
  canOperate: boolean;
  compact?: boolean;
  onManualContainment?: () => void;
  onResetContainment?: () => void;
}

function formatUptime(sec: number): string {
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = Math.floor(sec % 60);
  return `${h}h ${m}m ${s}s`;
}

export const EdgeNodePanel: React.FC<EdgeNodePanelProps> = ({
  health,
  containment,
  canOperate,
  compact = false,
  onManualContainment,
  onResetContainment,
}) => {
  const isContained = containment.stage === 'CONTAINED';
  const isShadowTrip = containment.stage === 'SHADOW_TRIP';

  const stageLabel = isContained
    ? '✖ CONTAINED'
    : isShadowTrip
      ? '▲ SHADOW TRIP'
      : '● NOMINAL';
  const stageColor = isContained
    ? 'text-rose-400'
    : isShadowTrip
      ? 'text-amber-400'
      : 'text-emerald-400';

  return (
    <section className="bg-[#111620] border border-[#1E2736] rounded-md p-4 space-y-4">
      <div className="flex items-start justify-between gap-3 pb-3 border-b border-[#1E2736]">
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Server className="w-4 h-4 text-sky-400 shrink-0" aria-hidden="true" />
            <span>Edge Appliance Health &amp; Containment Interlock</span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5 font-mono">
            {health
              ? `${health.node_id} · ${health.site_name} · ${health.hostname} (${health.platform})`
              : 'Connecting to edge node...'}
          </p>
        </div>
        <span className={`text-xs font-mono font-semibold whitespace-nowrap shrink-0 ${stageColor}`}>
          {stageLabel}
        </span>
      </div>

      {/* Authentic Host & Runtime Telemetry */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
        <div className="bg-[#0A0D12] border border-[#1E2736] rounded-sm p-2.5">
          <div className="text-slate-400 flex items-center gap-1">
            <Cpu className="w-3 h-3 text-sky-400" aria-hidden="true" />
            <span>Host CPU</span>
          </div>
          <div className="mt-1 font-mono tabular-nums text-sm font-semibold text-slate-100">
            {health ? `${health.cpu_percent.toFixed(1)}%` : '—'}
          </div>
        </div>
        <div className="bg-[#0A0D12] border border-[#1E2736] rounded-sm p-2.5">
          <div className="text-slate-400 flex items-center gap-1">
            <Activity className="w-3 h-3 text-sky-400" aria-hidden="true" />
            <span>Memory</span>
          </div>
          <div className="mt-1 font-mono tabular-nums text-sm font-semibold text-slate-100">
            {health ? `${health.memory_percent.toFixed(1)}%` : '—'}
          </div>
          {health && (
            <div className="text-[10px] font-mono text-slate-500">
              {Math.round(health.memory_used_mb)} / {Math.round(health.memory_total_mb)} MB
            </div>
          )}
        </div>
        <div className="bg-[#0A0D12] border border-[#1E2736] rounded-sm p-2.5">
          <div className="text-slate-400 flex items-center gap-1">
            <ShieldCheck className="w-3 h-3 text-emerald-400" aria-hidden="true" />
            <span>Driver Mode</span>
          </div>
          <div className="mt-1 font-mono text-sm font-semibold text-slate-100">
            {containment.driver}
          </div>
          <div className="text-[10px] font-mono text-slate-500">
            {containment.autonomous_armed ? 'Autonomous Armed' : 'Operator-Gated'}
          </div>
        </div>
        <div className="bg-[#0A0D12] border border-[#1E2736] rounded-sm p-2.5">
          <div className="text-slate-400">Uptime / Ingest</div>
          <div className="mt-1 font-mono tabular-nums text-sm font-semibold text-slate-100">
            {health ? formatUptime(health.uptime_seconds) : '—'}
          </div>
          {health && (
            <div className="text-[10px] font-mono text-slate-500">
              {health.ingest_packets_total.toLocaleString()} frames · {health.ingest_packets_per_sec} pps
            </div>
          )}
        </div>
      </div>

      {/* Active Local LLM & Containment Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[#1E2736] text-xs">
        <div className="font-mono text-slate-400">
          Inference Backend:{' '}
          <span className="text-sky-400">{health?.llm_mode ?? 'unknown'}</span>
          {containment.active_blocks.length > 0 && (
            <span className="ml-3 text-rose-400">
              Active Blocks: {containment.active_blocks.join(', ')}
            </span>
          )}
        </div>

        {!compact && canOperate && (onManualContainment || onResetContainment) && (
          <div className="flex items-center gap-2">
            {containment.stage !== 'NOMINAL' && onResetContainment ? (
              <button
                type="button"
                onClick={onResetContainment}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 transition-colors"
              >
                <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Clear Latch &amp; Re-Arm</span>
              </button>
            ) : onManualContainment ? (
              <button
                type="button"
                onClick={onManualContainment}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-rose-600 text-white hover:bg-rose-500 transition-colors"
              >
                <OctagonAlert className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Invoke Containment ({containment.driver})</span>
              </button>
            ) : null}
          </div>
        )}
      </div>

      {/* Real Host Network Interfaces (full view only) */}
      {!compact && health && health.interfaces.length > 0 && (
        <div className="pt-3 border-t border-[#1E2736]">
          <h3 className="text-xs font-semibold text-slate-200 flex items-center gap-1.5 mb-2">
            <Network className="w-3.5 h-3.5 text-sky-400" aria-hidden="true" />
            <span>Host Network Interfaces (Live OS Counters)</span>
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-mono tabular-nums">
              <thead>
                <tr className="border-b border-[#1E2736] text-[11px] text-slate-400">
                  <th className="py-1.5 pr-3 font-medium">Interface</th>
                  <th className="py-1.5 px-2 font-medium">State</th>
                  <th className="py-1.5 px-2 font-medium text-right">RX Pkts</th>
                  <th className="py-1.5 px-2 font-medium text-right">TX Pkts</th>
                  <th className="py-1.5 pl-2 font-medium text-right">Drops</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E2736]">
                {health.interfaces.map((iface) => (
                  <tr key={iface.name}>
                    <td className="py-1.5 pr-3 text-slate-200">{iface.name}</td>
                    <td
                      className={`py-1.5 px-2 ${
                        iface.is_up ? 'text-emerald-400' : 'text-slate-500'
                      }`}
                    >
                      {iface.is_up ? `UP${iface.speed_mbps ? ` (${iface.speed_mbps}M)` : ''}` : 'DOWN'}
                    </td>
                    <td className="py-1.5 px-2 text-right text-slate-300">
                      {iface.packets_recv.toLocaleString()}
                    </td>
                    <td className="py-1.5 px-2 text-right text-slate-300">
                      {iface.packets_sent.toLocaleString()}
                    </td>
                    <td className="py-1.5 pl-2 text-right text-amber-400">
                      {(iface.dropin + iface.dropout).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Containment Execution Log */}
      {containment.action_log.length > 0 && (
        <div className="pt-3 border-t border-[#1E2736]">
          <h3 className="text-xs font-semibold text-slate-200 mb-2">
            Containment Action Trace
          </h3>
          <ol className="space-y-1.5">
            {containment.action_log.map((entry, idx) => (
              <li
                key={`${entry.step}-${idx}`}
                className="flex items-start justify-between gap-3 text-xs font-mono"
              >
                <div className="min-w-0">
                  <span
                    className={
                      entry.status === 'FAILED'
                        ? 'text-rose-400 font-semibold'
                        : entry.status === 'SHADOW_ONLY'
                          ? 'text-amber-400 font-semibold'
                          : 'text-emerald-400 font-semibold'
                    }
                  >
                    [{entry.status}] {entry.step}
                  </span>
                  <span className="text-slate-400 ml-2 font-sans">{entry.detail}</span>
                </div>
                <span className="text-slate-500 tabular-nums shrink-0">
                  +{entry.elapsed_us} µs
                </span>
              </li>
            ))}
          </ol>
        </div>
      )}
    </section>
  );
};
