import React, { useCallback, useEffect, useRef, useState } from 'react';
import { KeyRound, ShieldAlert } from 'lucide-react';
import {
  SentinelApiClient,
  type AuthSession,
  type IngestPayloadInput,
  type ScoringConfig,
  type SentinelStateSnapshot,
} from './api/sentinelClient';
import { TopBar, type ConsoleTab } from './components/TopBar';
import { TrafficCharts } from './components/TrafficCharts';
import { EdgeNodePanel } from './components/EdgeNodePanel';
import { PacketInspector } from './components/PacketInspector';
import { PolicyAndTriageView } from './components/PolicyAndTriageView';
import { AuditVaultView } from './components/AuditVaultView';
import { LicenseModal } from './components/LicenseModal';
import { useI18n } from './i18n/I18nContext';
import { SentinelEcosystemLanding } from './components/SentinelEcosystemLanding';

function isLocalRuntimeOrigin(): boolean {
  if (typeof window === 'undefined') return false;
  const h = window.location.hostname;
  return h === 'localhost' || h === '127.0.0.1' || h === '::1';
}

function SentinelConsole({ onBackToEcosystem }: { onBackToEcosystem?: () => void }) {
  const { locale, t } = useI18n();
  const clientRef = useRef<SentinelApiClient | null>(null);
  if (!clientRef.current) {
    const saved = typeof window !== 'undefined' ? window.sessionStorage.getItem('sentinel_api_token') || '' : '';
    clientRef.current = new SentinelApiClient(saved);
  }

  const [activeTab, setActiveTab] = useState<ConsoleTab>('dashboard');
  const [auth, setAuth] = useState<AuthSession>({
    role: 'VIEWER',
    actor: 'unauthenticated',
    rbac_enforced: false,
  });
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [licenseModalOpen, setLicenseModalOpen] = useState(false);
  const [tokenInput, setTokenInput] = useState('');
  const [authError, setAuthError] = useState<string | null>(null);

  const [state, setState] = useState<SentinelStateSnapshot | null>(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [connectionError, setConnectionError] = useState<string | null>(null);
  const [selectedPacketId, setSelectedPacketId] = useState<string | null>(null);

  const [decryptedMap, setDecryptedMap] = useState<Record<string, Record<string, unknown>>>({});
  const [isVaultUnlocked, setIsVaultUnlocked] = useState(false);
  const [unlockError, setUnlockError] = useState<string | null>(null);

  const bootstrapConnection = useCallback(async () => {
    const client = clientRef.current!;
    setConnectionError(null);
    try {
      const me = await client.getAuthMe();
      setAuth(me);
      setAuthError(null);
      const snapshot = await client.getState();
      setState(snapshot);
      if (snapshot.packets.length > 0) {
        setSelectedPacketId((prev) => prev ?? snapshot.packets[0].packet.id);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to reach edge backend.';
      if (msg.toLowerCase().includes('rbac') || msg.includes('401')) {
        setAuthError(msg);
        setAuthModalOpen(true);
      } else {
        setConnectionError(msg);
      }
    }
  }, []);

  useEffect(() => {
    if (!isLocalRuntimeOrigin()) return;
    void bootstrapConnection();
  }, [bootstrapConnection]);

  useEffect(() => {
    if (!isLocalRuntimeOrigin()) return;
    const client = clientRef.current!;
    const ws = client.connectWebSocket(
      (msg) => {
        if (msg.state) {
          setState(msg.state);
          if (msg.state.packets.length > 0) {
            setSelectedPacketId((prev) => prev ?? msg.state!.packets[0].packet.id);
          }
        } else if (msg.type === 'health_tick' && msg.health) {
          setState((prev) =>
            prev
              ? {
                  ...prev,
                  health: msg.health!,
                  cumulative_score: msg.cumulative_score ?? prev.cumulative_score,
                }
              : prev
          );
        }
      },
      (connected) => setWsConnected(connected)
    );
    return () => ws.close();
  }, [auth.actor]);

  const handleSaveToken = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = tokenInput.trim();
    clientRef.current!.setToken(cleaned);
    if (cleaned) {
      window.sessionStorage.setItem('sentinel_api_token', cleaned);
    } else {
      window.sessionStorage.removeItem('sentinel_api_token');
    }
    setAuthModalOpen(false);
    await bootstrapConnection();
  };

  const handleManualContainment = async () => {
    await clientRef.current!.triggerContainment('Operator manual containment asserted via console');
    const snap = await clientRef.current!.getState();
    setState(snap);
  };

  const handleResetContainment = async () => {
    await clientRef.current!.resetContainment();
    const snap = await clientRef.current!.getState();
    setState(snap);
  };

  const handleUpdateConfig = async (patch: Partial<ScoringConfig>) => {
    await clientRef.current!.updateScoringConfig(patch);
    const snap = await clientRef.current!.getState();
    setState(snap);
  };

  const handleResetScore = async () => {
    await clientRef.current!.resetCumulativeScore();
    const snap = await clientRef.current!.getState();
    setState(snap);
  };

  const handleIngestEvent = async (input: IngestPayloadInput) => {
    const res = await clientRef.current!.ingestEvent(input);
    setSelectedPacketId(res.analyzed.packet.id);
    const snap = await clientRef.current!.getState();
    setState(snap);
  };

  const handleUploadPcap = async (file: File) => {
    const res = await clientRef.current!.uploadPcap(file);
    const snap = await clientRef.current!.getState();
    setState(snap);
    if (snap.packets.length > 0) setSelectedPacketId(snap.packets[0].packet.id);
    return res;
  };

  const handleDismissReview = async (id: string, note: string) => {
    await clientRef.current!.dismissReview(id, note);
    setState(await clientRef.current!.getState());
  };

  const handleEscalateReview = async (id: string) => {
    await clientRef.current!.escalateReview(id);
    setState(await clientRef.current!.getState());
  };

  const handleUnlockVault = async (passphrase: string) => {
    setUnlockError(null);
    try {
      const res = await clientRef.current!.decryptVault(passphrase);
      setDecryptedMap(res.decrypted);
      setIsVaultUnlocked(true);
    } catch (err) {
      setUnlockError(err instanceof Error ? err.message : 'Vault decryption failed.');
      setIsVaultUnlocked(false);
    }
  };

  const handleLockVault = () => {
    setDecryptedMap({});
    setIsVaultUnlocked(false);
    setUnlockError(null);
  };

  const handleVerifyChain = async () => {
    const res = await clientRef.current!.verifyVault();
    setState((prev) => (prev ? { ...prev, vault_metrics: res.metrics } : prev));
    return res;
  };

  const handleAnchorChain = async () => {
    const res = await clientRef.current!.anchorVault();
    return res.anchor;
  };

  const handleExportPilotReport = async () => {
    const res = await clientRef.current!.getPilotReport(locale);
    const blob = new Blob([res.markdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vchip-sentinel-pilot-report-${locale}-${Date.now()}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const containment = state?.containment ?? {
    stage: 'NOMINAL' as const,
    driver: 'SHADOW' as const,
    autonomous_armed: false,
    active_blocks: [],
    trip_count: 0,
    last_trip_reason: null,
    last_trip_at: null,
    last_actor: null,
    action_log: [],
  };

  const packets = state?.packets ?? [];
  const selectedPacket = packets.find((p) => p.packet.id === selectedPacketId) ?? packets[0] ?? null;
  const pendingReviewCount = (state?.review_queue ?? []).filter((r) => r.status === 'PENDING').length;
  const isTripped = containment.stage !== 'NOMINAL';
  const canOperate = auth.role === 'OPERATOR';

  const license = state?.license ?? {
    tier: 'COMMUNITY' as const,
    org_name: 'Community Edition',
    valid: true,
    expires_at: null,
    reason: 'Running free Community Edition (SHADOW mode, 5 MB PCAP limit).',
    limits: {
      max_pcap_bytes: 5 * 1024 * 1024,
      allow_local_llm: false,
      allow_siem_forwarding: false,
      allow_pcap_watcher: false,
      allow_pilot_report: true,
      allow_active_containment: false,
      allow_raft_slab_offload: false,
    },
  };

  return (
    <div className="min-h-screen bg-[#0A0D12] text-slate-100 flex flex-col">
      <TopBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        containmentStage={containment.stage}
        pendingReviewCount={pendingReviewCount}
        wsConnected={wsConnected}
        role={auth.role}
        rbacEnforced={auth.rbac_enforced}
        licenseTier={license.tier}
        onOpenAuthModal={() => setAuthModalOpen(true)}
        onOpenLicenseModal={() => setLicenseModalOpen(true)}
        onManualContainment={() => void handleManualContainment()}
        onResetContainment={() => void handleResetContainment()}
      />

      {licenseModalOpen && (
        <LicenseModal license={license} onClose={() => setLicenseModalOpen(false)} />
      )}

      {authModalOpen && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-[#111620] border border-[#1E2736] rounded-md p-5 space-y-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <KeyRound className="w-4 h-4 text-sky-400" aria-hidden="true" />
              <span>{t('auth.title')}</span>
            </div>
            <p className="text-xs text-slate-400">
              {t('auth.subtitle')}
            </p>
            {authError && <p className="text-xs font-mono text-rose-400">{authError}</p>}
            <form onSubmit={handleSaveToken} className="space-y-3">
              <input
                type="password"
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                placeholder="Paste RBAC API token..."
                className="w-full bg-[#0A0D12] border border-[#1E2736] rounded-md px-3 py-2 text-xs font-mono text-slate-100"
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setAuthModalOpen(false)}
                  className="px-3 py-1.5 text-xs rounded-md border border-[#1E2736] text-slate-300 hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-3.5 py-1.5 text-xs font-medium rounded-md bg-sky-500 text-slate-950 hover:bg-sky-400"
                >
                  Connect
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      <main className="flex-1 max-w-[1440px] w-full mx-auto px-4 sm:px-6 py-5 space-y-5">
        {onBackToEcosystem && (
          <div className="flex items-center justify-between bg-[#111620] border border-[#1E2736] rounded-md px-4 py-2">
            <span className="text-xs font-mono text-slate-400">
              V-Chip Sentinel Console {isLocalRuntimeOrigin() ? '(Local FastAPI Mode)' : '(Static Cloud Preview)'}
            </span>
            <button
              type="button"
              onClick={onBackToEcosystem}
              className="px-3 py-1 rounded border border-cyan-500/40 text-cyan-300 text-xs font-mono hover:border-cyan-300 cursor-pointer"
            >
              ← Ecosystem Landing
            </button>
          </div>
        )}
        {connectionError && (
          <div
            role="alert"
            className="bg-amber-950/50 border border-amber-500/40 rounded-md px-4 py-3 text-xs font-mono text-amber-200 flex items-center justify-between gap-3"
          >
            <span>Edge backend unreachable: {connectionError}. Start FastAPI on port 8200.</span>
            <button
              type="button"
              onClick={() => void bootstrapConnection()}
              className="px-2.5 py-1 rounded-sm bg-amber-500/20 border border-amber-400/40 text-amber-100 hover:bg-amber-500/30"
            >
              Retry
            </button>
          </div>
        )}

        {isTripped && (
          <div
            role="alert"
            className="bg-rose-950/60 border border-rose-500/50 rounded-md px-4 py-3 flex flex-wrap items-center justify-between gap-3"
          >
            <div className="flex items-start gap-2.5 min-w-0">
              <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="text-xs">
                <p className="font-semibold text-rose-200">
                  Containment State Active ({containment.stage} · Driver: {containment.driver})
                </p>
                <p className="text-rose-300/90 mt-0.5 font-mono">
                  {containment.last_trip_reason || 'Containment interlock engaged.'} Sealed to AES-256-GCM Audit Vault.
                </p>
              </div>
            </div>
            {canOperate && (
              <button
                type="button"
                onClick={() => void handleResetContainment()}
                className="px-3 py-1.5 text-xs font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500"
              >
                Reset Containment
              </button>
            )}
          </div>
        )}

        {/* Primary 4-Column Live Instrument Strip */}
        <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 bg-[#111620] border border-[#1E2736] rounded-md divide-y sm:divide-y-0 sm:divide-x divide-[#1E2736]">
          <div className="p-4">
            <div className="text-xs text-slate-400">{t('metric.containmentState')}</div>
            <div
              className={`mt-1 text-lg font-mono font-semibold ${
                containment.stage === 'CONTAINED'
                  ? 'text-rose-400'
                  : containment.stage === 'SHADOW_TRIP'
                    ? 'text-amber-400'
                    : 'text-emerald-400'
              }`}
            >
              {containment.stage}
            </div>
            <div className="mt-1 text-[11px] font-mono text-slate-400">
              Driver: {containment.driver} · {containment.autonomous_armed ? 'Armed' : 'Operator-Gated'}
            </div>
          </div>

          <div className="p-4">
            <div className="text-xs text-slate-400">{t('metric.cumulativeRisk')}</div>
            <div className="mt-1 text-lg font-mono font-semibold tabular-nums text-slate-100">
              {(state?.cumulative_score ?? 0).toFixed(1)}{' '}
              <span className="text-xs font-normal text-slate-400">
                / {state?.scoring_config.containment_threshold ?? 100} pts
              </span>
            </div>
            <div className="mt-1 text-[11px] font-mono text-amber-400">
              {pendingReviewCount} {t('metric.pendingTriage')}
            </div>
          </div>

          <div className="p-4">
            <div className="text-xs text-slate-400">{t('metric.inferenceEngine')}</div>
            <div className="mt-1 text-sm font-mono font-semibold text-sky-400 truncate">
              {state?.health.llm_mode ?? '—'}
            </div>
            <div className="mt-1 text-[11px] font-mono text-slate-400">
              {state?.health.ingest_packets_total.toLocaleString() ?? 0} frames ·{' '}
              {state?.health.ingest_packets_per_sec ?? 0} pps
            </div>
          </div>

          <div className="p-4">
            <div className="text-xs text-slate-400">{t('metric.encryptedVault')}</div>
            <div className="mt-1 text-lg font-mono font-semibold tabular-nums text-slate-100">
              {state?.vault_metrics.total_ingested ?? 0}{' '}
              <span className="text-xs font-normal text-slate-400">{t('metric.sealedRecords')}</span>
            </div>
            <div className="mt-1 text-[11px] font-mono text-slate-400">
              AES-256-GCM · {state?.vault_metrics.chain_verified ? t('metric.chainVerified') : t('metric.chainError')}
            </div>
          </div>
        </section>

        {activeTab === 'dashboard' && (
          <div className="space-y-5">
            <TrafficCharts
              samples={state?.traffic_samples ?? []}
              containmentThreshold={state?.scoring_config.containment_threshold ?? 100}
              currentCumulativeScore={state?.cumulative_score ?? 0}
              threatTotals={state?.threat_totals ?? {}}
            />

            <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
              <section className="xl:col-span-7 bg-[#111620] border border-[#1E2736] rounded-md overflow-hidden">
                <div className="p-4 border-b border-[#1E2736] flex items-center justify-between gap-3">
                  <div>
                    <h1 className="text-sm font-semibold text-slate-100">
                      {t('dashboard.streamTitle')}
                    </h1>
                    <p className="text-xs text-slate-400 mt-0.5">
                      {t('dashboard.streamSubtitle')}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setActiveTab('triage')}
                    className="px-3 py-1.5 text-xs font-medium rounded-md border border-sky-500/40 bg-sky-500/10 text-sky-300 hover:bg-sky-500/20"
                  >
                    {t('dashboard.uploadCta')}
                  </button>
                </div>

                {packets.length === 0 ? (
                  <div className="p-10 text-center text-xs text-slate-500 font-mono">
                    {t('dashboard.emptyStream')}
                  </div>
                ) : (
                  <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
                    <table className="w-full text-left border-collapse">
                      <thead className="sticky top-0 bg-[#111620] z-10">
                        <tr className="border-b border-[#1E2736] text-[11px] font-mono text-slate-400">
                          <th className="py-2 px-4 font-medium">Packet</th>
                          <th className="py-2 px-3 font-medium">Source → Dest</th>
                          <th className="py-2 px-3 font-medium">Proto</th>
                          <th className="py-2 px-3 font-medium text-right">H(X) / Peak</th>
                          <th className="py-2 px-3 font-medium">Class</th>
                          <th className="py-2 px-4 font-medium text-right">Disposition</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1E2736] text-xs font-mono tabular-nums">
                        {packets.map((item) => {
                          const isSelected = selectedPacket?.packet.id === item.packet.id;
                          const color =
                            item.scoring.disposition === 'CONTAINMENT_TRIGGERED'
                              ? 'text-rose-400 font-semibold'
                              : item.scoring.disposition === 'MANUAL_REVIEW'
                                ? 'text-amber-400'
                                : 'text-slate-400';
                          return (
                            <tr
                              key={item.packet.id}
                              onClick={() => setSelectedPacketId(item.packet.id)}
                              className={`cursor-pointer ${
                                isSelected ? 'bg-sky-500/10' : 'hover:bg-[#161D2A]'
                              }`}
                            >
                              <td className="py-2 px-4 text-slate-200 whitespace-nowrap">
                                {item.packet.id}
                              </td>
                              <td className="py-2 px-3 text-slate-300 whitespace-nowrap">
                                {item.packet.src_ip} → {item.packet.dst_ip}
                              </td>
                              <td className="py-2 px-3 text-slate-400 whitespace-nowrap">
                                {item.packet.protocol}
                              </td>
                              <td className="py-2 px-3 text-right text-sky-400 whitespace-nowrap">
                                {item.packet.shannon_entropy.toFixed(2)} /{' '}
                                {item.packet.peak_window_entropy.toFixed(2)}
                              </td>
                              <td className="py-2 px-3 text-slate-200 whitespace-nowrap">
                                {item.inference.predicted_class}
                              </td>
                              <td className={`py-2 px-4 text-right whitespace-nowrap ${color}`}>
                                {item.scoring.disposition}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              <div className="xl:col-span-5 space-y-4">
                <EdgeNodePanel
                  health={state?.health ?? null}
                  containment={containment}
                  canOperate={canOperate}
                  compact
                />
                <PacketInspector selected={selectedPacket} />
              </div>
            </div>
          </div>
        )}

        {activeTab === 'triage' && state && (
          <PolicyAndTriageView
            config={state.scoring_config}
            cumulativeScore={state.cumulative_score}
            reviewQueue={state.review_queue}
            role={auth.role}
            onUpdateConfig={handleUpdateConfig}
            onResetCumulativeScore={handleResetScore}
            onIngestEvent={handleIngestEvent}
            onUploadPcap={handleUploadPcap}
            onDismissReview={handleDismissReview}
            onEscalateReview={handleEscalateReview}
          />
        )}

        {activeTab === 'edge' && (
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
            <div className="xl:col-span-7">
              <EdgeNodePanel
                health={state?.health ?? null}
                containment={containment}
                canOperate={canOperate}
                onManualContainment={() => void handleManualContainment()}
                onResetContainment={() => void handleResetContainment()}
              />
            </div>
            <div className="xl:col-span-5">
              <PacketInspector selected={selectedPacket} />
            </div>
          </div>
        )}

        {activeTab === 'audit' && state && (
          <AuditVaultView
            records={state.audit_records}
            metrics={state.vault_metrics}
            decryptedMap={decryptedMap}
            isUnlocked={isVaultUnlocked}
            unlockError={unlockError}
            role={auth.role}
            onUnlockVault={handleUnlockVault}
            onLockVault={handleLockVault}
            onVerifyChain={handleVerifyChain}
            onAnchorChain={handleAnchorChain}
            onExportPilotReport={handleExportPilotReport}
          />
        )}
      </main>
    </div>
  );
}

export default function App() {
  const [showConsole, setShowConsole] = useState(false);
  if (showConsole) {
    return <SentinelConsole onBackToEcosystem={() => setShowConsole(false)} />;
  }
  return <SentinelEcosystemLanding onOpenConsole={() => setShowConsole(true)} />;
}
