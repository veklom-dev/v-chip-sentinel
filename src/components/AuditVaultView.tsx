import React, { useMemo, useState } from 'react';
import { Anchor, CheckCircle2, Download, FileText, Lock, Search, ShieldCheck, Unlock } from 'lucide-react';
import type { AuditVaultMetrics, EncryptedAuditRecord, UserRole } from '../api/sentinelClient';
import { useI18n } from '../i18n/I18nContext';

interface AuditVaultViewProps {
  records: EncryptedAuditRecord[];
  metrics: AuditVaultMetrics;
  decryptedMap: Record<string, Record<string, unknown>>;
  isUnlocked: boolean;
  unlockError: string | null;
  role: UserRole;
  onUnlockVault: (passphrase: string) => Promise<void>;
  onLockVault: () => void;
  onVerifyChain: () => Promise<{ valid: boolean; checked_count: number; error_sequence: number | null }>;
  onAnchorChain: () => Promise<{ anchor_id: string; status: string; chain_network: string; tx_signature: string | null; detail: string }>;
  onExportPilotReport: () => Promise<void>;
}

export const AuditVaultView: React.FC<AuditVaultViewProps> = ({
  records,
  metrics,
  decryptedMap,
  isUnlocked,
  unlockError,
  role,
  onUnlockVault,
  onLockVault,
  onVerifyChain,
  onAnchorChain,
  onExportPilotReport,
}) => {
  const { t } = useI18n();
  // Never pre-fill or hardcode vault passphrases in client-side code
  const [passphrase, setPassphrase] = useState('');
  const [filterMode, setFilterMode] = useState<'ALL' | 'CONTAINMENT' | 'REVIEW'>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(records[0]?.id ?? null);
  const [verifyFeedback, setVerifyFeedback] = useState<string | null>(null);
  const [anchorFeedback, setAnchorFeedback] = useState<string | null>(null);
  const [isDecrypting, setIsDecrypting] = useState(false);

  const canDecrypt = role === 'ANALYST' || role === 'OPERATOR';
  const canOperate = role === 'OPERATOR';

  const filteredRecords = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return records.filter((rec) => {
      if (filterMode === 'CONTAINMENT' && !rec.category.startsWith('CONTAINMENT_')) return false;
      if (filterMode === 'REVIEW' && rec.category !== 'LOW_CONFIDENCE_ALERT') return false;
      if (!q) return true;
      const dec = decryptedMap[rec.id];
      const hay = [
        rec.id,
        rec.category,
        rec.actor,
        rec.record_hash,
        String(dec?.summary ?? ''),
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [records, filterMode, searchQuery, decryptedMap]);

  const selectedRecord =
    filteredRecords.find((r) => r.id === selectedId) ?? filteredRecords[0] ?? null;
  const selectedDecrypted = selectedRecord ? decryptedMap[selectedRecord.id] : undefined;

  const handleUnlockSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!passphrase) return;
    setIsDecrypting(true);
    try {
      await onUnlockVault(passphrase);
      setPassphrase('');
    } finally {
      setIsDecrypting(false);
    }
  };

  const handleVerify = async () => {
    const res = await onVerifyChain();
    setVerifyFeedback(
      res.valid
        ? `SHA-256 hash chain verified across all ${res.checked_count} append-only records.`
        : `Integrity mismatch detected at sequence #${res.error_sequence}.`
    );
  };

  const handleAnchor = async () => {
    setAnchorFeedback(null);
    try {
      const res = await onAnchorChain();
      setAnchorFeedback(
        `${res.anchor_id} [${res.status} · ${res.chain_network}]${res.tx_signature ? ` tx=${res.tx_signature}` : ''} — ${res.detail}`
      );
    } catch (err) {
      setAnchorFeedback(err instanceof Error ? err.message : 'Anchor failed.');
    }
  };

  const handleExportJson = () => {
    const blob = new Blob(
      [
        JSON.stringify(
          {
            exported_at: new Date().toISOString(),
            algorithm: 'AES-256-GCM',
            storage_backend: metrics.storage_backend,
            chain_verified: metrics.chain_verified,
            records,
          },
          null,
          2
        ),
      ],
      { type: 'application/json' }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel-encrypted-audit-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <section className="bg-[#111620] border border-[#1E2736] rounded-md p-5">
        <div className="flex flex-wrap items-baseline justify-between gap-3 pb-4 border-b border-[#1E2736]">
          <div>
            <h1 className="text-base font-semibold text-slate-100">
              {t('vault.title')}
            </h1>
            <p className="text-xs text-slate-400 mt-0.5 font-mono">
              Backend: {metrics.storage_backend} · Key: {metrics.key_source} · PBKDF2-SHA256 (600k) + AES-256-GCM
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-4 text-xs font-mono tabular-nums text-slate-300">
            <span>Sealed: {metrics.total_ingested}</span>
            <span className="text-rose-400">Containment: {metrics.total_containment_events}</span>
            <span className="text-amber-400">Alerts: {metrics.total_review_alerts}</span>
            <span className={metrics.chain_verified ? 'text-emerald-400' : 'text-rose-400'}>
              {metrics.chain_verified ? '● Chain Verified' : '✖ Chain Broken'}
            </span>
          </div>
        </div>

        <div className="mt-4 flex flex-col xl:flex-row xl:items-center justify-between gap-4">
          <form onSubmit={handleUnlockSubmit} className="flex flex-wrap items-center gap-2.5">
            <input
              type="password"
              value={passphrase}
              disabled={!canDecrypt || isUnlocked}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder={t('vault.passphrasePlaceholder')}
              className="w-64 bg-[#0A0D12] border border-[#1E2736] rounded-md px-3 py-2 text-xs font-mono text-slate-100 disabled:opacity-45"
            />
            {isUnlocked ? (
              <button
                type="button"
                onClick={onLockVault}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md border border-[#1E2736] bg-[#0A0D12] text-slate-200 hover:bg-slate-800"
              >
                <Lock className="w-3.5 h-3.5 text-amber-400" aria-hidden="true" />
                <span>{t('vault.lockView')}</span>
              </button>
            ) : (
              <button
                type="submit"
                disabled={!canDecrypt || !passphrase || isDecrypting}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md bg-sky-500 text-slate-950 hover:bg-sky-400 disabled:opacity-45"
              >
                <Unlock className="w-3.5 h-3.5" aria-hidden="true" />
                <span>{isDecrypting ? t('vault.decrypting') : t('vault.decrypt')}</span>
              </button>
            )}
          </form>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleVerify}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md border border-[#1E2736] bg-[#0A0D12] text-slate-200 hover:bg-slate-800"
            >
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
              <span>{t('vault.verifyChain')}</span>
            </button>
            <button
              type="button"
              disabled={!canOperate}
              onClick={() => void handleAnchor()}
              title="Anchor SHA-256 vault head-hash to Solana Memo / Veklom Nexus / Offline Receipt"
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md border border-purple-500/40 bg-purple-500/10 text-purple-300 hover:bg-purple-500/20 disabled:opacity-45"
            >
              <Anchor className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Anchor Hash</span>
            </button>
            <button
              type="button"
              onClick={() => void onExportPilotReport()}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md border border-sky-500/40 bg-sky-500/10 text-sky-300 hover:bg-sky-500/20"
            >
              <FileText className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t('action.exportPilotReport')}</span>
            </button>
            <button
              type="button"
              onClick={handleExportJson}
              disabled={records.length === 0}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-md border border-[#1E2736] bg-[#0A0D12] text-slate-200 hover:bg-slate-800 disabled:opacity-45"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t('vault.exportJson')}</span>
            </button>
          </div>
        </div>

        {unlockError && (
          <p role="alert" className="mt-2.5 text-xs text-rose-400 font-mono">
            {unlockError}
          </p>
        )}
        {verifyFeedback && (
          <p className="mt-2.5 text-xs text-emerald-400 font-mono flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>{verifyFeedback}</span>
          </p>
        )}
        {anchorFeedback && (
          <p className="mt-2 text-xs text-purple-300 font-mono break-all">
            {anchorFeedback}
          </p>
        )}
      </section>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <section className="xl:col-span-7 bg-[#111620] border border-[#1E2736] rounded-md overflow-hidden">
          <div className="p-4 border-b border-[#1E2736] flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-1 p-1 bg-[#0A0D12] border border-[#1E2736] rounded-md">
              {(
                [
                  { id: 'ALL', label: `All (${records.length})` },
                  { id: 'CONTAINMENT', label: `Containment (${metrics.total_containment_events})` },
                  { id: 'REVIEW', label: `Alerts (${metrics.total_review_alerts})` },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFilterMode(tab.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-sm ${
                    filterMode === tab.id
                      ? 'bg-[#1E2736] text-slate-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by ID, actor, hash..."
                className="pl-8 pr-3 py-1.5 bg-[#0A0D12] border border-[#1E2736] rounded-md text-xs text-slate-100"
              />
            </div>
          </div>

          {filteredRecords.length === 0 ? (
            <div className="p-10 text-center text-xs text-slate-500">
              No sealed audit records match this filter.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#1E2736] text-[11px] font-mono text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Seq</th>
                    <th className="py-2.5 px-3 font-medium">Time</th>
                    <th className="py-2.5 px-3 font-medium">Category</th>
                    <th className="py-2.5 px-3 font-medium">Actor</th>
                    <th className="py-2.5 px-4 font-medium text-right">Seal</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E2736] text-xs font-mono">
                  {filteredRecords.map((rec) => {
                    const active = selectedRecord?.id === rec.id;
                    const sevColor =
                      rec.severity === 'CRITICAL'
                        ? 'text-rose-400'
                        : rec.severity === 'WARNING'
                          ? 'text-amber-400'
                          : 'text-emerald-400';
                    return (
                      <tr
                        key={rec.id}
                        onClick={() => setSelectedId(rec.id)}
                        className={`cursor-pointer ${
                          active ? 'bg-sky-500/10' : 'hover:bg-[#161D2A]'
                        }`}
                      >
                        <td className="py-2.5 px-4 text-slate-400">#{rec.sequence}</td>
                        <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">
                          {new Date(rec.timestamp * 1000).toLocaleTimeString()}
                        </td>
                        <td className={`py-2.5 px-3 whitespace-nowrap ${sevColor}`}>
                          {rec.category}
                        </td>
                        <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap">
                          {rec.actor}
                        </td>
                        <td className="py-2.5 px-4 text-right text-slate-400 whitespace-nowrap">
                          {rec.encryption_ms.toFixed(2)} ms
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="xl:col-span-5 bg-[#111620] border border-[#1E2736] rounded-md p-4">
          <div className="pb-3 border-b border-[#1E2736] flex items-baseline justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-100">Record Forensic Inspector</h2>
            {selectedRecord && (
              <span className="text-xs font-mono text-slate-400">
                #{selectedRecord.sequence} · {selectedRecord.algorithm}
              </span>
            )}
          </div>

          {!selectedRecord ? (
            <p className="text-xs text-slate-400 mt-3">
              Select a sealed record to inspect its cryptographic envelope.
            </p>
          ) : (
            <div className="mt-3 space-y-3 text-xs font-mono">
              <div>
                <span className="text-slate-500 block">Record SHA-256 Hash</span>
                <span className="text-emerald-400 break-all">{selectedRecord.record_hash}</span>
              </div>
              <div>
                <span className="text-slate-500 block">Previous Chain Hash</span>
                <span className="text-slate-400 break-all">{selectedRecord.prev_hash}</span>
              </div>
              <div>
                <span className="text-slate-500 block">AES-GCM 96-bit IV</span>
                <span className="text-sky-400">{selectedRecord.iv_base64}</span>
              </div>
              <div className="pt-3 border-t border-[#1E2736]">
                <span className="text-slate-300 font-sans font-medium block mb-1.5">
                  {isUnlocked && selectedDecrypted
                    ? 'Decrypted Forensic Payload'
                    : 'Sealed AES-256-GCM Ciphertext'}
                </span>
                <pre className="bg-[#0A0D12] border border-[#1E2736] rounded-sm p-3 text-[11px] text-slate-300 overflow-auto max-h-72 whitespace-pre-wrap break-all">
                  {isUnlocked && selectedDecrypted
                    ? JSON.stringify(selectedDecrypted, null, 2)
                    : selectedRecord.ciphertext_base64}
                </pre>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
