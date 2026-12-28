import React from 'react';
import { Award, Globe, KeyRound, OctagonAlert, RotateCcw, Shield, Wifi, WifiOff } from 'lucide-react';
import type { ContainmentStage, LicenseInfo, UserRole } from '../api/sentinelClient';
import { useI18n } from '../i18n/I18nContext';

export type ConsoleTab = 'dashboard' | 'triage' | 'edge' | 'audit';

interface TopBarProps {
  activeTab: ConsoleTab;
  onSelectTab: (tab: ConsoleTab) => void;
  containmentStage: ContainmentStage;
  pendingReviewCount: number;
  wsConnected: boolean;
  role: UserRole;
  rbacEnforced: boolean;
  licenseTier: LicenseInfo['tier'];
  onOpenAuthModal: () => void;
  onOpenLicenseModal: () => void;
  onManualContainment: () => void;
  onResetContainment: () => void;
}

export const TopBar: React.FC<TopBarProps> = ({
  activeTab,
  onSelectTab,
  containmentStage,
  pendingReviewCount,
  wsConnected,
  role,
  rbacEnforced,
  licenseTier,
  onOpenAuthModal,
  onOpenLicenseModal,
  onManualContainment,
  onResetContainment,
}) => {
  const { locale, setLocale, t } = useI18n();
  const isTripped = containmentStage !== 'NOMINAL';
  const canOperate = role === 'OPERATOR';

  const navItems: Array<{ id: ConsoleTab; label: string }> = [
    { id: 'dashboard', label: t('nav.dashboard') },
    {
      id: 'triage',
      label:
        pendingReviewCount > 0
          ? `${t('nav.triage')} (${pendingReviewCount})`
          : t('nav.triage'),
    },
    { id: 'edge', label: t('nav.edge') },
    { id: 'audit', label: t('nav.audit') },
  ];

  return (
    <header className="sticky top-0 z-30 bg-[#0A0D12]/95 backdrop-blur-sm border-b border-[#1E2736]">
      <div className="max-w-[1440px] mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-4">
        <a
          href="#dashboard"
          onClick={(e) => {
            e.preventDefault();
            onSelectTab('dashboard');
          }}
          className="inline-flex items-center gap-2 font-display text-base sm:text-lg font-semibold tracking-tight text-slate-100 whitespace-nowrap shrink-0"
        >
          <Shield className="w-4 h-4 text-sky-400" aria-hidden="true" />
          <span>V-Chip Sentinel</span>
        </a>

        <nav
          aria-label="Primary console navigation"
          className="hidden lg:flex items-center gap-6 text-sm font-medium"
        >
          {navItems.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectTab(item.id)}
                aria-current={active ? 'page' : undefined}
                className={`relative py-4 text-sm font-medium transition-colors whitespace-nowrap shrink-0 ${
                  active ? 'text-slate-100' : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <span className="tabular-nums">{item.label}</span>
                {active && (
                  <span
                    aria-hidden="true"
                    className="absolute inset-x-0 bottom-0 h-[2px] bg-sky-400"
                  />
                )}
              </button>
            );
          })}
        </nav>

        <div className="flex items-center gap-2.5 shrink-0">
          <span
            className={`hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-sm border text-[11px] font-mono ${
              wsConnected
                ? 'border-emerald-500/30 bg-emerald-950/30 text-emerald-400'
                : 'border-rose-500/30 bg-rose-950/30 text-rose-400'
            }`}
          >
            {wsConnected ? (
              <Wifi className="w-3 h-3" aria-hidden="true" />
            ) : (
              <WifiOff className="w-3 h-3" aria-hidden="true" />
            )}
            <span>{wsConnected ? t('status.wsLive') : t('status.wsOffline')}</span>
          </span>

          <button
            type="button"
            onClick={onOpenLicenseModal}
            title="View V-Chip Sentinel edition limits & enterprise pilot licensing"
            className="hidden md:inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-sky-500/30 bg-sky-500/10 text-[11px] font-mono text-sky-300 hover:bg-sky-500/20 transition-colors"
          >
            <Award className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{licenseTier === 'INTERLOCK_ENTERPRISE' ? 'ENTERPRISE' : licenseTier === 'EDGE_PILOT' ? 'EDGE PILOT' : 'COMMUNITY'}</span>
          </button>

          <button
            type="button"
            onClick={() => setLocale(locale === 'en-CA' ? 'fr-CA' : 'en-CA')}
            title="Switch language / Changer de langue (en-CA / fr-CA)"
            className="inline-flex items-center gap-1 px-2 py-1.5 rounded-md border border-[#1E2736] bg-[#111620] text-xs font-mono text-slate-300 hover:bg-slate-800 transition-colors"
          >
            <Globe className="w-3.5 h-3.5 text-sky-400" aria-hidden="true" />
            <span>{locale === 'en-CA' ? 'FR-CA' : 'EN-CA'}</span>
          </button>

          <button
            type="button"
            onClick={onOpenAuthModal}
            title={rbacEnforced ? 'Change RBAC API token' : 'Configure RBAC token'}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border border-[#1E2736] bg-[#111620] text-xs font-mono text-slate-300 hover:bg-slate-800 transition-colors"
          >
            <KeyRound className="w-3.5 h-3.5 text-sky-400" aria-hidden="true" />
            <span>{role}</span>
          </button>

          {isTripped ? (
            <button
              type="button"
              disabled={!canOperate}
              onClick={onResetContainment}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs sm:text-sm font-medium rounded-md bg-emerald-600 text-white hover:bg-emerald-500 disabled:opacity-45 transition-colors whitespace-nowrap"
            >
              <RotateCcw className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>{t('action.resetContainment')}</span>
            </button>
          ) : (
            <button
              type="button"
              disabled={!canOperate}
              onClick={onManualContainment}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs sm:text-sm font-medium rounded-md bg-rose-600 text-white hover:bg-rose-500 disabled:opacity-45 transition-colors whitespace-nowrap"
            >
              <OctagonAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>{t('action.triggerContainment')}</span>
            </button>
          )}
        </div>
      </div>

      <nav
        aria-label="Mobile console navigation"
        className="flex lg:hidden items-center justify-between gap-2 px-4 border-t border-[#1E2736] overflow-x-auto"
      >
        {navItems.map((item) => {
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectTab(item.id)}
              className={`relative py-2.5 text-xs font-medium whitespace-nowrap shrink-0 ${
                active ? 'text-slate-100' : 'text-slate-400'
              }`}
            >
              <span>{item.label}</span>
              {active && (
                <span
                  aria-hidden="true"
                  className="absolute inset-x-0 bottom-0 h-[2px] bg-sky-400"
                />
              )}
            </button>
          );
        })}
      </nav>
    </header>
  );
};
