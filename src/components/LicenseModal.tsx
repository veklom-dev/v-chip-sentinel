import React from 'react';
import { Award, Check, ExternalLink, Mail, ShieldCheck, X } from 'lucide-react';
import type { LicenseInfo } from '../api/sentinelClient';

interface LicenseModalProps {
  license: LicenseInfo;
  onClose: () => void;
}

export const LicenseModal: React.FC<LicenseModalProps> = ({ license, onClose }) => {
  const tiers = [
    {
      id: 'COMMUNITY',
      name: 'Community Edition',
      price: '$0 / free forever',
      summary: 'Viral developer & evaluation wedge — zero cloud, zero mocks.',
      features: [
        'Full Shannon + sliding-window entropy, replay & collision engine',
        'Real .pcap upload (up to 5 MB) & HTTP/Suricata EVE ingest',
        'Process-safe SHADOW containment mode',
        'Local AES-256-GCM + SHA-256 audit vault & en-CA / fr-CA UI',
      ],
    },
    {
      id: 'EDGE_PILOT',
      name: 'Sentinel Edge Pilot',
      price: '$15k / 30-day pilot · $24k–$36k/yr',
      summary: 'Turnkey air-gapped OT/infra appliance for regulated teams.',
      features: [
        '25 MB .pcap captures + continuous tcpdump/SPAN watch directory',
        'Local Ollama / llama.cpp loopback LLM classification',
        'Encrypted SIEM envelope forwarding (Splunk HEC / Wazuh)',
        'Executive Shadow Pilot Report (IEC 62443 / NERC CIP / Law 25)',
      ],
    },
    {
      id: 'INTERLOCK_ENTERPRISE',
      name: 'Interlock Enterprise',
      price: '$55k–$185k/yr (HaaS available)',
      summary: 'Active containment, hardware interlocks & multi-site fleet.',
      features: [
        'Active containment drivers (HMAC Webhook/SOAR, nftables, PLC relay)',
        'Veklom Raft Slab native Rust offload + HTTP 423 fail-closed E-Stop',
        '100 MB .pcap captures + TPM 2.0 / HSM key sealing & 24/7 SLA',
        'Air-gapped offline license verification (zero phone-home)',
      ],
    },
  ] as const;

  return (
    <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4 overflow-y-auto">
      <div className="w-full max-w-4xl bg-[#111620] border border-[#1E2736] rounded-md p-6 space-y-5 my-8">
        <div className="flex items-start justify-between gap-4 pb-4 border-b border-[#1E2736]">
          <div>
            <div className="flex items-center gap-2 text-base font-semibold text-slate-100">
              <Award className="w-4 h-4 text-sky-400" aria-hidden="true" />
              <span>V-Chip Sentinel by VEKLOM — Editions &amp; Commercial Licensing</span>
            </div>
            <p className="text-xs text-slate-400 mt-1 font-mono">
              Active License: <span className="text-sky-400 font-semibold">{license.tier}</span> ({license.org_name}) · {license.reason}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close licensing dialog"
            className="p-1.5 rounded-md border border-[#1E2736] text-slate-400 hover:text-slate-100 hover:bg-slate-800"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {tiers.map((tier) => {
            const isCurrent = license.tier === tier.id;
            return (
              <div
                key={tier.id}
                className={`rounded-md border p-4 flex flex-col justify-between ${
                  isCurrent
                    ? 'border-sky-400 bg-sky-500/5'
                    : 'border-[#1E2736] bg-[#0A0D12]'
                }`}
              >
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-slate-100">{tier.name}</h3>
                    {isCurrent && (
                      <span className="px-2 py-0.5 text-[10px] font-mono rounded-sm bg-sky-500/20 text-sky-300 border border-sky-400/30">
                        ACTIVE
                      </span>
                    )}
                  </div>
                  <div className="mt-1.5 text-xs font-mono font-semibold text-emerald-400">
                    {tier.price}
                  </div>
                  <p className="mt-2 text-xs text-slate-400">{tier.summary}</p>
                  <ul className="mt-3 space-y-2 text-xs text-slate-300">
                    {tier.features.map((feat) => (
                      <li key={feat} className="flex items-start gap-2">
                        <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
                        <span>{feat}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            );
          })}
        </div>

        <div className="pt-4 border-t border-[#1E2736] flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
            <span>
              Air-gapped offline keys issued via signed <span className="font-mono text-slate-300">SENTINEL_LICENSE_KEY</span> — zero cloud telemetry.
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <a
              href="mailto:founder@veklom.com?subject=V-Chip%20Sentinel%2030-Day%20Shadow%20Pilot%20%2F%20Enterprise%20License"
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md bg-sky-500 text-slate-950 hover:bg-sky-400 transition-colors"
            >
              <Mail className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Book 30-Day Shadow Pilot</span>
            </a>
            <a
              href="https://veklom.com"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md border border-[#1E2736] bg-[#0A0D12] text-slate-200 hover:bg-slate-800 transition-colors"
            >
              <span>VEKLOM Suite</span>
              <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
            </a>
          </div>
        </div>
      </div>
    </div>
  );
};
