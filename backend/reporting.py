"""Bilingual (en-CA / fr-CA) Shadow Pilot Executive Report generator.

Produces a cryptographically anchored summary of pilot telemetry, triage outcomes,
false-positive metrics, and IEC 62443 / NERC CIP / Loi 25 compliance posture.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from .models import AuditVaultMetrics, ContainmentState, EdgeNodeHealth, ManualReviewItem


def build_pilot_report(
    *,
    lang: str,
    health: EdgeNodeHealth,
    containment: ContainmentState,
    vault_metrics: AuditVaultMetrics,
    threat_totals: Dict[str, int],
    review_queue: List[ManualReviewItem],
    siem_status: Dict[str, Any],
) -> Dict[str, Any]:
    """Build structured JSON + Markdown executive report in en-CA or fr-CA."""
    locale = "fr-CA" if lang.lower().startswith("fr") else "en-CA"
    generated_at = datetime.now(timezone.utc).isoformat()

    pending = sum(1 for r in review_queue if r.status == "PENDING")
    dismissed = sum(1 for r in review_queue if r.status == "DISMISSED")
    escalated = sum(1 for r in review_queue if r.status == "ESCALATED")
    resolved_total = dismissed + escalated
    dismissal_rate_pct = round((dismissed / resolved_total) * 100.0, 1) if resolved_total else 0.0
    total_detections = sum(threat_totals.values())

    summary_data = {
        "locale": locale,
        "generated_at_utc": generated_at,
        "node_id": health.node_id,
        "site_name": health.site_name,
        "containment_driver": containment.driver,
        "containment_stage": containment.stage,
        "autonomous_armed": containment.autonomous_armed,
        "frames_analyzed": health.ingest_packets_total,
        "total_signal_detections": total_detections,
        "threat_totals": dict(threat_totals),
        "containment_trips": containment.trip_count,
        "triage": {
            "pending": pending,
            "dismissed": dismissed,
            "escalated": escalated,
            "dismissal_rate_pct": dismissal_rate_pct,
        },
        "audit_vault": {
            "sealed_records": vault_metrics.total_ingested,
            "chain_verified": vault_metrics.chain_verified,
            "last_record_hash": vault_metrics.last_record_hash,
            "storage_backend": vault_metrics.storage_backend,
        },
        "siem_forwarding": siem_status,
    }

    if locale == "fr-CA":
        chain_str = "VÉRIFIÉE (Intègre)" if vault_metrics.chain_verified else "ERREUR D'INTÉGRITÉ"
        md = f"""# V-Chip Sentinel — Rapport exécutif de projet pilote (Mode Ombre)

- **Généré le (UTC) :** {generated_at}
- **Nœud périphérique :** `{health.node_id}` — {health.site_name}
- **Pilote de confinement :** `{containment.driver}` ({'Autonome armé' if containment.autonomous_armed else 'Mode Ombre / Validation opérateur'})
- **Moteur d'inférence local :** `{health.llm_mode}`

## 1. Synthèse opérationnelle
| Indicateur | Valeur |
| :--- | ---: |
| Trames réseau analysées | {health.ingest_packets_total:,} |
| Détections de signaux totales | {total_detections:,} |
| Déclenchements de confinement (ESTOP / Ombre) | {containment.trip_count} |
| File de triage — En attente | {pending} |
| File de triage — Écartés (faux positifs) | {dismissed} ({dismissal_rate_pct} % des résolus) |
| File de triage — Escaladés par l'opérateur | {escalated} |

## 2. Répartition par classe de menace
{chr(10).join(f'- **{k} :** {v}' for k, v in threat_totals.items())}

## 3. Attestation du journal d'audit chiffré
- **Algorithme :** AES-256-GCM (PBKDF2-HMAC-SHA256, 600 000 itérations) + chaînage SHA-256
- **Enregistrements scellés :** {vault_metrics.total_ingested}
- **Intégrité de la chaîne :** {chain_str}
- **Dernier condensat SHA-256 :** `{vault_metrics.last_record_hash}`
- **Transfert SIEM chiffré :** {'Actif (' + str(siem_status.get('forwarded_count', 0)) + ' transférés)' if siem_status.get('enabled') else 'Local uniquement (isolation complète)'}

## 4. Alignement réglementaire & souveraineté des données
- **IEC 62443 / NERC CIP :** Surveillance sans interruption de procédé, file de triage humain et journal d'audit infalsifiable.
- **Souveraineté des données (Loi 25 / air-gap) :** Aucun contenu de paquet en clair ne quitte le réseau local ; aucune dépendance infonuagique requise.
"""
    else:
        chain_str = "VERIFIED (Tamper-Free)" if vault_metrics.chain_verified else "INTEGRITY ERROR"
        md = f"""# V-Chip Sentinel — Shadow Pilot Executive Report

- **Generated (UTC):** {generated_at}
- **Edge Node:** `{health.node_id}` — {health.site_name}
- **Containment Driver:** `{containment.driver}` ({'Autonomous Armed' if containment.autonomous_armed else 'Shadow / Operator-Gated'})
- **Local Inference Backend:** `{health.llm_mode}`

## 1. Operational Summary
| Metric | Value |
| :--- | ---: |
| Network Frames Analyzed | {health.ingest_packets_total:,} |
| Total Threat Signal Detections | {total_detections:,} |
| Containment Trips (Shadow / Active) | {containment.trip_count} |
| Analyst Triage — Pending | {pending} |
| Analyst Triage — Dismissed (False Positives) | {dismissed} ({dismissal_rate_pct}% of resolved) |
| Analyst Triage — Escalated by Operator | {escalated} |

## 2. Threat Class Breakdown
{chr(10).join(f'- **{k}:** {v}' for k, v in threat_totals.items())}

## 3. Encrypted Audit Vault Attestation
- **Cipher & Chain:** AES-256-GCM (PBKDF2-HMAC-SHA256, 600,000 iterations) + SHA-256 hash chain
- **Sealed Records:** {vault_metrics.total_ingested}
- **Chain Integrity:** {chain_str}
- **Latest SHA-256 Head Hash:** `{vault_metrics.last_record_hash}`
- **Encrypted SIEM Forwarding:** {'Enabled (' + str(siem_status.get('forwarded_count', 0)) + ' forwarded)' if siem_status.get('enabled') else 'Local-only (air-gap mode)'}

## 4. Compliance & Data Sovereignty Alignment
- **IEC 62443 / NERC CIP:** Process-safe shadow monitoring, human-in-the-loop triage, and tamper-evident forensic logging.
- **Air-Gap / Data Sovereignty:** Zero plaintext packet payloads leave the local enclave; zero cloud dependencies required.
"""

    return {"report": summary_data, "markdown": md}
