"""Validate a VGS-004 veklom.yaml manifest against corporate honesty gates."""
from __future__ import annotations

import pathlib
import sys

import yaml

REQUIRED_TOP_LEVEL = [
    "schema",
    "organization",
    "product",
    "repository",
    "capabilities",
    "limitations",
    "architecture",
    "distribution",
    "verification",
    "security",
    "privacy",
    "intellectual_property",
    "licensing",
    "commercial",
    "discovery",
    "governance",
    "roadmap",
    "support",
    "contributions",
    "legal",
    "manifest",
]

ALLOWED_CAP_STATUS = {
    "VERIFIED",
    "IMPLEMENTED",
    "EXPERIMENTAL",
    "PLANNED",
    "RESTRICTED",
    "DEPRECATED",
}


def validate(path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    if not path.exists():
        return [f"Missing manifest: {path}"]

    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return ["Manifest root must be a YAML mapping."]

    for key in REQUIRED_TOP_LEVEL:
        if key not in data:
            errors.append(f"Missing required section: {key}")

    if data.get("schema", {}).get("id") != "VGS-004":
        errors.append("schema.id must be 'VGS-004'")

    if data.get("organization", {}).get("government_affiliation", {}).get("endorsement_claimed"):
        errors.append("government_affiliation.endorsement_claimed must be false")

    evidence_ids = {
        e.get("id")
        for e in (data.get("verification", {}).get("evidence") or [])
        if isinstance(e, dict) and e.get("id")
    }

    for cap in data.get("capabilities", {}).get("entries") or []:
        cid = cap.get("id", "<unknown>")
        status = cap.get("status")
        if status not in ALLOWED_CAP_STATUS:
            errors.append(f"Capability {cid} has invalid status: {status}")
        if status == "VERIFIED":
            refs = cap.get("evidence_ids") or []
            if not refs:
                errors.append(f"VERIFIED capability {cid} has no evidence_ids")
            missing = [r for r in refs if r not in evidence_ids]
            if missing:
                errors.append(f"VERIFIED capability {cid} references unknown evidence: {missing}")

    if data.get("commercial", {}).get("machine_to_machine", {}).get("execution_authority_granted"):
        errors.append("machine_to_machine.execution_authority_granted must be false in public manifest")

    if data.get("licensing", {}).get("rights_granted_by_manifest"):
        errors.append("licensing.rights_granted_by_manifest must be false")

    return errors


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    manifest_path = root / "veklom.yaml"
    errors = validate(manifest_path)
    if errors:
        print("VGS-004 VALIDATION FAILED:")
        for err in errors:
            print(f"  - {err}")
        return 1
    print("VGS-004 VALIDATION PASSED: veklom.yaml satisfies all corporate & evidence gates.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
