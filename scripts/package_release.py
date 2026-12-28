"""Sealed zero-secret release packager for V-Chip Sentinel (POSIX zip + SHA256SUMS.txt + OTA manifest)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.ota_updater import compute_file_sha256, sign_ota_manifest  # noqa: E402

INCLUDE_TOP_LEVEL = (
    "backend",
    "dist",
    "docs",
    "scripts",
    "src",
    "Dockerfile",
    "docker-compose.yml",
    ".env.example",
    "README.md",
    "package.json",
    "package-lock.json",
    "index.html",
    "tsconfig.json",
    "vite.config.ts",
)

EXCLUDE_PARTS = {
    ".env",
    ".venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "data",
    "releases",
    ".git",
}


def should_include(rel_path: Path) -> bool:
    for part in rel_path.parts:
        if part in EXCLUDE_PARTS or part.endswith(".pyc") or part.endswith(".sqlite3"):
            return False
    return True


def package_release(version: str, channel: str, signing_secret: str) -> Path:
    releases_dir = ROOT / "releases"
    releases_dir.mkdir(parents=True, exist_ok=True)
    zip_name = f"v-chip-sentinel-v{version}.zip"
    zip_path = releases_dir / zip_name

    file_count = 0
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for entry in INCLUDE_TOP_LEVEL:
            target = ROOT / entry
            if not target.exists():
                continue
            if target.is_file():
                rel = target.relative_to(ROOT)
                if should_include(rel):
                    # Always write POSIX forward slashes for Linux/macOS/Windows parity
                    zf.write(target, rel.as_posix())
                    file_count += 1
            else:
                for p in sorted(target.rglob("*")):
                    if not p.is_file():
                        continue
                    rel = p.relative_to(ROOT)
                    if should_include(rel):
                        zf.write(p, rel.as_posix())
                        file_count += 1

    zip_sha = compute_file_sha256(zip_path)
    sums_path = releases_dir / "SHA256SUMS.txt"
    sums_path.write_text(f"{zip_sha}  {zip_name}\n", encoding="utf-8")

    manifest_body = {
        "product": "v-chip-sentinel",
        "version": version,
        "channel": channel,
        "locked_port": 8200,
        "built_at_utc": datetime.now(timezone.utc).isoformat(),
        "files_packaged": file_count,
        "artifacts": [
            {
                "filename": zip_name,
                "size_bytes": zip_path.stat().st_size,
                "sha256": zip_sha,
            }
        ],
    }

    manifest_path = releases_dir / "ota-manifest.json"
    if signing_secret and len(signing_secret) >= 16:
        envelope = sign_ota_manifest(manifest_body, signing_secret)
    else:
        envelope = {
            "manifest": manifest_body,
            "signature_alg": "UNSIGNED_LOCAL_PREVIEW",
            "signature_hex": "",
        }
    manifest_path.write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")

    # Emit SLSA v1.1 in-toto provenance statement
    built_at = manifest_body["built_at_utc"]
    slsa_statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": zip_name,
                "digest": {"sha256": zip_sha},
            }
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://veklom.com/build/v-chip-sentinel/v1",
                "externalParameters": {
                    "product": "v-chip-sentinel",
                    "version": version,
                    "channel": channel,
                    "lockedPort": 8200,
                },
                "resolvedDependencies": [],
            },
            "runDetails": {
                "builder": {
                    "id": "https://veklom.com/builders/sentinel-packager/v1",
                },
                "metadata": {
                    "startedOn": built_at,
                    "finishedOn": built_at,
                },
            },
        },
    }
    slsa_path = releases_dir / "slsa-provenance-v1.1.json"
    slsa_path.write_text(json.dumps(slsa_statement, indent=2) + "\n", encoding="utf-8")

    print(f"Packaged {file_count} files -> {zip_path} ({zip_path.stat().st_size:,} bytes)")
    print(f"SHA256SUMS.txt -> {zip_sha}  {zip_name}")
    print(f"OTA manifest -> {manifest_path} ({envelope['signature_alg']})")
    print(f"SLSA v1.1 provenance -> {slsa_path}")
    return zip_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Build sealed V-Chip Sentinel release archive.")
    parser.add_argument("--version", default="1.0.0", help="Semantic version (default: 1.0.0)")
    parser.add_argument("--channel", default="stable", help="Release channel (stable | canary)")
    parser.add_argument(
        "--signing-secret",
        default=os.environ.get("SENTINEL_OTA_SIGNING_SECRET", ""),
        help="Optional HMAC-SHA256 secret to sign ota-manifest.json",
    )
    args = parser.parse_args()
    package_release(args.version, args.channel, args.signing_secret)


if __name__ == "__main__":
    main()
