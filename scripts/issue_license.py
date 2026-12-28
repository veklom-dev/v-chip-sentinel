"""Internal VEKLOM CLI to issue air-gap-safe offline license keys for V-Chip Sentinel."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from backend.licensing import issue_license_key  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Issue an offline V-Chip Sentinel license key.")
    parser.add_argument("--org", required=True, help="Customer / organization name")
    parser.add_argument(
        "--tier",
        required=True,
        choices=["COMMUNITY", "EDGE_PILOT", "INTERLOCK_ENTERPRISE"],
        help="Commercial entitlement tier",
    )
    parser.add_argument("--days", type=int, default=30, help="Validity window in days (default: 30)")
    parser.add_argument(
        "--secret",
        default=os.environ.get("SENTINEL_LICENSE_SIGNING_SECRET", ""),
        help="HMAC signing secret (or set SENTINEL_LICENSE_SIGNING_SECRET)",
    )
    args = parser.parse_args()

    if not args.secret or len(args.secret) < 16:
        raise SystemExit("Error: --secret (or SENTINEL_LICENSE_SIGNING_SECRET) must be >= 16 chars.")

    key = issue_license_key(
        tier=args.tier,
        org_name=args.org,
        signing_secret=args.secret,
        days_valid=args.days,
    )
    print(f"SENTINEL_LICENSE_KEY={key}")


if __name__ == "__main__":
    main()
