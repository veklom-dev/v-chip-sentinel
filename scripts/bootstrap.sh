#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT_DIR/.env"

if [ -f "$ENV_FILE" ]; then
  echo ".env already exists at $ENV_FILE. Refusing to overwrite existing secrets."
  exit 0
fi

gen_secret() {
  python3 -c "import secrets; print(secrets.token_urlsafe($1))"
}

VAULT_KEY="$(gen_secret 32)"
VIEWER="vch_view_$(gen_secret 24)"
ANALYST="vch_anly_$(gen_secret 24)"
OPERATOR="vch_oper_$(gen_secret 24)"

umask 077
cat > "$ENV_FILE" <<EOF
SENTINEL_ENV=production
SENTINEL_PORT=8200
SENTINEL_NODE_ID=sentinel-edge-01
SENTINEL_SITE_NAME=Primary OT Enclave
SENTINEL_DATA_DIR=./data
SENTINEL_MAX_PCAP_BYTES=26214400

# AES-256-GCM Audit Vault Passphrase (store an offline backup in your password manager / HSM)
SENTINEL_VAULT_PASSPHRASE=${VAULT_KEY}

# RBAC API Tokens
SENTINEL_VIEWER_TOKEN=${VIEWER}
SENTINEL_ANALYST_TOKEN=${ANALYST}
SENTINEL_OPERATOR_TOKEN=${OPERATOR}

# Optional Local LLM (loopback-only enforced)
LOCAL_LLM_ENDPOINT=
LOCAL_LLM_MODEL=llama3.2:3b
LOCAL_LLM_TIMEOUT_S=0.5

# Process-Safe Default: SHADOW (logs containment decisions without dropping live OT traffic)
SENTINEL_CONTAINMENT_DRIVER=SHADOW
SENTINEL_CONTAINMENT_WEBHOOK_URL=
SENTINEL_CONTAINMENT_WEBHOOK_SECRET=

SENTINEL_CORS_ORIGINS=http://localhost:8201,http://127.0.0.1:8201,https://sentinel.veklom.com
EOF

echo "Generated hardened .env (0600) at $ENV_FILE (SHADOW mode, RBAC enforced)."
echo "Back up SENTINEL_VAULT_PASSPHRASE and RBAC tokens securely before starting."
