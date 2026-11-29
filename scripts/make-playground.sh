#!/usr/bin/env bash
# Creates a test folder with FAKE secrets for manually testing pi-leak-guard.
# Usage: bash scripts/make-playground.sh [target-dir]
set -euo pipefail

DIR="${1:-/tmp/leak-guard-playground}"
LIST="/tmp/leak-guard-secrets.list"

rand_hex() { openssl rand -hex "$1"; }
rand_url() { python3 -c 'import secrets; print(secrets.token_urlsafe(32))'; }

mkdir -p "$DIR/.pi"
cd "$DIR"

GH="ghp_$(rand_hex 18)"
STRIPE="sk_live_$(rand_hex 12)"
SLACK="xoxb-$(rand_hex 6)-$(rand_hex 12)"
TOKEN="$(rand_url)"

cat > config.json <<EOF
{
  "db": { "host": "localhost", "port": 5432, "user": "app", "password": "Tr0ub4dor&3xyz" },
  "github_token": "$GH",
  "stripe": { "api_key": "$STRIPE" }
}
EOF

cat > deploy.sh <<EOF
curl -H "Authorization: Bearer $TOKEN" https://api.example.com/deploy
psql postgres://admin:S3cretPassw0rd@db.internal:5432/app
EOF

printf 'SLACK_BOT_TOKEN=%s\nPORT=3000\n' "$SLACK" > .env

cat > clean.txt <<EOF
commit $(rand_hex 20)
uuid $(uuidgen)
max_tokens: 4096
author: Jane Doe
See https://github.com/Samsung/CredSweeper
EOF

# Fake values, kept OUTSIDE the playground so the model cannot read them.
printf '%s\n' "$GH" "$STRIPE" "$SLACK" "$TOKEN" "Tr0ub4dor&3xyz" "S3cretPassw0rd" "AKIAIOSFODNN7EXAMPLE" > "$LIST"

echo "Playground ready: $DIR"
ls -la "$DIR"
echo "Fake secret list: $LIST ($(wc -l < "$LIST" | tr -d ' ') values)"
