#!/bin/bash
# Выкладка сервера отчётов: D1, схема, секреты, Worker. Повторный запуск безопасен. Секреты на экран не выводятся.
set -euo pipefail; umask 077
SRC=$(cd "$(dirname "$0")" && pwd)
IDC=${IDC_SERVER_SCRIPT:?set IDC_SERVER_SCRIPT to the scripts/idc-server.sh of Kassentra IDC}
eval "$(grep -E '^(CONF|TOOLS)=' "$IDC")"
WR="$TOOLS/node_modules/.bin/wrangler"; [ -x "$WR" ] || { echo "нет wrangler: $WR"; exit 1; }
export CLOUDFLARE_API_TOKEN=$(tr -d '\n' < "$CONF/cloudflare-token")
B=$(mktemp -d); trap 'rm -rf "$B"' EXIT; cp -r "$SRC/src" "$SRC/schema.sql" "$SRC/wrangler.toml" "$B/"; cd "$B"
ID=$(cat "$CONF/reports-d1-id" 2>/dev/null || true)
if [ -z "$ID" ]; then
  ID=$("$WR" d1 create kassentra_reports 2>&1 | grep -oE '[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}' | head -1)
  [ -n "$ID" ] || { echo "база не создана"; exit 1; }; echo "$ID" > "$CONF/reports-d1-id"
fi
sed -i "s/REPLACE_WITH_D1_DATABASE_ID/$ID/" wrangler.toml
"$WR" d1 execute kassentra_reports --remote --yes --file schema.sql > /dev/null; echo "схема применена"
"$WR" deploy > "$CONF/reports-deploy.log" 2>&1 || { tail -8 "$CONF/reports-deploy.log"; exit 1; }
grep -oE 'https://[a-z0-9.-]+\.workers\.dev' "$CONF/reports-deploy.log" | head -1 | tee "$CONF/reports-url"
[ -s "$CONF/reports-author-key" ] || openssl rand -hex 16 > "$CONF/reports-author-key"
tr -d '\n' < "$CONF/reports-author-key" | sha256sum | cut -d' ' -f1 | tr -d '\n' | "$WR" secret put AUTHOR_KEY_HASH > /dev/null 2>&1 && echo "ключ автора задан"
[ -f "$CONF/reports-ip-set" ] || { openssl rand -hex 32 | tr -d '\n' | "$WR" secret put IP_HMAC_KEY > /dev/null 2>&1; touch "$CONF/reports-ip-set"; }
echo DEPLOY_OK
