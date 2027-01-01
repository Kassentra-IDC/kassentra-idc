#!/bin/sh
# Kassentra IDC server: one MCP URL for every AI client (Claude, ChatGPT, ...). No root.
#   sh scripts/idc-server.sh cloudflare   # free Cloudflare Workers + D1 (always on, 100k req/day)
#   sh scripts/idc-server.sh local        # this machine, Node + SQLite (no limits), systemd --user
#   sh scripts/idc-server.sh funnel       # publish the local server via Tailscale Funnel (userspace)
# The owner key is generated here, stored 0600 in ~/.config/kassentra-idc-server/owner-key
# and never printed; only its SHA-256 leaves the machine.
set -eu
umask 077
[ "$(id -u)" != 0 ] || { echo "Run as the ordinary user, not root." >&2; exit 1; }
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC="$ROOT/plugin/sites-adapter"
CONF="$HOME/.config/kassentra-idc-server"; mkdir -p "$CONF"; chmod 700 "$CONF"
KEYFILE="$CONF/owner-key"
TOOLS="$HOME/.cache/idc-tools"
owner_key() {
  if [ ! -f "$KEYFILE" ]; then
    python3 -c 'import secrets;print(secrets.token_urlsafe(24))' > "$KEYFILE"; chmod 600 "$KEYFILE"
    echo "OWNER_KEY_CREATED $KEYFILE  (open this file yourself and keep the key in a password manager)" >&2
  fi
  tr -d '\n' < "$KEYFILE" | sha256sum | cut -d' ' -f1
}
rand_hex() { python3 -c 'import secrets;print(secrets.token_hex(32))'; }
stage() {  # copy only the server sources into $1
  rm -rf "$1"; mkdir -p "$1"
  for d in server worker qa drizzle; do cp -r "$SRC/$d" "$1/"; done
  cp "$SRC/package.json" "$1/"
}
node_ok() { node -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>22||(a===22&&b>=5)?0:1)' 2>/dev/null; }

case "${1:-}" in
cloudflare)
  command -v node >/dev/null || { echo "Node.js is required." >&2; exit 1; }
  WR="$TOOLS/node_modules/.bin/wrangler"
  WR_VER=$(node -p "require('$TOOLS/node_modules/wrangler/package.json').version" 2>/dev/null || true)
  if [ "$WR_VER" != "4.173.1" ] || [ ! -x "$WR" ]; then
    mkdir -p "$TOOLS"
    (cd "$TOOLS" && npm install --silent --no-audit --no-fund wrangler@4.173.1)
  fi
  B="$HOME/.local/share/kassentra-idc-server/cloudflare"; stage "$B"; cd "$B"
  # Headless machines: an API token in a 0600 file replaces the browser login.
  if [ -f "$CONF/cloudflare-token" ]; then CLOUDFLARE_API_TOKEN=$(tr -d '\n' < "$CONF/cloudflare-token"); export CLOUDFLARE_API_TOKEN; fi
  "$WR" whoami >/dev/null 2>&1 || "$WR" login
  DBID=$(cat "$CONF/cloudflare-d1-id" 2>/dev/null || true)
  if [ -z "$DBID" ]; then
    DBID=$("$WR" d1 create kassentra-idc 2>&1 | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1)
    [ -n "$DBID" ] || { echo "D1 create failed" >&2; exit 1; }
    echo "$DBID" > "$CONF/cloudflare-d1-id"
  fi
  cat > wrangler.toml <<EOF
name = "kassentra-idc"
main = "server/entry.js"
compatibility_date = "2026-12-01"
workers_dev = true
[vars]
KASSENTRA_LINUX_READ_MODE = "release"
[[d1_databases]]
binding = "DB"
database_name = "kassentra-idc"
database_id = "$DBID"
EOF
  APPLIED="$CONF/cloudflare-migrations"; touch "$APPLIED"
  for f in $(node -e 'import("'"$B"'/server/migrations.js").then(m=>console.log(m.MIGRATIONS.join(" ")))'); do
    grep -qx "$f" "$APPLIED" && continue
    "$WR" d1 execute kassentra-idc --remote --yes --file "drizzle/$f" >/dev/null
    echo "$f" >> "$APPLIED"; echo "MIGRATED $f"
  done
  "$WR" deploy > "$CONF/cloudflare-deploy.log" 2>&1 || { tail -15 "$CONF/cloudflare-deploy.log" >&2; exit 1; }
  URL=$(grep -oE 'https://[a-z0-9.-]+\.workers\.dev' "$CONF/cloudflare-deploy.log" | head -1)
  [ -n "$URL" ] || { tail -15 "$CONF/cloudflare-deploy.log" >&2; echo "deploy: no workers.dev URL" >&2; exit 1; }
  secrets=$("$WR" secret list --format json)
  present=$(printf '%s' "$secrets" | python3 -c 'import json,sys
rows=json.load(sys.stdin)
if not isinstance(rows,list): raise SystemExit("Invalid secret list")
print("yes" if "IDC_DATA_KEY" in [r["name"] for r in rows] else "no")')
  if [ "$present" = no ]; then
    python3 -c 'import base64,secrets,sys;sys.stdout.write(base64.b64encode(secrets.token_bytes(32)).decode())' | "$WR" secret put IDC_DATA_KEY >/dev/null
  fi
  owner_key | "$WR" secret put IDC_OWNER_KEY_SHA256 >/dev/null
  [ -f "$CONF/cloudflare-csrf-set" ] || { rand_hex | "$WR" secret put KASSENTRA_LINUX_READ_CSRF_KEY >/dev/null; touch "$CONF/cloudflare-csrf-set"; }
  echo "$URL" > "$CONF/cloudflare-url"
  echo "CLOUDFLARE_MCP_URL $URL/mcp"
  ;;
local)
  node_ok || { echo "Node.js >= 22.5 is required (node:sqlite)." >&2; exit 1; }
  LIB="$HOME/.local/lib/kassentra-idc-server"; DATA="$HOME/.local/share/kassentra-idc-server"; mkdir -p "$DATA"; chmod 700 "$DATA"
  stage "$LIB.new" && rm -rf "$LIB" && mv "$LIB.new" "$LIB"
  ORIGIN=${IDC_PUBLIC_ORIGIN:-$(cat "$CONF/local-origin" 2>/dev/null || echo "https://localhost.invalid")}
  CSRF=$(cat "$CONF/local-csrf" 2>/dev/null || { rand_hex > "$CONF/local-csrf"; cat "$CONF/local-csrf"; })
  SHA=$(owner_key)
  python3 - "$CONF/config.json" "${IDC_PORT:-8787}" "$DATA" "$ORIGIN" "$SHA" "$CSRF" <<'PYTHON'
import base64, json, os, secrets, sys, tempfile
path, port, data, origin, owner, csrf = sys.argv[1:]
key = None
if os.path.exists(path):
    with open(path) as f:
        key = json.load(f)["env"].get("IDC_DATA_KEY")
if key is None:
    key = base64.b64encode(secrets.token_bytes(32)).decode()
if len(base64.b64decode(key, validate=True)) != 32:
    raise SystemExit("Invalid data key")
env = {"IDC_PUBLIC_ORIGIN": origin, "IDC_OWNER_KEY_SHA256": owner,
       "KASSENTRA_LINUX_READ_CSRF_KEY": csrf, "IDC_DATA_KEY": key}
with tempfile.NamedTemporaryFile(mode="w", dir=os.path.dirname(path), delete=False) as f:
    json.dump(dict(listen_port=int(port), database=data+"/idc.sqlite", env=env), f)
    f.flush()
    os.fsync(f.fileno())
os.replace(f.name, path)
PYTHON
  U="$HOME/.config/systemd/user"; mkdir -p "$U"
  cat > "$U/kassentra-idc-server.service" <<EOF
[Unit]
Description=Kassentra IDC server (self-hosted MCP + device queue)
After=network-online.target
[Service]
ExecStart=$(command -v node) --no-warnings $LIB/server/node.mjs $CONF/config.json
Restart=always
RestartSec=5
NoNewPrivileges=yes
UMask=0077
[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload
  systemctl --user enable kassentra-idc-server.service >/dev/null 2>&1
  systemctl --user restart kassentra-idc-server.service
  echo "LOCAL_SERVER http://127.0.0.1:${IDC_PORT:-8787}  public origin: $ORIGIN"
  ;;
funnel)
  # Prefer an already running system Tailscale (operator rights let the user run funnel).
  if command -v tailscale >/dev/null && tailscale status >/dev/null 2>&1; then
    tailscale funnel --bg "${IDC_PORT:-8787}"
    NAME=$(tailscale status --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))')
    echo "https://$NAME" > "$CONF/local-origin"
    IDC_PUBLIC_ORIGIN="https://$NAME" sh "$0" local
    echo "LOCAL_MCP_URL https://$NAME/mcp"; exit 0
  fi
  TS="$TOOLS/tailscale"; SOCK="${XDG_RUNTIME_DIR:-/tmp}/idc-tailscaled.sock"; ST="$HOME/.local/state/idc-tailscale"
  if [ ! -x "$TS/tailscale" ]; then
    mkdir -p "$TS"; V=$(curl -fsSL "https://pkgs.tailscale.com/stable/?mode=json" | python3 -c 'import json,sys;print(json.load(sys.stdin)["Tarballs"]["amd64"])')
    case "$V" in ''|*/*|*..*) echo "Invalid Tailscale tarball name." >&2; exit 1;; esac
    URL="https://pkgs.tailscale.com/stable/$V"
    TMP=$(mktemp -d "${TMPDIR:-/tmp}/idc-ts.XXXXXX")
    trap 'rm -rf "$TMP"' 0 1 2 15
    curl -fsSL "$URL" -o "$TMP/ts.tgz"
    curl -fsSL "$URL.sha256" -o "$TMP/ts.sha256"
    EXPECTED=$(awk 'NR==1{print $1}' "$TMP/ts.sha256")
    case "$EXPECTED" in
      ''|*[!0-9a-fA-F]*) echo "Invalid Tailscale checksum file." >&2; exit 1;;
    esac
    [ "${#EXPECTED}" -eq 64 ] || { echo "Invalid Tailscale checksum file." >&2; exit 1; }
    if ! printf '%s  %s\n' "$EXPECTED" "$TMP/ts.tgz" | sha256sum -c - >/dev/null 2>&1; then
      echo "Tailscale tarball checksum mismatch." >&2; exit 1
    fi
    tar xzf "$TMP/ts.tgz" -C "$TS" --strip-components=1
    rm -rf "$TMP"; trap - 0 1 2 15
  fi
  mkdir -p "$ST"; U="$HOME/.config/systemd/user"; mkdir -p "$U"
  cat > "$U/kassentra-idc-tailscaled.service" <<EOF
[Unit]
Description=Tailscale (userspace, no root) for Kassentra IDC Funnel
[Service]
ExecStart=$TS/tailscaled --tun=userspace-networking --socket=$SOCK --statedir=$ST
Restart=always
RestartSec=5
[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload; systemctl --user enable --now kassentra-idc-tailscaled.service >/dev/null 2>&1; sleep 2
  "$TS/tailscale" --socket="$SOCK" status >/dev/null 2>&1 || "$TS/tailscale" --socket="$SOCK" up
  "$TS/tailscale" --socket="$SOCK" funnel --bg "${IDC_PORT:-8787}"
  NAME=$("$TS/tailscale" --socket="$SOCK" status --json | python3 -c 'import json,sys;print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))')
  echo "https://$NAME" > "$CONF/local-origin"
  IDC_PUBLIC_ORIGIN="https://$NAME" sh "$0" local
  echo "LOCAL_MCP_URL https://$NAME/mcp"
  ;;
*) echo "usage: $0 cloudflare|local|funnel" >&2; exit 2;;
esac
