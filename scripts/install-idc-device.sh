#!/bin/sh
# Kassentra IDC: install on a Linux machine with one command. No root, no sudo.
#   tar xzf kassentra-idc-device-*.tar.gz && sh kassentra-idc-device/install.sh
# Idempotent: re-running updates the agent and scripts and restarts the service.
# Steps: files -> ~/.local/lib/kassentra-idc, systemd --user unit, device identity,
# site key (asked once, hidden, stored 0600), pairing request + code for the owner page,
# service enabled. Options: --no-enable (files only), --pair (send a new pairing request),
# --force (restart even while a shift runs background processes), --rollback (return the previous version).
# Update with automatic rollback (Stage E): the new bundle is checked before any file is replaced
# (agent --version, Python syntax); the installed version is kept in ~/.local/lib/kassentra-idc/previous;
# after the restart the service must stay up (no crash, no restart) for IDC_UPDATE_CHECK_SECONDS (default 20,
# earlier once it reports SHIFT_ACTIVE/WAIT_OWNER_GRANT), otherwise the previous version is restored (exit 4).
set -eu
umask 077
ENABLE=1; PAIR=0; FORCE=0; ROLLBACK=0
for a in "$@"; do case "$a" in --no-enable) ENABLE=0;; --pair) PAIR=1;; --force) FORCE=1;; --rollback) ROLLBACK=1;; --enable) ;; *) echo "unknown option $a" >&2; exit 2;; esac; done
[ "$(id -u)" != 0 ] || { echo "Run as the ordinary desktop user, not root." >&2; exit 1; }
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || { echo "Linux x86_64 only." >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is required." >&2; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))' || { echo "python3 >= 3.9 is required." >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required." >&2; exit 1; }

HERE=$(cd "$(dirname "$0")" && pwd)
if [ -f "$HERE/SHA256SUMS" ]; then
  command -v sha256sum >/dev/null || { echo "CHECKSUM_FAILED: sha256sum is required." >&2; exit 5; }
  (cd "$HERE" && sha256sum -c SHA256SUMS >/dev/null) || { echo "CHECKSUM_FAILED: SHA256SUMS check failed; nothing changed." >&2; exit 5; }
fi
if [ -f "$HERE/idc-agent" ]; then            # release bundle
  AGENT="$HERE/idc-agent"; SCRIPTS="$HERE/scripts"; UNIT="$HERE/kassentra-idc-device.service"
  NEWVER=$(cat "$HERE/VERSION" 2>/dev/null || echo unknown)
else                                          # source tree (scripts/install-idc-device.sh)
  ROOT=$(cd "$HERE/.." && pwd)
  AGENT=${IDC_AGENT_BIN:-$ROOT/.review/idc-target/release/idc-agent}
  [ -f "$AGENT" ] || AGENT="$HOME/kassentra-idc/.review/idc-target/release/idc-agent"
  SCRIPTS="$ROOT/scripts"; UNIT="$ROOT/packaging/systemd/kassentra-idc-device.service"
  NEWVER="src-$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
fi
FILES="idc-device.py idc_platform.py idc_uinput.py idc_health_probe.py idc_desktop.py sites_device_pairing.py sites_owner_enrollment.py sites_linux_info.py sites_queue_bridge.py sites_queue_transport.py"
SVC=kassentra-idc-device.service
DEST="$HOME/.local/lib/kassentra-idc"; CONF="$HOME/.config/kassentra-idc"; UNIT_DIR="$HOME/.config/systemd/user"
IDENT="$CONF/identity.json"; TOKEN="$CONF/service-token"; PREV="$DEST/previous"
CHECK=${IDC_UPDATE_CHECK_SECONDS:-20}

prop() { systemctl --user show -p "$1" --value "$SVC" 2>/dev/null || echo 0; }
installed_version() { cat "$1/VERSION" 2>/dev/null || echo unknown; }
# Background processes of a running shift = grandchildren of the service's main process.
busy_count() {
  pid=$(prop MainPID); n=0
  case "$pid" in ''|0|*[!0-9]*) echo 0; return;; esac
  # C347: only the AI's own processes count, under the idc-agent of the shift; the sleep inhibitor
  # (kde-inhibit/systemd-inhibit + sleep) that keeps the computer awake during access is not work.
  for c in $(ps -o pid= --ppid "$pid" 2>/dev/null); do
    [ "$(ps -o comm= -p "$c" 2>/dev/null)" = idc-agent ] || continue
    n=$((n + $(ps -o pid= --ppid "$c" 2>/dev/null | wc -l)))
  done
  echo "$n"
}
guard_busy() {
  [ "$FORCE" = 0 ] || return 0
  b=$(busy_count)
  [ "$b" = 0 ] || { echo "DEVICE_BUSY: the shift runs $b background process(es); finish them or re-run with --force." >&2; exit 3; }
}
# Restart and watch the service; 0 = healthy.
start_and_check() {
  t0=$(date +%s)
  systemctl --user restart "$SVC" || return 1
  pid0=$(prop MainPID); nr0=$(prop NRestarts); waited=0
  while [ "$waited" -lt "$CHECK" ]; do
    sleep 2; waited=$((waited + 2))
    [ "$(prop ActiveState)" = active ] || return 1
    [ "$(prop MainPID)" = "$pid0" ] && [ "$(prop NRestarts)" = "$nr0" ] || return 1
    log=$(journalctl --user -u "$SVC" --since "@$t0" -o cat --no-pager 2>/dev/null || true)
    case "$log" in *IDC_DEVICE_FATAL*|*IDC_DEVICE_FAILED*) return 1;; esac
    case "$log" in *SHIFT_ACTIVE*|*WAIT_OWNER_GRANT*) return 0;; esac
  done
  return 0
}
snapshot() {
  rm -rf "$DEST/previous.new"; mkdir -p "$DEST/previous.new/scripts"
  for f in kassentra-idc-setup kassentra-idc.png; do
    [ ! -f "$DEST/$f" ] || [ -L "$DEST/$f" ] || cp -p "$DEST/$f" "$DEST/previous.new/$f"
  done
  cp -p "$DEST/idc-agent" "$DEST/previous.new/idc-agent"
  for f in $FILES; do [ ! -f "$DEST/scripts/$f" ] || cp -p "$DEST/scripts/$f" "$DEST/previous.new/scripts/$f"; done
  [ ! -f "$UNIT_DIR/$SVC" ] || cp -p "$UNIT_DIR/$SVC" "$DEST/previous.new/$SVC"
  [ ! -f "$DEST/VERSION" ] || cp -p "$DEST/VERSION" "$DEST/previous.new/VERSION"
  rm -rf "$PREV"; mv "$DEST/previous.new" "$PREV"
}
restore() {
  [ -f "$PREV/idc-agent" ] || { echo "NO_PREVIOUS_VERSION" >&2; return 1; }
  install -m 700 "$PREV/idc-agent" "$DEST/idc-agent.new" && mv -f "$DEST/idc-agent.new" "$DEST/idc-agent"
  for f in kassentra-idc-setup kassentra-idc.png; do
    [ -f "$PREV/$f" ] && [ ! -L "$PREV/$f" ] || continue
    cp -p --remove-destination "$PREV/$f" "$DEST/$f.new" && mv -fT "$DEST/$f.new" "$DEST/$f" || return 1
  done
  for f in $FILES; do [ ! -f "$PREV/scripts/$f" ] || install -m 600 "$PREV/scripts/$f" "$DEST/scripts/$f"; done
  rm -rf "$DEST/scripts/__pycache__"
  [ ! -f "$PREV/$SVC" ] || install -m 600 "$PREV/$SVC" "$UNIT_DIR/$SVC"
  if [ -f "$PREV/VERSION" ]; then install -m 600 "$PREV/VERSION" "$DEST/VERSION"; else rm -f "$DEST/VERSION"; fi
  systemctl --user daemon-reload
}

if [ "$ROLLBACK" = 1 ]; then
  guard_busy
  restore || exit 1
  if start_and_check; then echo "ROLLED_BACK $(installed_version "$DEST")"; exit 0; fi
  echo "ROLLBACK_START_FAILED $(installed_version "$DEST"): see journalctl --user -u $SVC" >&2; exit 4
fi

# Check the new version before touching the installed one.
"$AGENT" --version >/dev/null 2>&1 || { echo "UPDATE_REJECTED: $AGENT does not run (--version failed); nothing changed." >&2; exit 5; }
for f in $FILES; do [ -f "$SCRIPTS/$f" ] || { echo "UPDATE_REJECTED: $f missing; nothing changed." >&2; exit 5; }; done
(cd "$SCRIPTS" && python3 -c 'import ast,sys
for f in sys.argv[1:]: ast.parse(open(f,"rb").read(),f)' $FILES) >/dev/null 2>&1 || { echo "UPDATE_REJECTED: Python syntax error in the new scripts; nothing changed." >&2; exit 5; }

HAD=0; [ ! -f "$DEST/idc-agent" ] || HAD=1
OLDVER=$(installed_version "$DEST")
[ "$ENABLE" = 0 ] || [ "$HAD" = 0 ] || guard_busy
mkdir -p "$DEST/scripts" "$CONF" "$UNIT_DIR"
chmod 700 "$DEST" "$CONF"
[ "$HAD" = 0 ] || snapshot
install -m 700 "$AGENT" "$DEST/idc-agent.new" && mv -f "$DEST/idc-agent.new" "$DEST/idc-agent"
for f in $FILES; do
  install -m 600 "$SCRIPTS/$f" "$DEST/scripts/$f"
done
rm -rf "$DEST/scripts/__pycache__"
install -m 600 "$UNIT" "$UNIT_DIR/$SVC"
printf '%s\n' "$NEWVER" > "$DEST/VERSION"; chmod 600 "$DEST/VERSION"
systemctl --user daemon-reload
echo "INSTALLED $DEST ($NEWVER)"
[ "$ENABLE" = 1 ] || { echo "Files only (--no-enable)."; exit 0; }

if [ ! -f "$TOKEN" ] && [ ! -s "$CONF/server" ]; then
  [ -t 0 ] || { echo "Site key missing: run install.sh in a terminal." >&2; exit 1; }
  printf 'Site key (input hidden): '
  stty -echo; IFS= read -r KEY; stty echo; echo
  printf '%s\n' "$KEY" | python3 "$DEST/scripts/idc-device.py" --store-token >/dev/null
  KEY=
  echo "SITE_KEY_STORED"
fi
if [ ! -f "$IDENT" ]; then
  python3 "$DEST/scripts/sites_device_pairing.py" prepare "$IDENT"
  PAIR=1
fi
if [ "$PAIR" = 1 ]; then
  [ ! -s "$CONF/server" ] || TOKEN=/dev/null
  python3 "$DEST/scripts/sites_device_pairing.py" request "$IDENT" < "$TOKEN" | grep -v SERVICE_INPUT_READY
  echo "Open the owner page /owner -> 'New devices', enter this code and a name:"
  python3 "$DEST/scripts/sites_device_pairing.py" show-code "$IDENT" | sed -n 's/^PAIRING_CODE /  CODE: /p'
fi
systemctl --user enable "$SVC" >/dev/null 2>&1
if ! start_and_check; then
  if [ "$HAD" = 1 ]; then
    echo "UPDATE_FAILED: $NEWVER did not start; restoring $OLDVER." >&2
    restore || exit 4
    if start_and_check; then echo "ROLLED_BACK $(installed_version "$DEST")"; else echo "ROLLBACK_START_FAILED: see journalctl --user -u $SVC" >&2; fi
  else
    echo "START_FAILED $NEWVER: see journalctl --user -u $SVC" >&2
  fi
  exit 4
fi
[ "$HAD" = 0 ] || echo "UPDATED $OLDVER -> $NEWVER"
if command -v loginctl >/dev/null && [ "$(loginctl show-user "$(id -un)" -p Linger --value 2>/dev/null)" != yes ]; then
  echo "Note: without 'linger' the service runs only while you are logged in (enabling linger may need an administrator)."
fi
echo "ENABLED: the service waits for a shift opened on the owner page."
