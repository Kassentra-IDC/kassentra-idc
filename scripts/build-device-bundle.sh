#!/bin/sh
# Build the one-command device bundle: kassentra-idc-device-<version>.tar.gz (+ .sha256).
# Usage: [IDC_SERVICE=rust] scripts/build-device-bundle.sh OUT_DIR VERSION [AGENT_BIN]
set -eu
OUT=$1; VER=$2
ROOT=$(cd "$(dirname "$0")/.." && pwd)
AGENT=${3:-$ROOT/target/release/idc-agent}
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
B="$STAGE/kassentra-idc-device"; mkdir -p "$B/scripts"
install -m 755 "$AGENT" "$B/idc-agent"
for f in idc-device.py idc_platform.py idc_uinput.py idc_health_probe.py idc_desktop.py sites_device_pairing.py sites_owner_enrollment.py sites_linux_info.py sites_queue_bridge.py sites_queue_transport.py; do
  install -m 644 "$ROOT/scripts/$f" "$B/scripts/$f"
done
# C244: IDC_SERVICE=rust starts `idc-agent service`. The unit name stays the same, so install.sh
# keeps the Python unit in previous/ and returns to it when the new service does not start.
case "${IDC_SERVICE:-python}" in
  rust) UNIT="$ROOT/scripts/kassentra-idc-device-rust.service"; "$AGENT" service --help >/dev/null;;
  python) UNIT="$ROOT/packaging/systemd/kassentra-idc-device.service";;
  *) echo "IDC_SERVICE must be rust or python" >&2; exit 2;;
esac
install -m 644 "$UNIT" "$B/kassentra-idc-device.service"
install -m 755 "$ROOT/scripts/install-idc-device.sh" "$B/install.sh"
printf '%s\n' "$VER" > "$B/VERSION"
(cd "$B" && find . -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS)
mkdir -p "$OUT"
NAME="kassentra-idc-device-$VER.tar.gz"
tar czf "$OUT/$NAME" --owner=0 --group=0 --sort=name -C "$STAGE" kassentra-idc-device
(cd "$OUT" && sha256sum "$NAME" > "$NAME.sha256" && cat "$NAME.sha256")
