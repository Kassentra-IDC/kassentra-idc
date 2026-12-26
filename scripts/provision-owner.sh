#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ -t 0 ]] || { echo 'Run only in your own interactive terminal.' >&2; exit 1; }
state="${XDG_STATE_HOME:-$HOME/.local/state}/kassentra-idc"
mkdir -p -- "$state"
chmod 700 -- "$state"
[[ ! -e "$state/owner" ]] || { echo 'Owner already provisioned; no change.'; exit 0; }
read -r -s -p 'New unique Kassentra passphrase (at least 16 bytes): ' first
printf '\n'
read -r -s -p 'Repeat passphrase: ' second
printf '\n'
[[ "$first" == "$second" ]] || { echo 'Passphrases do not match.' >&2; exit 1; }
printf '%s\n' "$first" | node "$(dirname -- "${BASH_SOURCE[0]}")/owner-idp-init.mjs" "$state/owner"
unset first second
