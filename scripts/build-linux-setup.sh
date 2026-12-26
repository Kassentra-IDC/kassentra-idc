#!/bin/sh
set -eu
[ "$#" = 3 ] || { echo "usage: $0 OUT_DIR VERSION SETUP_BIN" >&2; exit 2; }
case "$2" in ''|*[!a-zA-Z0-9._+-]*) exit 2;; esac
mkdir -p -- "$1"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
name=kassentra-idc-setup
dir=$tmp/$name
mkdir "$dir"
install -m 755 -- "$3" "$dir/$name"
cat >"$dir/install.sh" <<'EOF'
#!/bin/sh
set -eu
[ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] || { echo "Linux x86_64 only" >&2; exit 2; }
[ "$(id -u)" != 0 ] || { echo "Run as a regular user" >&2; exit 2; }
here=$(CDPATH='' cd -P "$(dirname "$0")" && pwd)
exec "$here/kassentra-idc-setup" "$@"
EOF
chmod 755 "$dir/install.sh"
cat >"$dir/README.txt" <<'EOF'
Kassentra IDC — Linux x86_64
SteamOS, Debian, Ubuntu. Нужны Python 3.9+ и пользовательский systemd.
Запустите ./install.sh от обычного пользователя.
Без экрана мастер сам откроется в терминале.
Для терминала с экраном используйте ./install.sh --console --lang ru
Укажите один или два HTTPS-адреса сервера.
Сверьте короткий код в приложении и подтвердите каждую карточку.
Для обновления, возврата или удаления снова запустите мастер.

SteamOS, Debian, Ubuntu. Requires Python 3.9+ and user systemd.
Run ./install.sh as a regular user.
Without a display the wizard starts in the terminal automatically.
For terminal mode on a desktop run ./install.sh --console --lang en
Enter one or two HTTPS server addresses and confirm each code card in the app.
Run the wizard again to update, roll back or uninstall.
EOF
archive=$name-$2-linux-x86_64.tar.gz
tar -czf "$1/$archive" -C "$tmp" "$name"
(cd -- "$1" && sha256sum "$archive" >"$archive.sha256")
