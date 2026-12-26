#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
python3 -c 'import sys; sys.exit(sys.version_info < (3,11))'
base=$HOME/.local/share/kassentra-repair
bin=$HOME/.local/bin
mkdir -p "$base/kassentra_repair" "$base/skills" "$bin"
mkdir -p "$base/catalog/i18n"
install -m 400 catalog/problems.json "$base/catalog/"
install -m 400 catalog/i18n/*.json "$base/catalog/i18n/"
for module in kassentra_repair/*.py; do
    install -m 600 "$module" "$base/$module"
done
for dir in skills/*; do
    mkdir -p "$base/$dir"
    install -m 400 "$dir/skill.json" "$dir/run.ops" "$base/$dir/"
done
install -m 444 policy.json "$base/policy.json"
launcher=$(mktemp "$bin/.kassentra-repair.XXXXXXXX")
trap 'rm -f "$launcher"' EXIT
cat >"$launcher" <<'EOF'
#!/bin/sh
set -eu
cd "$HOME/.local/share/kassentra-repair"
exec python3 -EBs -m kassentra_repair "$@"
EOF
chmod 700 "$launcher"
mv -f "$launcher" "$bin/kassentra-repair"
