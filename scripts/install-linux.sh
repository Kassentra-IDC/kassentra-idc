#!/usr/bin/env bash
# Установка idc-agent для текущего пользователя (Linux, SteamOS).
# Идемпотентно, без root, без записи в /usr и без pacman:
# обновление SteamOS не затрагивает ~/.local.
set -euo pipefail

BIN_SRC="${1:-target/release/idc-agent}"
DEST_DIR="${HOME}/.local/bin"
DATA_DIR="${HOME}/.local/share/idc"
CONF_DIR="${HOME}/.config/idc"

if [ ! -f "${BIN_SRC}" ]; then
  echo "Не найден ${BIN_SRC}. Сначала выполните: cargo build --release" >&2
  exit 1
fi

mkdir -p "${DEST_DIR}" "${DATA_DIR}/spool" "${DATA_DIR}/state" "${CONF_DIR}"
chmod 700 "${DATA_DIR}" "${DATA_DIR}/spool" "${DATA_DIR}/state"
install -m 0755 "${BIN_SRC}" "${DEST_DIR}/idc-agent"

if [ ! -f "${CONF_DIR}/config.toml" ]; then
  cat > "${CONF_DIR}/config.toml" <<'TOML'
# Конфигурация idc-agent. По умолчанию: ограниченный профиль, только чтение.
profile = "restricted"
policy_default = "deny"

# Укажите каталоги, внутри которых разрешены файловые операции.
roots = ["${HOME}/idc-workspace"]

[policy.tools]
idc_list_dir = "allow"
idc_read_file = "allow"
idc_file_info = "allow"
idc_search = "allow"
idc_list_sessions = "allow"
TOML
  # Подставляем домашний каталог владельца.
  sed -i "s|\${HOME}|${HOME}|g" "${CONF_DIR}/config.toml"
  echo "Создан ${CONF_DIR}/config.toml — проверьте roots перед использованием."
fi

mkdir -p "${HOME}/idc-workspace"

echo "Установлено: ${DEST_DIR}/idc-agent"
"${DEST_DIR}/idc-agent" doctor --config "${CONF_DIR}/config.toml"

cat <<EOF

Подключение к клиенту (пример для Claude Code / Cursor / Codex):
{
  "mcpServers": {
    "kassentra-idc": {
      "command": "${DEST_DIR}/idc-agent",
      "args": ["mcp", "--config", "${CONF_DIR}/config.toml"]
    }
  }
}
EOF
