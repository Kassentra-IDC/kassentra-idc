# idc-device — служба машины на Rust

Заменяет Python-службу (`scripts/idc-device.py` и модули `sites_*`, `idc_platform`, `idc_health_probe*`).
Протокол с сервером и поведение должны совпадать с Python-версией байт-в-байт по смыслу:
сервер не меняется. Python-служба остаётся рабочей, пока Rust-версия не проверена на всех машинах.

Владение модулями (кто что пишет; чужие файлы не трогать):

| Модуль | Владелец | Заменяет |
|---|---|---|
| `transport.rs` | Codex | sites_queue_transport.py (HTTPS, long poll, ошибки Retryable/Fatal) |
| `bridge.rs` | Codex | sites_queue_bridge.py (Bridge, Outbox) |
| `shift.rs` | Codex | idc-device.py run_shift/serve/serve_forever (смены, продление, несколько серверов) |
| `terminal.rs` | Codex | sites_linux_info.py TerminalAgent (MCP к `idc-agent mcp`, операции idc_*, проверки аргументов, STOP) |
| `pairing.rs` | MiniMax | sites_device_pairing.py, sites_owner_enrollment.verify_parent |
| `platform.rs` | MiniMax | idc_platform.py (пути, приватность, обычные права) |
| `health.rs` | MiniMax | idc_health_probe.py / idc_health_probe_win.py |
| `agents.rs` | MiniMax | построение команд codex/claude/mcode (Linux и Windows) из sites_linux_info.py |
| `lib.rs`, `main` подключение, Cargo.toml | Claude | общая обвязка |

Правила: без новых внешних крейтов (только уже есть в Cargo.lock: serde, serde_json, tokio, reqwest+rustls, anyhow);
rust-version 1.85; Linux и Windows; секреты (токен, credential) не печатать и не логировать.
