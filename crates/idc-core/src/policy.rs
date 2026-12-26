use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Trusted,
    Restricted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Ask,
    Deny,
}

/// Класс риска инструмента.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Read,
    Write,
    Input,
    Shell,
    System,
    /// Класс инструмента не объявлен.
    /// Такой инструмент НЕ считается чтением: молчаливое умолчание здесь
    /// опасно, потому что новый инструмент может оказаться мутирующим.
    Unknown,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub profile: Profile,
    pub default: Decision,
    pub tools: BTreeMap<String, Decision>,
    pub shell_enabled: bool,
    pub remote_shell_enabled: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            profile: Profile::Restricted,
            default: Decision::Ask,
            tools: BTreeMap::new(),
            shell_enabled: false,
            remote_shell_enabled: false,
        }
    }
}

pub struct PolicyRequest {
    pub tool: String,
    pub risk: Risk,
    pub remote: bool,
    pub device_id: String,
    pub client_id: String,
}

/// Явная таблица классов риска.
/// Инструмент, которого здесь нет, получает `Risk::Unknown`: неизвестный класс
/// не превращается молча в чтение, решение по нему принимает политика.
/// Explicit per-tool decision from `[policy.tools]`.
fn tool_decision(cfg: &PolicyConfig, tool: &str) -> Option<Decision> {
    cfg.tools.get(tool).copied()
}

pub fn risk_of(tool: &str) -> Risk {
    match tool {
        "idc_run" | "idc_process_input" | "idc_kill" => Risk::Shell,
        "idc_write_file" | "idc_edit_file" | "idc_move" | "idc_clipboard_set" => Risk::Write,
        "idc_click" | "idc_double_click" | "idc_right_click" | "idc_type" | "idc_press"
        | "idc_set_value" | "idc_scroll" | "idc_hover" | "idc_drag" | "idc_mouse_click_xy" => {
            Risk::Input
        }
        "idc_system_info" | "idc_list_processes" | "idc_list_devices" | "idc_list_sessions" => {
            Risk::System
        }
        "idc_read_file" | "idc_list_dir" | "idc_search" | "idc_file_info"
        | "idc_process_output" => Risk::Read,
        _ => Risk::Unknown,
    }
}

pub fn decide(cfg: &PolicyConfig, req: &PolicyRequest) -> Decision {
    // Ограниченный профиль: запись, shell и ввод запрещены без исключений —
    // ни явное разрешение в policy.tools, ни policy_default их не включают.
    // Незаданные инструменты чтения и системные подчиняются явному
    // policy_default: deny и ask соблюдаются, молчаливого allow нет.
    // Неизвестный класс инструмента запрещён: он может оказаться мутирующим.
    if cfg.profile == Profile::Restricted {
        return match req.risk {
            Risk::Shell | Risk::Input | Risk::Write | Risk::Unknown => Decision::Deny,
            Risk::Read | Risk::System => tool_decision(cfg, &req.tool).unwrap_or(cfg.default),
        };
    }

    // Доверенный профиль: shell требует явного включения, удалённый — отдельного флага.
    if req.risk == Risk::Shell {
        if !cfg.shell_enabled {
            return Decision::Deny;
        }
        if req.remote && !cfg.remote_shell_enabled {
            return Decision::Deny;
        }
    }

    // Доверенный профиль, неизвестный класс: допускается только явное решение
    // в policy.tools. Значение default к неизвестному классу не применяется,
    // иначе новый инструмент молча получил бы права чтения.
    if req.risk == Risk::Unknown {
        return tool_decision(cfg, &req.tool).unwrap_or(Decision::Deny);
    }

    tool_decision(cfg, &req.tool).unwrap_or(cfg.default)
}
