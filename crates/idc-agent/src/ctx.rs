use std::sync::Arc;

use idc_core::pathguard::Guard;

use crate::proc::SessionStore;

/// Минимальный предел размера ответа, при котором ещё возможен
/// машинно-читаемый ответ агента. Ниже этого значения любой структурированный
/// ответ превышает лимит, поэтому такой предел нельзя использовать: он отвергается
/// до запуска команды или записи файла.
pub const MIN_RESPONSE_BYTES: u64 = 512;

/// Пределы ответов. Значения по умолчанию рассчитаны на личные задачи,
/// а не на массовое сканирование: ответ всегда ограничен сверху.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(default)]
pub struct Limits {
    pub read_bytes: u64,
    pub response_bytes: u64,
    pub base64_max_bytes: u64,
    pub search_max_file_bytes: u64,
    pub search_max_scan_bytes: u64,
    pub search_timeout_ms: u64,
    pub list_max_entries: u64,
    pub search_max_results: u64,
    /// C421: when not empty, a shell command may change files only inside these folders (Landlock,
    /// Linux). The agent itself is not confined: its own state stays out of reach of the command.
    pub shell_write_dirs: Vec<std::path::PathBuf>,
    pub read_only_workspace_view: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            read_bytes: 1024 * 1024,
            response_bytes: 1024 * 1024,
            base64_max_bytes: 8 * 1024 * 1024,
            search_max_file_bytes: 5 * 1024 * 1024,
            search_max_scan_bytes: 256 * 1024 * 1024,
            search_timeout_ms: 10_000,
            list_max_entries: 10_000,
            search_max_results: 5_000,
            read_only_workspace_view: false,
            shell_write_dirs: Vec::new(),
        }
    }
}

impl Limits {
    /// Проверка предела размера ответа.
    /// Возвращает причину отказа, если ответ в принципе не может поместиться
    /// в заданный предел. Проверка выполняется до действия: отказ не должен
    /// приходить после выполненной мутации.
    pub fn response_limit_error(&self) -> Option<String> {
        if self.response_bytes < MIN_RESPONSE_BYTES {
            Some(format!(
                "limits.response_bytes = {} is below the minimum {} bytes",
                self.response_bytes, MIN_RESPONSE_BYTES
            ))
        } else {
            None
        }
    }
}

pub struct ToolCtx {
    pub guard: Arc<Guard>,
    pub sessions: Arc<SessionStore>,
    pub limits: Limits,
    pub device_id: String,
    pub client_id: String,
    /// Профиль доступа агента: "trusted" или "restricted".
    pub profile: String,
}
