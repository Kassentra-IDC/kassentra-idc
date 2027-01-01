//! Конфигурация агента (TOML).
//!
//! Значения по умолчанию безопасны: ограниченный профиль, shell выключен,
//! полный текст в журнал не пишется. Корни задаются явно.

use std::path::{Path, PathBuf};
use std::time::Duration;

use idc_core::policy::{Decision, PolicyConfig, Profile};
use serde::Deserialize;

use crate::ctx::Limits;
use crate::tools::proc::SessionLimits;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AuditConfig {
    /// Путь к журналу; по умолчанию `<data_dir>/audit.jsonl`.
    pub path: Option<PathBuf>,
    /// Инструменты, для которых в журнал попадает полный текст аргументов.
    pub full_text_tools: Vec<String>,
    /// Размер журнала, после которого выполняется ротация.
    pub max_bytes: u64,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            path: None,
            full_text_tools: Vec::new(),
            max_bytes: 10 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SessionConfig {
    /// Сколько живёт завершённая сессия, секунд.
    pub ttl_secs: u64,
    /// Максимальное число сессий в хранилище.
    pub max_sessions: usize,
    /// Предел одновременно выполняющихся сессий.
    pub max_running: usize,
    /// Суммарный объём кольцевых буферов, байт.
    pub max_buffer_bytes: u64,
    /// Лимит spool-файла на поток, байт.
    pub spool_max_bytes: u64,
    /// Суммарный лимит spool-файлов всех сессий, байт.
    pub spool_total_bytes: u64,
    /// Кольцевой буфер на поток, байт.
    pub ring_bytes: usize,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            ttl_secs: 30 * 60,
            max_sessions: 64,
            max_running: 8,
            max_buffer_bytes: 64 * 1024 * 1024,
            spool_max_bytes: 64 * 1024 * 1024,
            spool_total_bytes: 256 * 1024 * 1024,
            ring_bytes: 256 * 1024,
        }
    }
}

impl SessionConfig {
    pub fn to_limits(&self) -> SessionLimits {
        SessionLimits {
            max_sessions: self.max_sessions,
            max_buffer_bytes: self.max_buffer_bytes,
            max_running: self.max_running,
            spool_total_bytes: self.spool_total_bytes,
            ring_bytes: self.ring_bytes,
            spool_bytes: self.spool_max_bytes,
            ttl: Duration::from_secs(self.ttl_secs),
        }
    }
}

/// Разобранный файл конфигурации до применения сокращений верхнего уровня.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
struct RawConfig {
    roots: Vec<PathBuf>,
    protected_dirs: Vec<PathBuf>,
    profile: Option<Profile>,
    policy_default: Option<Decision>,
    shell_enabled: Option<bool>,
    remote_shell_enabled: Option<bool>,
    policy: PolicyConfig,
    audit: AuditConfig,
    sessions: SessionConfig,
    limits: Limits,
    state_dir: Option<PathBuf>,
    data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(from = "RawConfig")]
pub struct Config {
    /// Разрешённые корни файловых операций.
    pub roots: Vec<PathBuf>,
    pub protected_dirs: Vec<PathBuf>,
    /// Сокращение для `policy.default`.
    pub policy_default: Option<Decision>,
    pub policy: PolicyConfig,
    pub audit: AuditConfig,
    pub sessions: SessionConfig,
    pub limits: Limits,
    /// Каталог состояния (файл STOP); по умолчанию `<data_dir>/state`.
    pub state_dir: Option<PathBuf>,
    /// Каталог данных (device-id, spool, журнал).
    pub data_dir: Option<PathBuf>,
}

impl From<RawConfig> for Config {
    fn from(raw: RawConfig) -> Self {
        let mut policy = raw.policy;
        if let Some(profile) = raw.profile {
            policy.profile = profile;
        }
        if let Some(default) = raw.policy_default {
            policy.default = default;
        }
        if let Some(shell) = raw.shell_enabled {
            policy.shell_enabled = shell;
        }
        if let Some(remote_shell) = raw.remote_shell_enabled {
            policy.remote_shell_enabled = remote_shell;
        }
        Self {
            roots: raw.roots,
            protected_dirs: raw.protected_dirs,
            policy_default: raw.policy_default,
            policy,
            audit: raw.audit,
            sessions: raw.sessions,
            limits: raw.limits,
            state_dir: raw.state_dir,
            data_dir: raw.data_dir,
        }
    }
}

impl Config {
    /// Читает конфигурацию из файла TOML.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("config {}: {e}", path.display()))?;
        toml::from_str(&text).map_err(|e| anyhow::anyhow!("config {}: {e}", path.display()))
    }

    /// Проверяет корни: они существуют, являются каталогами и не совпадают
    /// с каталогами состояния и данных агента (журнал аудита, spool, флаг STOP,
    /// идентификатор устройства).
    pub fn validate(&self, state_dir: &Path, data_dir: &Path) -> Result<(), String> {
        // Невозможный предел ответа отвергается на старте агента: иначе любой
        // вызов упёрся бы в лимит уже после выполненного действия.
        if let Some(reason) = self.limits.response_limit_error() {
            return Err(reason);
        }
        for root in &self.roots {
            let canon = idc_core::pathguard::canonical(root)
                .map_err(|e| format!("root {}: {e}", root.display()))?;
            if !canon.is_dir() {
                return Err(format!("root {} is not a directory", canon.display()));
            }
            for protected in [state_dir, data_dir] {
                let protected_canon = idc_core::pathguard::canonical(protected)
                    .unwrap_or_else(|_| protected.to_path_buf());
                if canon.starts_with(&protected_canon) {
                    return Err(format!(
                        "root {} overlaps the agent state directory {}; choose a narrower root",
                        canon.display(),
                        protected_canon.display()
                    ));
                }
            }
        }
        Ok(())
    }

    /// Путь журнала аудита.
    ///
    /// Журнал обязан оставаться внутри каталога данных агента: иначе
    /// метаданные запросов оказались бы в общем каталоге или вне приватного
    /// хранилища. Относительный путь отсчитывается от `data_dir`,
    /// абсолютный — принимается только если он внутри `data_dir`.
    pub fn audit_path(&self, data_dir: &Path) -> Result<PathBuf, String> {
        use std::path::Component;

        let base = idc_core::pathguard::canonical(data_dir)
            .map_err(|e| format!("audit data directory: {e}"))?;
        let path = self
            .audit
            .path
            .as_deref()
            .unwrap_or_else(|| Path::new("audit.jsonl"));
        let rel = if path.is_absolute() {
            path.strip_prefix(data_dir)
                .or_else(|_| path.strip_prefix(&base))
                .map_err(|_| {
                    format!(
                        "audit.path {} is outside {}",
                        path.display(),
                        base.display()
                    )
                })?
        } else {
            path
        };
        if rel.components().any(|p| {
            matches!(
                p,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        }) {
            return Err(format!("invalid audit.path {}", path.display()));
        }
        let rel: PathBuf = rel
            .components()
            .filter(|p| matches!(p, Component::Normal(_)))
            .collect();
        if rel.as_os_str().is_empty() {
            return Err(format!("invalid audit.path {}", path.display()));
        }
        // Проверка конфигурации включает висячие симлинки. При записи
        // AuditWriter открывает путь заново относительно дескриптора каталога.
        let dir = cap_std::fs::Dir::open_ambient_dir(&base, cap_std::ambient_authority())
            .map_err(|e| format!("audit data directory: {e}"))?;
        let mut prefix = PathBuf::new();
        for component in rel.components() {
            prefix.push(component);
            match dir.symlink_metadata(&prefix) {
                Ok(meta) if meta.is_symlink() => {
                    return Err(format!("symlink in audit.path {}", prefix.display()));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(format!("audit.path {}: {e}", path.display())),
            }
        }
        Ok(base.join(rel))
    }

    /// Имя профиля для журнала и диагностики.
    pub fn profile_name(&self) -> &'static str {
        match self.policy.profile {
            Profile::Trusted => "trusted",
            Profile::Restricted => "restricted",
        }
    }
}
