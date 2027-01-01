//! CLI агента: `mcp`, `doctor`, `stop`, `resume`, `desktop`.
//!
//! `mcp` — сервер MCP по stdio (единственный режим, в котором доступны реальные
//! инструменты). Сетевого транспорта у агента нет: инструменты не подключаются
//! к публичному неаутентифицированному эндпоинту.

mod service;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use idc_agent::config::Config;
use idc_agent::ctx::ToolCtx;
use idc_agent::device::device_id;
use idc_agent::dispatch::Dispatcher;
use idc_agent::mcp::serve_stdio;
use idc_agent::proc::SessionStore;
use idc_agent::stop::StopFlag;
use idc_agent::tools::default_registry;
use idc_core::audit::AuditWriter;
use idc_core::pathguard::Guard;
use idc_core::policy::{Decision, Profile};

#[derive(Parser, Debug)]
#[command(
    name = "idc-agent",
    version,
    about = "Kassentra IDC local agent: MCP over stdio"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    OwnerKey {
        args: Vec<String>,
    },
    /// Служба устройства. Ожидает разрешения владельца.
    Service(service::Service),
    /// Подготовка и привязка устройства.
    Pair {
        #[arg(value_enum)]
        action: service::Action,
        state: PathBuf,
    },
    /// MCP-сервер по stdio: запускается клиентом (Claude Code, Codex, Cursor …).
    Mcp {
        /// Путь к файлу конфигурации TOML.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Корень файловых операций; повторяется и переопределяет корни из конфигурации.
        #[arg(long = "allow-root", value_name = "PATH")]
        allow_root: Vec<PathBuf>,
        /// Профиль доступа: trusted или restricted (переопределяет конфигурацию).
        #[arg(long, value_parser = ["trusted", "restricted"])]
        profile: Option<String>,
    },
    /// Диагностика: профиль, корни, инструменты, пути, состояние остановки.
    Doctor {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long = "allow-root", value_name = "PATH")]
        allow_root: Vec<PathBuf>,
        #[arg(long, value_parser = ["trusted", "restricted"])]
        profile: Option<String>,
    },
    /// Аварийная остановка: отменяет активные запросы и фоновые процессы.
    Stop {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Снятие аварийной остановки.
    Resume {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Рабочий стол: снимок экрана и ввод. Только Windows (на других ОС — понятная ошибка).
    Desktop {
        #[command(subcommand)]
        command: DesktopCommand,
    },
}

/// Команды рабочего стола.
#[derive(Subcommand, Debug)]
enum DesktopCommand {
    #[cfg(windows)]
    Pid {
        #[arg(long)]
        pid: std::num::NonZeroU32,
    },
    #[cfg(windows)]
    Find {
        #[arg(long)]
        id: String,
    },
    #[cfg(windows)]
    Windows,
    #[cfg(windows)]
    Set {
        #[arg(long)]
        file: PathBuf,
    },
    #[cfg(windows)]
    Get,
    #[cfg(windows)]
    Jpeg {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    #[cfg(windows)]
    Png {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Последовательный ввод с разрешением службы перед каждым действием.
    Batch {
        #[arg(long)]
        file: PathBuf,
    },
    /// Проверить присутствие владельца перед запуском приложения.
    Guard,
    /// Снимок всего виртуального экрана в файл IDCRGB1 (сырые RGB).
    Shot {
        /// Куда записать снимок.
        #[arg(long)]
        out: PathBuf,
        /// Ширина снимка; 0 — без уменьшения.
        #[arg(long, default_value_t = idc_agent::desktop_win::DEFAULT_MAX_WIDTH)]
        max_width: u32,
    },
    /// Ввод мышью или клавиатурой.
    Input {
        /// click, double_click, right_click, move, scroll, drag, text, key.
        #[arg(long)]
        action: String,
        /// X точки в пикселях экрана.
        #[arg(long)]
        x: Option<i32>,
        /// Y точки в пикселях экрана.
        #[arg(long)]
        y: Option<i32>,
        /// X второй точки (drag).
        #[arg(long)]
        x2: Option<i32>,
        /// Y второй точки (drag).
        #[arg(long)]
        y2: Option<i32>,
        /// Величина прокрутки, -20..20 (scroll).
        #[arg(long)]
        amount: Option<i32>,
        /// Текст для ввода.
        #[arg(long)]
        text: Option<String>,
        /// Файл с текстом для ввода (текст не попадает в командную строку).
        #[arg(long)]
        text_file: Option<PathBuf>,
        /// Комбинация клавиш: ctrl+c, alt+tab, Enter, F5.
        #[arg(long)]
        key: Option<String>,
    },
    /// Активация окна: окно становится активным (фокус клавиатуры).
    Activate {
        /// Handle окна (из списка окон).
        #[arg(long)]
        hwnd: Option<i64>,
        /// Заголовок окна: точное совпадение или часть заголовка.
        #[arg(long)]
        title: Option<String>,
    },
}

/// Каталог данных по умолчанию: `$IDC_DATA_DIR`, затем `~/.local/share/idc`.
fn default_data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("IDC_DATA_DIR") {
        return PathBuf::from(dir);
    }
    match dirs::data_dir() {
        Some(d) => d.join("idc"),
        None => std::env::temp_dir().join("idc"),
    }
}

fn resolve_dirs(config: &Config) -> (PathBuf, PathBuf) {
    let data_dir = config.data_dir.clone().unwrap_or_else(default_data_dir);
    let state_dir = config
        .state_dir
        .clone()
        .or_else(|| std::env::var_os("IDC_STATE_DIR").map(PathBuf::from))
        .unwrap_or_else(|| data_dir.join("state"));
    (state_dir, data_dir)
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

fn load_config(path: Option<&Path>) -> Result<Config> {
    match path {
        Some(p) => Config::load(p),
        None => Ok(Config::default()),
    }
}

fn parse_profile(name: Option<&str>) -> Option<Profile> {
    match name {
        Some("trusted") => Some(Profile::Trusted),
        Some("restricted") => Some(Profile::Restricted),
        _ => None,
    }
}

struct Runtime {
    dispatcher: Arc<Dispatcher>,
    sessions: Arc<SessionStore>,
    stop: Arc<StopFlag>,
    config: Config,
    state_dir: PathBuf,
    data_dir: PathBuf,
    audit_path: PathBuf,
    device_id: String,
    roots: Vec<String>,
    protected: Vec<String>,
}

fn build_runtime(
    mut config: Config,
    allow_root: Vec<PathBuf>,
    profile: Option<&str>,
) -> Result<Runtime> {
    if !allow_root.is_empty() {
        config.roots = allow_root;
    }
    if let Some(p) = parse_profile(profile) {
        config.policy.profile = p;
    }
    if config.roots.is_empty() {
        bail!("no roots configured: set `roots` in the config or pass --allow-root");
    }

    let (state_dir, data_dir) = resolve_dirs(&config);
    create_private_dir(&state_dir)?;
    create_private_dir(&data_dir)?;
    config
        .validate(&state_dir, &data_dir)
        .map_err(|e| anyhow::anyhow!(e))?;

    let mut protected = vec![state_dir.clone(), data_dir.clone()];
    protected.extend(idc_device::platform::protected_dirs());
    protected.extend(config.protected_dirs.iter().cloned());
    let allow_symlinks = config.policy.profile == Profile::Trusted;
    let guard = Guard::open_with_denied(&config.roots, allow_symlinks, &protected)?;
    let roots = guard.root_paths();
    let device = device_id(&data_dir)?;

    let sessions = Arc::new(SessionStore::with_limits(
        config.sessions.to_limits(),
        data_dir.join("spool"),
    ));
    let audit_path = config
        .audit_path(&data_dir)
        .map_err(|e| anyhow::anyhow!(e))?;
    let audit_root = Guard::open(std::slice::from_ref(&data_dir), false)?;
    let audit_relative = audit_path.strip_prefix(audit_root.root_path(0))?.to_owned();
    let audit = Arc::new(AuditWriter::within(
        audit_root,
        audit_relative,
        config.audit.full_text_tools.clone(),
        config.audit.max_bytes,
    ));
    let stop = Arc::new(StopFlag::new(&state_dir));

    let ctx = Arc::new(ToolCtx {
        guard: Arc::new(guard),
        sessions: sessions.clone(),
        limits: config.limits.clone(),
        device_id: device.clone(),
        client_id: "local-stdio".to_string(),
        profile: config.profile_name().to_string(),
    });
    let dispatcher = Arc::new(Dispatcher::new(
        default_registry(),
        ctx,
        config.policy.clone(),
        audit,
        stop.clone(),
    ));
    Ok(Runtime {
        dispatcher,
        sessions,
        stop,
        config,
        state_dir,
        data_dir,
        audit_path,
        device_id: device,
        roots,
        protected: protected.iter().map(|p| p.display().to_string()).collect(),
    })
}

/// Наблюдатель за флагом остановки: раз в 500 мс проверяет файл и при появлении
/// флага отменяет активные запросы и останавливает фоновые процессы.
fn spawn_stop_watcher(
    stop: Arc<StopFlag>,
    sessions: Arc<SessionStore>,
) -> tokio::task::JoinHandle<()> {
    let mut delivered = stop.start_watching();
    tokio::spawn(async move {
        let mut highest_generation = delivered.unwrap_or(0);
        let mut state_failed = false;
        loop {
            let state = stop.snapshot().and_then(|state| {
                if state.generation < highest_generation {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "STOP generation went backwards",
                    ));
                }
                Ok(state)
            });
            let generation = state.as_ref().ok().map(|s| s.generation);
            if let Some(generation) = generation {
                highest_generation = generation;
            }
            if generation != delivered || (state.is_err() && !state_failed) {
                if let Err(error) = &state {
                    tracing::warn!(%error, "STOP state unavailable");
                } else {
                    tracing::warn!(?generation, "delivering STOP");
                }
                stop.cancel_for_delivery();
                let s = sessions.clone();
                if matches!(
                    tokio::task::spawn_blocking(move || s.kill_all()).await,
                    Ok(true)
                ) {
                    if let Some(generation) = generation {
                        stop.acknowledge_delivery(generation);
                    }
                    delivered = generation;
                }
            }
            state_failed = state.is_err();
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
}

async fn run_mcp(
    config_path: Option<PathBuf>,
    allow_root: Vec<PathBuf>,
    profile: Option<String>,
) -> Result<()> {
    let config = load_config(config_path.as_deref())?;
    let rt = build_runtime(config, allow_root, profile.as_deref())?;
    tracing::info!(
        profile = rt.config.profile_name(),
        roots = ?rt.roots,
        device_id = %rt.device_id,
        "idc-agent mcp started (stdio)"
    );
    let watcher = spawn_stop_watcher(rt.stop.clone(), rt.sessions.clone());
    let result = serve_stdio(rt.dispatcher.clone()).await;
    watcher.abort();
    // Соединение закрыто: фоновые процессы не остаются без присмотра.
    let sessions = rt.sessions.clone();
    let _ = tokio::task::spawn_blocking(move || sessions.kill_all()).await;
    result
}

fn run_doctor(
    config_path: Option<PathBuf>,
    allow_root: Vec<PathBuf>,
    profile: Option<String>,
) -> Result<()> {
    let config = load_config(config_path.as_deref())?;
    let rt = match build_runtime(config, allow_root, profile.as_deref()) {
        Ok(rt) => rt,
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({ "ok": false, "error": e.to_string() })
            );
            std::process::exit(1);
        }
    };
    let mut warnings: Vec<String> = Vec::new();
    if rt.config.policy.profile == Profile::Trusted {
        warnings.push(
            "trusted profile: tools run with the full authority of the user running the agent"
                .to_string(),
        );
        if rt.config.policy.shell_enabled {
            warnings.push("shell is enabled: arbitrary commands can be started".to_string());
        }
        if rt.config.policy.default == Decision::Allow {
            warnings.push(
                "policy default is allow: tools of a known risk class that are not listed in                  policy.tools are permitted; shell additionally requires shell_enabled,                  tools of an unknown risk class are denied unless listed explicitly"
                    .to_string(),
            );
        }
    }
    if !rt.config.audit.full_text_tools.is_empty() {
        warnings.push(format!(
            "full argument text is written to the audit log for: {}",
            rt.config.audit.full_text_tools.join(", ")
        ));
    }
    let tools: Vec<String> = rt
        .dispatcher
        .specs()
        .iter()
        .map(|s| s.name.to_string())
        .collect();
    let out = serde_json::json!({
        "ok": true,
        "agent_version": env!("CARGO_PKG_VERSION"),
        "protocol_version": rmcp::model::ProtocolVersion::LATEST.as_str(),
        "profile": rt.config.profile_name(),
        "roots": rt.roots,
        "state_dir": rt.state_dir.display().to_string(),
        "data_dir": rt.data_dir.display().to_string(),
        "protected_dirs": rt.protected,
        "tools": tools,
        "shell_enabled": rt.config.policy.shell_enabled,
        "remote_shell_enabled": rt.config.policy.remote_shell_enabled,
        "policy_default": rt.config.policy.default,
        "policy_default_scope": "applies to tools of a known risk class that are not listed in              policy.tools; in the restricted profile write, shell and input are always denied,              tools of an unknown risk class are denied unless listed explicitly",
        "audit_path": rt.audit_path.display().to_string(),
        "audit_full_text_tools": rt.config.audit.full_text_tools,
        "spool_dir": rt.sessions.spool_dir().display().to_string(),
        "device_id": rt.device_id,
        "stopped": rt.stop.is_stopped(),
        "stop_file": rt.stop.path().display().to_string(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "session_limits": {
            "max_sessions": rt.config.sessions.max_sessions,
            "max_running": rt.config.sessions.max_running,
            "max_buffer_bytes": rt.config.sessions.max_buffer_bytes,
            "spool_max_bytes": rt.config.sessions.spool_max_bytes,
            "spool_total_bytes": rt.config.sessions.spool_total_bytes,
            "ring_bytes": rt.config.sessions.ring_bytes,
            "ttl_secs": rt.config.sessions.ttl_secs
        },
        "warnings": warnings
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

// Снимок экрана и ввод: только Windows. Код выхода 3 — владелец за компьютером.
fn run_desktop(command: DesktopCommand) -> Result<()> {
    let result = match command {
        #[cfg(windows)]
        DesktopCommand::Png { file, out } => idc_agent::desktop_win::png(&file, &out),
        #[cfg(windows)]
        DesktopCommand::Jpeg { file, out } => idc_agent::desktop_win::jpeg(&file, &out),
        #[cfg(windows)]
        DesktopCommand::Get => idc_agent::desktop_win::clipboard(None),
        #[cfg(windows)]
        DesktopCommand::Set { file } => idc_agent::desktop_win::clipboard(Some(&file)),
        #[cfg(windows)]
        DesktopCommand::Windows => idc_agent::desktop_win::windows(None, None),
        #[cfg(windows)]
        DesktopCommand::Find { id } => idc_agent::desktop_win::windows(Some(&id), None),
        #[cfg(windows)]
        DesktopCommand::Pid { pid } => idc_agent::desktop_win::windows(None, Some(pid.get())),
        DesktopCommand::Batch { file } => idc_agent::desktop_win::run_batch(&file),
        DesktopCommand::Guard => idc_agent::desktop_win::guard(),
        DesktopCommand::Shot { out, max_width } => {
            idc_agent::desktop_win::run_shot(&out, max_width)
        }
        DesktopCommand::Input {
            action,
            x,
            y,
            x2,
            y2,
            amount,
            text,
            text_file,
            key,
        } => idc_agent::desktop_win::run_input(&idc_agent::desktop_win::InputArgs {
            action,
            x,
            y,
            x2,
            y2,
            amount,
            text,
            text_file,
            key,
        }),
        DesktopCommand::Activate { hwnd, title } => {
            idc_agent::desktop_win::run_activate(&idc_agent::desktop_win::ActivateArgs {
                hwnd,
                title,
            })
        }
    };
    match result {
        Ok(line) => {
            println!("{line}");
            Ok(())
        }
        Err(error) => {
            eprintln!("{}", error.message());
            // The diagnostics of a dropped input go to stdout: the AI must see the reason.
            if let Some(diag) = error.diag_json() {
                println!("{diag}");
            }
            std::process::exit(error.code());
        }
    }
}

fn run_stop(config_path: Option<PathBuf>, state_dir: Option<PathBuf>, set: bool) -> Result<()> {
    let config = load_config(config_path.as_deref())?;
    let (resolved_state, _data) = resolve_dirs(&config);
    let state_dir = state_dir.unwrap_or(resolved_state);
    create_private_dir(&state_dir)?;
    let flag = StopFlag::new(&state_dir);
    let generation = if set { flag.set()? } else { flag.clear()? };
    println!(
        "{}",
        serde_json::json!({
            "stopped": set,
            "stop_file": flag.path().display().to_string(),
            "generation": generation,
            "note": "STOP delivery is polled by running agents"
        })
    );
    Ok(())
}

// Два рабочих потока Tokio: локальный агент не должен занимать все ядра.
#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let command = Cli::parse().command;
    if !matches!(command, Command::Service(_) | Command::Pair { .. }) {
        // Логи — только в stderr: stdout занят сообщениями протокола.
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "info".to_string().into()),
            )
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .init();
    }
    match command {
        Command::OwnerKey { args } => {
            idc_device::owner::command(&idc_device::platform::app_dirs().0, &args)
        }
        Command::Service(args) => service::run(args)
            .await
            .map_err(|e| service::failed(e, false)),
        Command::Pair { action, state } => service::pair(action, state)
            .await
            .map_err(|e| service::failed(e, true)),
        Command::Mcp {
            config,
            allow_root,
            profile,
        } => run_mcp(config, allow_root, profile).await,
        Command::Doctor {
            config,
            allow_root,
            profile,
        } => run_doctor(config, allow_root, profile),
        Command::Stop { config, state_dir } => run_stop(config, state_dir, true),
        Command::Resume { config, state_dir } => run_stop(config, state_dir, false),
        Command::Desktop { command } => run_desktop(command),
    }
}
