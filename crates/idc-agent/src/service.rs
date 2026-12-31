use anyhow::{ensure, Result};
use clap::{Args, ValueEnum};
use idc_device::{pairing, platform, shift, transport::TransportError};
use std::{
    io::{self, BufRead, Read, Write},
    path::PathBuf,
};

#[derive(Args, Debug)]
pub struct Service {
    #[arg(long)]
    state: Option<PathBuf>,
    #[arg(long)]
    agent: Option<PathBuf>,
    #[arg(long)]
    workspace: Option<PathBuf>,
    #[arg(long)]
    token_file: Option<PathBuf>,
    #[arg(long)]
    state_dir: Option<PathBuf>,
    #[arg(long)]
    server: Option<String>,
    #[arg(long)]
    store_token: bool,
    #[arg(long)]
    gradle: Option<PathBuf>,
    #[arg(long)]
    java_home: Option<PathBuf>,
    #[arg(long)]
    adb: Option<PathBuf>,
}

#[derive(Debug, Clone, ValueEnum)]
pub enum Action {
    Prepare,
    Request,
    ShowCode,
}

fn input() -> Result<String> {
    let mut line = String::new();
    io::stdin().lock().take(8195).read_line(&mut line)?;
    ensure!(
        line.len() <= 8194 && line.trim().len() <= 8192,
        "invalid input"
    );
    Ok(line.trim().to_owned())
}

pub async fn pair(action: Action, state: PathBuf) -> Result<()> {
    match action {
        Action::Prepare => println!("DEVICE_ID {}", pairing::prepare(&state)?.device_id),
        Action::ShowCode => print!("{}", pairing::show_code(&pairing::load(&state)?)),
        Action::Request => {
            let identity = pairing::load(&state)?;
            let (conf, _, _) = platform::app_dirs();
            println!("SERVICE_INPUT_READY");
            io::stdout().flush()?;
            let service = input()?;
            pairing::validate_service(&service, &conf)?;
            pairing::request(&identity, &pairing::server_origins(&conf)?, Some(&service)).await?;
            println!("PAIRING_PENDING {}", identity.device_id);
        }
    }
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => (),
                _ = tokio::signal::ctrl_c() => (),
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Task Scheduler gives a console program its own window. Leave that console and
/// log to device.log, as the Python service did. Redirected output and a console
/// shared with a shell (a manual start) stay as they are.
#[cfg(windows)]
fn detach_console(state: &std::path::Path) -> Result<()> {
    use std::{
        io::IsTerminal,
        os::windows::io::{IntoRawHandle, RawHandle},
    };
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
        fn FreeConsole() -> i32;
        fn SetStdHandle(which: u32, handle: RawHandle) -> i32;
    }
    let mut list = [0u32; 2];
    // SAFETY: the buffer holds the two entries announced to the call.
    let attached = unsafe { GetConsoleProcessList(list.as_mut_ptr(), 2) };
    if attached != 1 || !io::stdout().is_terminal() {
        return Ok(());
    }
    platform::private_dir(state)?;
    let open = || {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(state.join("device.log"))
    };
    let (out, err) = (open()?.into_raw_handle(), open()?.into_raw_handle());
    // SAFETY: both handles are valid and stay open for the life of the process.
    let done = unsafe {
        FreeConsole() != 0
            && SetStdHandle(-11i32 as u32, out) != 0
            && SetStdHandle(-12i32 as u32, err) != 0
    };
    ensure!(done, "console detach failed");
    Ok(())
}

#[cfg(any(windows, test))]
fn acl_failure(_: io::Error) -> TransportError {
    TransportError::Fatal(
        "ACL: other users may change the config or state folder. Allow writing only to yourself, SYSTEM and Administrators.".into(),
    )
}

pub async fn run(args: Service) -> Result<()> {
    // Match the Python service for files created by child processes as well.
    #[cfg(unix)]
    unsafe {
        libc::umask(0o077);
    }
    let (conf, state, lib) = platform::app_dirs();
    #[cfg(windows)]
    {
        platform::private_dir_checked(&conf).map_err(acl_failure)?;
        platform::private_dir_checked(&state).map_err(acl_failure)?;
    }
    let token = args
        .token_file
        .unwrap_or_else(|| conf.join("service-token"));
    if args.store_token {
        shift::store_token(&std::path::absolute(token)?, &input()?)?;
        println!("TOKEN_STORED");
        return Ok(());
    }
    #[cfg(windows)]
    detach_console(&state)?;
    let path = std::path::absolute(args.state.unwrap_or_else(|| conf.join("identity.json")))?;
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing parent"))?;
    ensure!(
        platform::is_private(&parent.symlink_metadata()?, true),
        "private directory required"
    );
    #[cfg(windows)]
    platform::check_acl(parent).map_err(acl_failure)?;
    let identity = pairing::load(&path)?;
    let mut cfg = shift::Config::new(&lib, &state, &platform::home_dir());
    if let Some(agent) = args.agent {
        cfg.agent = agent;
    }
    if let Some(dir) = args.workspace {
        cfg.workspace = std::path::absolute(dir)?;
    }
    if let Some(dir) = args.state_dir {
        cfg.state_dir = std::path::absolute(dir)?;
    }
    #[cfg(windows)]
    {
        platform::private_dir(&cfg.state_dir)?;
        platform::check_acl(&cfg.state_dir).map_err(acl_failure)?;
    }
    cfg.gradle = args.gradle.or(cfg.gradle);
    cfg.java_home = args.java_home.or(cfg.java_home);
    cfg.adb = args.adb.or(cfg.adb);
    let servers = shift::servers(
        cfg,
        &conf,
        &token,
        args.server.as_deref(),
        &identity.device_id,
        &identity.credential,
    )?;
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown().await;
        let _ = tx.send(true);
    });
    shift::run(servers, rx).await
}

pub fn failed(error: anyhow::Error, pairing: bool) -> ! {
    if let Some(TransportError::Fatal(reason)) = error.downcast_ref() {
        eprintln!("IDC_DEVICE_FATAL {reason}");
        std::process::exit(2);
    }
    let prefix = if pairing {
        "PAIRING_FAILED"
    } else {
        "IDC_DEVICE_FAILED"
    };
    let kind = match error.downcast_ref::<io::Error>().map(io::Error::kind) {
        Some(io::ErrorKind::NotFound) => "FileNotFoundError",
        Some(io::ErrorKind::AlreadyExists) => "FileExistsError",
        Some(io::ErrorKind::PermissionDenied) => "PermissionError",
        Some(_) => "OSError",
        None => "ValueError",
    };
    eprintln!("{prefix} {kind}");
    std::process::exit(1);
}

#[test]
fn acl_failure_has_a_public_reason() {
    let error = acl_failure(io::Error::from(io::ErrorKind::PermissionDenied));
    assert!(matches!(error, TransportError::Fatal(reason) if reason.contains("ACL")));
}
