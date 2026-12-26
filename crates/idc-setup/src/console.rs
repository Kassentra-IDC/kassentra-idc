//! Терминальный интерфейс того же движка установки.
use crate::{
    api::*,
    ui::{
        strings::{self, Lang, Msg, Msg::*},
        theme::format_size,
    },
};
use std::{
    io::{self, BufRead, IsTerminal, Write},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

#[derive(Default)]
pub struct Options {
    pub force: bool,
    pub yes: bool,
    pub servers: Vec<String>,
    pub adb: bool,
    pub uninstall: bool,
    pub forget: bool,
    pub rollback: bool,
}
impl Options {
    pub fn enabled(&self) -> bool {
        self.force
            || self.yes
            || !self.servers.is_empty()
            || self.adb
            || self.forget
            || self.rollback
            || ["DISPLAY", "WAYLAND_DISPLAY"]
                .iter()
                .all(|k| std::env::var_os(k).is_none_or(|v| v.is_empty()))
    }
}
static INTERRUPTED: AtomicBool = AtomicBool::new(false);
#[cfg(not(test))]
extern "C" fn interrupt(_: i32) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}
pub fn launch(engine: &dyn Engine, opt: &Options, lang: Lang) -> ! {
    let stdin = io::stdin();
    let code = run(
        engine,
        opt,
        lang,
        stdin.is_terminal(),
        &mut stdin.lock(),
        &mut io::stdout().lock(),
    );
    std::process::exit(code)
}
fn run(
    engine: &dyn Engine,
    opt: &Options,
    lang: Lang,
    tty: bool,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> i32 {
    dialog(engine, opt, lang, tty, input, out).unwrap_or(1)
}
/// Согласие в консоли на выбранном языке; «да» и «yes» принимаются всегда.
fn affirmative(answer: &str, lang: Lang, short: bool) -> bool {
    let answer = answer.to_lowercase();
    let (full, brief): (&[&str], &[&str]) = match lang {
        Lang::Ru => (&["да"], &["д"]),
        Lang::En => (&["yes"], &["y"]),
        Lang::Uk => (&["так"], &["т"]),
        Lang::Es => (&["sí", "si"], &["s"]),
        Lang::PtBr => (&["sim"], &["s"]),
        Lang::De => (&["ja"], &["j"]),
        Lang::Fr => (&["oui"], &["o"]),
        Lang::He => (&["כן"], &[]),
    };
    full.contains(&answer.as_str())
        || short && brief.contains(&answer.as_str())
        || matches!(answer.as_str(), "да" | "yes")
}

fn ask(input: &mut dyn BufRead, out: &mut dyn Write, prompt: &str) -> io::Result<String> {
    write!(out, "{prompt} ")?;
    out.flush()?;
    let mut s = String::new();
    if input.read_line(&mut s)? == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(s.trim().into())
}
fn dialog(
    engine: &dyn Engine,
    opt: &Options,
    lang: Lang,
    tty: bool,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> io::Result<i32> {
    let t = |m| strings::t(m, lang);
    if !tty && !opt.yes {
        writeln!(out, "{}", t(ConsoleTty))?;
        return Ok(1);
    }
    if opt.rollback && opt.uninstall
        || opt.forget && !opt.uninstall
        || (opt.rollback || opt.uninstall) && (opt.adb || !opt.servers.is_empty())
        || opt.servers.len() > 2
        || opt.yes && !opt.rollback && !opt.uninstall && opt.servers.is_empty()
    {
        writeln!(out, "{}", t(ConsoleUsage))?;
        return Ok(1);
    }
    for m in [
        WelcomeTitle,
        WizardStep1,
        WizardStep2,
        WizardStep3,
        WizardStep4,
        ServiceNote,
    ] {
        writeln!(out, "{}", t(m))?;
    }
    let d = engine.detect();
    if !d.blockers.is_empty() {
        for b in d.blockers {
            let (what, fix) = strings::blocker(b, lang);
            writeln!(out, "{what} {fix}")?;
        }
        return Ok(2);
    }
    let confirm = |out: &mut dyn Write, input: &mut dyn BufRead, m: Msg| -> io::Result<bool> {
        let answer = ask(input, out, &format!("{} [{}/{}]", t(m), t(Yes), t(No)))?;
        // Removal takes a whole word; everything else may be answered with one letter.
        let short = !matches!(m, UninstallTitle | UninstallForget);
        Ok(affirmative(&answer, lang, short))
    };
    let mut action = if opt.rollback {
        Action::RollBack
    } else if opt.uninstall {
        Action::Uninstall { forget: opt.forget }
    } else {
        Action::Install
    };
    if d.installed_version.is_some() && !opt.yes && action == Action::Install {
        writeln!(out, "{}\n1. {}", t(MaintenanceTitle), t(MaintenanceUpdate))?;
        if d.can_roll_back {
            writeln!(out, "2. {}", t(MaintenanceRollback))?;
        }
        writeln!(out, "3. {}", t(MaintenanceUninstall))?;
        action = match ask(input, out, t(MaintenanceChoose))?.as_str() {
            "1" => Action::Install,
            "2" if d.can_roll_back => Action::RollBack,
            "3" => Action::Uninstall { forget: false },
            _ => return Ok(130),
        };
    }
    if action == Action::RollBack && !d.can_roll_back
        || matches!(action, Action::Uninstall { .. }) && d.installed_version.is_none()
    {
        writeln!(out, "{}", t(ConsoleUnavailable))?;
        return Ok(1);
    }
    if opt.rollback && !opt.yes && !confirm(out, input, MaintenanceRollback)? {
        return Ok(130);
    }
    if !opt.yes && matches!(action, Action::Uninstall { .. }) {
        writeln!(out, "{}", t(UninstallBody))?;
        action = Action::Uninstall {
            forget: confirm(out, input, UninstallForget)?,
        };
        if !confirm(out, input, UninstallTitle)? {
            return Ok(130);
        }
    }
    let mut plan = Plan {
        servers: vec![],
        components: vec![],
        app_public_key: None,
    };
    if action == Action::Install {
        for c in d.components {
            let name = match c.id {
                ComponentId::Service => CompServiceName,
                ComponentId::Adb => CompAdbName,
                ComponentId::Ssh => CompSshName,
            };
            let src = match c.source {
                Source::Bundled => t(CompSourceBundled),
                Source::Url(url) => url,
                Source::WindowsFeature => t(CompSourceFeature),
            };
            let size = c
                .size_bytes
                .map(|n| format_size(n, lang))
                .unwrap_or_default();
            writeln!(out, "{}  {src}  {size}", t(name))?;
            let selected = c.required
                || (opt.yes && c.id == ComponentId::Adb && opt.adb)
                || (!opt.yes && confirm(out, input, ConsoleAdd)?);
            if selected {
                plan.components.push(c.id);
            }
        }
        if !opt.yes && !confirm(out, input, Consent)? {
            return Ok(130);
        }
        if !opt.yes {
            writeln!(out, "{}", t(ConsoleSkip))?;
        }
        for (i, label) in [ConnectServer, ConnectServerSecond].into_iter().enumerate() {
            let default = opt
                .servers
                .get(i)
                .or_else(|| d.servers.get(i))
                .map_or("", String::as_str);
            if opt.yes && i >= opt.servers.len() {
                break;
            }
            loop {
                let line = if opt.yes {
                    default.into()
                } else {
                    ask(input, out, &format!("{} [{default}]", t(label)))?
                };
                let addr = if line.is_empty() { default } else { &line };
                if !opt.yes && i == 1 && (addr.is_empty() || addr == "-") {
                    break;
                }
                let (tx, rx) = mpsc::channel();
                engine.check_server(addr, tx);
                let Ok((origin, status)) = rx.recv() else {
                    return Ok(1);
                };
                let err = match status {
                    ServerCheck::Ok if !plan.servers.contains(&origin) => {
                        plan.servers.push(origin);
                        break;
                    }
                    ServerCheck::Ok => ConsoleUsage,
                    ServerCheck::BadAddress => ConnectBadAddress,
                    ServerCheck::NotKassentra => ConnectNotKassentra,
                    ServerCheck::Unreachable => ConnectUnreachable,
                };
                writeln!(out, "{}", t(err))?;
                if opt.yes {
                    return Ok(1);
                }
            }
        }
    }
    let code = events(engine, action, plan, lang, out);
    if let Some(path) = engine.log_file() {
        writeln!(
            out,
            "{}",
            strings::fill(LogPath, lang, &[("path", &path.to_string_lossy())])
        )?;
    }
    Ok(code)
}

fn events(engine: &dyn Engine, action: Action, plan: Plan, lang: Lang, out: &mut dyn Write) -> i32 {
    let t = |m| strings::t(m, lang);
    #[cfg(not(test))]
    {
        extern "C" {
            fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
        }
        // SIGINT only sets the flag. The worker must finish rollback before we exit.
        if unsafe { signal(2, interrupt) } == usize::MAX {
            return 1;
        }
    }
    let two = plan.servers.len() == 2;
    let (tx, rx) = mpsc::channel();
    let handle = engine.start(action, plan, tx, Box::new(|| {}));
    let mut last = None;
    loop {
        if INTERRUPTED.swap(false, Ordering::Relaxed) {
            handle.cancel();
        }
        let event = match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(e) => e,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => return 1,
        };
        // Losing stdout must not terminate the installation worker.
        match event {
            Event::Stage(s) => {
                let _ = writeln!(
                    out,
                    "{}",
                    t(match s {
                        Stage::Prepare => StagePrepare,
                        Stage::Download => StageDownload,
                        Stage::Install => StageInstall,
                        Stage::Start => StageStart,
                        Stage::Pair => StagePair,
                        Stage::Verify => StageVerify,
                    })
                );
            }
            Event::PairingCode(code) => {
                let _ = writeln!(out, "\n    === {} ===\n", code.short);
                for m in [PairingStep1, PairingStep2, PairingStep3] {
                    let _ = writeln!(out, "{}", t(m));
                }
                if two {
                    let _ = writeln!(out, "{}", t(PairingTwoServers));
                }
            }
            Event::PairingServers(v) => {
                let n = v.iter().filter(|x| x.1).count();
                if last != Some((n, v.len())) {
                    last = Some((n, v.len()));
                    let _ = writeln!(
                        out,
                        "{}",
                        strings::fill(
                            ConsoleConfirmed,
                            lang,
                            &[("n", &n.to_string()), ("m", &v.len().to_string())]
                        )
                    );
                }
            }
            Event::Log(s) if s.starts_with("Linger: ") => {
                let _ = writeln!(out, "{}\n{}", t(ConsoleLinger), &s[8..]);
            }
            Event::Failed {
                kind,
                detail,
                rolled_back,
            } => {
                let _ = writeln!(
                    out,
                    "{}\n{detail}\n{}",
                    strings::error_kind(kind, lang),
                    if rolled_back {
                        t(RollbackBody)
                    } else {
                        t(ConsoleNoRollback)
                    }
                );
                return if kind == ErrorKind::Cancelled { 130 } else { 1 };
            }
            Event::Finished => {
                let _ = writeln!(
                    out,
                    "{}",
                    t(match action {
                        Action::Install => DoneTitle,
                        Action::RollBack => RollbackBody,
                        Action::Uninstall { .. } => UninstallDoneTitle,
                    })
                );
                return 0;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{path::PathBuf, sync::Mutex};
    #[derive(Default)]
    struct Fake(Mutex<Option<(Action, Plan)>>);
    impl crate::api::Cancel for Fake {
        fn cancel(&self) {}
    }
    impl Engine for Fake {
        fn detect(&self) -> Detected {
            let mut d = crate::DemoEngine::new(crate::DemoState::Installed, Lang::Ru).detect();
            d.components.truncate(2);
            d.servers = vec!["https://a.test".into()];
            d
        }
        fn check_server(&self, s: &str, tx: mpsc::Sender<(String, ServerCheck)>) {
            tx.send((
                s.into(),
                if s.starts_with("https://") {
                    ServerCheck::Ok
                } else {
                    ServerCheck::BadAddress
                },
            ))
            .unwrap();
        }
        fn start(
            &self,
            a: Action,
            p: Plan,
            tx: mpsc::Sender<Event>,
            _: Box<dyn Fn() + Send + Sync>,
        ) -> Box<dyn crate::api::Cancel> {
            *self.0.lock().unwrap() = Some((a, p));
            tx.send(Event::PairingCode(PairingCode {
                short: "ABCD-1234".into(),
                full: "SECRET".into(),
            }))
            .unwrap();
            for second in [false, false, true] {
                tx.send(Event::PairingServers(vec![
                    ("a".into(), true),
                    ("b".into(), second),
                ]))
                .unwrap();
            }
            tx.send(Event::Finished).unwrap();
            Box::new(Self::default())
        }
        fn log_file(&self) -> Option<PathBuf> {
            None
        }
    }
    #[test]
    fn update_retries_and_hides_full_code() {
        let e = Fake::default();
        let mut out = vec![];
        assert_eq!(
            run(
                &e,
                &Options::default(),
                Lang::Ru,
                true,
                &mut "1\nда\nда\nbad\n\nhttps://b.test\n".as_bytes(),
                &mut out
            ),
            0
        );
        let (_, p) = e.0.into_inner().unwrap().unwrap();
        assert_eq!(p.servers, ["https://a.test", "https://b.test"]);
        assert!(p.components.contains(&ComponentId::Adb));
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("ABCD-1234") && !s.contains("SECRET"));
        assert_eq!(s.matches("1 из 2").count(), 1);
    }
    #[test]
    fn unattended_actions() {
        for (options, action) in [
            (
                Options {
                    yes: true,
                    uninstall: true,
                    forget: true,
                    ..Default::default()
                },
                Action::Uninstall { forget: true },
            ),
            (
                Options {
                    yes: true,
                    rollback: true,
                    ..Default::default()
                },
                Action::RollBack,
            ),
            (
                Options {
                    yes: true,
                    adb: true,
                    servers: vec!["https://b.test".into()],
                    ..Default::default()
                },
                Action::Install,
            ),
        ] {
            let e = Fake::default();
            assert_eq!(
                run(&e, &options, Lang::En, false, &mut io::empty(), &mut vec![]),
                0
            );
            let (actual, plan) = e.0.into_inner().unwrap().unwrap();
            assert_eq!(actual, action);
            assert_eq!(plan.servers, options.servers);
            assert_eq!(plan.components.contains(&ComponentId::Adb), options.adb);
        }
    }
    #[test]
    fn console_uses_selected_language_verbatim() {
        for lang in Lang::ALL {
            let e = Fake::default();
            let options = Options {
                yes: true,
                servers: vec!["https://b.test".into()],
                ..Default::default()
            };
            let mut out = vec![];
            assert_eq!(
                run(&e, &options, lang, false, &mut io::empty(), &mut out),
                0
            );
            let text = String::from_utf8(out).unwrap();
            assert!(
                text.contains(strings::t(WelcomeTitle, lang)),
                "нет приветствия для {lang:?}"
            );
        }
    }

    #[test]
    fn affirmative_words_in_all_languages() {
        assert!(affirmative("да", Lang::Ru, true));
        assert!(affirmative("д", Lang::Ru, true));
        assert!(!affirmative("д", Lang::Ru, false));
        assert!(affirmative("yes", Lang::En, true));
        assert!(affirmative("так", Lang::Uk, true));
        assert!(affirmative("sí", Lang::Es, true));
        assert!(affirmative("sim", Lang::PtBr, true));
        assert!(affirmative("ja", Lang::De, true));
        assert!(affirmative("oui", Lang::Fr, true));
        assert!(affirmative("כן", Lang::He, true));
        assert!(!affirmative("нет", Lang::Ru, true));
    }

    #[test]
    fn no_implicit_removal() {
        for (tty, code) in [(true, 130), (false, 1)] {
            let e = Fake::default();
            assert_eq!(
                run(
                    &e,
                    &Options::default(),
                    Lang::Ru,
                    tty,
                    &mut "3\nда\n\n".as_bytes(),
                    &mut vec![]
                ),
                code
            );
            assert!(e.0.into_inner().unwrap().is_none());
        }
    }
}
