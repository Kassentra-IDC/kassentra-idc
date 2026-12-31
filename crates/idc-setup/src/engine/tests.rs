use super::*;
#[test]
fn addresses() {
    assert_eq!(
        normalize(" Example.Org/ ").as_deref(),
        Some("https://example.org")
    );
    for s in ["http://x", "x:443", "x/p", "a@b", "x//"] {
        assert!(normalize(s).is_none())
    }
}
#[test]
fn payload_and_plan() {
    if !PAYLOAD.is_empty() {
        assert_eq!(hash(PAYLOAD), env!("SETUP_HASH"));
    }
    assert_eq!(version(" 1.2-c22\n"), Some("1.2-c22".into()));
    assert_eq!(version("v1\nextra"), None);
    let mut p = Plan {
        servers: vec!["https://a.example".into()],
        components: vec![ComponentId::Service],
        app_public_key: None,
    };
    assert!(valid(&p));
    p.components.push(ComponentId::Adb);
    assert!(valid(&p));
    p.servers.push(p.servers[0].clone());
    assert!(!valid(&p));
    p.servers.pop();
    p.components.clear();
    assert!(!valid(&p));
}
#[test]
fn windows_rules() {
    use download::*;
    use windows_common::*;
    assert_eq!(sha1(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(sha1(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(
        sha1(&vec![b'a'; 1000000]),
        "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
    );
    assert_eq!(
        member(&format!("platform-tools/{}", FILES[0])),
        Some(FILES[0])
    );
    for name in [
        "../adb.exe",
        "platform-tools/../adb.exe",
        "platform-tools/adb.exe:1",
        "platform-tools/fastboot.exe",
    ] {
        assert!(member(name).is_none())
    }
    let xml = task_xml("S-1-5-21-1", "C:\\A&B");
    for s in [
        "InteractiveToken",
        "LeastPrivilege",
        "IgnoreNew",
        "PT1M",
        "999",
        "PT0S",
        "A&amp;B",
        "<Arguments>service</Arguments>",
    ] {
        assert!(xml.contains(s))
    }
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert!(key_ok(key));
    for bad in [
        format!("{key}\n{key}"),
        format!("{key}="),
        key.replace("ssh-ed25519", "ssh-rsa"),
        "ssh-rsa @@@".into(),
    ] {
        assert!(!key_ok(&bad))
    }
}

#[cfg(target_os = "linux")]
#[test]
fn temporary_home() {
    use std::{env, os::unix::fs::PermissionsExt, sync::mpsc};
    let tmp = Temp::new().unwrap();
    if env::var_os("IDC_TEST_SETUP_CHILD").is_none() {
        let home = &tmp.0.join(r#"user $x "test" 50%"#);
        fs::create_dir(home).unwrap();
        for (name, body) in [
            (
                "systemctl",
                r#"echo "$*" >> "$HOME/calls"
case "$*" in
  *ActiveState*) echo active;;
  *restart*) if [ -n "$IDC_TEST_ADB_ARCHIVE" ]; then test -x "$HOME/.local/lib/kassentra-idc/platform-tools/adb" || exit 1; fi;;
esac"#,
            ),
            ("journalctl", "echo WAIT_OWNER_GRANT"),
            (
                "loginctl",
                r#"case "$*" in *show-user*) echo no;; *) exit 1;; esac"#,
            ),
            ("fake-agent", "exit 0"),
        ] {
            let path = home.join(name);
            fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let result = Command::new(env::current_exe().unwrap())
            .args(["--exact", "engine::tests::temporary_home", "--nocapture"])
            .env_clear()
            .env("HOME", home)
            .env("IDC_TEST_SETUP_CHILD", "1")
            .envs(env::vars_os().filter(|(k, _)| k == "IDC_TEST_ADB_ARCHIVE"))
            .env("PATH", format!("{}:/usr/bin:/bin", home.display()))
            .status()
            .unwrap();
        assert!(result.success());
        assert!(home.join("calls").is_file());
        return;
    }
    let home = platform::home_dir();
    assert_eq!(
        env::split_paths(&env::var_os("PATH").unwrap())
            .next()
            .unwrap(),
        home
    );
    assert!(home.starts_with(env::temp_dir()) && home.join("systemctl").is_file());
    let engine = create();
    assert_eq!(
        engine.detect().blockers.contains(&Blocker::PayloadMissing),
        PAYLOAD.is_empty()
    );
    let bundle = |v: &str| {
        let out = Command::new("sh")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../scripts/build-device-bundle.sh"
            ))
            .arg(&home)
            .arg(v)
            .arg(home.join("fake-agent"))
            .env("IDC_SERVICE", "rust")
            .output()
            .unwrap();
        assert!(out.status.success());
        let payload = fs::read(home.join(format!("kassentra-idc-device-{v}.tar.gz")))
            .unwrap()
            .leak();
        Setup {
            digest: hash(payload).leak(),
            payload,
        }
    };
    let run = |setup: Setup, action: Action, cancel: bool, pending: bool| {
        let (tx, rx) = mpsc::channel();
        let plan = Plan {
            servers: vec![if pending {
                "https://pending.invalid"
            } else {
                "https://fixture.invalid"
            }
            .into()],
            components: if env::var_os("IDC_TEST_ADB_ARCHIVE").is_some() {
                vec![ComponentId::Service, ComponentId::Adb]
            } else {
                vec![ComponentId::Service]
            },
            app_public_key: None,
        };
        // Handshake with wake so cancellation lands exactly after INSTALLED.
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let worker = barrier.clone();
        let handle = setup.start(
            action,
            plan,
            tx,
            Box::new(move || {
                worker.wait();
            }),
        );
        let mut progress = 0.;
        let mut code = None;
        let mut logs = String::new();
        loop {
            let event = rx.recv_timeout(Duration::from_secs(15)).unwrap();
            if cancel && matches!(&event,Event::Log(s) if s=="Файлы установлены") {
                handle.cancel()
            }
            barrier.wait();
            match event {
                Event::Progress(p) => {
                    assert!(p >= progress && p <= 1.);
                    progress = p
                }
                Event::PairingCode(value) => {
                    assert!(pending && code.is_none());
                    assert_eq!(value.short.len(), 9);
                    code = Some(value.full)
                }
                Event::Log(line) => logs.push_str(&line),
                Event::Failed {
                    kind,
                    rolled_back,
                    detail,
                } => {
                    assert!(cancel && rolled_back);
                    assert_eq!(kind, Cancelled);
                    assert!(logs.ends_with(&detail));
                    assert!(
                        fs::read_to_string(setup.log_file().unwrap())
                            .unwrap()
                            .lines()
                            .last()
                            == Some(detail.as_str())
                    );
                    break;
                }
                Event::Finished => {
                    assert!(!cancel);
                    assert_eq!(progress, 1.);
                    break;
                }
                _ => {}
            }
        }
        assert_eq!(code.is_some(), pending);
        if let Some(value) = code {
            assert!(
                value
                    == pairing::load(&platform::app_dirs().0.join("identity.json"))
                        .unwrap()
                        .code
            );
            assert!(!logs.contains(&value));
            assert!(!fs::read_to_string(setup.log_file().unwrap())
                .unwrap()
                .contains(&value));
        }
    };
    let v1 = bundle("v1");
    let v2 = bundle("v2");
    run(v1, Action::Install, false, true);
    let (conf, state, lib) = platform::app_dirs();
    let desktop = home.join(".local/share/applications/kassentra-idc-setup.desktop");
    let wizard = lib.join("kassentra-idc-setup");
    assert_eq!(
        fs::metadata(&wizard).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(fs::read_to_string(&desktop)
        .unwrap()
        .contains("Terminal=false"));
    assert!(fs::read_to_string(state.join("setup.log"))
        .unwrap()
        .contains("sudo loginctl enable-linger "));
    let adb = lib.join("platform-tools/adb");
    let with_adb = env::var_os("IDC_TEST_ADB_ARCHIVE").is_some();
    if with_adb {
        assert_eq!(
            fs::metadata(&adb).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(lib.join("adb-installed").is_file());
        fs::write(&adb, b"old adb").unwrap();
    }
    let identity = conf.join("identity.json");
    let id = pairing::load(&identity).unwrap();
    assert!(!fs::read_to_string(state.join("setup.log"))
        .unwrap()
        .contains(&id.code));
    fs::write(&wizard, b"old setup").unwrap();
    run(v2, Action::Install, true, false);
    if with_adb {
        assert_eq!(fs::read(&adb).unwrap(), b"old adb");
    }
    assert_eq!(v1.detect().installed_version.as_deref(), Some("v1"));
    run(v2, Action::Install, false, false);
    assert_eq!(v1.detect().installed_version.as_deref(), Some("v2"));
    assert_eq!(
        fs::read(lib.join("previous/kassentra-idc-setup")).unwrap(),
        b"old setup"
    );
    fs::remove_file(&desktop).unwrap();
    run(v2, Action::RollBack, false, false);
    assert!(fs::read_to_string(&desktop)
        .unwrap()
        .contains(r#"user \\$x \\"test\\" 50%%"#));
    assert_eq!(fs::read(&wizard).unwrap(), b"old setup");
    assert_eq!(v1.detect().installed_version.as_deref(), Some("v1"));
    fs::write(lib.join("keep"), "x").unwrap();
    fs::create_dir(home.join("idc-workspace")).unwrap();
    run(v2, Action::Uninstall { forget: false }, false, false);
    assert_eq!(id, pairing::load(&identity).unwrap());
    assert!(lib.join("keep").is_file() && home.join("idc-workspace").is_dir());
    run(v2, Action::Uninstall { forget: true }, false, false);
    assert!(!identity.exists());
    assert!(!adb.exists() && !lib.join("adb-installed").exists());
    assert!(!desktop.exists() && !wizard.exists());
}

#[test]
fn grant_requires_device_authentication() {
    use serde_json::json;
    assert!(grant(200, &json!({"grant_until":null})).unwrap());
    assert!(grant(200, &json!({"grant_until":123})).unwrap());
    assert!(!grant(401, &json!({"error":"unauthorized"})).unwrap());
    for body in [
        json!({}),
        json!({"grant_until":false}),
        json!({"pending":true}),
    ] {
        assert!(grant(200, &body).is_err())
    }
}
#[test]
fn local_archive() {
    let Some(path) = std::env::var_os("IDC_TEST_ADB_ARCHIVE") else {
        return;
    };
    let tmp = Temp::new().unwrap();
    let dir = tmp.0.join("platform-tools");
    let mut data = fs::read(path).unwrap();
    download::extract(&data, &dir).unwrap();
    assert_eq!(fs::read_dir(&dir).unwrap().count(), download::FILES.len());
    data[0] ^= 1;
    assert!(matches!(
        download::extract(&data, &dir),
        Err(Failure { kind: Checksum, .. })
    ));
}

#[test]
fn safe_failure_detail() {
    let err = Failure::file(
        Path::new("/home/private/idc-agent.exe"),
        io::Error::from_raw_os_error(32),
    );
    assert_eq!(err.detail(), "idc-agent.exe: код 32");
    assert_eq!(
        Failure::exit(Other, "schtasks /Create", Some(1)).detail(),
        "schtasks /Create: код 1"
    );
    #[cfg(unix)]
    {
        let failure = linux::script_error("DEVICE_BUSY: secret output", Some(3));
        assert_eq!(failure.kind, DeviceBusy);
        assert_eq!(
            failure.detail(),
            "install.sh: DEVICE_BUSY: открыта смена с запущенными задачами: код 3"
        );
        assert_eq!(
            linux::script_error("PAIRING_CODE secret", Some(1)).detail(),
            "install.sh: код 1"
        );
    }
}

#[test]
fn ssh_failed_after_install() {
    let err = Failure::exit(Other, "icacls", Some(5));
    let failure = windows_common::ssh_failure(windows_common::ssh_exit(&err)).after_install();
    assert_eq!(failure.kind, Other);
    assert_eq!(failure.detail(), "служба установлена; SSH: icacls: код 5");
    assert!(!failure.should_rollback());
    let denied = Failure::from(AdminRefused).after_install();
    assert_eq!(denied.kind, AdminRefused);
    assert!(denied.detail().starts_with("служба установлена; SSH: "));
    assert!(!denied.should_rollback());
    assert!(Failure::from(ServiceDidNotStart).should_rollback());
}
#[test]
fn second_wizard_is_refused_and_lock_is_released() {
    let tmp = Temp::new().unwrap();
    let path = tmp.0.join("setup.lock");
    let first = lock_file(&path).unwrap();
    assert!(lock_file(&path).is_err());
    drop(first);
    assert!(lock_file(&path).is_ok());
    let file = tmp.0.join("agent");
    replace(&file, b"one").unwrap();
    replace(&file, b"two").unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"two");
}
#[test]
fn task_made_by_administrator_is_kept() {
    use windows_common::*;
    let dir = "C:\\Users\\a\\KassentraIDC";
    let ours = task_xml("S-1-5-21-1", dir);
    assert!(task_fits(&ours, dir));
    assert!(task_fits(
        &ours.replace("<RunLevel>LeastPrivilege</RunLevel>", ""),
        dir
    ));
    for (from, to) in [
        (
            "<Arguments>service</Arguments>",
            "<Arguments>idc.py</Arguments>",
        ),
        ("idc-agent.exe", "pythonw.exe"),
        ("LeastPrivilege", "HighestAvailable"),
        ("<Enabled>true", "<Enabled>false"),
        ("InteractiveToken", "Password"),
    ] {
        assert!(!task_fits(&ours.replace(from, to), dir), "{from}");
    }
    let raw: Vec<u8> = std::iter::once(0xfeff)
        .chain(ours.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(task_text(&raw).as_deref(), Some(ours.as_str()));
    assert_eq!(task_text(ours.as_bytes()).as_deref(), Some(ours.as_str()));
    let home = "C:\\Users\\Иван שלום\\AppData\\Local\\KassentraIDC";
    let text = task_xml("S-1-5-21-1", home);
    let printed: Vec<String> = text
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .map(|b| format!("{b:02X}"))
        .collect();
    let bytes = hex_bytes(format!("{}\r\n", printed.join("-")).as_bytes()).unwrap();
    let back = task_text(&[&[0xff, 0xfe], bytes.as_slice()].concat()).unwrap();
    assert_eq!(back, text);
    assert!(task_fits(&back, home));
    assert!(hex_bytes(b"").is_none() && hex_bytes(b"error-text").is_none());
}

fn spawn_http(
    listener: std::net::TcpListener,
    count: usize,
    respond: impl Fn(&str) -> String + Send + 'static,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        for _ in 0..count {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let mut request = Vec::new();
            loop {
                let n = std::io::Read::read(&mut stream, &mut buf).unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
                if request.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let line = String::from_utf8_lossy(&request)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            let body = respond(&line);
            let _ = std::io::Write::write_all(&mut stream, body.as_bytes());
        }
    })
}

fn http_body(status: &str, content_type: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn plain_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

#[tokio::test]
async fn response_stops_over_limit_without_content_length() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = std::io::Read::read(&mut stream, &mut buf);
        let _ = std::io::Write::write_all(
            &mut stream,
            b"HTTP/1.1 202 Accepted\r\nConnection: close\r\n\r\n",
        );
        let block = vec![b'a'; 1024];
        for _ in 0..256 {
            if std::io::Write::write_all(&mut stream, &block).is_err() {
                break;
            }
        }
    });
    let raw = plain_client()
        .get(format!("http://{addr}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(response(raw).await.unwrap(), Value::Null);
    handle.join().unwrap();
}

async fn probe_against(metadata: impl FnOnce(&str) -> String) -> ServerCheck {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let origin = format!("http://{addr}");
    let metadata = {
        let origin = origin.clone();
        metadata(&origin)
    };
    let handle = spawn_http(listener, 2, move |line| {
        if line.starts_with("POST /device-pair/request ") {
            http_body(
                "400 Bad Request",
                "application/json",
                r#"{"error":"linux_read_denied"}"#,
            )
        } else if line.starts_with("GET /.well-known/oauth-protected-resource ") {
            http_body("200 OK", "application/json", &metadata)
        } else {
            http_body("404 Not Found", "text/plain", "")
        }
    });
    let status = probe_with(&plain_client(), &origin).await.unwrap();
    handle.join().unwrap();
    status
}

#[tokio::test]
async fn probe_requires_matching_public_origin() {
    let ok = probe_against(|origin| {
        format!(r#"{{"resource":"{origin}/mcp","authorization_servers":["{origin}"]}}"#)
    })
    .await;
    assert_eq!(ok, ServerCheck::Ok);
    let foreign = probe_against(|_| {
        r#"{"resource":"https://other.example/mcp","authorization_servers":["https://other.example"]}"#
            .to_string()
    })
    .await;
    assert_eq!(foreign, ServerCheck::NotKassentra);
    let missing = probe_against(|_| "{}".to_string()).await;
    assert_eq!(missing, ServerCheck::NotKassentra);
}
