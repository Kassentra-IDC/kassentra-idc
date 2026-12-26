use std::{env, fs, path::PathBuf, process::Command};
fn main() {
    for var in ["IDC_SETUP_PAYLOAD", "IDC_SETUP_VERSION"] {
        println!("cargo:rerun-if-env-changed={var}");
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("payload");
    let mut hash = String::new();
    if let Some(src) = env::var_os("IDC_SETUP_PAYLOAD").filter(|s| !s.is_empty()) {
        let path = PathBuf::from(src);
        println!("cargo:rerun-if-changed={}", path.display());
        fs::copy(path, &out).expect("IDC_SETUP_PAYLOAD");
        let output = if cfg!(windows) {
            Command::new("certutil.exe")
                .arg("-hashfile")
                .arg(&out)
                .arg("SHA256")
                .output()
        } else {
            Command::new("sha256sum").arg(&out).output()
        }
        .expect("SHA-256");
        assert!(output.status.success());
        hash = String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .find(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .expect("SHA-256")
            .to_ascii_lowercase();
    } else {
        fs::write(out, []).unwrap();
    }
    let version =
        env::var("IDC_SETUP_VERSION").unwrap_or_else(|_| env!("CARGO_PKG_VERSION").into());
    assert!(!version.is_empty() && version.len() <= 100 && !version.chars().any(char::is_control));
    println!("cargo:rustc-env=SETUP_VERSION={version}");
    println!("cargo:rustc-env=SETUP_HASH={hash}");
}
