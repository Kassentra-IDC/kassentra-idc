//! Kassentra IDC device service (Rust). See README.md for module ownership.
pub mod agents;
pub mod awake;
pub mod bridge;
#[cfg(target_os = "linux")]
pub mod desktop_linux;
pub mod extra;
pub mod health;
pub mod owner;
pub mod pairing;
pub mod platform;
pub mod shift;
pub mod terminal;
pub mod transport;
pub mod wsdir;
