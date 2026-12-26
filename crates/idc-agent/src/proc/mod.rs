//! Процессы: кольцевой буфер, spool-файл, группы процессов и хранилище сессий.

pub mod manager;
pub mod ring;
pub mod spool;

pub use crate::tools::proc::SessionStore;
pub use manager::ProcHandle;
pub use ring::{ReadSlice, Ring};
pub use spool::{Spool, SpoolQuota};
