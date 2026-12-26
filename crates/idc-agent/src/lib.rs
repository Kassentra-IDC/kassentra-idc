//! Библиотечная часть `idc-agent`: контекст инструментов, процессы, реестр
//! инструментов, диспетчер, MCP-сервер и конфигурация.

pub mod config;
pub mod ctx;
pub mod desktop_win;
pub mod device;
pub mod dispatch;
pub mod mcp;
pub mod proc;
pub mod stop;
pub mod tools;
