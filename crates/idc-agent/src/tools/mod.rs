//! Реестр инструментов и общий трейт.

use futures::future::BoxFuture;
use idc_core::error::Result;
use idc_core::tool::ToolSpec;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::ctx::ToolCtx;

pub mod fs;
pub mod proc;
pub mod sys;

pub trait Tool: Send + Sync {
    fn spec(&self) -> ToolSpec;
    fn call<'a>(
        &'a self,
        args: &'a Value,
        ctx: &'a ToolCtx,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<Value>>;
}

pub struct Registry {
    tools: Vec<Box<dyn Tool>>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    pub fn new() -> Self {
        Self { tools: Vec::new() }
    }

    pub fn register(&mut self, tool: Box<dyn Tool>) {
        self.tools.push(tool);
    }

    pub fn get(&self, name: &str) -> Option<&dyn Tool> {
        self.tools
            .iter()
            .find(|t| t.spec().name == name)
            .map(|t| t.as_ref())
    }

    pub fn specs(&self) -> Vec<ToolSpec> {
        self.tools.iter().map(|t| t.spec()).collect()
    }
}

pub fn default_registry() -> Registry {
    let mut r = Registry::new();
    fs::register(&mut r);
    proc::register(&mut r);
    sys::register(&mut r);
    r
}
