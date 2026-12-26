//! Owner-local provisioning CLI. Secrets are written only to new private files.
use anyhow::Result;
use clap::{Parser, Subcommand};
use idc_gateway::store::{private_new, random_token, Store};
use std::{io::Write, path::PathBuf};
#[derive(Parser)]
struct Args {
    #[arg(long)]
    db: PathBuf,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Init,
    Issue {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        ttl: u64,
        #[arg(long)]
        code_file: PathBuf,
    },
    Revoke {
        #[arg(long)]
        id: String,
    },
}
fn main() -> Result<()> {
    let a = Args::parse();
    match a.command {
        Command::Init => {
            Store::init(&a.db)?;
        }
        Command::Issue {
            id,
            name,
            ttl,
            code_file,
        } => {
            let s = Store::existing(&a.db)?;
            let token = random_token()?;
            let mut f = private_new(&code_file)?;
            // If issuing fails, the new file stays empty; no usable code is leaked.
            s.issue(&id, &name, ttl, &token)?;
            writeln!(f, "{token}")?;
            f.sync_all()?;
        }
        Command::Revoke { id } => Store::existing(&a.db)?.revoke(&id)?,
    }
    Ok(())
}
