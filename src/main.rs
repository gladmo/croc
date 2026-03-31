//! croc — easily and securely send things from one computer to another.
//!
//! # Subcommands
//! - `croc send <file>…`    — send one or more files
//! - `croc receive <code>`  — receive files with the given code phrase
//! - `croc relay`           — run a relay server

use croc::{receiver, relay, sender};

use anyhow::Result;
use clap::{Parser, Subcommand};

/// Default public relay address.
const DEFAULT_RELAY: &str = "croc.schollz.com:9009";

#[derive(Parser)]
#[command(
    name = "croc",
    version,
    about = "Easily and securely send things from one computer to another"
)]
struct Cli {
    /// Relay server address (host:port).
    #[arg(long, default_value = DEFAULT_RELAY)]
    relay: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Send one or more files.
    Send {
        /// File(s) to send.
        #[arg(required = true)]
        files: Vec<std::path::PathBuf>,

        /// Use a custom code phrase instead of a generated one.
        #[arg(long)]
        code: Option<String>,
    },

    /// Receive files using the code phrase shown by the sender.
    Receive {
        /// Code phrase displayed by the sender.
        code: String,
    },

    /// Start a relay server.
    Relay {
        /// TCP port to listen on.
        #[arg(long, default_value_t = 9009)]
        port: u16,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Send { files, code } => {
            sender::send(&cli.relay, files, code).await?;
        }
        Commands::Receive { code } => {
            receiver::receive(&cli.relay, &code, std::path::Path::new(".")).await?;
        }
        Commands::Relay { port } => {
            relay::run(port).await?;
        }
    }

    Ok(())
}
