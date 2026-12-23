use std::{fs, path::PathBuf};

use clap::{Parser, Subcommand};
use serde::Deserialize;
use tracing::info;

#[derive(Debug, Parser)]
#[command(author, version, about)]
struct Cli {
    #[arg(
        short,
        long,
        env = "NETWORK_MONITOR_CONFIG",
        default_value = "config.toml"
    )]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    ValidateConfig,
    Run,
    Quarantine {
        #[arg(long)]
        target: String,
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Debug, Deserialize)]
struct Config {
    #[serde(default = "default_interface")]
    interface: String,
    #[serde(default)]
    blocked_countries: Vec<String>,
}

fn default_interface() -> String {
    "auto".to_owned()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter("network_monitor=info")
        .init();
    let cli = Cli::parse();
    let config = load_config(&cli.config)?;

    match cli.command {
        Command::ValidateConfig => {
            println!("configuration is valid (interface: {})", config.interface);
        }
        Command::Run => {
            info!(interface = %config.interface, countries = ?config.blocked_countries, "monitor ready");
            tokio::signal::ctrl_c().await?;
        }
        Command::Quarantine { target, apply } => {
            let plan = quarantine::build_plan(&target)?;
            if apply {
                return Err(
                    "--apply is reserved until privileged rule application is explicitly enabled"
                        .into(),
                );
            }
            println!("{}", plan.render());
        }
    }
    Ok(())
}

fn load_config(path: &PathBuf) -> Result<Config, Box<dyn std::error::Error>> {
    let contents = fs::read_to_string(path)?;
    Ok(toml::from_str(&contents)?)
}
