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
    #[serde(default)]
    notify: Option<notify::NtfyConfig>,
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
            println!(
                "configuration is valid (interface: {}, ntfy: {})",
                config.interface,
                if config.notify.is_some() {
                    "configured"
                } else {
                    "disabled"
                }
            );
        }
        Command::Run => {
            info!(
                interface = %config.interface,
                countries = ?config.blocked_countries,
                ntfy_configured = config.notify.is_some(),
                "monitor ready"
            );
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_interface_is_auto() {
        assert_eq!(default_interface(), "auto");
    }

    #[test]
    fn config_can_be_loaded_from_toml() {
        let path = std::env::temp_dir().join("network-monitor-config.toml");
        fs::write(
            &path,
            "interface = \"eth0\"\nblocked_countries = [\"CN\"]\n",
        )
        .unwrap();
        let config = load_config(&path).unwrap();
        assert_eq!(config.interface, "eth0");
        assert_eq!(config.blocked_countries, ["CN"]);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn missing_config_is_an_error() {
        assert!(load_config(&PathBuf::from("/definitely/missing.toml")).is_err());
    }
}
