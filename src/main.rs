use std::{io::Write, path::PathBuf};

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use ipnet::IpNet;
use miki::{
    config::{Config, Interface, Transport, Windows},
    identity, transport, tunnel,
};
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "miki", version, about = "A peer-to-peer IP tunnel over Iroh")]
struct Cli {
    #[arg(short, long, global = true, default_value = "miki.toml")]
    config: PathBuf,
    /// Automatically create and configure a Wintun adapter on Windows.
    #[arg(long, global = true)]
    auto_wintun: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Create a TOML configuration and private identity; never overwrite existing files.
    Init {
        #[arg(long, default_value = "10.42.0.1/32")]
        address: IpNet,
        #[arg(long, default_value = "miki0")]
        name: String,
    },
    /// Generate an identity file and print its public endpoint ID.
    Keygen {
        #[arg(long, default_value = "miki.key")]
        out: PathBuf,
    },
    /// Print the public endpoint ID from the configured identity.
    Id,
    /// Validate configuration and identity without changing the network.
    Check,
    /// Create the TUN device and run the IP tunnel (the default command).
    Run,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("miki=info,iroh=warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    match cli.command.unwrap_or(Command::Run) {
        Command::Init { address, name } => {
            let key_path = cli.config.with_extension("key");
            ensure!(
                key_path != cli.config,
                "configuration path must not end in .key"
            );
            ensure!(
                !cli.config.exists(),
                "{} already exists",
                cli.config.display()
            );
            let config = Config {
                secret_key_file: key_path
                    .file_name()
                    .context("configuration path must name a file")?
                    .into(),
                interface: Interface {
                    name,
                    addresses: vec![address],
                    mtu: 1500,
                    dynamic_mtu: true,
                    manage_routes: true,
                },
                transport: Transport::default(),
                relay: Some(miki::relay::Settings::default()),
                relays: Vec::new(),
                windows: Windows {
                    auto_setup: cli.auto_wintun || cfg!(windows),
                    wintun_dll: None,
                },
                peers: Vec::new(),
            };
            config.validate()?;
            let mut text = toml::to_string_pretty(&config)?;
            text.push_str("\n# Add one section per remote peer; exchange public endpoint IDs, never secret keys.\n# [[peers]]\n# name = \"other\"\n# endpoint_id = \"REPLACE_WITH_OTHER_NODES_ID\"\n# allowed_ips = [\"10.42.0.2/32\"]\n# connect = \"auto\" # active initiates; passive only accepts\n# direct_addresses = [\"192.0.2.2:4433\"] # optional; Iroh can discover peers\n");
            let key = identity::generate(&key_path)?;
            let mut file = identity::create_new_file(&cli.config)?;
            file.write_all(text.as_bytes())
                .context("write TOML configuration")?;
            file.sync_all().context("save TOML configuration")?;
            println!(
                "Created {} and {}\nEndpoint ID: {}",
                cli.config.display(),
                key_path.display(),
                key.public()
            );
        }
        Command::Keygen { out } => println!("{}", identity::generate(&out)?.public()),
        command => {
            let mut config = Config::load(&cli.config)?;
            if cli.auto_wintun {
                config.windows.auto_setup = true;
            }
            let key = identity::load(&config.secret_key_file)?;
            config.validate_identity(key.public())?;
            match command {
                Command::Id => println!("{}", key.public()),
                Command::Check => println!(
                    "Configuration valid: {} peer(s), endpoint {}",
                    config.peers.len(),
                    key.public()
                ),
                Command::Run => {
                    let mut device = tunnel::create(&config).await?;
                    let endpoint = transport::bind(&config, key).await?;
                    info!(endpoint_id = %endpoint.id(), addresses = ?endpoint.bound_sockets(), "miki started");
                    if config.peers.is_empty() {
                        tracing::warn!(
                            "no peers configured; add [[peers]] sections to exchange packets"
                        );
                    }
                    let (out_tx, out_rx) = mpsc::channel(transport::QUEUE_SIZE);
                    let (in_tx, in_rx) = mpsc::channel(transport::QUEUE_SIZE);
                    let (mtu_tx, mtu_rx) = watch::channel(config.interface.initial_mtu());
                    let mut tasks = JoinSet::new();
                    tasks.spawn(transport::run(
                        endpoint.clone(),
                        config.peers.clone(),
                        config.interface.mtu,
                        out_rx,
                        in_tx,
                        Some(mtu_tx),
                    ));
                    let result = tokio::select! {
                        result = tunnel::pump(&mut device, &config, out_tx, in_rx, mtu_rx) => result,
                        result = tasks.join_next() => result.expect("transport task exists").context("transport task failed").and_then(|result| result),
                        result = shutdown() => result,
                    };
                    info!("shutting down");
                    tasks.shutdown().await;
                    endpoint.close().await;
                    drop(device);
                    result?;
                }
                _ => unreachable!(),
            }
        }
    }
    Ok(())
}

async fn shutdown() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).context("install SIGTERM handler")?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result.context("wait for SIGINT")?,
            _ = terminate.recv() => {},
        }
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_break, ctrl_close, ctrl_shutdown};
        let mut interrupt = ctrl_break().context("install Ctrl+Break handler")?;
        let mut close = ctrl_close().context("install console close handler")?;
        let mut shutdown = ctrl_shutdown().context("install Windows shutdown handler")?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result.context("wait for Ctrl+C")?,
            _ = interrupt.recv() => {},
            _ = close.recv() => {},
            _ = shutdown.recv() => {},
        }
    }
    #[cfg(not(any(unix, windows)))]
    tokio::signal::ctrl_c()
        .await
        .context("wait for shutdown signal")?;
    Ok(())
}
