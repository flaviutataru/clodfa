//! `clodfa-proxy`: run the shield in front of a web server.

use clap::Parser;
use clodfa_proxy::config::FileConfig;
use clodfa_proxy::Server;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "clodfa-proxy",
    version,
    about = "Clodfa shield in front of your web server (HTTP/1.1 reverse proxy)",
    after_help = "Example:\n  clodfa-proxy --upstream http://127.0.0.1:8000 --listen 0.0.0.0:8080\n\nFlags override the values in --config."
)]
struct Cli {
    /// YAML config file (see the crate README for every setting).
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Address and port to listen on, e.g. 0.0.0.0:8080.
    #[arg(long)]
    listen: Option<String>,
    /// Your real web server, e.g. http://127.0.0.1:8000.
    #[arg(long)]
    upstream: Option<String>,
    /// A proxy whose X-Forwarded-For is believed (IP or CIDR). Repeat for several.
    #[arg(long = "trusted-proxy")]
    trusted_proxies: Vec<String>,
    /// Proof-of-work difficulty in leading zero bits (default 16).
    #[arg(long)]
    difficulty: Option<u32>,
    /// Requests per second allowed per client (default 10).
    #[arg(long)]
    rate: Option<f64>,
    /// Burst allowed above the rate (default 40).
    #[arg(long)]
    burst: Option<f64>,
    /// Check the configuration and exit without starting.
    #[arg(long)]
    check: bool,
}

fn build(cli: &Cli) -> Result<clodfa_proxy::config::Settings, String> {
    let mut f = match &cli.config {
        Some(p) => FileConfig::load(p).map_err(|e| e.to_string())?,
        None => FileConfig::default(),
    };
    if let Some(v) = &cli.listen {
        f.listen = v.clone();
    }
    if let Some(v) = &cli.upstream {
        f.upstream = v.clone();
    }
    if !cli.trusted_proxies.is_empty() {
        f.trusted_proxies = cli.trusted_proxies.clone();
    }
    if let Some(v) = cli.difficulty {
        f.difficulty = v;
    }
    if let Some(v) = cli.rate {
        f.rate = v;
    }
    if let Some(v) = cli.burst {
        f.burst = v;
    }
    f.validate().map_err(|e| e.to_string())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let settings = match build(&cli) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("clodfa-proxy: configuration problem: {e}");
            return ExitCode::from(2);
        }
    };
    if cli.check {
        println!("Configuration OK.");
        return ExitCode::SUCCESS;
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("clodfa-proxy: could not start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    rt.block_on(async {
        let listen = settings.listen;
        let upstream = settings.upstream.clone();
        let server = match Server::bind(settings).await {
            Ok(s) => s,
            Err(e) => {
                eprintln!(
                    "clodfa-proxy: could not listen on {listen}: {e}. Is another program using this port, or does it need root (ports below 1024)?"
                );
                return ExitCode::FAILURE;
            }
        };
        eprintln!("clodfa-proxy: listening on {listen}, protecting {upstream}");
        server
            .run(async {
                let _ = tokio::signal::ctrl_c().await;
                eprintln!("clodfa-proxy: stopping (finishing open requests)");
            })
            .await;
        ExitCode::SUCCESS
    })
}
