#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use dyndns_rfc2136::auth::AuthDb;
use dyndns_rfc2136::config::{Config, ProbeTsigSecrets, Secrets};
use dyndns_rfc2136::dns::Rfc2136Writer;
use dyndns_rfc2136::http::App;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Debug, Parser)]
#[command(version, about)]
struct Arguments {
    #[command(subcommand)]
    command: Option<Command>,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    secrets: Option<PathBuf>,
    #[arg(long)]
    tsig_secrets: Option<PathBuf>,
    #[arg(long)]
    credentials_secrets: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Validate a build-time plan file without host privileges or network access.
    ValidatePlan {
        #[arg(long)]
        kind: String,
        #[arg(long)]
        plan: PathBuf,
    },
}

fn validate_plan(kind: &str, plan: &std::path::Path) -> ExitCode {
    let result = match kind {
        "dyndns-bridge" | "config" => Config::load(plan).map(|_| ()),
        "probe-tsig" => ProbeTsigSecrets::load_for_build_validation(plan).map(|_| ()),
        other => {
            eprintln!("dyndns-rfc2136: unknown plan kind '{other}'");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("dyndns-rfc2136: invalid {kind} plan: {error}");
            ExitCode::from(2)
        }
    }
}

#[tokio::main]
async fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let arguments = Arguments::parse();
    if let Some(Command::ValidatePlan { kind, plan }) = arguments.command {
        return Ok(validate_plan(&kind, &plan));
    }

    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_target(false)
        .without_time()
        .init();

    let Some(config_path) = arguments.config else {
        return Err("--config is required when starting the server".into());
    };
    let config = Config::load(&config_path)?;
    let secrets = match (
        arguments.secrets,
        arguments.tsig_secrets,
        arguments.credentials_secrets,
    ) {
        (Some(path), None, None) => Secrets::load(&path, &config)?,
        (None, Some(tsig), Some(creds)) => Secrets::load_split(&tsig, &creds, &config)?,
        _ => {
            return Err(
                "provide either --secrets <path> or both --tsig-secrets <path> and --credentials-secrets <path>"
                    .into(),
            );
        }
    };
    let auth = AuthDb::new(&secrets.credentials);
    let dns = Rfc2136Writer::new(config.dns_server, &secrets.tsig, config.ttl)?;
    let app = Arc::new(App::new(&config, auth, dns)?);
    drop(secrets);
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        result = dyndns_rfc2136::tls::serve(&config, app) => result?,
        result = tokio::signal::ctrl_c() => result?,
        _ = terminate.recv() => {}
    }
    Ok(ExitCode::SUCCESS)
}
