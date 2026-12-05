use std::env;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::commands::{ci, refresh, release, setup};
use crate::config;
use crate::detect;
use crate::policy::{Channel, Kind};

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Setup {
            channel,
            cert,
            kind,
            password_stdin,
            apple_id,
            api_key,
            api_issuer,
        } => setup::run(setup::Options {
            channel,
            cert,
            kind,
            password_stdin,
            apple_id,
            api_key,
            api_issuer,
        }),
        Commands::Refresh { kind, channel } => refresh::run(kind, channel),
        Commands::Release { spec, kind } => release::run(&spec, kind),
        Commands::Ci { channel, kind } => ci::run(channel, kind),
        Commands::WarmCache { kind } => ci::warm_cache(kind),
        Commands::NshVersion => {
            let cwd = env::current_dir()?;
            let root = config::find_root(&cwd).unwrap_or(cwd);
            if let Some(tag) = detect::detect_nsh_version(&root) {
                println!("{tag}");
            }
            Ok(())
        }
    }
}

#[derive(Parser)]
#[command(
    name = "apple-ship",
    about = "One-command GitHub Actions CI setup for shipping a macOS app",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Configure this repository's GitHub Actions shipping workflow
    Setup {
        /// developer-id (direct distribution) or app-store
        #[arg(long, value_enum)]
        channel: Channel,
        /// PKCS#12 file, or a folder of .cer/.p12 files (channel selects the matching cert)
        #[arg(long)]
        cert: PathBuf,
        /// Skip auto-detect and configure workflow for this kind
        #[arg(long, value_enum)]
        kind: Option<Kind>,
        /// Read the PKCS#12 password from stdin instead of prompting
        #[arg(long)]
        password_stdin: bool,
        /// Apple ID email for notarytool (Developer ID). Prompted if omitted.
        #[arg(long)]
        apple_id: Option<String>,
        /// App Store Connect API key .p8 (alternative to Apple ID)
        #[arg(long)]
        api_key: Option<PathBuf>,
        /// App Store Connect issuer UUID (with --api-key)
        #[arg(long)]
        api_issuer: Option<String>,
    },
    /// Regenerate .github/workflows/macos-ship.yml without re-uploading secrets
    Refresh {
        /// Skip auto-detect and configure workflow for this kind
        #[arg(long, value_enum)]
        kind: Option<Kind>,
        /// Ensure this signing channel is included in the workflow
        #[arg(long, value_enum)]
        channel: Option<Channel>,
    },
    /// Bump version, commit, tag, and push to trigger CI
    Release {
        /// vX.Y.Z, or major / minor / patch
        spec: String,
        /// Skip auto-detect and release for this kind
        #[arg(long, value_enum)]
        kind: Option<Kind>,
    },
    /// Build, sign, and notarize. Only runs on GitHub Actions.
    Ci {
        #[arg(long, value_enum)]
        channel: Channel,
        /// Skip auto-detect and build for this kind
        #[arg(long, value_enum)]
        kind: Option<Kind>,
    },
    /// Build without signing to warm the default-branch Rust CI cache
    WarmCache {
        /// Skip auto-detect and build for this kind
        #[arg(long, value_enum)]
        kind: Option<Kind>,
    },
    /// Print the NSH CLI release tag (e.g. v0.8.0) matching this repo, if detected
    NshVersion,
}
