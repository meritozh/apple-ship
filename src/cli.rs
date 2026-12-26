use std::env;
use std::path::PathBuf;

use anyhow::Result;
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;

use crate::commands::{
    account, cert, ci, deploy, dev, device, profile, refresh, release, setup, ship,
};
use crate::config;
use crate::detect;
use crate::policy::{Channel, Kind, Platform};

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    let global_account = cli.account;
    let global_dir = cli
        .dir
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    match cli.command {
        Commands::Account { command } => match command {
            AccountCommands::Add {
                name,
                vault,
                issuer,
                key,
                key_id,
                team,
                no_verify,
            } => account::add(account::AddOptions {
                name,
                vault,
                issuer,
                key,
                key_id,
                team,
                no_verify,
            }),
            AccountCommands::List => account::list(),
            AccountCommands::Use { name } => account::use_account(&name),
            AccountCommands::Remove { name } => account::remove(&name),
        },
        Commands::Cert { command } => match command {
            CertCommands::List => cert::list(global_account.as_deref()),
            CertCommands::Import {
                path,
                password_stdin,
            } => cert::import(global_account.as_deref(), path, password_stdin),
            CertCommands::Sync {
                cert_type,
                create,
                install,
            } => cert::sync(cert::SyncOptions {
                account: global_account,
                cert_type,
                create,
                install,
            }),
            CertCommands::Revoke { id } => cert::revoke(global_account.as_deref(), &id),
        },
        Commands::Device { command } => match command {
            DeviceCommands::List => device::list(global_account.as_deref()),
            DeviceCommands::Add { udid, name } => {
                device::add(global_account.as_deref(), udid, name)
            }
        },
        Commands::Profile { command } => match command {
            ProfileCommands::List { platform } => {
                profile::list(global_account.as_deref(), platform)
            }
            ProfileCommands::Sync {
                platform,
                channel,
                bundle_id,
                name,
                kind,
                install,
                create_cert,
                force,
            } => profile::sync(profile::SyncOptions {
                account: global_account,
                dir: global_dir,
                platforms: platform,
                channel,
                bundle_id,
                app_name: name,
                kind,
                install,
                create_cert,
                force,
            }),
        },
        Commands::Dev {
            platform,
            no_hooks,
            args,
        } => dev::run(dev::DevOptions {
            account: global_account,
            dir: global_dir,
            platform,
            no_hooks,
            args,
        }),
        Commands::Deploy {
            platform,
            device,
            kind,
            no_launch,
        } => deploy::run(deploy::DeployOptions {
            account: global_account,
            dir: global_dir,
            platforms: platform,
            device_query: device,
            kind,
            no_launch,
        }),
        Commands::Ship {
            platform,
            channel,
            kind,
            upload,
            no_sync,
            create_cert,
            bump_build,
        } => ship::run(ship::ShipOptions {
            account: global_account,
            dir: global_dir,
            platforms: platform,
            channel,
            kind,
            upload,
            sync: !no_sync,
            create_cert,
            bump_build,
        }),
        Commands::Setup {
            platform,
            channel,
            cert,
            vault_key,
            create_cert,
            clean,
            kind,
            password_stdin,
            apple_id,
            api_key,
            api_issuer,
        } => setup::run(setup::Options {
            account: global_account,
            dir: global_dir,
            platforms: platform,
            channel,
            cert,
            vault_key,
            create_cert,
            clean,
            kind,
            password_stdin,
            apple_id,
            api_key,
            api_issuer,
        }),
        Commands::Refresh {
            platform,
            kind,
            channel,
        } => refresh::run(platform, kind, channel, global_dir.as_deref()),
        Commands::Release { spec, kind } => release::run(&spec, kind, global_dir.as_deref()),
        Commands::Ci {
            platform,
            channel,
            kind,
            no_upload,
        } => ci::run(platform, channel, kind, !no_upload, global_dir.as_deref()),
        Commands::WarmCache { kind } => ci::warm_cache(kind, global_dir.as_deref()),
        Commands::NshVersion => {
            let cwd = env::current_dir()?;
            let app_dir = config::resolve_layout(&cwd, global_dir.as_deref())
                .map(|l| l.app_dir)
                .unwrap_or(cwd);
            if let Some(tag) = detect::detect_nsh_version(&app_dir) {
                println!("{tag}");
            }
            Ok(())
        }
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "apple-ship", &mut std::io::stdout());
            Ok(())
        }
    }
}

#[derive(Parser)]
#[command(
    name = "apple-ship",
    about = "Minimal Apple account, cert, profile, build, deploy, and CI shipping CLI for macOS & iOS",
    version
)]
struct Cli {
    /// Override the default Apple account name
    #[arg(long, global = true, env = "APPLE_SHIP_ACCOUNT")]
    account: Option<String>,
    /// Subdirectory containing the app inside the git repository (auto-detected if run inside it)
    #[arg(long, global = true, env = "APPLE_SHIP_DIR")]
    dir: Option<String>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Manage Apple developer accounts backed by private Git vaults
    Account {
        #[command(subcommand)]
        command: AccountCommands,
    },
    /// Manage signing certificates in the private vault & App Store Connect
    Cert {
        #[command(subcommand)]
        command: CertCommands,
    },
    /// Manage registered iOS devices & discover connected physical devices
    Device {
        #[command(subcommand)]
        command: DeviceCommands,
    },
    /// Manage Bundle IDs & provisioning profiles in the private vault & App Store Connect
    Profile {
        #[command(subcommand)]
        command: ProfileCommands,
    },
    /// Run an NSH app in development mode with hot reload (signed via the vault on macOS)
    Dev {
        /// Target platform (macos = AppKit host with vault signing, ios = iOS Simulator)
        #[arg(long, value_enum, default_value_t = Platform::MacOs)]
        platform: Platform,
        /// Skip running apple-ship.toml pre_build hooks
        #[arg(long)]
        no_hooks: bool,
        /// Extra arguments passed directly to `nsh run` (after `--`)
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Build, sign, install, and launch directly on a connected physical device (iOS or macOS)
    Deploy {
        /// Target platform (ios or macos; comma-separated for multiple, e.g. macos,ios)
        #[arg(long, value_enum, value_delimiter = ',', default_values_t = [Platform::Ios])]
        platform: Vec<Platform>,
        /// Target iOS device name, UDID, or CoreDevice identifier (auto-selected if omitted)
        #[arg(long)]
        device: Option<String>,
        /// Skip auto-detect and build for this kind
        #[arg(long, value_enum)]
        kind: Option<Kind>,
        /// Install onto the device without launching the app
        #[arg(long)]
        no_launch: bool,
    },
    /// Build, sign, package, and optionally upload/notarize locally using the vault
    Ship {
        /// Target platform (macos or ios; comma-separated for multiple, e.g. macos,ios)
        #[arg(long, value_enum, value_delimiter = ',', default_values_t = [Platform::MacOs])]
        platform: Vec<Platform>,
        /// Signing channel (developer-id, app-store, adhoc, development)
        #[arg(long, value_enum)]
        channel: Channel,
        /// Skip auto-detect and build for this kind
        #[arg(long, value_enum)]
        kind: Option<Kind>,
        /// Upload App Store builds (.pkg / .ipa) to App Store Connect / TestFlight
        #[arg(long)]
        upload: bool,
        /// Use existing Vault certs/profiles without contacting App Store Connect first
        #[arg(long)]
        no_sync: bool,
        /// Explicitly allow creating a new Developer ID certificate if none exists in the vault
        #[arg(long)]
        create_cert: bool,
        /// Increment the build number before packaging and persist it to version files
        #[arg(long, alias = "inc-build")]
        bump_build: bool,
    },
    /// Configure this repository's GitHub Actions shipping workflow
    Setup {
        /// Target platform (macos or ios; comma-separated for multiple, e.g. macos,ios)
        #[arg(long, value_enum, value_delimiter = ',', default_values_t = [Platform::MacOs])]
        platform: Vec<Platform>,
        /// Signing channel (developer-id, app-store, adhoc)
        #[arg(long, value_enum)]
        channel: Channel,
        /// Legacy mode: upload a local PKCS#12 file or folder instead of using the Git vault
        #[arg(long)]
        cert: Option<PathBuf>,
        /// Custom SSH private key file for CI read-only access to the private vault
        #[arg(long)]
        vault_key: Option<PathBuf>,
        /// Explicitly allow creating a new Developer ID certificate if missing from the vault
        #[arg(long)]
        create_cert: bool,
        /// Clean up legacy repo-level APPLE_* secrets, stale workflow files, and reset workflow channels
        #[arg(long)]
        clean: bool,
        /// Skip auto-detect and configure workflow for this kind
        #[arg(long, value_enum)]
        kind: Option<Kind>,
        /// Legacy mode: read the PKCS#12 password from stdin instead of prompting
        #[arg(long)]
        password_stdin: bool,
        /// Legacy mode: Apple ID email for notarytool (Developer ID)
        #[arg(long)]
        apple_id: Option<String>,
        /// Legacy mode: App Store Connect API key .p8
        #[arg(long)]
        api_key: Option<PathBuf>,
        /// Legacy mode: App Store Connect issuer UUID (with --api-key)
        #[arg(long)]
        api_issuer: Option<String>,
    },
    /// Regenerate shipping workflow without re-uploading secrets
    Refresh {
        /// Target platform (macos or ios; comma-separated for multiple, e.g. macos,ios)
        #[arg(long, value_enum, value_delimiter = ',', default_values_t = [Platform::MacOs])]
        platform: Vec<Platform>,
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
    /// Build, sign, notarize, or upload to App Store Connect. Only runs on GitHub Actions.
    Ci {
        /// Target platform (macos or ios; comma-separated for multiple, e.g. macos,ios)
        #[arg(long, value_enum, value_delimiter = ',', default_values_t = [Platform::MacOs])]
        platform: Vec<Platform>,
        #[arg(long, value_enum)]
        channel: Channel,
        /// Skip auto-detect and build for this kind
        #[arg(long, value_enum)]
        kind: Option<Kind>,
        /// Skip uploading App Store artifacts to App Store Connect
        #[arg(long)]
        no_upload: bool,
    },
    /// Build without signing to warm the default-branch Rust CI cache
    WarmCache {
        /// Skip auto-detect and build for this kind
        #[arg(long, value_enum)]
        kind: Option<Kind>,
    },
    /// Print the NSH CLI release tag (e.g. v0.8.0) matching this repo, if detected
    NshVersion,
    /// Generate shell completion script (defaults to zsh)
    Completions {
        /// Target shell (defaults to zsh)
        #[arg(value_enum, default_value_t = Shell::Zsh)]
        shell: Shell,
    },
}

#[derive(Subcommand)]
enum AccountCommands {
    /// Add an Apple developer account (clones an existing vault, or initializes an empty one)
    Add {
        /// Local account name (e.g. personal, work)
        name: String,
        /// Private Git repository URL used as the vault
        #[arg(long)]
        vault: String,
        /// App Store Connect Issuer UUID (required when initializing a new empty vault)
        #[arg(long)]
        issuer: Option<String>,
        /// App Store Connect API key .p8 file (required when initializing a new empty vault)
        #[arg(long)]
        key: Option<PathBuf>,
        /// App Store Connect Key ID (inferred from AuthKey_<ID>.p8 if omitted)
        #[arg(long)]
        key_id: Option<String>,
        /// 10-character Apple Team ID (required when initializing a new empty vault)
        #[arg(long)]
        team: Option<String>,
        /// Skip verifying credentials against App Store Connect API
        #[arg(long)]
        no_verify: bool,
    },
    /// List configured Apple accounts
    List,
    /// Set the default Apple account
    Use {
        /// Account name
        name: String,
    },
    /// Remove a local account entry (does not touch the remote vault)
    Remove {
        /// Account name
        name: String,
    },
}

#[derive(Subcommand)]
enum CertCommands {
    /// List certificates in the vault and App Store Connect
    List,
    /// Import an existing local .p12 certificate (with its password) into the private vault
    Import {
        /// Path to the .p12 file
        path: PathBuf,
        /// Read the .p12 password from stdin instead of prompting
        #[arg(long)]
        password_stdin: bool,
    },
    /// Ensure signing certificates exist in the vault (issues missing certs via ASC API)
    Sync {
        /// Which certificate type to sync
        #[arg(long = "type", value_enum, default_value_t = cert::CertTypeArg::All)]
        cert_type: cert::CertTypeArg,
        /// Explicitly allow creating a new Developer ID certificate (guarded by default)
        #[arg(long)]
        create: bool,
        /// Also install synced certificates into the local macOS login keychain (opt-in)
        #[arg(long)]
        install: bool,
    },
    /// Revoke a certificate in App Store Connect by its ASC ID (also removes it from the vault)
    Revoke {
        /// App Store Connect certificate ID (from `apple-ship cert list`)
        id: String,
    },
}

#[derive(Subcommand)]
enum DeviceCommands {
    /// List connected physical iOS devices and devices registered in App Store Connect
    List,
    /// Register an iOS device (auto-discovers connected devices if UDID is omitted)
    Add {
        /// Device UDID (omit to auto-register all available connected physical iOS devices)
        udid: Option<String>,
        /// Custom device display name (used when passing an explicit UDID)
        #[arg(long)]
        name: Option<String>,
    },
}

#[derive(Subcommand)]
enum ProfileCommands {
    /// List provisioning profiles in the vault and App Store Connect
    List {
        /// Filter by platform (macos or ios; comma-separated for multiple, e.g. macos,ios)
        #[arg(long, value_enum, value_delimiter = ',')]
        platform: Option<Vec<Platform>>,
    },
    /// Ensure Bundle ID and provisioning profile exist and are up to date in the vault
    Sync {
        /// Target platform (macos or ios; comma-separated for multiple, e.g. macos,ios)
        #[arg(long, value_enum, value_delimiter = ',', required = true)]
        platform: Vec<Platform>,
        /// Profile channel (development, adhoc, app-store)
        #[arg(long, value_enum)]
        channel: Channel,
        /// Explicit Bundle ID (auto-detected from current repo if omitted)
        #[arg(long)]
        bundle_id: Option<String>,
        /// App display name used if registering a new Bundle ID
        #[arg(long)]
        name: Option<String>,
        /// Skip auto-detect when resolving repo metadata
        #[arg(long, value_enum)]
        kind: Option<Kind>,
        /// Also copy the profile into Xcode's Provisioning Profiles directories
        #[arg(long)]
        install: bool,
        /// Explicitly allow creating a new Developer ID certificate if needed
        #[arg(long)]
        create_cert: bool,
        /// Force regenerating provisioning profile(s) even if an active one already exists
        #[arg(long)]
        force: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_empty_dir_flag() {
        let cli = Cli::try_parse_from(["apple-ship", "nsh-version", "--dir", ""]).unwrap();
        assert_eq!(cli.dir.as_deref(), Some(""));
    }

    #[test]
    fn ship_accepts_bump_build_and_alias() {
        let cli = Cli::try_parse_from([
            "apple-ship",
            "ship",
            "--platform",
            "ios",
            "--channel",
            "app-store",
            "--upload",
            "--bump-build",
        ])
        .unwrap();
        match cli.command {
            Commands::Ship {
                platform,
                bump_build,
                ..
            } => {
                assert_eq!(platform, vec![Platform::Ios]);
                assert!(bump_build);
            }
            _ => panic!("expected Ship command"),
        }

        let cli_alias = Cli::try_parse_from([
            "apple-ship",
            "ship",
            "--platform",
            "ios",
            "--channel",
            "app-store",
            "--inc-build",
        ])
        .unwrap();
        match cli_alias.command {
            Commands::Ship { bump_build, .. } => assert!(bump_build),
            _ => panic!("expected Ship command"),
        }
    }

    #[test]
    fn parses_comma_separated_platforms_across_commands() {
        let cli = Cli::try_parse_from([
            "apple-ship",
            "ship",
            "--platform=macos,ios",
            "--channel",
            "app-store",
            "--upload",
        ])
        .unwrap();
        match cli.command {
            Commands::Ship { platform, .. } => {
                assert_eq!(platform, vec![Platform::MacOs, Platform::Ios]);
            }
            _ => panic!("expected Ship command"),
        }

        let cli = Cli::try_parse_from(["apple-ship", "deploy", "--platform=ios,macos"]).unwrap();
        match cli.command {
            Commands::Deploy { platform, .. } => {
                assert_eq!(platform, vec![Platform::Ios, Platform::MacOs]);
            }
            _ => panic!("expected Deploy command"),
        }

        let cli = Cli::try_parse_from([
            "apple-ship",
            "setup",
            "--platform",
            "macos,ios",
            "--channel",
            "app-store",
        ])
        .unwrap();
        match cli.command {
            Commands::Setup { platform, .. } => {
                assert_eq!(platform, vec![Platform::MacOs, Platform::Ios]);
            }
            _ => panic!("expected Setup command"),
        }

        let cli = Cli::try_parse_from(["apple-ship", "refresh", "--platform=macos,ios"]).unwrap();
        match cli.command {
            Commands::Refresh { platform, .. } => {
                assert_eq!(platform, vec![Platform::MacOs, Platform::Ios]);
            }
            _ => panic!("expected Refresh command"),
        }

        let cli = Cli::try_parse_from([
            "apple-ship",
            "ci",
            "--platform=macos,ios",
            "--channel",
            "app-store",
        ])
        .unwrap();
        match cli.command {
            Commands::Ci { platform, .. } => {
                assert_eq!(platform, vec![Platform::MacOs, Platform::Ios]);
            }
            _ => panic!("expected Ci command"),
        }

        let cli = Cli::try_parse_from([
            "apple-ship",
            "profile",
            "sync",
            "--platform=macos,ios",
            "--channel",
            "app-store",
        ])
        .unwrap();
        match cli.command {
            Commands::Profile {
                command: ProfileCommands::Sync { platform, .. },
            } => {
                assert_eq!(platform, vec![Platform::MacOs, Platform::Ios]);
            }
            _ => panic!("expected Profile Sync command"),
        }

        let cli =
            Cli::try_parse_from(["apple-ship", "profile", "list", "--platform=macos,ios"]).unwrap();
        match cli.command {
            Commands::Profile {
                command: ProfileCommands::List { platform },
            } => {
                assert_eq!(platform, Some(vec![Platform::MacOs, Platform::Ios]));
            }
            _ => panic!("expected Profile List command"),
        }
    }

    #[test]
    fn default_platforms_and_repeated_flags_work() {
        let ship_default =
            Cli::try_parse_from(["apple-ship", "ship", "--channel", "developer-id"]).unwrap();
        match ship_default.command {
            Commands::Ship { platform, .. } => assert_eq!(platform, vec![Platform::MacOs]),
            _ => panic!("expected Ship command"),
        }

        let deploy_default = Cli::try_parse_from(["apple-ship", "deploy"]).unwrap();
        match deploy_default.command {
            Commands::Deploy { platform, .. } => assert_eq!(platform, vec![Platform::Ios]),
            _ => panic!("expected Deploy command"),
        }

        let repeated = Cli::try_parse_from([
            "apple-ship",
            "ship",
            "--platform",
            "macos",
            "--platform",
            "ios",
            "--channel",
            "app-store",
        ])
        .unwrap();
        match repeated.command {
            Commands::Ship { platform, .. } => {
                assert_eq!(platform, vec![Platform::MacOs, Platform::Ios]);
            }
            _ => panic!("expected Ship command"),
        }

        // profile sync still requires --platform
        assert!(
            Cli::try_parse_from(["apple-ship", "profile", "sync", "--channel", "app-store"])
                .is_err()
        );
        // invalid / empty --platform values are rejected
        assert!(Cli::try_parse_from([
            "apple-ship",
            "ship",
            "--platform=",
            "--channel",
            "app-store"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "apple-ship",
            "ship",
            "--platform=macos,invalid",
            "--channel",
            "app-store"
        ])
        .is_err());
    }
}
