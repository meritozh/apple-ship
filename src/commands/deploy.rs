use std::env;
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::account;
use crate::bundle::{self, AscKeyCreds, SigningContext};
use crate::cert::CertRole;
use crate::commands::{cert, device as cmd_device, profile};
use crate::config;
use crate::detect;
use crate::device;
use crate::macos::TempKeychain;
use crate::manifest::ProjectManifest;
use crate::policy::{self, Channel, Kind, Platform};
use crate::vault::VaultProfile;

pub struct DeployOptions {
    pub account: Option<String>,
    pub dir: Option<std::path::PathBuf>,
    pub platforms: Vec<Platform>,
    pub device_query: Option<String>,
    pub kind: Option<Kind>,
    pub no_launch: bool,
}

pub fn run(opts: DeployOptions) -> Result<()> {
    let platforms = policy::normalize_platforms(opts.platforms);
    if platforms.is_empty() {
        bail!("at least one --platform must be specified");
    }

    let cwd = env::current_dir()?;
    let layout = config::resolve_layout(&cwd, opts.dir.as_deref())?;
    let root = layout.app_dir;
    let kind = match opts.kind {
        Some(k) => k,
        None => detect::detect_kind(&root)?,
    };

    let (_acc_name, vault) = account::open_vault(opts.account.as_deref())?;
    let manifest = vault.read_manifest()?;
    let p8_pem = vault.read_api_key_p8()?;
    let asc = vault.asc_client()?;
    let cfg = detect::resolve_config(&root, kind, &manifest.team_id)?;
    let project_manifest = ProjectManifest::load(&root)?;

    // 1. If deploying to iOS, discover, select, and register the target physical device up front
    //    so missing/unpaired devices fail fast before building any platform.
    let ios_target = if platforms.contains(&Platform::Ios) {
        let physical = device::list_physical_ios_devices()?;
        let target = device::select_device(&physical, opts.device_query.as_deref())?;
        println!(
            "device    {} ({})  [{}]",
            target.name,
            target.udid,
            target.model.as_deref().unwrap_or("iOS")
        );
        let (_asc_dev, newly_registered) = cmd_device::ensure_device_registered(&asc, &target)?;
        if newly_registered {
            println!("asc       registered device {}", target.name);
        }
        Some(target)
    } else {
        None
    };

    // 2. Ensure Apple Development cert & required development profiles are synced in Vault.
    let synced_cert = cert::ensure_cert_in_vault(&vault, &asc, CertRole::AppleDevelopment, false)?;
    let mut platform_profiles: Vec<(Platform, Vec<VaultProfile>)> =
        Vec::with_capacity(platforms.len());
    for &platform in &platforms {
        let synced_profiles = match platform {
            Platform::Ios => profile::ensure_all_profiles_in_vault(
                &vault,
                &asc,
                Platform::Ios,
                Channel::Development,
                &cfg,
                &project_manifest,
                false,
                false,
            )?,
            Platform::MacOs => {
                if project_manifest.needs_direct_profile() {
                    profile::ensure_all_profiles_in_vault(
                        &vault,
                        &asc,
                        Platform::MacOs,
                        Channel::Development,
                        &cfg,
                        &project_manifest,
                        false,
                        false,
                    )?
                } else {
                    Vec::new()
                }
            }
        };
        platform_profiles.push((platform, synced_profiles));
    }

    // 3. Import signing cert into a disposable temp keychain (never modifies login.keychain).
    let keychain = TempKeychain::create()?;
    crate::commands::ship::import_vault_cert(&keychain, &synced_cert.vault_cert)?;
    let app_identity = keychain
        .find_identity("Apple Development:", &manifest.team_id)
        .unwrap_or_else(|_| synced_cert.vault_cert.meta.common_name.clone());
    let asc_key = AscKeyCreds {
        key_id: manifest.api_key_id,
        issuer_id: manifest.issuer_id,
        p8_pem,
    };

    let multi = platform_profiles.len() > 1;
    for (platform, synced_profiles) in platform_profiles {
        let ctx = SigningContext {
            keychain: &keychain,
            team_id: &manifest.team_id,
            app_identity: app_identity.clone(),
            installer_identity: None,
            profiles: synced_profiles,
            asc_key: Some(asc_key.clone()),
        };

        match platform {
            Platform::Ios => {
                let target = ios_target
                    .as_ref()
                    .expect("iOS target was resolved up front");
                println!(
                    "building  {} ({}, ios development)...",
                    cfg.product_name, cfg.kind
                );
                let artifact =
                    bundle::build_for_deploy(&root, &cfg, Platform::Ios, &ctx, &project_manifest)
                        .with_context(|| {
                        if multi {
                            "failed to build for platform `ios`".to_string()
                        } else {
                            "failed to build iOS app for deploy".to_string()
                        }
                    })?;
                println!("artifact  {}", artifact.display());

                println!("install   installing onto {}...", target.name);
                device::install_app(target, &artifact)?;

                if !opts.no_launch {
                    println!("launch    starting {}...", cfg.bundle_id);
                    device::launch_app(target, &cfg.bundle_id)?;
                }
                println!("ok        deployed {} to {}", cfg.product_name, target.name);
            }
            Platform::MacOs => {
                println!(
                    "building  {} ({}, macos development)...",
                    cfg.product_name, cfg.kind
                );
                let app =
                    bundle::build_for_deploy(&root, &cfg, Platform::MacOs, &ctx, &project_manifest)
                        .with_context(|| {
                            if multi {
                                "failed to build for platform `macos`".to_string()
                            } else {
                                "failed to build macOS app for deploy".to_string()
                            }
                        })?;
                println!("artifact  {}", app.display());

                if !opts.no_launch {
                    let status = Command::new("open")
                        .arg(&app)
                        .status()
                        .context("failed to run `open`")?;
                    if !status.success() {
                        bail!("failed to launch {}", app.display());
                    }
                }
                println!("ok        deployed {}", app.display());
            }
        }
    }
    Ok(())
}
