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
use crate::policy::{Channel, Kind, Platform};

pub struct DeployOptions {
    pub account: Option<String>,
    pub dir: Option<std::path::PathBuf>,
    pub platform: Platform,
    pub device_query: Option<String>,
    pub kind: Option<Kind>,
    pub no_launch: bool,
}

pub fn run(opts: DeployOptions) -> Result<()> {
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

    match opts.platform {
        Platform::Ios => {
            // 1. Discover and select a connected physical iOS device.
            let physical = device::list_physical_ios_devices()?;
            let target = device::select_device(&physical, opts.device_query.as_deref())?;
            println!(
                "device    {} ({})  [{}]",
                target.name,
                target.udid,
                target.model.as_deref().unwrap_or("iOS")
            );

            // 2. Ensure the device is registered in App Store Connect.
            let (_asc_dev, newly_registered) = cmd_device::ensure_device_registered(&asc, &target)?;
            if newly_registered {
                println!("asc       registered device {}", target.name);
            }

            // 3. Ensure Apple Development cert & IOS_APP_DEVELOPMENT profile (with this device) are synced in Vault.
            let synced_cert =
                cert::ensure_cert_in_vault(&vault, &asc, CertRole::AppleDevelopment, false)?;
            let synced_profile = profile::ensure_profile_in_vault(
                &vault,
                &asc,
                Platform::Ios,
                Channel::Development,
                &cfg.bundle_id,
                &cfg.product_name,
                false,
            )?;

            // 4. Import signing cert into a disposable temp keychain (never modifies login.keychain).
            let keychain = TempKeychain::create()?;
            keychain.import_p12_file(
                &synced_cert.vault_cert.p12_path,
                &synced_cert.vault_cert.meta.password,
            )?;
            let app_identity = keychain
                .find_identity("Apple Development:", &manifest.team_id)
                .unwrap_or_else(|_| synced_cert.vault_cert.meta.common_name.clone());

            let ctx = SigningContext {
                keychain: &keychain,
                team_id: &manifest.team_id,
                app_identity,
                installer_identity: None,
                profile: Some(synced_profile),
                asc_key: Some(AscKeyCreds {
                    key_id: manifest.api_key_id,
                    issuer_id: manifest.issuer_id,
                    p8_pem,
                }),
            };

            println!(
                "building  {} ({}, ios development)...",
                cfg.product_name, cfg.kind
            );
            let artifact = bundle::build_for_deploy(&root, &cfg, Platform::Ios, &ctx)?;
            println!("artifact  {}", artifact.display());

            println!("install   installing onto {}...", target.name);
            device::install_app(&target, &artifact)?;

            if !opts.no_launch {
                println!("launch    starting {}...", cfg.bundle_id);
                device::launch_app(&target, &cfg.bundle_id)?;
            }
            println!("ok        deployed {} to {}", cfg.product_name, target.name);
            Ok(())
        }
        Platform::MacOs => {
            let synced_cert =
                cert::ensure_cert_in_vault(&vault, &asc, CertRole::AppleDevelopment, false)?;
            let keychain = TempKeychain::create()?;
            keychain.import_p12_file(
                &synced_cert.vault_cert.p12_path,
                &synced_cert.vault_cert.meta.password,
            )?;
            let app_identity = keychain
                .find_identity("Apple Development:", &manifest.team_id)
                .unwrap_or_else(|_| synced_cert.vault_cert.meta.common_name.clone());

            let ctx = SigningContext {
                keychain: &keychain,
                team_id: &manifest.team_id,
                app_identity,
                installer_identity: None,
                profile: None,
                asc_key: Some(AscKeyCreds {
                    key_id: manifest.api_key_id,
                    issuer_id: manifest.issuer_id,
                    p8_pem,
                }),
            };

            println!(
                "building  {} ({}, macos development)...",
                cfg.product_name, cfg.kind
            );
            let app = bundle::build_for_deploy(&root, &cfg, Platform::MacOs, &ctx)?;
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
            Ok(())
        }
    }
}
