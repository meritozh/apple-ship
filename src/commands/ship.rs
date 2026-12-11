use std::env;
use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::account;
use crate::bundle::{self, AscKeyCreds, SigningContext};
use crate::cert::CertRole;
use crate::commands::{cert, profile};
use crate::config;
use crate::detect;
use crate::macos::{self, TempKeychain};
use crate::policy::{self, Channel, Kind, Platform};
use crate::vault::{self, Vault};

pub struct ShipOptions {
    pub account: Option<String>,
    pub dir: Option<PathBuf>,
    pub platform: Platform,
    pub channel: Channel,
    pub kind: Option<Kind>,
    pub upload: bool,
    pub sync: bool,
    pub create_cert: bool,
}

pub fn run(opts: ShipOptions) -> Result<()> {
    let cwd = env::current_dir()?;
    let layout = config::resolve_layout(&cwd, opts.dir.as_deref())?;
    let root = layout.app_dir;
    let kind = match opts.kind {
        Some(k) => k,
        None => detect::detect_kind(&root)?,
    };

    let (_acc_name, vault) = account::open_vault(opts.account.as_deref())?;
    let artifact = ship_with_vault(
        &root,
        &vault,
        opts.platform,
        opts.channel,
        kind,
        opts.sync,
        opts.create_cert,
        opts.upload,
        None,
    )?;
    println!("ok        artifact ready at {}", artifact.display());
    Ok(())
}

/// Core Vault-backed shipping flow shared by both local `apple-ship ship` and `apple-ship ci`.
///
/// When `wipe_vault_before_build` is `Some(dir)` (used in CI), the checked-out vault directory
/// is deleted immediately after loading the needed cert(s), profile, and API key into memory /
/// `TempKeychain` — before invoking any build tool (`cargo`, `nsh`, `xcodebuild`).
#[allow(clippy::too_many_arguments)]
pub fn ship_with_vault(
    root: &std::path::Path,
    vault: &Vault,
    platform: Platform,
    channel: Channel,
    kind: Kind,
    sync_with_asc: bool,
    allow_create_dev_id: bool,
    upload: bool,
    wipe_vault_before_build: Option<&std::path::Path>,
) -> Result<PathBuf> {
    let manifest = vault.read_manifest()?;
    let p8_pem = vault.read_api_key_p8()?;
    let cfg = detect::resolve_config(root, kind, &manifest.team_id)?;

    let required_roles = policy::required_cert_roles(platform, channel);
    let mut loaded_certs = Vec::new();

    let mut profile_entry = if sync_with_asc {
        let asc = vault.asc_client()?;
        for &role in &required_roles {
            let synced = cert::ensure_cert_in_vault(vault, &asc, role, allow_create_dev_id)?;
            loaded_certs.push((role, synced.vault_cert));
        }
        if policy::profile_type(platform, channel).is_some() {
            Some(profile::ensure_profile_in_vault(
                vault,
                &asc,
                platform,
                channel,
                &cfg.bundle_id,
                &cfg.product_name,
                allow_create_dev_id,
            )?)
        } else {
            None
        }
    } else {
        // Read-only vault mode (e.g. CI with read-only deploy key): read directly from Vault.
        let all_certs = vault.list_certs()?;
        for &role in &required_roles {
            let slug = vault::role_slug(role);
            let found = all_certs
                .iter()
                .find(|c| c.meta.role == slug)
                .cloned()
                .with_context(|| {
                    format!(
                        "vault is missing a `{}` certificate. Run `apple-ship cert sync` locally first.",
                        role.as_str()
                    )
                })?;
            loaded_certs.push((role, found));
        }
        if policy::profile_type(platform, channel).is_some() {
            let found = profile::find_vault_profile(vault, platform, channel, &cfg.bundle_id)?
                .with_context(|| {
                    format!(
                        "vault is missing {platform} {channel} profile for `{}`. Run `apple-ship profile sync --platform {platform} --channel {channel}` locally first.",
                        cfg.bundle_id
                    )
                })?;
            Some(found)
        } else {
            None
        }
    };

    // Create a disposable temporary keychain (never modifies login.keychain).
    let keychain = TempKeychain::create()?;
    let mut app_identity = None;
    let mut installer_identity = None;

    for (role, vc) in &loaded_certs {
        if let Some(single_bytes) =
            crate::cert::extract_single_identity_p12(&vc.p12_path, &vc.meta.password, &vc.meta.serial)?
        {
            use std::os::unix::fs::PermissionsExt;
            let tmp = std::env::var("RUNNER_TEMP")
                .map(PathBuf::from)
                .unwrap_or_else(|_| std::env::temp_dir());
            let single_path = tmp.join(format!(
                "apple-ship-single-{}-{}.p12",
                std::process::id(),
                vc.meta.serial
            ));
            std::fs::write(&single_path, single_bytes)?;
            let _ = std::fs::set_permissions(&single_path, std::fs::Permissions::from_mode(0o600));
            let res = keychain.import_p12_file(&single_path, &vc.meta.password);
            let _ = std::fs::remove_file(&single_path);
            res?;
        } else {
            keychain.import_p12_file(&vc.p12_path, &vc.meta.password)?;
        }
        let prefix = match role {
            CertRole::DeveloperIdApplication => "Developer ID Application:",
            CertRole::AppleDistribution => "Apple Distribution:",
            CertRole::MacInstallerDistribution => "3rd Party Mac Developer Installer:",
            CertRole::AppleDevelopment => "Apple Development:",
            CertRole::DeveloperIdInstaller => "Developer ID Installer:",
            CertRole::Unknown => "",
        };
        let resolved = keychain
            .find_identity(prefix, &manifest.team_id)
            .with_context(|| {
                format!(
                    "imported `{}` (serial={}) into temporary keychain, but macOS could not resolve a valid `{prefix}` signing identity for team {}",
                    vc.meta.common_name, vc.meta.serial, manifest.team_id
                )
            })?;
        if *role == policy::application_role(channel) {
            app_identity = Some(resolved);
        } else if *role == CertRole::MacInstallerDistribution {
            installer_identity = Some(resolved);
        }
    }

    // If running against an ephemeral CI vault checkout, copy only the single needed profile
    // out to a temp file and wipe the entire vault directory BEFORE running build scripts.
    let mut isolated_profile_file: Option<PathBuf> = None;
    if let Some(vault_dir) = wipe_vault_before_build {
        if let Some(prof) = profile_entry.as_mut() {
            let tmp = std::env::var("RUNNER_TEMP")
                .map(PathBuf::from)
                .unwrap_or_else(|_| std::env::temp_dir());
            let dest = tmp.join(format!(
                "apple-ship-profile-{}-{}",
                std::process::id(),
                prof.meta.filename
            ));
            std::fs::copy(&prof.profile_path, &dest)?;
            prof.profile_path = dest.clone();
            isolated_profile_file = Some(dest);
        }
        let _ = std::fs::remove_dir_all(vault_dir);
    }

    let app_identity = app_identity.context("failed to resolve signing identity from vault")?;
    let asc_key = AscKeyCreds {
        key_id: manifest.api_key_id.clone(),
        issuer_id: manifest.issuer_id.clone(),
        p8_pem: p8_pem.clone(),
    };
    let ctx = SigningContext {
        keychain: &keychain,
        team_id: &manifest.team_id,
        app_identity,
        installer_identity,
        profile: profile_entry,
        asc_key: Some(asc_key),
    };

    println!(
        "shipping  {} v{} ({})  platform={platform}  channel={channel}  team={}",
        cfg.product_name, cfg.version, cfg.kind, cfg.team_id
    );
    let build_res = bundle::ship(root, &cfg, platform, channel, &ctx);
    if let Some(temp_prof) = isolated_profile_file {
        let _ = std::fs::remove_file(temp_prof);
    }
    let artifact = build_res?;
    println!("artifact  {}", artifact.display());

    if upload && channel == Channel::AppStore {
        println!(
            "upload    uploading {} to App Store Connect ({platform})...",
            artifact.display()
        );
        macos::upload_to_app_store(
            &artifact,
            platform,
            &manifest.api_key_id,
            &manifest.issuer_id,
            &p8_pem,
        )?;
        println!("uploaded  App Store Connect / TestFlight upload succeeded");
    }

    Ok(artifact)
}
