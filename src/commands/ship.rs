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
use crate::manifest::ProjectManifest;
use crate::policy::{self, Channel, Kind, Platform};
use crate::stamp;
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
    pub bump_build: bool,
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
        opts.bump_build,
        None,
    )?;
    println!("ok        artifact ready at {}", artifact.display());
    Ok(())
}

/// Core Vault-backed shipping flow shared by both local `apple-ship ship` and `apple-ship ci`.
///
/// When `wipe_vault_before_build` is `Some(dir)` (used in CI), the checked-out vault directory
/// is deleted immediately after loading the needed cert(s), profiles, and API key into memory /
/// `TempKeychain` — before invoking any build tool (`cargo`, `nsh`, `xcodebuild`) or hooks.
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
    bump_build: bool,
    wipe_vault_before_build: Option<&std::path::Path>,
) -> Result<PathBuf> {
    let manifest = vault.read_manifest()?;
    let p8_pem = vault.read_api_key_p8()?;
    let mut cfg = detect::resolve_config(root, kind, &manifest.team_id)?;
    let project_manifest = ProjectManifest::load(root)?;
    project_manifest.validate_channel(root, platform, channel)?;

    let required_roles = policy::required_cert_roles(platform, channel);
    let mut loaded_certs = Vec::new();

    let mut profiles = if sync_with_asc {
        let asc = vault.asc_client()?;
        for &role in &required_roles {
            let synced = cert::ensure_cert_in_vault(vault, &asc, role, allow_create_dev_id)?;
            loaded_certs.push((role, synced.vault_cert));
        }
        profile::ensure_all_profiles_in_vault(
            vault,
            &asc,
            platform,
            channel,
            &cfg,
            &project_manifest,
            allow_create_dev_id,
            false,
        )?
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
        profile::find_all_vault_profiles(vault, platform, channel, &cfg, &project_manifest)?
    };

    // Create a disposable temporary keychain (never modifies login.keychain).
    let keychain = TempKeychain::create()?;
    let mut app_identity = None;
    let mut installer_identity = None;

    for (role, vc) in &loaded_certs {
        import_vault_cert(&keychain, vc)?;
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

    // If running against an ephemeral CI vault checkout, copy only the needed profile(s)
    // out to temp files and wipe the entire vault directory BEFORE running hooks / build scripts.
    let mut isolated_profile_files: Vec<PathBuf> = Vec::new();
    if let Some(vault_dir) = wipe_vault_before_build {
        let tmp = std::env::var("RUNNER_TEMP")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        for prof in &mut profiles {
            let dest = tmp.join(format!(
                "apple-ship-profile-{}-{}",
                std::process::id(),
                prof.meta.filename
            ));
            std::fs::copy(&prof.profile_path, &dest)?;
            prof.profile_path = dest.clone();
            isolated_profile_files.push(dest);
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
        profiles,
        asc_key: Some(asc_key),
    };

    let prev_build = cfg.build;
    let build_backup = if bump_build {
        cfg.build = cfg.build.checked_add(1).context("build number overflow")?;
        let (_changed, backup) = stamp::stamp_build_with_backup(root, &cfg)?;
        println!("build     bumped build number {prev_build} -> {}", cfg.build);
        Some(backup)
    } else {
        None
    };

    if cfg.build > 0 {
        println!(
            "shipping  {} v{} (build {}, {})  platform={platform}  channel={channel}  team={}",
            cfg.product_name, cfg.version, cfg.build, cfg.kind, cfg.team_id
        );
    } else {
        println!(
            "shipping  {} v{} ({})  platform={platform}  channel={channel}  team={}",
            cfg.product_name, cfg.version, cfg.kind, cfg.team_id
        );
    }
    let build_res = bundle::ship(root, &cfg, platform, channel, &ctx, &project_manifest);
    for temp_prof in isolated_profile_files {
        let _ = std::fs::remove_file(temp_prof);
    }
    let artifact = match build_res {
        Ok(artifact) => artifact,
        Err(err) => {
            if let Some(backup) = build_backup {
                if let Err(restore_err) = backup.restore() {
                    eprintln!(
                        "warning: failed to restore build number to {prev_build}: {restore_err}"
                    );
                } else {
                    eprintln!("reverted  build number to {prev_build} after build failure");
                }
            }
            return Err(err);
        }
    };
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

pub fn import_vault_cert(keychain: &TempKeychain, vc: &crate::vault::VaultCert) -> Result<()> {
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
    Ok(())
}
