use std::env;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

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
use crate::vault::{self, Vault, VaultProfile};

pub struct ShipOptions {
    pub account: Option<String>,
    pub dir: Option<PathBuf>,
    pub platforms: Vec<Platform>,
    pub channel: Channel,
    pub kind: Option<Kind>,
    pub upload: bool,
    pub sync: bool,
    pub create_cert: bool,
    pub bump_build: bool,
}

struct TempFilesGuard(Vec<PathBuf>);

impl Drop for TempFilesGuard {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub fn run(opts: ShipOptions) -> Result<()> {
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
    let artifacts = ship_many_with_vault(
        &root,
        &vault,
        &platforms,
        opts.channel,
        kind,
        opts.sync,
        opts.create_cert,
        opts.upload,
        opts.bump_build,
        None,
    )?;
    if artifacts.len() == 1 {
        println!("ok        artifact ready at {}", artifacts[0].1.display());
    } else {
        for (platform, artifact) in artifacts {
            println!(
                "ok        {platform} artifact ready at {}",
                artifact.display()
            );
        }
    }
    Ok(())
}

/// Core Vault-backed shipping flow shared by both local `apple-ship ship` and `apple-ship ci`.
///
/// Accepts one or more platforms (e.g. `[Platform::MacOs, Platform::Ios]`), validating all
/// requested platforms and preparing all certs/profiles up front before bumping the build number
/// or running any build tools.
///
/// When `wipe_vault_before_build` is `Some(dir)` (used in CI), the checked-out vault directory
/// is deleted immediately after loading the needed cert(s), profiles, and API key into memory /
/// `TempKeychain` — before invoking any build tool (`cargo`, `nsh`, `xcodebuild`) or hooks.
#[allow(clippy::too_many_arguments)]
pub fn ship_many_with_vault(
    root: &Path,
    vault: &Vault,
    platforms: &[Platform],
    channel: Channel,
    kind: Kind,
    sync_with_asc: bool,
    allow_create_dev_id: bool,
    upload: bool,
    bump_build: bool,
    wipe_vault_before_build: Option<&Path>,
) -> Result<Vec<(Platform, PathBuf)>> {
    let platforms = policy::normalize_platforms(platforms.to_vec());
    if platforms.is_empty() {
        bail!("at least one --platform must be specified");
    }

    let manifest = vault.read_manifest()?;
    let p8_pem = vault.read_api_key_p8()?;
    let mut cfg = detect::resolve_config(root, kind, &manifest.team_id)?;
    let project_manifest = ProjectManifest::load(root)?;
    for &platform in &platforms {
        policy::validate_ship_channel(platform, channel)?;
        project_manifest.validate_channel(root, platform, channel)?;
    }

    let required_roles = policy::required_cert_roles_for_platforms(&platforms, channel);
    let mut loaded_certs = Vec::new();
    let mut platform_profiles: Vec<(Platform, Vec<VaultProfile>)> =
        Vec::with_capacity(platforms.len());

    if sync_with_asc {
        let asc = vault.asc_client()?;
        for &role in &required_roles {
            let synced = cert::ensure_cert_in_vault(vault, &asc, role, allow_create_dev_id)?;
            loaded_certs.push((role, synced.vault_cert));
        }
        for &platform in &platforms {
            let profiles = profile::ensure_all_profiles_in_vault(
                vault,
                &asc,
                platform,
                channel,
                &cfg,
                &project_manifest,
                allow_create_dev_id,
                false,
            )?;
            platform_profiles.push((platform, profiles));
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
        for &platform in &platforms {
            let profiles = profile::find_all_vault_profiles(
                vault,
                platform,
                channel,
                &cfg,
                &project_manifest,
            )?;
            platform_profiles.push((platform, profiles));
        }
    }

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
    let mut isolated_profile_guard = TempFilesGuard(Vec::new());
    if let Some(vault_dir) = wipe_vault_before_build {
        let tmp = std::env::var("RUNNER_TEMP")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        for (_, profiles) in &mut platform_profiles {
            for prof in profiles {
                let dest = tmp.join(format!(
                    "apple-ship-profile-{}-{}-{}",
                    std::process::id(),
                    prof.meta.platform,
                    prof.meta.filename
                ));
                std::fs::copy(&prof.profile_path, &dest)?;
                prof.profile_path = dest.clone();
                isolated_profile_guard.0.push(dest);
            }
        }
        let _ = std::fs::remove_dir_all(vault_dir);
    }

    let app_identity = app_identity.context("failed to resolve signing identity from vault")?;
    let asc_key = AscKeyCreds {
        key_id: manifest.api_key_id.clone(),
        issuer_id: manifest.issuer_id.clone(),
        p8_pem: p8_pem.clone(),
    };

    let prev_build = cfg.build;
    let mut build_backup = if bump_build {
        cfg.build = cfg.build.checked_add(1).context("build number overflow")?;
        let (_changed, backup) = stamp::stamp_build_with_backup(root, &cfg)?;
        println!(
            "build     bumped build number {prev_build} -> {}",
            cfg.build
        );
        Some(backup)
    } else {
        None
    };

    let multi = platform_profiles.len() > 1;
    let mut artifacts = Vec::with_capacity(platform_profiles.len());

    for (platform, profiles) in platform_profiles {
        let ctx = SigningContext {
            keychain: &keychain,
            team_id: &manifest.team_id,
            app_identity: app_identity.clone(),
            installer_identity: (platform == Platform::MacOs)
                .then(|| installer_identity.clone())
                .flatten(),
            profiles,
            asc_key: Some(asc_key.clone()),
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
        let artifact = match bundle::ship(root, &cfg, platform, channel, &ctx, &project_manifest) {
            Ok(artifact) => {
                // Once any platform has successfully built with the bumped build number,
                // keep the bumped build number even if a later platform fails.
                build_backup = None;
                artifact
            }
            Err(err) => {
                if let Some(backup) = build_backup.take() {
                    if let Err(restore_err) = backup.restore() {
                        eprintln!(
                            "warning: failed to restore build number to {prev_build}: {restore_err}"
                        );
                    } else {
                        eprintln!("reverted  build number to {prev_build} after build failure");
                    }
                } else if bump_build {
                    eprintln!(
                        "note      keeping bumped build number {} because an earlier platform already succeeded",
                        cfg.build
                    );
                }
                return if multi {
                    Err(err).with_context(|| format!("failed to ship platform `{platform}`"))
                } else {
                    Err(err)
                };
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
            )
            .with_context(|| {
                if multi {
                    format!("failed to upload `{platform}` artifact to App Store Connect")
                } else {
                    "failed to upload artifact to App Store Connect".to_string()
                }
            })?;
            if multi {
                println!("uploaded  App Store Connect / TestFlight upload succeeded ({platform})");
            } else {
                println!("uploaded  App Store Connect / TestFlight upload succeeded");
            }
        }

        artifacts.push((platform, artifact));
    }

    drop(isolated_profile_guard);
    Ok(artifacts)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;
    use tempfile::tempdir;

    #[test]
    fn ship_many_validates_all_platforms_before_bumping_build_or_syncing() {
        let tmp = tempdir().unwrap();
        let remote = tmp.path().join("vault.git");
        assert!(Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&remote)
            .status()
            .unwrap()
            .success());

        let vault = Vault::open(&remote.to_string_lossy(), &tmp.path().join("cache")).unwrap();
        vault
            .init_manifest("TEAM123456", "ISSUER", "KEY123", "PEM")
            .unwrap();

        let app_dir = tmp.path().join("app");
        fs::create_dir_all(&app_dir).unwrap();
        let orig_nsh =
            "{\"name\":\"Demo\",\"id\":\"com.example.demo\",\"version\":\"1.0.0\",\"build\":5}\n";
        fs::write(app_dir.join("nsh.json"), orig_nsh).unwrap();

        let err = ship_many_with_vault(
            &app_dir,
            &vault,
            &[Platform::MacOs, Platform::Ios],
            Channel::DeveloperId,
            Kind::Nsh,
            false,
            false,
            false,
            true,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("developer-id"));
        // Build number must NOT have been bumped.
        assert_eq!(
            fs::read_to_string(app_dir.join("nsh.json")).unwrap(),
            orig_nsh
        );
    }
}
