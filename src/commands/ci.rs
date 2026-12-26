use std::env;
use std::fs;
use std::path::PathBuf;

use anyhow::{bail, Result};

use crate::bundle;
use crate::commands::ship;
use crate::config;
use crate::detect;
use crate::macos;
use crate::policy::{self, Channel, Kind, Platform};
use crate::vault::Vault;

pub fn run(
    platforms: Vec<Platform>,
    channel: Channel,
    kind: Option<Kind>,
    upload: bool,
    explicit_dir: Option<&std::path::Path>,
) -> Result<()> {
    macos::require_github_actions()?;
    let platforms = policy::normalize_platforms(platforms);
    if platforms.is_empty() {
        bail!("at least one --platform must be specified");
    }
    for &platform in &platforms {
        if !policy::ci_supports(platform, channel) {
            bail!("apple-ship ci does not support platform={platform} channel={channel}");
        }
    }

    let cwd = env::current_dir()?;
    let layout = config::resolve_layout(&cwd, explicit_dir)?;
    let root = layout.app_dir;
    let kind = match kind {
        Some(k) => k,
        None => detect::detect_kind(&root)?,
    };

    // Vault Mode A: pull certs, profiles, and ASC credentials live from the private Git vault.
    if let (Some(vault_repo), Some(vault_key)) = (
        macos::env_nonempty("APPLE_VAULT_REPO"),
        macos::env_nonempty("APPLE_VAULT_KEY"),
    ) {
        let tmp = std::env::var("RUNNER_TEMP")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        let vault_dir = tmp.join("apple-ship-vault");
        if vault_dir.exists() {
            let _ = fs::remove_dir_all(&vault_dir);
        }
        println!("vault     cloning private vault...");
        let vault = Vault::open_with_ssh_key(&vault_repo, &vault_dir, &vault_key)?;
        let shipped = ship::ship_many_with_vault(
            &root,
            &vault,
            &platforms,
            channel,
            kind,
            false,
            false,
            upload,
            false,
            Some(&vault_dir),
        )?;
        let _ = fs::remove_dir_all(&vault_dir);
        let artifact_paths: Vec<String> = shipped
            .iter()
            .map(|(_, p)| p.to_string_lossy().into_owned())
            .collect();
        let release_files: Vec<String> = shipped
            .iter()
            .flat_map(|(_, artifact)| bundle::release_files_for(artifact))
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        if artifact_paths.len() == 1 {
            macos::write_github_output("artifact", &artifact_paths[0])?;
        } else {
            macos::write_github_output_multiline("artifact", &artifact_paths)?;
        }
        macos::write_github_output_multiline("release_files", &release_files)?;
        macos::write_github_output("channel", channel.as_str())?;
        macos::write_github_output("platform", &policy::format_platforms(&platforms))?;
        return Ok(());
    }

    // Legacy non-vault fallback (macOS Developer ID with APPLE_CERTIFICATE secrets).
    if platforms != [Platform::MacOs] || channel != Channel::DeveloperId {
        let platform_csv = policy::format_platforms(&platforms);
        bail!(
            "APPLE_VAULT_REPO and APPLE_VAULT_KEY secrets are required for {platform_csv} {channel}. Re-run `apple-ship setup --platform {platform_csv} --channel {channel}`."
        );
    }

    let team_id = macos::env_nonempty("APPLE_TEAM_ID")
        .ok_or_else(|| anyhow::anyhow!("APPLE_TEAM_ID is missing or empty"))?;
    let cfg = detect::resolve_config(&root, kind, &team_id)?;

    let role = policy::application_role(channel);
    let (cert_var, pass_var) = policy::secrets_for_role(role)
        .ok_or_else(|| anyhow::anyhow!("no signing secrets for {channel}"))?;
    let p12 = macos::env_nonempty(cert_var)
        .ok_or_else(|| anyhow::anyhow!("{cert_var} is missing or empty"))?;
    let password = macos::env_nonempty(pass_var)
        .ok_or_else(|| anyhow::anyhow!("{pass_var} is missing or empty"))?;
    macos::import_certificate_p12(&p12, &password)?;

    println!(
        "shipping  {} v{} ({})  channel={channel}  team={}",
        cfg.product_name, cfg.version, cfg.kind, cfg.team_id
    );
    let artifact = bundle::ship_developer_id(&root, &cfg)?;
    let release_files: Vec<String> = bundle::release_files_for(&artifact)
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    macos::write_github_output("artifact", &artifact.to_string_lossy())?;
    macos::write_github_output_multiline("release_files", &release_files)?;
    macos::write_github_output("channel", channel.as_str())?;
    macos::write_github_output("platform", Platform::MacOs.as_str())?;
    println!("artifact  {}", artifact.display());
    Ok(())
}

pub fn warm_cache(kind: Option<Kind>, explicit_dir: Option<&std::path::Path>) -> Result<()> {
    let cwd = env::current_dir()?;
    let layout = config::resolve_layout(&cwd, explicit_dir)?;
    let root = layout.app_dir;
    let kind = match kind {
        Some(k) => k,
        None => detect::detect_kind(&root)?,
    };
    let config = detect::resolve_config(&root, kind, "")?;
    let project_manifest = crate::manifest::ProjectManifest::load(&root)?;
    println!(
        "warming   {} v{} ({})",
        config.product_name, config.version, config.kind
    );
    bundle::warm_cache(&root, &config, &project_manifest)
}
