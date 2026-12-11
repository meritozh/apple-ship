use std::collections::HashSet;
use std::env;
use std::fs;

use anyhow::{bail, Context, Result};
use base64::Engine;

use crate::account;
use crate::asc::{AscBundleId, AscClient, AscDevicePlatform, CreateProfileRequest};
use crate::commands::cert;
use crate::config::{self, Config};
use crate::detect;
use crate::macos;
use crate::manifest::{CapabilitiesConfig, ProjectManifest};
use crate::policy::{self, Channel, Kind, Platform};
use crate::vault::{Vault, VaultProfile, VaultProfileMeta};

pub struct SyncOptions {
    pub account: Option<String>,
    pub dir: Option<std::path::PathBuf>,
    pub platform: Platform,
    pub channel: Channel,
    pub bundle_id: Option<String>,
    pub app_name: Option<String>,
    pub kind: Option<Kind>,
    pub install: bool,
    pub create_cert: bool,
}

pub fn list(account_name: Option<&str>, platform_filter: Option<Platform>) -> Result<()> {
    let (acc_name, vault) = account::open_vault(account_name)?;
    let asc = vault.asc_client()?;
    let vault_profiles = vault.list_profiles()?;
    let asc_profiles = asc.list_profiles()?;

    println!("account   {acc_name}");
    println!("\nVault provisioning profiles:");
    let filtered_vault: Vec<&VaultProfile> = vault_profiles
        .iter()
        .filter(|p| {
            platform_filter
                .map(|pf| p.meta.platform == pf.as_str())
                .unwrap_or(true)
        })
        .collect();
    if filtered_vault.is_empty() {
        println!("  (none)");
    } else {
        for vp in filtered_vault {
            let state = asc_profiles
                .iter()
                .find(|a| a.id == vp.meta.asc_id)
                .map(|a| {
                    format!(
                        "{} (exp={})",
                        a.profile_state,
                        a.expiration_date.as_deref().unwrap_or("?")
                    )
                })
                .unwrap_or_else(|| "NOT FOUND IN ASC".to_string());
            println!(
                "  {:<6} {:<12} {:<34} uuid={}  {state}",
                vp.meta.platform, vp.meta.channel, vp.meta.bundle_id, vp.meta.uuid
            );
        }
    }

    println!("\nApp Store Connect profiles ({}):", asc_profiles.len());
    if asc_profiles.is_empty() {
        println!("  (none)");
    } else {
        for ap in &asc_profiles {
            if let Some(pf) = platform_filter {
                let is_ios = ap.profile_type.starts_with("IOS_");
                let is_mac = ap.profile_type.starts_with("MAC_");
                if (pf == Platform::Ios && !is_ios) || (pf == Platform::MacOs && !is_mac) {
                    continue;
                }
            }
            println!(
                "  {:<22} {:<10} bundle={:<30} certs={} devices={} exp={}",
                ap.profile_type,
                ap.profile_state,
                ap.bundle_id_identifier.as_deref().unwrap_or("?"),
                ap.certificate_ids.len(),
                ap.device_ids.len(),
                ap.expiration_date.as_deref().unwrap_or("?")
            );
        }
    }
    Ok(())
}

pub fn sync(opts: SyncOptions) -> Result<()> {
    let (_acc_name, vault) = account::open_vault(opts.account.as_deref())?;
    let manifest = vault.read_manifest()?;
    let asc = vault.asc_client()?;

    let synced_profiles = match opts.bundle_id {
        Some(bid) => {
            let name = opts.app_name.unwrap_or_else(|| bid.clone());
            let p = ensure_profile_in_vault_detailed(
                &vault,
                &asc,
                opts.platform,
                opts.channel,
                &bid,
                &name,
                None,
                opts.platform == Platform::MacOs && opts.channel == Channel::DeveloperId,
                opts.create_cert,
            )?;
            vec![p]
        }
        None => {
            let cwd = env::current_dir()?;
            let layout = config::resolve_layout(&cwd, opts.dir.as_deref())?;
            let kind = match opts.kind {
                Some(k) => k,
                None => detect::detect_kind(&layout.app_dir)?,
            };
            let mut cfg = detect::resolve_config(&layout.app_dir, kind, &manifest.team_id)?;
            if let Some(override_name) = opts.app_name {
                cfg.product_name = override_name;
            }
            let project_manifest = ProjectManifest::load(&layout.app_dir)?;
            let profiles = ensure_all_profiles_in_vault(
                &vault,
                &asc,
                opts.platform,
                opts.channel,
                &cfg,
                &project_manifest,
                opts.create_cert,
            )?;
            if profiles.is_empty() {
                bail!(
                    "platform `{}` with channel `{}` does not require a provisioning profile for this project",
                    opts.platform,
                    opts.channel
                );
            }
            profiles
        }
    };

    for profile in &synced_profiles {
        println!(
            "profile   {:<6} {:<12} {}  uuid={}  ok",
            profile.meta.platform, profile.meta.channel, profile.meta.bundle_id, profile.meta.uuid
        );

        if opts.install {
            let installed = macos::install_profile_to_xcode(
                &profile.profile_path,
                &profile.meta.uuid,
                opts.platform.profile_extension(),
            )?;
            for path in installed {
                println!("installed {}", path.display());
            }
        }
    }
    Ok(())
}

/// Sync the primary app profile plus every declared extension profile in `project_manifest`.
pub fn ensure_all_profiles_in_vault(
    vault: &Vault,
    asc: &AscClient,
    platform: Platform,
    channel: Channel,
    cfg: &Config,
    project_manifest: &ProjectManifest,
    allow_create_dev_id: bool,
) -> Result<Vec<VaultProfile>> {
    let needs_direct = project_manifest.needs_direct_profile();
    if policy::profile_type_for(platform, channel, needs_direct).is_none() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let main_caps =
        (!project_manifest.capabilities.is_empty()).then_some(&project_manifest.capabilities);
    out.push(ensure_profile_in_vault_detailed(
        vault,
        asc,
        platform,
        channel,
        &cfg.bundle_id,
        &cfg.product_name,
        main_caps,
        needs_direct,
        allow_create_dev_id,
    )?);

    for ext in &project_manifest.extensions {
        let ext_name = ext.name.as_deref().unwrap_or(&ext.bundle_id);
        let ext_caps = project_manifest.capabilities_for_extension(ext);
        let ext_caps_ref = (!ext_caps.is_empty()).then_some(&ext_caps);
        out.push(ensure_profile_in_vault_detailed(
            vault,
            asc,
            platform,
            channel,
            &ext.bundle_id,
            ext_name,
            ext_caps_ref,
            needs_direct,
            allow_create_dev_id,
        )?);
    }
    Ok(out)
}

/// Look up the primary app profile plus every declared extension profile from Vault (read-only CI mode).
pub fn find_all_vault_profiles(
    vault: &Vault,
    platform: Platform,
    channel: Channel,
    cfg: &Config,
    project_manifest: &ProjectManifest,
) -> Result<Vec<VaultProfile>> {
    let needs_direct = project_manifest.needs_direct_profile();
    if policy::profile_type_for(platform, channel, needs_direct).is_none() {
        return Ok(Vec::new());
    }

    let mut bundle_ids = vec![cfg.bundle_id.as_str()];
    for ext in &project_manifest.extensions {
        bundle_ids.push(ext.bundle_id.as_str());
    }

    let mut out = Vec::with_capacity(bundle_ids.len());
    for bid in bundle_ids {
        let found = find_vault_profile(vault, platform, channel, bid)?.with_context(|| {
            format!(
                "vault is missing {platform} {channel} profile for `{bid}`. Run `apple-ship profile sync --platform {platform} --channel {channel}` locally first."
            )
        })?;
        out.push(found);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn ensure_profile_in_vault_detailed(
    vault: &Vault,
    asc: &AscClient,
    platform: Platform,
    channel: Channel,
    bundle_id: &str,
    app_name: &str,
    capabilities: Option<&CapabilitiesConfig>,
    needs_direct_profile: bool,
    allow_create_dev_id: bool,
) -> Result<VaultProfile> {
    let Some(profile_type) = policy::profile_type_for(platform, channel, needs_direct_profile)
    else {
        bail!("platform `{platform}` with channel `{channel}` does not use a provisioning profile");
    };

    // 1. Ensure the required signing cert is ready in Vault & ASC.
    let app_role = policy::application_role(channel);
    let synced_cert = cert::ensure_cert_in_vault(vault, asc, app_role, allow_create_dev_id)?;

    // 2. Ensure Bundle ID is registered in ASC and required capabilities are enabled.
    let bundle = ensure_bundle_id(asc, bundle_id, app_name, platform)?;
    let caps_changed = if let Some(caps) = capabilities {
        ensure_bundle_id_capabilities(asc, &bundle, caps)?
    } else {
        false
    };

    // 3. Collect enabled devices when required (development / adhoc).
    let device_ids: Vec<String> = if policy::profile_needs_devices(channel) {
        let dev_platform = match platform {
            Platform::Ios => AscDevicePlatform::Ios,
            Platform::MacOs => AscDevicePlatform::MacOs,
        };
        let devices = asc.list_devices(Some(dev_platform))?;
        let enabled: Vec<String> = devices
            .into_iter()
            .filter(|d| d.status.eq_ignore_ascii_case("ENABLED"))
            .map(|d| d.id)
            .collect();
        if enabled.is_empty() {
            bail!(
                "no enabled {platform} devices registered in App Store Connect. Connect your device and run `apple-ship device add`."
            );
        }
        enabled
    } else {
        Vec::new()
    };

    let expected_name = profile_name(platform, channel, bundle_id);
    let asc_profiles = asc.list_profiles()?;
    let desired_devices: HashSet<&str> = device_ids.iter().map(|s| s.as_str()).collect();

    // 4. Check if there is already an ACTIVE ASC profile matching bundle, type, cert, and devices.
    //    If capabilities were just modified, regenerate the profile so it embeds the new entitlements.
    let matching_remote = if caps_changed {
        None
    } else {
        asc_profiles.iter().find(|p| {
            p.profile_type == profile_type.as_api_str()
                && p.profile_state.eq_ignore_ascii_case("ACTIVE")
                && p.bundle_id_resource_id.as_deref() == Some(bundle.id.as_str())
                && p.certificate_ids.iter().any(|c| c == &synced_cert.asc_id)
                && (desired_devices.is_empty() || {
                    let have: HashSet<&str> = p.device_ids.iter().map(|d| d.as_str()).collect();
                    desired_devices.is_subset(&have)
                })
        })
    };

    if let Some(remote) = matching_remote {
        if let Some(existing) = vault.list_profiles()?.into_iter().find(|vp| {
            vp.meta.platform == platform.as_str()
                && vp.meta.channel == channel.as_str()
                && vp.meta.bundle_id == bundle_id
                && vp.meta.asc_id == remote.id
        }) {
            return Ok(existing);
        }
        return save_remote_profile_to_vault(
            vault,
            platform,
            channel,
            bundle_id,
            remote,
            vec![synced_cert.vault_cert.meta.serial],
        );
    }

    // 5. Delete stale profiles with our managed name so ASC allows clean recreation.
    for old in asc_profiles.iter().filter(|p| {
        p.name == expected_name
            || (p.profile_type == profile_type.as_api_str()
                && p.bundle_id_resource_id.as_deref() == Some(bundle.id.as_str())
                && p.name.starts_with("apple-ship "))
    }) {
        let _ = asc.delete_profile(&old.id);
    }

    println!(
        "asc       creating {} profile for {}...",
        profile_type.as_api_str(),
        bundle_id
    );
    let created = asc.create_profile(&CreateProfileRequest {
        name: expected_name,
        profile_type,
        bundle_id_resource_id: bundle.id,
        certificate_ids: vec![synced_cert.asc_id],
        device_ids,
    })?;

    save_remote_profile_to_vault(
        vault,
        platform,
        channel,
        bundle_id,
        &created,
        vec![synced_cert.vault_cert.meta.serial],
    )
}

fn ensure_bundle_id(
    asc: &AscClient,
    identifier: &str,
    app_name: &str,
    platform: Platform,
) -> Result<AscBundleId> {
    let existing = asc.list_bundle_ids(Some(identifier))?;
    if let Some(found) = existing.into_iter().find(|b| b.identifier == identifier) {
        return Ok(found);
    }
    let clean_name = sanitize_bundle_id_name(app_name, identifier);
    println!("asc       registering Bundle ID {identifier} ({clean_name})...");
    asc.create_bundle_id(identifier, &clean_name, platform.bundle_id_platform())
}

fn ensure_bundle_id_capabilities(
    asc: &AscClient,
    bundle: &AscBundleId,
    caps: &CapabilitiesConfig,
) -> Result<bool> {
    let wanted = caps.asc_capability_types();
    if wanted.is_empty() {
        return Ok(false);
    }
    let existing = asc.list_bundle_id_capabilities(&bundle.id)?;
    let existing_types: HashSet<&str> = existing
        .iter()
        .map(|c| c.capability_type.as_str())
        .collect();

    let mut changed = false;
    for cap_type in &wanted {
        if existing_types.contains(cap_type.as_str()) {
            continue;
        }
        println!(
            "asc       enabling capability {cap_type} on {}...",
            bundle.identifier
        );
        asc.enable_bundle_id_capability(&bundle.id, cap_type)?;
        changed = true;
    }

    if changed && !caps.app_groups.is_empty() {
        println!(
            "note      ensure App Group(s) [{}] are assigned to {} in Apple Developer Portal (ASC API does not link App Group containers automatically)",
            caps.app_groups.join(", "),
            bundle.identifier
        );
    }
    Ok(changed)
}

fn save_remote_profile_to_vault(
    vault: &Vault,
    platform: Platform,
    channel: Channel,
    bundle_id: &str,
    remote: &crate::asc::AscProfile,
    cert_serials: Vec<String>,
) -> Result<VaultProfile> {
    let b64 = remote
        .profile_content_b64
        .as_deref()
        .context("ASC profile missing profileContent")?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .context("failed to decode ASC profileContent base64")?;
    let filename = format!("{bundle_id}.{}", platform.profile_extension());
    let meta = VaultProfileMeta {
        platform: platform.as_str().to_string(),
        channel: channel.as_str().to_string(),
        bundle_id: bundle_id.to_string(),
        profile_type: remote.profile_type.clone(),
        asc_id: remote.id.clone(),
        uuid: remote.uuid.clone(),
        name: remote.name.clone(),
        cert_serials,
        expires_at: remote.expiration_date.clone(),
        filename,
    };
    let profile_path = vault.put_profile(&meta, &bytes)?;
    vault.commit_and_push(&format!(
        "Update {platform} {channel} profile for {bundle_id}"
    ))?;
    Ok(VaultProfile { meta, profile_path })
}

fn profile_name(platform: Platform, channel: Channel, bundle_id: &str) -> String {
    format!("apple-ship {platform} {channel} {bundle_id}")
}

fn sanitize_bundle_id_name(app_name: &str, bundle_id: &str) -> String {
    let cleaned: String = app_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == ' ' {
                c
            } else {
                ' '
            }
        })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if !collapsed.is_empty() {
        return collapsed;
    }
    let fallback: String = bundle_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { ' ' })
        .collect();
    let collapsed = fallback.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        "Apple Ship App".to_string()
    } else {
        collapsed
    }
}

pub fn find_vault_profile(
    vault: &Vault,
    platform: Platform,
    channel: Channel,
    bundle_id: &str,
) -> Result<Option<VaultProfile>> {
    let profiles = vault.list_profiles()?;
    Ok(profiles.into_iter().find(|p| {
        p.meta.platform == platform.as_str()
            && p.meta.channel == channel.as_str()
            && p.meta.bundle_id == bundle_id
    }))
}

#[allow(dead_code)]
pub fn read_profile_bytes(path: &std::path::Path) -> Result<Vec<u8>> {
    fs::read(path).with_context(|| format!("failed to read profile {}", path.display()))
}
