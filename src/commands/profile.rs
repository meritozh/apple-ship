use std::collections::HashSet;
use std::env;
use std::fs;

use anyhow::{bail, Context, Result};
use base64::Engine;

use crate::account;
use crate::asc::{AscBundleId, AscClient, AscDevicePlatform, AscProfile, CreateProfileRequest};
use crate::commands::cert;
use crate::config::{self, Config};
use crate::detect;
use crate::macos;
use crate::manifest::{CapabilitiesConfig, ProjectManifest};
use crate::policy::{self, Channel, Kind, Platform};
use crate::profile::{self as profile_inspector, ProfileEntitlementGap};
use crate::vault::{Vault, VaultProfile, VaultProfileMeta};

pub struct SyncOptions {
    pub account: Option<String>,
    pub dir: Option<std::path::PathBuf>,
    pub platforms: Vec<Platform>,
    pub channel: Channel,
    pub bundle_id: Option<String>,
    pub app_name: Option<String>,
    pub kind: Option<Kind>,
    pub install: bool,
    pub create_cert: bool,
    pub force: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ProfileEntitlementIssue {
    platform: Platform,
    channel: Channel,
    bundle_id: String,
    bundle_resource_id: Option<String>,
    gap: ProfileEntitlementGap,
}

enum SyncProfileOutcome {
    Synced(VaultProfile),
    MissingEntitlements(ProfileEntitlementIssue),
}

pub fn list(account_name: Option<&str>, platform_filter: Option<Vec<Platform>>) -> Result<()> {
    let platform_filter = platform_filter
        .map(policy::normalize_platforms)
        .filter(|ps| !ps.is_empty());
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
                .as_ref()
                .map(|pf| pf.iter().any(|plat| p.meta.platform == plat.as_str()))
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
            let groups_suffix = profile_inspector::inspect_profile_file(&vp.profile_path)
                .ok()
                .and_then(|ent| ent.app_groups)
                .map(|groups| format!("  groups=[{}]", groups.join(", ")))
                .unwrap_or_default();
            println!(
                "  {:<6} {:<12} {:<34} uuid={}  {state}{groups_suffix}",
                vp.meta.platform, vp.meta.channel, vp.meta.bundle_id, vp.meta.uuid
            );
        }
    }

    println!("\nApp Store Connect profiles ({}):", asc_profiles.len());
    if asc_profiles.is_empty() {
        println!("  (none)");
    } else {
        for ap in &asc_profiles {
            if let Some(pf) = platform_filter.as_ref() {
                let is_ios = ap.profile_type.starts_with("IOS_");
                let is_mac = ap.profile_type.starts_with("MAC_");
                let matches = pf.iter().any(|plat| {
                    (*plat == Platform::Ios && is_ios) || (*plat == Platform::MacOs && is_mac)
                });
                if !matches {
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
    let platforms = policy::normalize_platforms(opts.platforms);
    if platforms.is_empty() {
        bail!("at least one --platform must be specified");
    }

    let (_acc_name, vault) = account::open_vault(opts.account.as_deref())?;
    let manifest = vault.read_manifest()?;
    let asc = vault.asc_client()?;

    let synced_profiles: Vec<(Platform, VaultProfile)> = match opts.bundle_id {
        Some(bid) => {
            for &platform in &platforms {
                let needs_direct =
                    platform == Platform::MacOs && opts.channel == Channel::DeveloperId;
                if policy::profile_type_for(platform, opts.channel, needs_direct).is_none() {
                    bail!(
                        "platform `{platform}` with channel `{}` does not use a provisioning profile",
                        opts.channel
                    );
                }
            }
            let name = opts.app_name.unwrap_or_else(|| bid.clone());
            let mut out = Vec::with_capacity(platforms.len());
            for &platform in &platforms {
                let p = ensure_profile_in_vault_detailed(
                    &vault,
                    &asc,
                    platform,
                    opts.channel,
                    &bid,
                    &name,
                    None,
                    platform == Platform::MacOs && opts.channel == Channel::DeveloperId,
                    opts.create_cert,
                    opts.force,
                )?;
                out.push((platform, p));
            }
            out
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
            let needs_direct = project_manifest.needs_direct_profile();
            for &platform in &platforms {
                if policy::profile_type_for(platform, opts.channel, needs_direct).is_none() {
                    bail!(
                        "platform `{platform}` with channel `{}` does not require a provisioning profile for this project",
                        opts.channel
                    );
                }
            }
            let mut out = Vec::new();
            for &platform in &platforms {
                let profiles = ensure_all_profiles_in_vault(
                    &vault,
                    &asc,
                    platform,
                    opts.channel,
                    &cfg,
                    &project_manifest,
                    opts.create_cert,
                    opts.force,
                )?;
                for p in profiles {
                    out.push((platform, p));
                }
            }
            out
        }
    };

    for (platform, profile) in &synced_profiles {
        println!(
            "profile   {:<6} {:<12} {}  uuid={}  ok",
            profile.meta.platform, profile.meta.channel, profile.meta.bundle_id, profile.meta.uuid
        );

        if opts.install {
            let installed = macos::install_profile_to_xcode(
                &profile.profile_path,
                &profile.meta.uuid,
                platform.profile_extension(),
            )?;
            for path in installed {
                println!("installed {}", path.display());
            }
        }
    }
    Ok(())
}

/// Sync the primary app profile plus every declared extension profile in `project_manifest`.
#[allow(clippy::too_many_arguments)]
pub fn ensure_all_profiles_in_vault(
    vault: &Vault,
    asc: &AscClient,
    platform: Platform,
    channel: Channel,
    cfg: &Config,
    project_manifest: &ProjectManifest,
    allow_create_dev_id: bool,
    force: bool,
) -> Result<Vec<VaultProfile>> {
    let needs_direct = project_manifest.needs_direct_profile();
    if policy::profile_type_for(platform, channel, needs_direct).is_none() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let mut issues = Vec::new();

    let main_caps = project_manifest.capabilities_for_main(platform);
    let main_caps_ref = (!main_caps.is_empty()).then_some(&main_caps);
    match ensure_profile_in_vault_outcome(
        vault,
        asc,
        platform,
        channel,
        &cfg.bundle_id,
        &cfg.product_name,
        main_caps_ref,
        needs_direct,
        allow_create_dev_id,
        force,
    )? {
        SyncProfileOutcome::Synced(vp) => out.push(vp),
        SyncProfileOutcome::MissingEntitlements(issue) => issues.push(issue),
    }

    for ext in &project_manifest.extensions {
        let ext_name = ext.name.as_deref().unwrap_or(&ext.bundle_id);
        let ext_caps = project_manifest.capabilities_for_extension_on(ext, platform);
        let ext_caps_ref = (!ext_caps.is_empty()).then_some(&ext_caps);
        match ensure_profile_in_vault_outcome(
            vault,
            asc,
            platform,
            channel,
            &ext.bundle_id,
            ext_name,
            ext_caps_ref,
            needs_direct,
            allow_create_dev_id,
            force,
        )? {
            SyncProfileOutcome::Synced(vp) => out.push(vp),
            SyncProfileOutcome::MissingEntitlements(issue) => issues.push(issue),
        }
    }

    if !issues.is_empty() {
        bail!("{}", format_entitlement_issues(&issues, false));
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

    let mut targets = vec![(
        cfg.bundle_id.as_str(),
        project_manifest.capabilities_for_main(platform),
    )];
    for ext in &project_manifest.extensions {
        targets.push((
            ext.bundle_id.as_str(),
            project_manifest.capabilities_for_extension_on(ext, platform),
        ));
    }

    let mut out = Vec::with_capacity(targets.len());
    let mut issues = Vec::new();
    for (bid, caps) in targets {
        let found = find_vault_profile(vault, platform, channel, bid)?.with_context(|| {
            format!(
                "vault is missing {platform} {channel} profile for `{bid}`. Run `apple-ship profile sync --platform {platform} --channel {channel}` locally first."
            )
        })?;
        if caps.has_verifiable_entitlements(platform) {
            let entitlements = profile_inspector::inspect_profile_file(&found.profile_path)?;
            let gap = profile_inspector::check_entitlements(&entitlements, &caps, platform);
            if !gap.is_empty() {
                issues.push(ProfileEntitlementIssue {
                    platform,
                    channel,
                    bundle_id: bid.to_string(),
                    bundle_resource_id: None,
                    gap,
                });
            }
        }
        out.push(found);
    }
    if !issues.is_empty() {
        bail!("{}", format_entitlement_issues(&issues, true));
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
    force: bool,
) -> Result<VaultProfile> {
    match ensure_profile_in_vault_outcome(
        vault,
        asc,
        platform,
        channel,
        bundle_id,
        app_name,
        capabilities,
        needs_direct_profile,
        allow_create_dev_id,
        force,
    )? {
        SyncProfileOutcome::Synced(vp) => Ok(vp),
        SyncProfileOutcome::MissingEntitlements(issue) => {
            bail!("{}", format_entitlement_issues(&[issue], false));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn ensure_profile_in_vault_outcome(
    vault: &Vault,
    asc: &AscClient,
    platform: Platform,
    channel: Channel,
    bundle_id: &str,
    app_name: &str,
    capabilities: Option<&CapabilitiesConfig>,
    needs_direct_profile: bool,
    allow_create_dev_id: bool,
    force: bool,
) -> Result<SyncProfileOutcome> {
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
        ensure_bundle_id_capabilities(asc, &bundle, caps, platform)?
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

    // 4. Check if there is already an ACTIVE ASC profile matching bundle, type, cert, devices,
    //    AND required embedded entitlements. If capabilities were just modified, or `--force` was
    //    passed, or the active profile lacks required entitlements, regenerate it.
    if !force && !caps_changed {
        let metadata_matches: Vec<&AscProfile> = asc_profiles
            .iter()
            .filter(|p| {
                p.profile_type == profile_type.as_api_str()
                    && p.profile_state.eq_ignore_ascii_case("ACTIVE")
                    && p.bundle_id_resource_id.as_deref() == Some(bundle.id.as_str())
                    && p.certificate_ids.iter().any(|c| c == &synced_cert.asc_id)
                    && (desired_devices.is_empty() || {
                        let have: HashSet<&str> = p.device_ids.iter().map(|d| d.as_str()).collect();
                        desired_devices.is_subset(&have)
                    })
            })
            .collect();

        let matching_remote = metadata_matches
            .iter()
            .copied()
            .find(|p| {
                p.name == expected_name
                    && remote_profile_satisfies_capabilities(p, capabilities, platform)
            })
            .or_else(|| {
                metadata_matches
                    .iter()
                    .copied()
                    .find(|p| remote_profile_satisfies_capabilities(p, capabilities, platform))
            });

        if let Some(remote) = matching_remote {
            if let Some(existing) = vault.list_profiles()?.into_iter().find(|vp| {
                vp.meta.platform == platform.as_str()
                    && vp.meta.channel == channel.as_str()
                    && vp.meta.bundle_id == bundle_id
                    && vp.meta.asc_id == remote.id
            }) {
                return Ok(SyncProfileOutcome::Synced(existing));
            }
            let saved = save_remote_profile_to_vault(
                vault,
                platform,
                channel,
                bundle_id,
                remote,
                vec![synced_cert.vault_cert.meta.serial],
            )?;
            return Ok(SyncProfileOutcome::Synced(saved));
        }

        if !metadata_matches.is_empty() {
            println!(
                "asc       existing {} profile for {} is missing required entitlements; regenerating...",
                profile_type.as_api_str(),
                bundle_id
            );
        }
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
        bundle_id_resource_id: bundle.id.clone(),
        certificate_ids: vec![synced_cert.asc_id],
        device_ids,
    })?;

    let bytes = decode_profile_bytes(&created)?;
    if let Some(caps) = capabilities.filter(|c| c.has_verifiable_entitlements(platform)) {
        let gap = profile_inspector::check_profile_bytes_entitlements(&bytes, caps, platform)?;
        if !gap.is_empty() {
            let _ = asc.delete_profile(&created.id);
            return Ok(SyncProfileOutcome::MissingEntitlements(
                ProfileEntitlementIssue {
                    platform,
                    channel,
                    bundle_id: bundle_id.to_string(),
                    bundle_resource_id: Some(bundle.id),
                    gap,
                },
            ));
        }
    }

    let saved = save_remote_profile_bytes_to_vault(
        vault,
        platform,
        channel,
        bundle_id,
        &created,
        &bytes,
        vec![synced_cert.vault_cert.meta.serial],
    )?;
    Ok(SyncProfileOutcome::Synced(saved))
}

fn remote_profile_satisfies_capabilities(
    remote: &AscProfile,
    capabilities: Option<&CapabilitiesConfig>,
    platform: Platform,
) -> bool {
    let Some(caps) = capabilities.filter(|c| c.has_verifiable_entitlements(platform)) else {
        return true;
    };
    let Ok(bytes) = decode_profile_bytes(remote) else {
        return false;
    };
    profile_inspector::check_profile_bytes_entitlements(&bytes, caps, platform)
        .map(|gap| gap.is_empty())
        .unwrap_or(false)
}

fn decode_profile_bytes(remote: &AscProfile) -> Result<Vec<u8>> {
    let b64 = remote
        .profile_content_b64
        .as_deref()
        .context("ASC profile missing profileContent")?;
    base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .context("failed to decode ASC profileContent base64")
}

fn bundle_id_matches_platform(bundle_platform: &str, target: Platform) -> bool {
    if bundle_platform.eq_ignore_ascii_case("UNIVERSAL") {
        return true;
    }
    match target {
        Platform::Ios => bundle_platform.eq_ignore_ascii_case("IOS"),
        Platform::MacOs => bundle_platform.eq_ignore_ascii_case("MAC_OS"),
    }
}

fn ensure_bundle_id(
    asc: &AscClient,
    identifier: &str,
    app_name: &str,
    platform: Platform,
) -> Result<AscBundleId> {
    let existing = asc.list_bundle_ids(Some(identifier))?;
    let matching: Vec<AscBundleId> = existing
        .into_iter()
        .filter(|b| b.identifier == identifier)
        .collect();
    if let Some(found) = matching
        .iter()
        .find(|b| bundle_id_matches_platform(&b.platform, platform))
        .cloned()
        .or_else(|| matching.into_iter().next())
    {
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
    platform: Platform,
) -> Result<bool> {
    let wanted = caps.asc_capability_types_for(platform);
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
    Ok(changed)
}

fn format_entitlement_issues(
    issues: &[ProfileEntitlementIssue],
    from_vault_readonly: bool,
) -> String {
    let mut msg = String::from("provisioning profile(s) are missing required entitlements:\n");
    let mut any_missing_app_groups = false;

    for issue in issues {
        msg.push_str(&format!(
            "  - {} ({} {})\n",
            issue.bundle_id, issue.platform, issue.channel
        ));
        if !issue.gap.missing_app_groups.is_empty() {
            any_missing_app_groups = true;
            let granted = match &issue.gap.granted_app_groups {
                None => "(not present)".to_string(),
                Some(groups) => format!("{groups:?}"),
            };
            msg.push_str(&format!(
                "    missing App Groups: {:?} (profile currently grants {granted})\n",
                issue.gap.missing_app_groups
            ));
        }
        if issue.gap.missing_network_extension {
            msg.push_str(
                "    missing Network Extension entitlement (com.apple.developer.networking.networkextension)\n",
            );
        }
        let portal_url = match &issue.bundle_resource_id {
            Some(id) => {
                format!(
                    "https://developer.apple.com/account/resources/identifiers/bundleId/edit/{id}"
                )
            }
            None => "https://developer.apple.com/account/resources/identifiers/list/bundleId"
                .to_string(),
        };
        msg.push_str(&format!("    portal: {portal_url}\n"));
    }

    if any_missing_app_groups {
        msg.push_str(
            "\nApp Store Connect API can enable APP_GROUPS on a Bundle ID, but cannot assign specific App Group containers automatically.\nTo fix:\n",
        );
        msg.push_str(
            "  1. Ensure the App Group(s) are registered:\n     https://developer.apple.com/account/resources/identifiers/list/applicationGroup\n",
        );
        msg.push_str(
            "  2. Open each Bundle ID URL above -> click Configure next to App Groups -> select the App Group(s) -> Save.\n",
        );
        if from_vault_readonly {
            let first = &issues[0];
            msg.push_str(&format!(
                "  3. Run `apple-ship profile sync --platform {} --channel {}` locally to regenerate and push the updated profile(s) to Vault.",
                first.platform, first.channel
            ));
        } else {
            msg.push_str(
                "  3. Re-run this command; apple-ship will automatically regenerate and sync the updated profile(s).",
            );
        }
    } else if from_vault_readonly {
        let first = &issues[0];
        msg.push_str(&format!(
            "\nEnsure the required capabilities are enabled on each Bundle ID URL above, then run `apple-ship profile sync --platform {} --channel {}` locally to regenerate and push the updated profile(s) to Vault.",
            first.platform, first.channel
        ));
    } else {
        msg.push_str(
            "\nEnsure the required capabilities are enabled on each Bundle ID URL above, then re-run this command to regenerate the updated profile(s).",
        );
    }

    msg
}

fn save_remote_profile_to_vault(
    vault: &Vault,
    platform: Platform,
    channel: Channel,
    bundle_id: &str,
    remote: &AscProfile,
    cert_serials: Vec<String>,
) -> Result<VaultProfile> {
    let bytes = decode_profile_bytes(remote)?;
    save_remote_profile_bytes_to_vault(
        vault,
        platform,
        channel,
        bundle_id,
        remote,
        &bytes,
        cert_serials,
    )
}

fn save_remote_profile_bytes_to_vault(
    vault: &Vault,
    platform: Platform,
    channel: Channel,
    bundle_id: &str,
    remote: &AscProfile,
    bytes: &[u8],
    cert_serials: Vec<String>,
) -> Result<VaultProfile> {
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
    let profile_path = vault.put_profile(&meta, bytes)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::tempdir;

    fn sample_profile_b64(extra_entitlements: &str) -> String {
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Name</key>
    <string>apple-ship ios development</string>
    <key>Entitlements</key>
    <dict>
        <key>application-identifier</key>
        <string>TEAM123456.io.augite.stranger.PacketTunnel</string>
{extra_entitlements}
    </dict>
</dict>
</plist>
"#
        );
        base64::engine::general_purpose::STANDARD.encode(xml.as_bytes())
    }

    fn make_remote_profile(b64: Option<String>) -> AscProfile {
        AscProfile {
            id: "PROF1".into(),
            name: "apple-ship ios development io.augite.stranger.PacketTunnel".into(),
            profile_type: "IOS_APP_DEVELOPMENT".into(),
            profile_state: "ACTIVE".into(),
            uuid: "uuid-1".into(),
            expiration_date: None,
            profile_content_b64: b64,
            bundle_id_resource_id: Some("BID1".into()),
            bundle_id_identifier: Some("io.augite.stranger.PacketTunnel".into()),
            certificate_ids: vec!["CERT1".into()],
            device_ids: vec!["DEV1".into()],
        }
    }

    #[test]
    fn bundle_id_platform_matching() {
        assert!(bundle_id_matches_platform("UNIVERSAL", Platform::Ios));
        assert!(bundle_id_matches_platform("UNIVERSAL", Platform::MacOs));
        assert!(bundle_id_matches_platform("IOS", Platform::Ios));
        assert!(!bundle_id_matches_platform("IOS", Platform::MacOs));
        assert!(bundle_id_matches_platform("MAC_OS", Platform::MacOs));
        assert!(!bundle_id_matches_platform("MAC_OS", Platform::Ios));
    }

    #[test]
    fn remote_profile_entitlement_check_rejects_empty_and_accepts_covered() {
        let caps = CapabilitiesConfig {
            app_groups: vec!["group.io.augite.stranger".into()],
            network_extension: true,
            extra: Vec::new(),
        };

        let empty_groups = make_remote_profile(Some(sample_profile_b64(
            r#"        <key>com.apple.security.application-groups</key>
        <array/>
        <key>com.apple.developer.networking.networkextension</key>
        <array><string>packet-tunnel-provider</string></array>"#,
        )));
        assert!(!remote_profile_satisfies_capabilities(
            &empty_groups,
            Some(&caps),
            Platform::Ios
        ));

        let covered = make_remote_profile(Some(sample_profile_b64(
            r#"        <key>com.apple.security.application-groups</key>
        <array><string>group.io.augite.stranger</string></array>
        <key>com.apple.developer.networking.networkextension</key>
        <array><string>packet-tunnel-provider</string></array>"#,
        )));
        assert!(remote_profile_satisfies_capabilities(
            &covered,
            Some(&caps),
            Platform::Ios
        ));

        assert!(remote_profile_satisfies_capabilities(
            &empty_groups,
            None,
            Platform::Ios
        ));
    }

    #[test]
    fn formats_entitlement_issues_for_sync_and_readonly_vault() {
        let issues = vec![
            ProfileEntitlementIssue {
                platform: Platform::Ios,
                channel: Channel::Development,
                bundle_id: "io.augite.stranger".into(),
                bundle_resource_id: Some("MAIN123".into()),
                gap: ProfileEntitlementGap {
                    missing_app_groups: vec!["group.io.augite.stranger".into()],
                    granted_app_groups: None,
                    missing_network_extension: false,
                },
            },
            ProfileEntitlementIssue {
                platform: Platform::Ios,
                channel: Channel::Development,
                bundle_id: "io.augite.stranger.PacketTunnel".into(),
                bundle_resource_id: Some("EXT456".into()),
                gap: ProfileEntitlementGap {
                    missing_app_groups: vec!["group.io.augite.stranger".into()],
                    granted_app_groups: Some(Vec::new()),
                    missing_network_extension: false,
                },
            },
        ];

        let live_msg = format_entitlement_issues(&issues, false);
        assert!(live_msg.contains("io.augite.stranger (ios development)"));
        assert!(live_msg.contains("io.augite.stranger.PacketTunnel (ios development)"));
        assert!(live_msg.contains("profile currently grants (not present)"));
        assert!(live_msg.contains("profile currently grants []"));
        assert!(live_msg.contains("identifiers/bundleId/edit/MAIN123"));
        assert!(live_msg.contains("identifiers/bundleId/edit/EXT456"));
        assert!(live_msg.contains("identifiers/list/applicationGroup"));
        assert!(live_msg.contains("Re-run this command"));

        let readonly_issues: Vec<ProfileEntitlementIssue> = issues
            .into_iter()
            .map(|mut i| {
                i.bundle_resource_id = None;
                i
            })
            .collect();
        let ro_msg = format_entitlement_issues(&readonly_issues, true);
        assert!(ro_msg.contains("identifiers/list/bundleId"));
        assert!(ro_msg.contains("apple-ship profile sync --platform ios --channel development"));
    }

    #[test]
    fn find_all_vault_profiles_fails_fast_on_incomplete_entitlements() {
        let tmp = tempdir().unwrap();
        let remote = tmp.path().join("vault.git");
        let status = Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&remote)
            .status()
            .unwrap();
        assert!(status.success());

        let vault = Vault::open(&remote.to_string_lossy(), &tmp.path().join("cache")).unwrap();
        vault
            .init_manifest("TEAM123456", "ISSUER", "KEY123", "PEM")
            .unwrap();

        let app_dir = tmp.path().join("app");
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(
            app_dir.join("apple-ship.toml"),
            r#"
[[extensions]]
bundle_id = "io.augite.stranger.PacketTunnel"
name = "PacketTunnel"
"#,
        )
        .unwrap();
        fs::write(
            app_dir.join("nsh.json"),
            r#"{
  "name": "Stranger",
  "id": "io.augite.stranger",
  "ios": {
    "extensions": [
      {
        "path": "apple/PacketTunnel.appex",
        "entitlements": {
          "com.apple.security.application-groups": ["group.io.augite.stranger"],
          "com.apple.developer.networking.networkextension": ["packet-tunnel-provider"]
        }
      }
    ]
  }
}"#,
        )
        .unwrap();

        let cfg = Config {
            kind: Kind::Nsh,
            team_id: "TEAM123456".into(),
            bundle_id: "io.augite.stranger".into(),
            product_name: "Stranger".into(),
            version: "0.1.0".into(),
            build: 1,
            gpui: None,
            nsh: None,
            native: None,
        };
        let manifest = ProjectManifest::load(&app_dir).unwrap();

        let main_bytes = base64::engine::general_purpose::STANDARD
            .decode(sample_profile_b64(""))
            .unwrap();
        vault
            .put_profile(
                &VaultProfileMeta {
                    platform: "ios".into(),
                    channel: "app-store".into(),
                    bundle_id: "io.augite.stranger".into(),
                    profile_type: "IOS_APP_STORE".into(),
                    asc_id: "P1".into(),
                    uuid: "U1".into(),
                    name: "apple-ship ios app-store io.augite.stranger".into(),
                    cert_serials: vec![],
                    expires_at: None,
                    filename: "io.augite.stranger.mobileprovision".into(),
                },
                &main_bytes,
            )
            .unwrap();

        let bad_ext_bytes = base64::engine::general_purpose::STANDARD
            .decode(sample_profile_b64(
                r#"        <key>com.apple.security.application-groups</key>
        <array/>
        <key>com.apple.developer.networking.networkextension</key>
        <array><string>packet-tunnel-provider</string></array>"#,
            ))
            .unwrap();
        let ext_meta = VaultProfileMeta {
            platform: "ios".into(),
            channel: "app-store".into(),
            bundle_id: "io.augite.stranger.PacketTunnel".into(),
            profile_type: "IOS_APP_STORE".into(),
            asc_id: "P2".into(),
            uuid: "U2".into(),
            name: "apple-ship ios app-store io.augite.stranger.PacketTunnel".into(),
            cert_serials: vec![],
            expires_at: None,
            filename: "io.augite.stranger.PacketTunnel.mobileprovision".into(),
        };
        vault.put_profile(&ext_meta, &bad_ext_bytes).unwrap();

        let err =
            find_all_vault_profiles(&vault, Platform::Ios, Channel::AppStore, &cfg, &manifest)
                .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("io.augite.stranger.PacketTunnel"));
        assert!(msg.contains("group.io.augite.stranger"));
        assert!(msg.contains("profile currently grants []"));
        assert!(msg.contains("apple-ship profile sync --platform ios --channel app-store"));

        let good_ext_bytes = base64::engine::general_purpose::STANDARD
            .decode(sample_profile_b64(
                r#"        <key>com.apple.security.application-groups</key>
        <array><string>group.io.augite.stranger</string></array>
        <key>com.apple.developer.networking.networkextension</key>
        <array><string>packet-tunnel-provider</string></array>"#,
            ))
            .unwrap();
        vault.put_profile(&ext_meta, &good_ext_bytes).unwrap();

        let profiles =
            find_all_vault_profiles(&vault, Platform::Ios, Channel::AppStore, &cfg, &manifest)
                .unwrap();
        assert_eq!(profiles.len(), 2);
    }
}
