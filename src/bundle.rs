use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::assets;
use crate::config::{Config, NativeConfig};
use crate::macos::{
    self, codesign_path_with_keychain, create_dmg, find_identity, notarize, staple, TempKeychain,
};
use crate::manifest::ProjectManifest;
use crate::policy::{Channel, Kind, Platform};
use crate::stamp;
use crate::vault::VaultProfile;

#[derive(Clone, Debug)]
pub struct AscKeyCreds {
    pub key_id: String,
    pub issuer_id: String,
    pub p8_pem: String,
}

pub struct SigningContext<'a> {
    pub keychain: &'a TempKeychain,
    pub team_id: &'a str,
    pub app_identity: String,
    pub installer_identity: Option<String>,
    pub profiles: Vec<VaultProfile>,
    pub asc_key: Option<AscKeyCreds>,
}

impl SigningContext<'_> {
    pub fn primary_profile(&self) -> Option<&VaultProfile> {
        self.profiles.first()
    }
}

/// Legacy Developer ID entry point (used when CI runs with legacy APPLE_CERTIFICATE secrets).
pub fn ship_developer_id(root: &Path, config: &Config) -> Result<PathBuf> {
    let manifest = ProjectManifest::load(root)?;
    manifest.validate_channel(root, Platform::MacOs, Channel::DeveloperId)?;
    manifest.run_pre_build(root, Platform::MacOs, Some(Channel::DeveloperId))?;
    match config.kind {
        Kind::Gpui => ship_gpui_developer_id(root, config, None, None, None, &manifest),
        Kind::Nsh => ship_nsh_developer_id(root, config, None, None, &[], None, &manifest),
        Kind::Native => ship_native_developer_id(root, config, None, None, &[], None, &manifest),
    }
}

/// Unified Vault-backed build, sign, and package pipeline for both local `ship` and `ci`.
pub fn ship(
    root: &Path,
    config: &Config,
    platform: Platform,
    channel: Channel,
    ctx: &SigningContext<'_>,
    project_manifest: &ProjectManifest,
) -> Result<PathBuf> {
    project_manifest.run_pre_build(root, platform, Some(channel))?;
    match (platform, channel) {
        (Platform::MacOs, Channel::DeveloperId) => match config.kind {
            Kind::Gpui => ship_gpui_developer_id(
                root,
                config,
                Some(ctx.app_identity.as_str()),
                Some(ctx.keychain.path()),
                ctx.asc_key.as_ref(),
                project_manifest,
            ),
            Kind::Nsh => ship_nsh_developer_id(
                root,
                config,
                Some(ctx.app_identity.as_str()),
                Some(ctx.keychain.path()),
                &ctx.profiles,
                ctx.asc_key.as_ref(),
                project_manifest,
            ),
            Kind::Native => ship_native_developer_id(
                root,
                config,
                Some(ctx.app_identity.as_str()),
                Some(ctx.keychain.path()),
                &ctx.profiles,
                ctx.asc_key.as_ref(),
                project_manifest,
            ),
        },
        (Platform::MacOs, Channel::AppStore) => {
            ship_macos_app_store(root, config, ctx, project_manifest)
        }
        (Platform::Ios, Channel::AppStore | Channel::Adhoc) => {
            ship_ios_distribution(root, config, channel, ctx, project_manifest)
        }
        (Platform::Ios, Channel::Development) => {
            build_ios_development(root, config, ctx, project_manifest)
        }
        (Platform::MacOs, Channel::Development) => {
            build_macos_development(root, config, ctx, project_manifest)
        }
        (Platform::Ios, Channel::DeveloperId) => {
            bail!("iOS does not support the `developer-id` channel; use `app-store`, `adhoc`, or `development`")
        }
        (Platform::MacOs, Channel::Adhoc) => {
            bail!("macOS does not support the `adhoc` channel; use `developer-id` or `app-store`")
        }
    }
}

/// Build and sign an installable bundle for local deployment (`apple-ship deploy`).
pub fn build_for_deploy(
    root: &Path,
    config: &Config,
    platform: Platform,
    ctx: &SigningContext<'_>,
    project_manifest: &ProjectManifest,
) -> Result<PathBuf> {
    project_manifest.run_pre_build(root, platform, Some(Channel::Development))?;
    match platform {
        Platform::Ios => build_ios_development(root, config, ctx, project_manifest),
        Platform::MacOs => build_macos_development(root, config, ctx, project_manifest),
    }
}

pub fn warm_cache(
    root: &Path,
    config: &Config,
    project_manifest: &crate::manifest::ProjectManifest,
) -> Result<()> {
    project_manifest.run_pre_build(root, Platform::MacOs, None)?;
    match config.kind {
        Kind::Gpui => {
            build_gpui(root, config)?;
            Ok(())
        }
        Kind::Nsh => {
            let out_dir = root.join("target/apple-ship");
            let nsh_out = out_dir.join("nsh-out");
            build_nsh_macos(root, &nsh_out, None, &[])?;
            if out_dir.exists() {
                let _ = fs::remove_dir_all(&out_dir);
            }
            Ok(())
        }
        Kind::Native => Ok(()),
    }
}

/// `nsh package --target macos` accepts only one `--profile` (the main app's).
/// For any additional extension profiles, pre-embed each matching `.provisionprofile`
/// into `<appex>/Contents/embedded.provisionprofile` based on `nsh.json` `macos.extensions`
/// so `nsh package` copies and signs the `.appex` with its exact entitlements intact.
fn pre_embed_macos_nsh_extension_profiles(root: &Path, profiles: &[VaultProfile]) -> Result<()> {
    if profiles.len() <= 1 {
        return Ok(());
    }
    let nsh_json_path = root.join("nsh.json");
    let Ok(text) = fs::read_to_string(&nsh_json_path) else {
        return Ok(());
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Ok(());
    };
    let Some(exts) = val
        .get("macos")
        .and_then(|m| m.get("extensions"))
        .and_then(|e| e.as_array())
    else {
        return Ok(());
    };
    for ext in exts {
        let Some(rel_path) = ext.get("path").and_then(|p| p.as_str()) else {
            continue;
        };
        let appex_dir = root.join(rel_path);
        let plist_path = appex_dir.join("Contents/Info.plist");
        let Ok(plist_val) = plist::Value::from_file(&plist_path) else {
            continue;
        };
        let Some(bid) = plist_val
            .as_dictionary()
            .and_then(|d| d.get("CFBundleIdentifier"))
            .and_then(|v| v.as_string())
        else {
            continue;
        };
        if let Some(prof) = profiles.iter().find(|p| p.meta.bundle_id == bid) {
            let dest = appex_dir.join("Contents/embedded.provisionprofile");
            fs::copy(&prof.profile_path, &dest).with_context(|| {
                format!(
                    "embed extension profile {} into {}",
                    prof.profile_path.display(),
                    dest.display()
                )
            })?;
        }
    }
    Ok(())
}

struct NshMacOsExtension {
    bundle_name: String,
    entitlements: Option<serde_json::Map<String, serde_json::Value>>,
}

fn read_nsh_json(root: &Path) -> Option<serde_json::Value> {
    let text = fs::read_to_string(root.join("nsh.json")).ok()?;
    serde_json::from_str(&text).ok()
}

fn nsh_macos_extensions(root: &Path) -> Vec<NshMacOsExtension> {
    let Some(val) = read_nsh_json(root) else {
        return Vec::new();
    };
    let Some(exts) = val
        .get("macos")
        .and_then(|m| m.get("extensions"))
        .and_then(|e| e.as_array())
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ext in exts {
        let Some(rel_path) = ext.get("path").and_then(|p| p.as_str()) else {
            continue;
        };
        let Some(bundle_name) = Path::new(rel_path).file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let entitlements = ext
            .get("entitlements")
            .and_then(|v| v.as_object())
            .cloned();
        out.push(NshMacOsExtension {
            bundle_name: bundle_name.to_string(),
            entitlements,
        });
    }
    out
}

fn nsh_macos_app_entitlements(root: &Path) -> Option<serde_json::Map<String, serde_json::Value>> {
    read_nsh_json(root)?
        .get("macos")?
        .get("entitlements")?
        .as_object()
        .cloned()
}

fn nsh_macos_category(root: &Path) -> Option<String> {
    read_nsh_json(root)?
        .get("macos")?
        .get("infoPlist")?
        .get("LSApplicationCategoryType")?
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn extract_profile_app_id_and_team(profile_path: &Path) -> (Option<String>, Option<String>) {
    let Ok(bytes) = fs::read(profile_path) else {
        return (None, None);
    };
    let xml_start = bytes.windows(5).position(|w| w == b"<?xml");
    let xml_end = bytes
        .windows(8)
        .rposition(|w| w == b"</plist>")
        .map(|pos| pos + 8);
    let (Some(start), Some(end)) = (xml_start, xml_end) else {
        return (None, None);
    };
    if end <= start {
        return (None, None);
    }
    let Ok(val) = plist::Value::from_reader_xml(&bytes[start..end]) else {
        return (None, None);
    };
    let Some(dict) = val.as_dictionary() else {
        return (None, None);
    };
    let ent = dict.get("Entitlements").and_then(|v| v.as_dictionary());
    let app_id = ent
        .and_then(|e| e.get("com.apple.application-identifier"))
        .and_then(|v| v.as_string())
        .map(str::to_string);
    let team_id = ent
        .and_then(|e| e.get("com.apple.developer.team-identifier"))
        .and_then(|v| v.as_string())
        .map(str::to_string)
        .or_else(|| {
            dict.get("TeamIdentifier")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_string())
                .map(str::to_string)
        });
    (app_id, team_id)
}

fn json_to_plist_value(v: &serde_json::Value) -> Result<plist::Value> {
    Ok(match v {
        serde_json::Value::Bool(b) => plist::Value::Boolean(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                plist::Value::Integer(i.into())
            } else if let Some(u) = n.as_u64() {
                plist::Value::Integer(u.into())
            } else if let Some(f) = n.as_f64() {
                plist::Value::Real(f)
            } else {
                bail!("unsupported JSON number in entitlements: {n}");
            }
        }
        serde_json::Value::String(s) => plist::Value::String(s.clone()),
        serde_json::Value::Array(items) => {
            let mut arr = Vec::with_capacity(items.len());
            for item in items {
                arr.push(json_to_plist_value(item)?);
            }
            plist::Value::Array(arr)
        }
        serde_json::Value::Object(map) => {
            let mut dict = plist::Dictionary::new();
            for (k, val) in map {
                dict.insert(k.clone(), json_to_plist_value(val)?);
            }
            plist::Value::Dictionary(dict)
        }
        serde_json::Value::Null => bail!("null value is not valid in Apple entitlements"),
    })
}

fn write_nsh_entitlements_plist(
    base: Option<&serde_json::Map<String, serde_json::Value>>,
    profile_path: Option<&Path>,
    team_id: &str,
    bundle_id: &str,
    force_sandbox: bool,
    dest: &Path,
) -> Result<()> {
    let mut dict = plist::Dictionary::new();
    if let Some(map) = base {
        for (k, v) in map {
            dict.insert(k.clone(), json_to_plist_value(v)?);
        }
    }
    if force_sandbox && !dict.contains_key("com.apple.security.app-sandbox") {
        dict.insert(
            "com.apple.security.app-sandbox".into(),
            plist::Value::Boolean(true),
        );
    }
    let (prof_app_id, prof_team_id) = profile_path
        .map(extract_profile_app_id_and_team)
        .unwrap_or((None, None));
    let resolved_team = prof_team_id.unwrap_or_else(|| team_id.to_string());
    let resolved_app_id = prof_app_id.unwrap_or_else(|| format!("{resolved_team}.{bundle_id}"));
    dict.insert(
        "com.apple.application-identifier".into(),
        plist::Value::String(resolved_app_id),
    );
    dict.insert(
        "com.apple.developer.team-identifier".into(),
        plist::Value::String(resolved_team),
    );
    plist::Value::Dictionary(dict)
        .to_file_xml(dest)
        .with_context(|| format!("write entitlements plist {}", dest.display()))?;
    Ok(())
}

fn strip_mas_updater_metadata(app: &Path) -> Result<()> {
    let app_json = app.join("Contents/Resources/nsh/app.json");
    if app_json.is_file() {
        let text = fs::read_to_string(&app_json)?;
        if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(obj) = val.as_object_mut() {
                if obj.remove("updater").is_some() {
                    fs::write(&app_json, serde_json::to_string(&val)?)?;
                }
            }
        }
    }
    let updater_json = app.join("Contents/Resources/nsh-updater.json");
    if updater_json.is_file() {
        let _ = fs::remove_file(&updater_json);
    }
    Ok(())
}

struct XcodeSdkMetadata {
    build_machine_os_build: String,
    dt_platform_name: &'static str,
    dt_platform_version: String,
    dt_platform_build: String,
    dt_sdk_name: String,
    dt_sdk_build: String,
    dt_xcode: String,
    dt_xcode_build: String,
}

impl XcodeSdkMetadata {
    fn detect(platform: Platform) -> Result<Self> {
        let sdk = match platform {
            Platform::Ios => "iphoneos",
            Platform::MacOs => "macosx",
        };
        let sdk_version = macos::run("xcrun", &["--sdk", sdk, "--show-sdk-version"])?
            .trim()
            .to_string();
        let sdk_build = macos::run("xcrun", &["--sdk", sdk, "--show-sdk-build-version"])?
            .trim()
            .to_string();
        let platform_version = macos::run("xcrun", &["--sdk", sdk, "--show-sdk-platform-version"])
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| sdk_version.clone());
        let build_machine_os_build = macos::run("sw_vers", &["-buildVersion"])?
            .trim()
            .to_string();
        let xcode_out = macos::run("xcodebuild", &["-version"])?;
        let (dt_xcode, dt_xcode_build) = parse_xcodebuild_version(&xcode_out)
            .context("failed to parse `xcodebuild -version` output")?;

        Ok(Self {
            build_machine_os_build,
            dt_platform_name: sdk,
            dt_platform_version: platform_version,
            dt_platform_build: sdk_build.clone(),
            dt_sdk_name: format!("{sdk}{sdk_version}"),
            dt_sdk_build: sdk_build,
            dt_xcode,
            dt_xcode_build,
        })
    }
}

fn parse_xcodebuild_version(output: &str) -> Option<(String, String)> {
    let mut dt_xcode = None;
    let mut dt_xcode_build = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Xcode ") {
            let mut parts = rest.trim().split('.');
            let major: u32 = parts.next()?.parse().ok()?;
            let minor: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let patch: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            dt_xcode = Some(format!("{:04}", major * 100 + minor * 10 + patch));
        } else if let Some(rest) = trimmed.strip_prefix("Build version ") {
            let b = rest.trim();
            if !b.is_empty() {
                dt_xcode_build = Some(b.to_string());
            }
        }
    }
    Some((dt_xcode?, dt_xcode_build?))
}

fn stamp_app_store_sdk_metadata(
    plist_path: &Path,
    platform: Platform,
    meta: &XcodeSdkMetadata,
) -> Result<()> {
    let mut value =
        plist::Value::from_file(plist_path).with_context(|| format!("read {}", plist_path.display()))?;
    let dict = value
        .as_dictionary_mut()
        .context("Info.plist root is not a dict")?;

    let insert_str = |d: &mut plist::Dictionary, key: &str, val: &str| {
        if !d.contains_key(key) && !val.is_empty() {
            d.insert(key.into(), plist::Value::String(val.to_string()));
        }
    };

    insert_str(dict, "BuildMachineOSBuild", &meta.build_machine_os_build);
    insert_str(dict, "DTCompiler", "com.apple.compilers.llvm.clang.1_0");
    insert_str(dict, "DTPlatformName", meta.dt_platform_name);
    insert_str(dict, "DTPlatformVersion", &meta.dt_platform_version);
    insert_str(dict, "DTPlatformBuild", &meta.dt_platform_build);
    insert_str(dict, "DTSDKName", &meta.dt_sdk_name);
    insert_str(dict, "DTSDKBuild", &meta.dt_sdk_build);
    insert_str(dict, "DTXcode", &meta.dt_xcode);
    insert_str(dict, "DTXcodeBuild", &meta.dt_xcode_build);

    let supported_platform = match platform {
        Platform::Ios => "iPhoneOS",
        Platform::MacOs => "MacOSX",
    };
    if !dict.contains_key("CFBundleSupportedPlatforms") {
        dict.insert(
            "CFBundleSupportedPlatforms".into(),
            plist::Value::Array(vec![plist::Value::String(supported_platform.into())]),
        );
    }

    if platform == Platform::Ios {
        if !dict.contains_key("UIDeviceFamily") {
            dict.insert(
                "UIDeviceFamily".into(),
                plist::Value::Array(vec![
                    plist::Value::Integer(1.into()),
                    plist::Value::Integer(2.into()),
                ]),
            );
        }
        match dict.get_mut("UIRequiredDeviceCapabilities") {
            Some(plist::Value::Array(caps)) => {
                if !caps.iter().any(|v| v.as_string() == Some("arm64")) {
                    caps.push(plist::Value::String("arm64".into()));
                }
            }
            None => {
                dict.insert(
                    "UIRequiredDeviceCapabilities".into(),
                    plist::Value::Array(vec![plist::Value::String("arm64".into())]),
                );
            }
            _ => {}
        }
    }

    value
        .to_file_xml(plist_path)
        .with_context(|| format!("write {}", plist_path.display()))?;
    Ok(())
}

/// Ensure every iOS `.appex` listed in `nsh.json` `ios.extensions` has App Store-required
/// Xcode/SDK `DT*` metadata, `UIRequiredDeviceCapabilities` (`arm64`), and matching versions
/// before `nsh package --target ios` copies and signs it into the `.ipa`.
fn prepare_nsh_ios_extension_plists(root: &Path, config: &Config) -> Result<()> {
    let Some(val) = read_nsh_json(root) else {
        return Ok(());
    };
    let Some(exts) = val
        .get("ios")
        .and_then(|i| i.get("extensions"))
        .and_then(|e| e.as_array())
    else {
        return Ok(());
    };
    let plist_paths: Vec<PathBuf> = exts
        .iter()
        .filter_map(|ext| ext.get("path").and_then(|p| p.as_str()))
        .map(|rel| root.join(rel).join("Info.plist"))
        .filter(|p| p.is_file())
        .collect();
    if plist_paths.is_empty() {
        return Ok(());
    }

    let meta = XcodeSdkMetadata::detect(Platform::Ios)?;
    for plist_path in plist_paths {
        stamp::write_plist_versions(&plist_path, &config.version, config.build)?;
        stamp_app_store_sdk_metadata(&plist_path, Platform::Ios, &meta)?;
    }
    Ok(())
}

/// Embed each extension's own provisioning profile, stamp matching bundle versions,
/// inject `com.apple.application-identifier` + `com.apple.developer.team-identifier`,
/// and re-sign all macOS `.appex` bundles and the enclosing `.app` inside-out.
fn resign_macos_nsh_app_and_extensions(
    app: &Path,
    root: &Path,
    config: &Config,
    ctx: &SigningContext<'_>,
    is_app_store: bool,
) -> Result<()> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir =
        std::env::temp_dir().join(format!("apple-ship-ent-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&tmp_dir)?;

    let res = (|| -> Result<()> {
        let macos_sdk_meta = if is_app_store {
            Some(XcodeSdkMetadata::detect(Platform::MacOs)?)
        } else {
            None
        };
        let configured_exts = nsh_macos_extensions(root);
        let plugins_dir = app.join("Contents/PlugIns");
        if plugins_dir.is_dir() {
            let mut appex_paths: Vec<PathBuf> = fs::read_dir(&plugins_dir)?
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("appex"))
                .collect();
            appex_paths.sort();

            for (idx, appex_path) in appex_paths.iter().enumerate() {
                let ext_plist_path = appex_path.join("Contents/Info.plist");
                let plist_val = plist::Value::from_file(&ext_plist_path)
                    .with_context(|| format!("read {}", ext_plist_path.display()))?;
                let ext_bid = plist_val
                    .as_dictionary()
                    .and_then(|d| d.get("CFBundleIdentifier"))
                    .and_then(|v| v.as_string())
                    .map(str::to_string)
                    .with_context(|| {
                        format!(
                            "extension Info.plist missing CFBundleIdentifier: {}",
                            ext_plist_path.display()
                        )
                    })?;

                stamp::write_plist_versions(&ext_plist_path, &config.version, config.build)?;
                if let Some(meta) = &macos_sdk_meta {
                    stamp_app_store_sdk_metadata(&ext_plist_path, Platform::MacOs, meta)?;
                }

                let ext_prof = ctx.profiles.iter().find(|p| p.meta.bundle_id == ext_bid);
                if is_app_store && ext_prof.is_none() {
                    bail!(
                        "missing Mac App Store provisioning profile for extension `{ext_bid}` (add it to `apple-ship.toml` `[[extensions]]`)"
                    );
                }
                if let Some(prof) = ext_prof {
                    let dest = appex_path.join("Contents/embedded.provisionprofile");
                    fs::copy(&prof.profile_path, &dest).with_context(|| {
                        format!(
                            "embed extension profile {} into {}",
                            prof.profile_path.display(),
                            dest.display()
                        )
                    })?;
                }

                let ext_name = appex_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                let ext_ent_map = configured_exts
                    .iter()
                    .find(|e| e.bundle_name == ext_name)
                    .and_then(|e| e.entitlements.as_ref());

                let ext_ent_file = tmp_dir.join(format!("ext-{idx}.entitlements"));
                write_nsh_entitlements_plist(
                    ext_ent_map,
                    ext_prof.map(|p| p.profile_path.as_path()),
                    ctx.team_id,
                    &ext_bid,
                    is_app_store,
                    &ext_ent_file,
                )?;

                let ext_fw_dir = appex_path.join("Contents/Frameworks");
                if ext_fw_dir.is_dir() {
                    for entry in fs::read_dir(&ext_fw_dir)?.flatten() {
                        let p = entry.path();
                        let ext = p.extension().and_then(|e| e.to_str());
                        if matches!(ext, Some("framework" | "dylib" | "so")) {
                            codesign_path_with_keychain(
                                &ctx.app_identity,
                                &p,
                                None,
                                true,
                                Some(ctx.keychain.path()),
                            )?;
                        }
                    }
                }

                codesign_path_with_keychain(
                    &ctx.app_identity,
                    appex_path,
                    Some(&ext_ent_file),
                    true,
                    Some(ctx.keychain.path()),
                )?;
            }
        }

        if is_app_store {
            strip_mas_updater_metadata(app)?;
            if let Some(meta) = &macos_sdk_meta {
                let app_plist = app.join("Contents/Info.plist");
                if app_plist.is_file() {
                    stamp_app_store_sdk_metadata(&app_plist, Platform::MacOs, meta)?;
                }
            }
        }

        if let Some(primary) = ctx.primary_profile() {
            fs::copy(
                &primary.profile_path,
                app.join("Contents/embedded.provisionprofile"),
            )?;
        }

        let app_ent_map = nsh_macos_app_entitlements(root);
        let app_ent_file = tmp_dir.join("app.entitlements");
        write_nsh_entitlements_plist(
            app_ent_map.as_ref(),
            ctx.primary_profile().map(|p| p.profile_path.as_path()),
            ctx.team_id,
            &config.bundle_id,
            is_app_store,
            &app_ent_file,
        )?;

        codesign_path_with_keychain(
            &ctx.app_identity,
            app,
            Some(&app_ent_file),
            true,
            Some(ctx.keychain.path()),
        )?;

        macos::run(
            "codesign",
            &[
                "--verify",
                "--deep",
                "--strict",
                "--verbose=2",
                &app.to_string_lossy(),
            ],
        )?;
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp_dir);
    res
}

fn build_nsh_macos(
    root: &Path,
    nsh_out: &Path,
    sign_identity: Option<&str>,
    profiles: &[VaultProfile],
) -> Result<()> {
    if nsh_out.exists() {
        fs::remove_dir_all(nsh_out)?;
    }
    fs::create_dir_all(nsh_out)?;
    pre_embed_macos_nsh_extension_profiles(root, profiles)?;

    let mut cmd = build_cmd("nsh");
    cmd.args(["package", "--target", "macos", "--out"])
        .arg(nsh_out);
    if let Some(id) = sign_identity {
        cmd.arg("--sign").arg(id);
    }
    if let Some(primary) = profiles.first() {
        cmd.arg("--profile").arg(&primary.profile_path);
    }
    let status = cmd
        .current_dir(root)
        .status()
        .context("nsh package --target macos")?;
    if !status.success() {
        bail!("nsh package --target macos failed");
    }
    Ok(())
}

const NSH_UPDATER_DIR: &str = "nsh-updater";

/// Return the primary artifact plus any generated NSH updater release assets
/// (`*.tar.gz`, `latest.json`, `latest.json.sig`) sitting in the sibling
/// `nsh-updater/` directory.
pub fn release_files_for(artifact: &Path) -> Vec<PathBuf> {
    let mut files = vec![artifact.to_path_buf()];
    if let Some(parent) = artifact.parent() {
        let updater_dir = parent.join(NSH_UPDATER_DIR);
        if let Ok(entries) = fs::read_dir(&updater_dir) {
            let mut extra: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.is_file())
                .collect();
            extra.sort();
            files.extend(extra);
        }
    }
    files
}

fn ship_nsh_developer_id(
    root: &Path,
    config: &Config,
    explicit_identity: Option<&str>,
    keychain: Option<&Path>,
    profiles: &[VaultProfile],
    asc_key: Option<&AscKeyCreds>,
    project_manifest: &ProjectManifest,
) -> Result<PathBuf> {
    let nsh = config.nsh()?;
    let macos_assets = project_manifest.resolved_assets(Platform::MacOs)?;
    let out_dir = root.join("target/apple-ship");
    let nsh_out = out_dir.join("nsh-out");
    let updater_dir = out_dir.join(NSH_UPDATER_DIR);
    if updater_dir.exists() {
        fs::remove_dir_all(&updater_dir)?;
    }

    let identity = match explicit_identity {
        Some(id) => id.to_string(),
        None => find_identity(Channel::DeveloperId, &config.team_id)?,
    };

    if profiles.is_empty() {
        build_nsh_macos(root, &nsh_out, None, &[])?;
    } else {
        // When direct provisioning profiles / extensions are present, let `nsh package`
        // embed all profiles and sign the app + extensions with their exact `nsh.json` entitlements.
        build_nsh_macos(root, &nsh_out, Some(&identity), profiles)?;
    }

    let app = find_ext_recursive(&nsh_out, "app")
        .or_else(|_| find_ext_recursive(&root.join(".nsh/out"), "app"))
        .or_else(|_| find_ext_recursive(&root.join("dist"), "app"))?;

    if profiles.is_empty() {
        let plist_path = app.join("Contents/Info.plist");
        if plist_path.is_file() {
            stamp::write_plist_versions(&plist_path, &config.version, config.build)?;
        }
        let embedded = assets::embed_bundle_assets(&app, root, Platform::MacOs, &macos_assets)?;
        let entitlements = entitlements_path(root, &out_dir, nsh.entitlements.as_deref())?;
        assets::sign_embedded_assets(
            &embedded,
            &identity,
            Some(&entitlements),
            true,
            false,
            keychain,
        )?;
        sign_macos_app_bundle(&app, &identity, &entitlements, keychain)?;
        if !embedded.is_empty() {
            macos::codesign_verify_deep(&app)?;
        }
    } else if !macos_assets.is_empty() {
        let embedded = assets::embed_bundle_assets(&app, root, Platform::MacOs, &macos_assets)?;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_dir =
            std::env::temp_dir().join(format!("apple-ship-ent-{}-{nonce}", std::process::id()));
        fs::create_dir_all(&tmp_dir)?;
        let sign_res = (|| -> Result<()> {
            let app_ent_map = nsh_macos_app_entitlements(root);
            let app_ent_file = tmp_dir.join("app.entitlements");
            write_nsh_entitlements_plist(
                app_ent_map.as_ref(),
                profiles.first().map(|p| p.profile_path.as_path()),
                &config.team_id,
                &config.bundle_id,
                false,
                &app_ent_file,
            )?;
            assets::sign_embedded_assets(
                &embedded,
                &identity,
                Some(&app_ent_file),
                true,
                false,
                keychain,
            )?;
            codesign_path_with_keychain(&identity, &app, Some(&app_ent_file), true, keychain)?;
            macos::codesign_verify_deep(&app)?;
            Ok(())
        })();
        let _ = fs::remove_dir_all(&tmp_dir);
        sign_res?;
    }

    let dmg = out_dir.join(format!("{}.dmg", config.product_name));
    create_dmg(&app, &dmg, &config.product_name)?;
    codesign_path_with_keychain(&identity, &dmg, None, false, keychain)?;
    notarize_dmg(&dmg, &config.team_id, asc_key)?;
    staple(&dmg)?;

    if nsh.has_updater {
        prepare_nsh_updater_assets(root, config, nsh, &app, &nsh_out, &updater_dir)?;
    }

    Ok(dmg)
}

/// Staple the notarized `.app`, re-archive it under the exact platform archive
/// name(s) `nsh package` emitted, and run `nsh update-manifest` to write
/// `latest.json` (and `latest.json.sig` when `NSH_UPDATER_KEY` is set).
fn prepare_nsh_updater_assets(
    root: &Path,
    config: &Config,
    nsh: &crate::config::NshConfig,
    app: &Path,
    nsh_out: &Path,
    updater_dir: &Path,
) -> Result<()> {
    staple(app)?;
    macos::run(
        "/usr/bin/codesign",
        &["--verify", "--deep", "--strict", &app.to_string_lossy()],
    )
    .context("verify signed macOS app bundle for nsh-updater")?;

    fs::create_dir_all(updater_dir)?;

    let mut archive_names = find_nsh_tar_gz_names(nsh_out);
    if archive_names.is_empty() {
        let safe_name: String = config
            .product_name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let arch = if cfg!(target_arch = "aarch64") {
            "aarch64"
        } else {
            "x86_64"
        };
        archive_names.push(format!(
            "{safe_name}-{}-macos-{arch}.tar.gz",
            config.version
        ));
    }

    let app_parent = app
        .parent()
        .context("packaged .app has no parent directory")?;
    let app_name = app.file_name().context("packaged .app has no file name")?;

    let mut archives = Vec::with_capacity(archive_names.len());
    for (idx, name) in archive_names.iter().enumerate() {
        let dest = updater_dir.join(name);
        if idx == 0 {
            let output = Command::new("tar")
                .env("COPYFILE_DISABLE", "1")
                .arg("-czf")
                .arg(&dest)
                .arg("-C")
                .arg(app_parent)
                .arg(app_name)
                .output()
                .context("run tar to create nsh-updater macOS archive")?;
            if !output.status.success() {
                bail!(
                    "tar failed creating {}: {}",
                    dest.display(),
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
        } else {
            fs::copy(&archives[0], &dest)
                .with_context(|| format!("copy update archive to {}", dest.display()))?;
        }
        archives.push(dest);
    }

    let tag = macos::env_nonempty("GITHUB_REF_NAME")
        .filter(|s| s.starts_with('v'))
        .unwrap_or_else(|| format!("v{}", config.version));

    let mut temp_key: Option<PathBuf> = None;
    let mut cmd = build_cmd("nsh");
    cmd.arg("update-manifest");
    for archive in &archives {
        cmd.arg(archive);
    }
    cmd.arg("--entry").arg(root).arg("-o").arg(updater_dir);
    if let Some(repo) = &nsh.updater_github {
        cmd.arg("--base-url")
            .arg(format!("https://github.com/{repo}/releases/download/{tag}"));
    }
    if let Some(key_material) = macos::env_nonempty("NSH_UPDATER_KEY") {
        let tmp = std::env::var("RUNNER_TEMP")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        let key_path = tmp.join(format!(
            "apple-ship-nsh-updater-{}.secret",
            std::process::id()
        ));
        fs::write(&key_path, key_material)?;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
        cmd.arg("--key").arg(&key_path);
        temp_key = Some(key_path);
    }

    let status = cmd
        .current_dir(root)
        .status()
        .context("nsh update-manifest")?;
    if let Some(key_path) = temp_key {
        let _ = fs::remove_file(key_path);
    }
    if !status.success() {
        bail!("nsh update-manifest failed");
    }

    println!(
        "updater   manifest and signed archive ready in {}",
        updater_dir.display()
    );
    Ok(())
}

fn find_nsh_tar_gz_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_file())
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|name| name.ends_with(".tar.gz"))
        .collect();
    names.sort();
    names
}

fn ship_gpui_developer_id(
    root: &Path,
    config: &Config,
    explicit_identity: Option<&str>,
    keychain: Option<&Path>,
    asc_key: Option<&AscKeyCreds>,
    project_manifest: &ProjectManifest,
) -> Result<PathBuf> {
    let gpui = config.gpui()?;
    let macos_assets = project_manifest.resolved_assets(Platform::MacOs)?;
    let bin_path = build_gpui(root, config)?;

    let out_dir = root.join("target/apple-ship");
    fs::create_dir_all(&out_dir)?;
    let app = out_dir.join(format!("{}.app", config.product_name));
    let executable = assemble_gpui_app(root, config, &bin_path, &app)?;

    let identity = match explicit_identity {
        Some(id) => id.to_string(),
        None => find_identity(Channel::DeveloperId, &config.team_id)?,
    };
    let embedded = assets::embed_bundle_assets(&app, root, Platform::MacOs, &macos_assets)?;
    let entitlements = entitlements_path(root, &out_dir, gpui.entitlements.as_deref())?;
    assets::sign_embedded_assets(
        &embedded,
        &identity,
        Some(&entitlements),
        true,
        false,
        keychain,
    )?;
    codesign_path_with_keychain(
        &identity,
        &app.join("Contents/MacOS").join(&executable),
        Some(&entitlements),
        true,
        keychain,
    )?;
    codesign_path_with_keychain(&identity, &app, Some(&entitlements), true, keychain)?;
    if !embedded.is_empty() {
        macos::codesign_verify_deep(&app)?;
    }

    let dmg = out_dir.join(format!("{}.dmg", config.product_name));
    create_dmg(&app, &dmg, &config.product_name)?;
    codesign_path_with_keychain(&identity, &dmg, None, false, keychain)?;
    notarize_dmg(&dmg, &config.team_id, asc_key)?;
    staple(&dmg)?;
    Ok(dmg)
}

fn ship_native_developer_id(
    root: &Path,
    config: &Config,
    explicit_identity: Option<&str>,
    keychain: Option<&Path>,
    profiles: &[VaultProfile],
    asc_key: Option<&AscKeyCreds>,
    project_manifest: &ProjectManifest,
) -> Result<PathBuf> {
    let native = config.native()?;
    let macos_assets = project_manifest.resolved_assets(Platform::MacOs)?;
    ensure_xcode_project(root, native)?;
    if !profiles.is_empty() {
        install_all_profiles_for_xcode(profiles, Platform::MacOs)?;
    }

    let archive = root.join("build/apple-ship.xcarchive");
    if archive.exists() {
        fs::remove_dir_all(&archive)?;
    }
    let mut archive_cmd = build_cmd("xcodebuild");
    archive_cmd
        .arg("archive")
        .arg("-scheme")
        .arg(&native.scheme)
        .arg("-configuration")
        .arg("Release")
        .arg("-archivePath")
        .arg(&archive)
        .arg("-destination")
        .arg("generic/platform=macOS")
        .arg(format!("DEVELOPMENT_TEAM={}", config.team_id));
    if let Some(id) = explicit_identity {
        archive_cmd
            .arg("CODE_SIGN_STYLE=Manual")
            .arg(format!("CODE_SIGN_IDENTITY={id}"));
    }
    if let Some(kc) = keychain {
        archive_cmd.arg(format!("OTHER_CODE_SIGN_FLAGS=--keychain {}", kc.display()));
    }
    if config.build > 0 {
        archive_cmd.arg(format!("CURRENT_PROJECT_VERSION={}", config.build));
    }
    add_project_args(&mut archive_cmd, root, native);
    let status = archive_cmd.current_dir(root).status()?;
    if !status.success() {
        bail!("xcodebuild archive failed");
    }

    let export_dir = root.join("build/apple-ship-export");
    if export_dir.exists() {
        fs::remove_dir_all(&export_dir)?;
    }
    fs::create_dir_all(&export_dir)?;
    let plist_path = root.join("build/ExportOptions-developer-id.plist");
    let export_plist = match explicit_identity {
        Some(id) => format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key>
    <string>developer-id</string>
    <key>teamID</key>
    <string>{}</string>
    <key>signingStyle</key>
    <string>manual</string>
    <key>signingCertificate</key>
    <string>{id}</string>
</dict>
</plist>
"#,
            config.team_id
        ),
        None => format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key>
    <string>developer-id</string>
    <key>teamID</key>
    <string>{}</string>
    <key>signingStyle</key>
    <string>automatic</string>
</dict>
</plist>
"#,
            config.team_id
        ),
    };
    fs::write(&plist_path, export_plist)?;

    let status = build_cmd("xcodebuild")
        .args([
            "-exportArchive",
            "-archivePath",
            &archive.to_string_lossy(),
            "-exportPath",
            &export_dir.to_string_lossy(),
            "-exportOptionsPlist",
            &plist_path.to_string_lossy(),
        ])
        .current_dir(root)
        .status()?;
    if !status.success() {
        bail!("xcodebuild -exportArchive failed");
    }

    let app = find_ext_direct(&export_dir, "app")?;
    let identity = match explicit_identity {
        Some(id) => id.to_string(),
        None => find_identity(Channel::DeveloperId, &config.team_id)?,
    };
    if !macos_assets.is_empty() {
        let embedded = assets::embed_bundle_assets(&app, root, Platform::MacOs, &macos_assets)?;
        assets::sign_embedded_assets(&embedded, &identity, None, true, false, keychain)?;
        macos::codesign_path_preserve_entitlements(&identity, &app, true, keychain)?;
        macos::codesign_verify_deep(&app)?;
    }
    let out_dir = root.join("target/apple-ship");
    fs::create_dir_all(&out_dir)?;
    let dmg = out_dir.join(format!("{}.dmg", config.product_name));
    create_dmg(&app, &dmg, &config.product_name)?;
    codesign_path_with_keychain(&identity, &dmg, None, false, keychain)?;
    notarize_dmg(&dmg, &config.team_id, asc_key)?;
    staple(&dmg)?;
    Ok(dmg)
}

fn ship_macos_app_store(
    root: &Path,
    config: &Config,
    ctx: &SigningContext<'_>,
    project_manifest: &ProjectManifest,
) -> Result<PathBuf> {
    let macos_assets = project_manifest.resolved_assets(Platform::MacOs)?;
    let profile = ctx
        .primary_profile()
        .context("Mac App Store build requires a MAC_APP_STORE provisioning profile")?;
    let installer_identity = ctx
        .installer_identity
        .as_deref()
        .context("Mac App Store build requires a Mac Installer Distribution certificate")?;
    let out_dir = root.join("target/apple-ship/macos-app-store");
    if out_dir.exists() {
        fs::remove_dir_all(&out_dir)?;
    }
    fs::create_dir_all(&out_dir)?;

    match config.kind {
        Kind::Nsh => {
            let has_macos_exts = !nsh_macos_extensions(root).is_empty();
            if !has_macos_exts && macos_assets.is_empty() {
                pre_embed_macos_nsh_extension_profiles(root, &ctx.profiles)?;
                let mut cmd = build_cmd("nsh");
                cmd.args(["package", "--target", "macos", "--format", "pkg", "--out"])
                    .arg(&out_dir)
                    .arg("--sign")
                    .arg(&ctx.app_identity)
                    .arg("--profile")
                    .arg(&profile.profile_path)
                    .arg("--installer-sign")
                    .arg(installer_identity)
                    .arg("--id")
                    .arg(&config.bundle_id)
                    .arg("--app-version")
                    .arg(&config.version);
                if config.build > 0 {
                    cmd.arg("--build").arg(config.build.to_string());
                }
                let status = cmd
                    .current_dir(root)
                    .status()
                    .context("nsh package --target macos --format pkg")?;
                if !status.success() {
                    bail!("nsh package --target macos --format pkg failed");
                }
                return find_ext_recursive(&out_dir, "pkg");
            }

            // `nsh package --target macos --format pkg` currently refuses `macos.extensions`.
            // Build the signed `.app` with `nsh package --target macos`, embed and re-sign each
            // `.appex` with its own MAC_APP_STORE profile + full entitlements, strip updater
            // metadata, re-sign the main `.app` inside-out, and wrap with `productbuild`.
            if nsh_macos_category(root).is_none() {
                bail!(
                    "Mac App Store packages require `nsh.json` `macos.infoPlist.LSApplicationCategoryType` (e.g. \"public.app-category.utilities\")"
                );
            }
            pre_embed_macos_nsh_extension_profiles(root, &ctx.profiles)?;
            let mut cmd = build_cmd("nsh");
            cmd.args(["package", "--target", "macos", "--out"])
                .arg(&out_dir)
                .arg("--sign")
                .arg(&ctx.app_identity)
                .arg("--profile")
                .arg(&profile.profile_path)
                .arg("--id")
                .arg(&config.bundle_id)
                .arg("--app-version")
                .arg(&config.version);
            if config.build > 0 {
                cmd.arg("--build").arg(config.build.to_string());
            }
            let status = cmd
                .current_dir(root)
                .status()
                .context("nsh package --target macos")?;
            if !status.success() {
                bail!("nsh package --target macos failed");
            }

            let app = find_ext_recursive(&out_dir, "app")?;
            let embedded = assets::embed_bundle_assets(&app, root, Platform::MacOs, &macos_assets)?;
            assets::sign_embedded_assets(
                &embedded,
                &ctx.app_identity,
                None,
                true,
                true,
                Some(ctx.keychain.path()),
            )?;
            resign_macos_nsh_app_and_extensions(&app, root, config, ctx, true)?;

            let pkg = out_dir.join(format!("{}.pkg", config.product_name));
            macos::run(
                "productbuild",
                &[
                    "--component",
                    &app.to_string_lossy(),
                    "/Applications",
                    "--sign",
                    installer_identity,
                    "--keychain",
                    &ctx.keychain.path().to_string_lossy(),
                    &pkg.to_string_lossy(),
                ],
            )?;
            Ok(pkg)
        }
        Kind::Gpui => {
            let bin_path = build_gpui(root, config)?;
            let app = out_dir.join(format!("{}.app", config.product_name));
            let _exec = assemble_gpui_app(root, config, &bin_path, &app)?;

            fs::copy(
                &profile.profile_path,
                app.join("Contents/embedded.provisionprofile"),
            )?;

            let embedded = assets::embed_bundle_assets(&app, root, Platform::MacOs, &macos_assets)?;
            let entitlements = app_store_entitlements_path(root, &out_dir, config)?;
            assets::sign_embedded_assets(
                &embedded,
                &ctx.app_identity,
                Some(&entitlements),
                true,
                true,
                Some(ctx.keychain.path()),
            )?;
            sign_macos_app_bundle(
                &app,
                &ctx.app_identity,
                &entitlements,
                Some(ctx.keychain.path()),
            )?;
            if !embedded.is_empty() {
                macos::codesign_verify_deep(&app)?;
            }

            let pkg = out_dir.join(format!("{}.pkg", config.product_name));
            macos::run(
                "productbuild",
                &[
                    "--component",
                    &app.to_string_lossy(),
                    "/Applications",
                    "--sign",
                    installer_identity,
                    "--keychain",
                    &ctx.keychain.path().to_string_lossy(),
                    &pkg.to_string_lossy(),
                ],
            )?;
            Ok(pkg)
        }
        Kind::Native => {
            if !macos_assets.is_empty() {
                bail!(
                    "apple-ship.toml [assets] is not supported for kind = native Mac App Store exports (Xcode exports directly to .pkg); use Xcode Copy Files build phases instead"
                );
            }
            let native = config.native()?;
            ensure_xcode_project(root, native)?;
            install_all_profiles_for_xcode(&ctx.profiles, Platform::MacOs)?;

            let archive = root.join("build/apple-ship-mas.xcarchive");
            if archive.exists() {
                fs::remove_dir_all(&archive)?;
            }
            let mut archive_cmd = build_cmd("xcodebuild");
            archive_cmd
                .arg("archive")
                .arg("-scheme")
                .arg(&native.scheme)
                .arg("-configuration")
                .arg("Release")
                .arg("-archivePath")
                .arg(&archive)
                .arg("-destination")
                .arg("generic/platform=macOS")
                .arg(format!("DEVELOPMENT_TEAM={}", ctx.team_id))
                .arg("CODE_SIGN_STYLE=Manual")
                .arg(format!("CODE_SIGN_IDENTITY={}", ctx.app_identity))
                .arg(format!(
                    "PROVISIONING_PROFILE_SPECIFIER={}",
                    profile.meta.name
                ))
                .arg(format!(
                    "OTHER_CODE_SIGN_FLAGS=--keychain {}",
                    ctx.keychain.path().display()
                ));
            if config.build > 0 {
                archive_cmd.arg(format!("CURRENT_PROJECT_VERSION={}", config.build));
            }
            add_project_args(&mut archive_cmd, root, native);
            let status = archive_cmd.current_dir(root).status()?;
            if !status.success() {
                bail!("xcodebuild archive (Mac App Store) failed");
            }

            let plist_path = root.join("build/ExportOptions-macos-app-store.plist");
            fs::write(
                &plist_path,
                format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key>
    <string>app-store-connect</string>
    <key>teamID</key>
    <string>{}</string>
    <key>signingStyle</key>
    <string>manual</string>
    <key>signingCertificate</key>
    <string>{}</string>
    <key>installerSigningCertificate</key>
    <string>{installer_identity}</string>
    <key>provisioningProfiles</key>
    <dict>
{}    </dict>
</dict>
</plist>
"#,
                    ctx.team_id,
                    ctx.app_identity,
                    format_provisioning_profiles_dict(&ctx.profiles)
                ),
            )?;

            let status = build_cmd("xcodebuild")
                .args([
                    "-exportArchive",
                    "-archivePath",
                    &archive.to_string_lossy(),
                    "-exportPath",
                    &out_dir.to_string_lossy(),
                    "-exportOptionsPlist",
                    &plist_path.to_string_lossy(),
                ])
                .current_dir(root)
                .status()?;
            if !status.success() {
                bail!("xcodebuild -exportArchive (Mac App Store) failed");
            }
            find_ext_recursive(&out_dir, "pkg")
        }
    }
}

fn ship_ios_distribution(
    root: &Path,
    config: &Config,
    channel: Channel,
    ctx: &SigningContext<'_>,
    project_manifest: &ProjectManifest,
) -> Result<PathBuf> {
    let ios_assets = project_manifest.resolved_assets(Platform::Ios)?;
    let profile = ctx
        .primary_profile()
        .context("iOS distribution build requires a provisioning profile")?;
    let out_dir = root.join(format!("target/apple-ship/ios-{}", channel.as_str()));
    if out_dir.exists() {
        fs::remove_dir_all(&out_dir)?;
    }
    fs::create_dir_all(&out_dir)?;

    match config.kind {
        Kind::Nsh => {
            if !ios_assets.is_empty() {
                bail!("apple-ship.toml [assets] is not yet supported for iOS .ipa packages");
            }
            prepare_nsh_ios_extension_plists(root, config)?;
            let mut cmd = build_cmd("nsh");
            cmd.args(["package", "--target", "ios", "--out"])
                .arg(&out_dir)
                .arg("--sign")
                .arg(&ctx.app_identity);
            for prof in &ctx.profiles {
                cmd.arg("--profile").arg(&prof.profile_path);
            }
            cmd.arg("--id")
                .arg(&config.bundle_id)
                .arg("--app-version")
                .arg(&config.version);
            if config.build > 0 {
                cmd.arg("--build").arg(config.build.to_string());
            }
            let status = cmd
                .current_dir(root)
                .status()
                .context("nsh package --target ios")?;
            if !status.success() {
                bail!("nsh package --target ios failed");
            }
            find_ext_recursive(&out_dir, "ipa")
        }
        Kind::Native => {
            if !ios_assets.is_empty() {
                bail!("apple-ship.toml [assets] is not yet supported for iOS .ipa packages");
            }
            let native = config.native()?;
            ensure_xcode_project(root, native)?;
            install_all_profiles_for_xcode(&ctx.profiles, Platform::Ios)?;

            let archive = root.join(format!(
                "build/apple-ship-ios-{}.xcarchive",
                channel.as_str()
            ));
            if archive.exists() {
                fs::remove_dir_all(&archive)?;
            }
            let mut archive_cmd = build_cmd("xcodebuild");
            archive_cmd
                .arg("archive")
                .arg("-scheme")
                .arg(&native.scheme)
                .arg("-configuration")
                .arg("Release")
                .arg("-archivePath")
                .arg(&archive)
                .arg("-destination")
                .arg("generic/platform=iOS")
                .arg(format!("DEVELOPMENT_TEAM={}", ctx.team_id))
                .arg("CODE_SIGN_STYLE=Manual")
                .arg(format!("CODE_SIGN_IDENTITY={}", ctx.app_identity))
                .arg(format!(
                    "PROVISIONING_PROFILE_SPECIFIER={}",
                    profile.meta.name
                ))
                .arg(format!(
                    "OTHER_CODE_SIGN_FLAGS=--keychain {}",
                    ctx.keychain.path().display()
                ));
            if config.build > 0 {
                archive_cmd.arg(format!("CURRENT_PROJECT_VERSION={}", config.build));
            }
            add_project_args(&mut archive_cmd, root, native);
            let status = archive_cmd.current_dir(root).status()?;
            if !status.success() {
                bail!("xcodebuild archive (iOS) failed");
            }

            let export_method = match channel {
                Channel::AppStore => "app-store-connect",
                Channel::Adhoc => "ad-hoc",
                _ => "development",
            };
            let plist_path = root.join(format!(
                "build/ExportOptions-ios-{}.plist",
                channel.as_str()
            ));
            fs::write(
                &plist_path,
                format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key>
    <string>{export_method}</string>
    <key>teamID</key>
    <string>{}</string>
    <key>signingStyle</key>
    <string>manual</string>
    <key>signingCertificate</key>
    <string>{}</string>
    <key>provisioningProfiles</key>
    <dict>
{}    </dict>
</dict>
</plist>
"#,
                    ctx.team_id,
                    ctx.app_identity,
                    format_provisioning_profiles_dict(&ctx.profiles)
                ),
            )?;

            let status = build_cmd("xcodebuild")
                .args([
                    "-exportArchive",
                    "-archivePath",
                    &archive.to_string_lossy(),
                    "-exportPath",
                    &out_dir.to_string_lossy(),
                    "-exportOptionsPlist",
                    &plist_path.to_string_lossy(),
                ])
                .current_dir(root)
                .status()?;
            if !status.success() {
                bail!("xcodebuild -exportArchive (iOS) failed");
            }
            find_ext_recursive(&out_dir, "ipa")
        }
        Kind::Gpui => bail!("GPUI projects do not support iOS targets"),
    }
}

fn build_ios_development(
    root: &Path,
    config: &Config,
    ctx: &SigningContext<'_>,
    project_manifest: &ProjectManifest,
) -> Result<PathBuf> {
    let ios_assets = project_manifest.resolved_assets(Platform::Ios)?;
    let profile = ctx
        .primary_profile()
        .context("iOS device deployment requires an IOS_APP_DEVELOPMENT provisioning profile")?;
    let out_dir = root.join("target/apple-ship/ios-dev");
    if out_dir.exists() {
        fs::remove_dir_all(&out_dir)?;
    }
    fs::create_dir_all(&out_dir)?;

    match config.kind {
        Kind::Nsh => {
            if !ios_assets.is_empty() {
                bail!("apple-ship.toml [assets] is not yet supported for iOS .ipa packages");
            }
            prepare_nsh_ios_extension_plists(root, config)?;
            let mut cmd = build_cmd("nsh");
            cmd.args(["package", "--target", "ios", "--out"])
                .arg(&out_dir)
                .arg("--sign")
                .arg(&ctx.app_identity);
            for prof in &ctx.profiles {
                cmd.arg("--profile").arg(&prof.profile_path);
            }
            cmd.arg("--id").arg(&config.bundle_id);
            let status = cmd
                .current_dir(root)
                .status()
                .context("nsh package --target ios")?;
            if !status.success() {
                bail!("nsh package --target ios failed");
            }
            find_ext_recursive(&out_dir, "ipa").or_else(|_| find_ext_recursive(&out_dir, "app"))
        }
        Kind::Native => {
            let native = config.native()?;
            ensure_xcode_project(root, native)?;
            install_all_profiles_for_xcode(&ctx.profiles, Platform::Ios)?;

            let derived = out_dir.join("DerivedData");
            let mut cmd = build_cmd("xcodebuild");
            cmd.arg("build")
                .arg("-scheme")
                .arg(&native.scheme)
                .arg("-configuration")
                .arg("Debug")
                .arg("-destination")
                .arg("generic/platform=iOS")
                .arg("-derivedDataPath")
                .arg(&derived)
                .arg(format!("DEVELOPMENT_TEAM={}", ctx.team_id))
                .arg("CODE_SIGN_STYLE=Manual")
                .arg(format!("CODE_SIGN_IDENTITY={}", ctx.app_identity))
                .arg(format!(
                    "PROVISIONING_PROFILE_SPECIFIER={}",
                    profile.meta.name
                ))
                .arg(format!(
                    "OTHER_CODE_SIGN_FLAGS=--keychain {}",
                    ctx.keychain.path().display()
                ));
            add_project_args(&mut cmd, root, native);
            let status = cmd.current_dir(root).status()?;
            if !status.success() {
                bail!("xcodebuild build (iOS Debug) failed");
            }
            let app = find_ext_recursive(&derived.join("Build/Products/Debug-iphoneos"), "app")?;
            if !ios_assets.is_empty() {
                let embedded = assets::embed_bundle_assets(&app, root, Platform::Ios, &ios_assets)?;
                assets::sign_embedded_assets(
                    &embedded,
                    &ctx.app_identity,
                    None,
                    false,
                    false,
                    Some(ctx.keychain.path()),
                )?;
                macos::codesign_path_preserve_entitlements(
                    &ctx.app_identity,
                    &app,
                    false,
                    Some(ctx.keychain.path()),
                )?;
            }
            Ok(app)
        }
        Kind::Gpui => bail!("GPUI projects do not support iOS deployment"),
    }
}

fn build_macos_development(
    root: &Path,
    config: &Config,
    ctx: &SigningContext<'_>,
    project_manifest: &ProjectManifest,
) -> Result<PathBuf> {
    let macos_assets = project_manifest.resolved_assets(Platform::MacOs)?;
    let out_dir = root.join("target/apple-ship/macos-dev");
    if out_dir.exists() {
        fs::remove_dir_all(&out_dir)?;
    }
    fs::create_dir_all(&out_dir)?;

    match config.kind {
        Kind::Gpui => {
            let gpui = config.gpui()?;
            let bin_path = build_gpui(root, config)?;
            let app = out_dir.join(format!("{}.app", config.product_name));
            let _exec = assemble_gpui_app(root, config, &bin_path, &app)?;
            let embedded = assets::embed_bundle_assets(&app, root, Platform::MacOs, &macos_assets)?;
            let entitlements = entitlements_path(root, &out_dir, gpui.entitlements.as_deref())?;
            assets::sign_embedded_assets(
                &embedded,
                &ctx.app_identity,
                Some(&entitlements),
                true,
                false,
                Some(ctx.keychain.path()),
            )?;
            sign_macos_app_bundle(
                &app,
                &ctx.app_identity,
                &entitlements,
                Some(ctx.keychain.path()),
            )?;
            if !embedded.is_empty() {
                macos::codesign_verify_deep(&app)?;
            }
            Ok(app)
        }
        Kind::Nsh => {
            if macos_assets.is_empty() {
                pre_embed_macos_nsh_extension_profiles(root, &ctx.profiles)?;
                let mut cmd = build_cmd("nsh");
                cmd.args(["package", "--target", "macos", "--out"])
                    .arg(&out_dir)
                    .arg("--sign")
                    .arg(&ctx.app_identity);
                if let Some(primary) = ctx.primary_profile() {
                    cmd.arg("--profile").arg(&primary.profile_path);
                }
                let status = cmd
                    .current_dir(root)
                    .status()
                    .context("nsh package --target macos")?;
                if !status.success() {
                    bail!("nsh package --target macos failed");
                }
                let app = find_ext_recursive(&out_dir, "app")?;
                if !nsh_macos_extensions(root).is_empty() && !ctx.profiles.is_empty() {
                    resign_macos_nsh_app_and_extensions(&app, root, config, ctx, false)?;
                }
                Ok(app)
            } else if ctx.profiles.is_empty() {
                build_nsh_macos(root, &out_dir, None, &[])?;
                let app = find_ext_recursive(&out_dir, "app")?;
                let embedded =
                    assets::embed_bundle_assets(&app, root, Platform::MacOs, &macos_assets)?;
                let generated_ent = executable_name(&app.join("Contents/Info.plist"))
                    .ok()
                    .map(|exe| out_dir.join(format!("{exe}.entitlements")))
                    .filter(|p| p.is_file());
                let entitlements = match generated_ent {
                    Some(path) => path,
                    None => entitlements_path(root, &out_dir, config.nsh()?.entitlements.as_deref())?,
                };
                assets::sign_embedded_assets(
                    &embedded,
                    &ctx.app_identity,
                    Some(&entitlements),
                    true,
                    false,
                    Some(ctx.keychain.path()),
                )?;
                sign_macos_app_bundle(
                    &app,
                    &ctx.app_identity,
                    &entitlements,
                    Some(ctx.keychain.path()),
                )?;
                macos::codesign_verify_deep(&app)?;
                Ok(app)
            } else {
                build_nsh_macos(root, &out_dir, Some(&ctx.app_identity), &ctx.profiles)?;
                let app = find_ext_recursive(&out_dir, "app")?;
                let embedded =
                    assets::embed_bundle_assets(&app, root, Platform::MacOs, &macos_assets)?;
                let nonce = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let tmp_dir = std::env::temp_dir()
                    .join(format!("apple-ship-ent-{}-{nonce}", std::process::id()));
                fs::create_dir_all(&tmp_dir)?;
                let sign_res = (|| -> Result<()> {
                    let app_ent_file = if let Some(app_ent_map) = nsh_macos_app_entitlements(root) {
                        let path = tmp_dir.join("app.entitlements");
                        write_nsh_entitlements_plist(
                            Some(&app_ent_map),
                            ctx.primary_profile().map(|p| p.profile_path.as_path()),
                            ctx.team_id,
                            &config.bundle_id,
                            false,
                            &path,
                        )?;
                        Some(path)
                    } else {
                        None
                    };
                    assets::sign_embedded_assets(
                        &embedded,
                        &ctx.app_identity,
                        app_ent_file.as_deref(),
                        true,
                        false,
                        Some(ctx.keychain.path()),
                    )?;
                    Ok(())
                })();
                let _ = fs::remove_dir_all(&tmp_dir);
                sign_res?;
                resign_macos_nsh_app_and_extensions(&app, root, config, ctx, false)?;
                Ok(app)
            }
        }
        Kind::Native => {
            let native = config.native()?;
            ensure_xcode_project(root, native)?;
            let derived = out_dir.join("DerivedData");
            let mut cmd = build_cmd("xcodebuild");
            cmd.arg("build")
                .arg("-scheme")
                .arg(&native.scheme)
                .arg("-configuration")
                .arg("Debug")
                .arg("-destination")
                .arg("generic/platform=macOS")
                .arg("-derivedDataPath")
                .arg(&derived)
                .arg(format!("DEVELOPMENT_TEAM={}", ctx.team_id))
                .arg("CODE_SIGN_STYLE=Manual")
                .arg(format!("CODE_SIGN_IDENTITY={}", ctx.app_identity));
            if let Some(profile) = ctx.primary_profile() {
                install_all_profiles_for_xcode(&ctx.profiles, Platform::MacOs)?;
                cmd.arg(format!(
                    "PROVISIONING_PROFILE_SPECIFIER={}",
                    profile.meta.name
                ));
            }
            add_project_args(&mut cmd, root, native);
            let status = cmd.current_dir(root).status()?;
            if !status.success() {
                bail!("xcodebuild build (macOS Debug) failed");
            }
            let app = find_ext_recursive(&derived.join("Build/Products/Debug"), "app")?;
            if !macos_assets.is_empty() {
                let embedded =
                    assets::embed_bundle_assets(&app, root, Platform::MacOs, &macos_assets)?;
                assets::sign_embedded_assets(
                    &embedded,
                    &ctx.app_identity,
                    None,
                    false,
                    false,
                    Some(ctx.keychain.path()),
                )?;
                macos::codesign_path_preserve_entitlements(
                    &ctx.app_identity,
                    &app,
                    false,
                    Some(ctx.keychain.path()),
                )?;
            }
            Ok(app)
        }
    }
}

fn notarize_dmg(dmg: &Path, team_id: &str, asc_key: Option<&AscKeyCreds>) -> Result<()> {
    if let Some(creds) = asc_key {
        return macos::notarize_with_asc_key(dmg, &creds.key_id, &creds.issuer_id, &creds.p8_pem);
    }
    notarize(dmg, team_id)
}

fn sign_macos_app_bundle(
    app: &Path,
    identity: &str,
    entitlements: &Path,
    keychain: Option<&Path>,
) -> Result<()> {
    let frameworks_dir = app.join("Contents/Frameworks");
    if frameworks_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&frameworks_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let ext = path.extension().and_then(|e| e.to_str());
                if matches!(ext, Some("framework" | "dylib" | "so")) {
                    codesign_path_with_keychain(identity, &path, None, true, keychain)?;
                }
            }
        }
    }
    let plist_path = app.join("Contents/Info.plist");
    if let Ok(executable) = executable_name(&plist_path) {
        let bin_path = app.join("Contents/MacOS").join(&executable);
        if bin_path.is_file() {
            codesign_path_with_keychain(identity, &bin_path, Some(entitlements), true, keychain)?;
        }
    }
    codesign_path_with_keychain(identity, app, Some(entitlements), true, keychain)?;
    Ok(())
}

fn format_provisioning_profiles_dict(profiles: &[VaultProfile]) -> String {
    let mut entries = String::new();
    for prof in profiles {
        entries.push_str(&format!(
            "        <key>{}</key>\n        <string>{}</string>\n",
            prof.meta.bundle_id, prof.meta.uuid
        ));
    }
    entries
}

fn install_all_profiles_for_xcode(profiles: &[VaultProfile], platform: Platform) -> Result<()> {
    let ext = platform.profile_extension();
    for prof in profiles {
        macos::install_profile_to_xcode(&prof.profile_path, &prof.meta.uuid, ext)?;
    }
    Ok(())
}

pub(crate) const BUILD_STRIPPED_ENVS: &[&str] = &[
    "APPLE_VAULT_KEY",
    "APPLE_VAULT_REPO",
    "APPLE_API_KEY",
    "APPLE_API_ISSUER",
    "APPLE_API_KEY_P8",
    "APPLE_CERTIFICATE",
    "APPLE_CERTIFICATE_PASSWORD",
    "APPLE_CERTIFICATE_APP_STORE",
    "APPLE_CERTIFICATE_APP_STORE_PASSWORD",
    "APPLE_CERTIFICATE_INSTALLER",
    "APPLE_CERTIFICATE_INSTALLER_PASSWORD",
    "APPLE_CERTIFICATE_MAC_INSTALLER",
    "APPLE_CERTIFICATE_MAC_INSTALLER_PASSWORD",
    "APPLE_ID",
    "APPLE_APP_SPECIFIC_PASSWORD",
    "APPLE_PASSWORD",
    "KEYCHAIN_PASSWORD",
    "NSH_UPDATER_KEY",
];

/// Prevent third-party build scripts (Cargo build.rs, proc-macros, npm/NSH, Xcode phases)
/// from reading signing/vault secrets via inherited environment variables.
fn build_cmd(program: &str) -> Command {
    let mut cmd = Command::new(program);
    for key in BUILD_STRIPPED_ENVS {
        cmd.env_remove(key);
    }
    cmd
}

fn ensure_xcode_project(root: &Path, native: &NativeConfig) -> Result<()> {
    if native.workspace.is_none() && native.project.is_none() && root.join("project.yml").is_file()
    {
        let status = build_cmd("xcodegen")
            .arg("generate")
            .current_dir(root)
            .status()
            .context("project.yml found without .xcodeproj; failed to run `xcodegen generate`")?;
        if !status.success() {
            bail!("xcodegen generate failed");
        }
    }
    Ok(())
}

fn find_ext_recursive(dir: &Path, ext: &str) -> Result<PathBuf> {
    fn rec(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some(ext) {
                out.push(path);
            } else if path.is_dir() {
                rec(&path, ext, out);
            }
        }
    }
    let mut items = Vec::new();
    rec(dir, ext, &mut items);
    items.sort();
    items
        .into_iter()
        .next()
        .with_context(|| format!("build produced no .{ext} under {}", dir.display()))
}

fn build_gpui(root: &Path, config: &Config) -> Result<PathBuf> {
    let gpui = config.gpui()?;
    let mut build = build_cmd("cargo");
    build.arg("build").arg("--release").current_dir(root);
    if let Some(package) = &gpui.package {
        build.arg("-p").arg(package);
    }
    build.arg("--bin").arg(&gpui.bin);
    let status = build.status().context("cargo build")?;
    if !status.success() {
        bail!("cargo build --release failed");
    }
    let bin_path = root.join("target/release").join(&gpui.bin);
    if !bin_path.is_file() {
        bail!("release binary not found at {}", bin_path.display());
    }
    Ok(bin_path)
}

fn assemble_gpui_app(root: &Path, config: &Config, bin: &Path, dest: &Path) -> Result<String> {
    let gpui = config.gpui()?;
    if dest.exists() {
        fs::remove_dir_all(dest)?;
    }
    let macos = dest.join("Contents/MacOS");
    let resources = dest.join("Contents/Resources");
    fs::create_dir_all(&macos)?;
    fs::create_dir_all(&resources)?;

    let dest_plist = dest.join("Contents/Info.plist");
    let icon_src = gpui
        .icon
        .as_ref()
        .map(|rel| root.join(rel))
        .filter(|p| p.is_file());

    let executable = if let Some(info_plist) = &gpui.info_plist {
        let plist_src = root.join(info_plist);
        fs::copy(&plist_src, &dest_plist)
            .with_context(|| format!("copy {}", plist_src.display()))?;
        stamp::write_plist_versions(&dest_plist, &config.version, config.build)?;
        executable_name(&dest_plist).unwrap_or_else(|_| gpui.bin.clone())
    } else {
        let icon_name = icon_src
            .as_deref()
            .and_then(|p| p.file_stem())
            .and_then(|s| s.to_str());
        write_generated_plist(&dest_plist, config, &gpui.bin, icon_name)?;
        gpui.bin.clone()
    };

    let dest_bin = macos.join(&executable);
    fs::copy(bin, &dest_bin)?;
    let mut perms = fs::metadata(&dest_bin)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&dest_bin, perms)?;

    if let Some(icon) = &gpui.icon {
        let src = root.join(icon);
        if src.is_file() {
            let name = icon_dest_name(&dest_plist, &src);
            fs::copy(&src, resources.join(name))?;
        } else {
            eprintln!("warning: icon {} missing", src.display());
        }
    }
    Ok(executable)
}

fn write_generated_plist(
    dest: &Path,
    config: &Config,
    executable: &str,
    icon_name: Option<&str>,
) -> Result<()> {
    let build_version = macos::env_nonempty("GITHUB_RUN_NUMBER")
        .or_else(|| (config.build > 0).then(|| config.build.to_string()))
        .unwrap_or_else(|| config.version.clone());

    let mut dict = plist::Dictionary::new();
    dict.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String(config.bundle_id.clone()),
    );
    dict.insert(
        "CFBundleName".into(),
        plist::Value::String(config.product_name.clone()),
    );
    dict.insert(
        "CFBundleDisplayName".into(),
        plist::Value::String(config.product_name.clone()),
    );
    dict.insert(
        "CFBundleExecutable".into(),
        plist::Value::String(executable.to_string()),
    );
    dict.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String(config.version.clone()),
    );
    dict.insert(
        "CFBundleVersion".into(),
        plist::Value::String(build_version),
    );
    dict.insert(
        "CFBundlePackageType".into(),
        plist::Value::String("APPL".into()),
    );
    dict.insert(
        "LSMinimumSystemVersion".into(),
        plist::Value::String("13.0".into()),
    );
    dict.insert(
        "NSHighResolutionCapable".into(),
        plist::Value::Boolean(true),
    );
    if let Some(icon) = icon_name {
        dict.insert(
            "CFBundleIconFile".into(),
            plist::Value::String(icon.to_string()),
        );
    }
    plist::Value::Dictionary(dict)
        .to_file_xml(dest)
        .with_context(|| format!("write generated Info.plist {}", dest.display()))?;
    Ok(())
}

fn executable_name(plist_path: &Path) -> Result<String> {
    let value = plist::Value::from_file(plist_path)?;
    let dict = value
        .as_dictionary()
        .context("Info.plist root is not a dict")?;
    dict.get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .map(|s| s.to_string())
        .context("Info.plist missing CFBundleExecutable")
}

fn icon_dest_name(plist_path: &Path, icon: &Path) -> String {
    let fallback = icon.file_name().unwrap().to_string_lossy().into_owned();
    let Ok(value) = plist::Value::from_file(plist_path) else {
        return fallback;
    };
    let Some(dict) = value.as_dictionary() else {
        return fallback;
    };
    match dict
        .get("CFBundleIconFile")
        .and_then(|v| v.as_string())
        .map(|s| s.to_string())
    {
        Some(name) if name.ends_with(".icns") => name,
        Some(name) => format!("{name}.icns"),
        None => fallback,
    }
}

fn entitlements_path(root: &Path, out_dir: &Path, configured: Option<&str>) -> Result<PathBuf> {
    if let Some(rel) = configured {
        let path = root.join(rel);
        if path.is_file() {
            return Ok(path);
        }
        bail!("entitlements file not found: {}", path.display());
    }
    let repo_entitlements = root.join("packaging/developer-id.entitlements");
    if repo_entitlements.is_file() {
        return Ok(repo_entitlements);
    }
    let path = out_dir.join("developer-id.entitlements");
    fs::create_dir_all(out_dir)?;
    fs::write(&path, macos::default_entitlements())?;
    Ok(path)
}

fn app_store_entitlements_path(root: &Path, out_dir: &Path, config: &Config) -> Result<PathBuf> {
    let repo_entitlements = root.join("packaging/app-store.entitlements");
    if repo_entitlements.is_file() {
        return Ok(repo_entitlements);
    }
    let path = out_dir.join("app-store.entitlements");
    fs::create_dir_all(out_dir)?;
    fs::write(
        &path,
        macos::app_store_entitlements_template(&config.team_id, &config.bundle_id),
    )?;
    Ok(path)
}

fn add_project_args(cmd: &mut Command, root: &Path, native: &NativeConfig) {
    if let Some(ws) = &native.workspace {
        cmd.arg("-workspace").arg(root.join(ws));
    } else if let Some(proj) = &native.project {
        cmd.arg("-project").arg(root.join(proj));
    }
}

fn find_ext_direct(dir: &Path, ext: &str) -> Result<PathBuf> {
    let mut items = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some(ext) {
                items.push(path);
            }
        }
    }
    items
        .into_iter()
        .next()
        .with_context(|| format!("export produced no .{ext} in {}", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GpuiConfig;
    use crate::policy::Kind;
    use tempfile::tempdir;

    #[test]
    fn assembles_gpui_bundle_with_existing_plist() {
        let dir = tempdir().unwrap();
        let plist = dir.path().join("Info.plist");
        fs::write(
            &plist,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>demo</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>CFBundleIdentifier</key><string>com.demo.app</string>
</dict></plist>"#,
        )
        .unwrap();
        let bin = dir.path().join("demo");
        fs::write(&bin, b"fake").unwrap();
        let cfg = Config {
            kind: Kind::Gpui,
            team_id: "N59353RP3W".into(),
            bundle_id: "com.demo.app".into(),
            product_name: "demo".into(),
            version: "0.3.0".into(),
            build: 1,
            gpui: Some(GpuiConfig {
                bin: "demo".into(),
                package: None,
                cargo_toml: "Cargo.toml".into(),
                info_plist: Some("Info.plist".into()),
                icon: None,
                entitlements: None,
            }),
            nsh: None,
            native: None,
        };
        let app = dir.path().join("demo.app");
        let exec = assemble_gpui_app(dir.path(), &cfg, &bin, &app).unwrap();
        assert_eq!(exec, "demo");
        assert!(app.join("Contents/MacOS/demo").is_file());
        let written = plist::Value::from_file(app.join("Contents/Info.plist")).unwrap();
        let dict = written.as_dictionary().unwrap();
        assert_eq!(
            dict.get("CFBundleShortVersionString")
                .and_then(|v| v.as_string()),
            Some("0.3.0")
        );
    }

    #[test]
    fn assembles_gpui_bundle_generating_plist_when_missing() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("demo");
        fs::write(&bin, b"fake").unwrap();
        let icon = dir.path().join("AppIcon.icns");
        fs::write(&icon, b"icns").unwrap();
        let cfg = Config {
            kind: Kind::Gpui,
            team_id: "N59353RP3W".into(),
            bundle_id: "com.demo.app".into(),
            product_name: "demo".into(),
            version: "1.4.2".into(),
            build: 0,
            gpui: Some(GpuiConfig {
                bin: "demo".into(),
                package: None,
                cargo_toml: "Cargo.toml".into(),
                info_plist: None,
                icon: Some("AppIcon.icns".into()),
                entitlements: None,
            }),
            nsh: None,
            native: None,
        };
        let app = dir.path().join("demo.app");
        let exec = assemble_gpui_app(dir.path(), &cfg, &bin, &app).unwrap();
        assert_eq!(exec, "demo");
        assert!(app.join("Contents/MacOS/demo").is_file());
        assert!(app.join("Contents/Resources/AppIcon.icns").is_file());
        let written = plist::Value::from_file(app.join("Contents/Info.plist")).unwrap();
        let dict = written.as_dictionary().unwrap();
        assert_eq!(
            dict.get("CFBundleIdentifier").and_then(|v| v.as_string()),
            Some("com.demo.app")
        );
        assert_eq!(
            dict.get("CFBundleShortVersionString")
                .and_then(|v| v.as_string()),
            Some("1.4.2")
        );
        assert_eq!(
            dict.get("CFBundleExecutable").and_then(|v| v.as_string()),
            Some("demo")
        );
        assert_eq!(
            dict.get("CFBundleIconFile").and_then(|v| v.as_string()),
            Some("AppIcon")
        );
    }

    #[test]
    fn writes_nsh_entitlements_with_profile_ids_and_sandbox() {
        let dir = tempdir().unwrap();
        let profile = dir.path().join("ext.provisionprofile");
        let fake_cms = b"\x30\x82fake-der-prefix<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\"><dict>
<key>Entitlements</key><dict>
  <key>com.apple.application-identifier</key><string>TEAM123456.io.augite.stranger.PacketTunnel</string>
  <key>com.apple.developer.team-identifier</key><string>TEAM123456</string>
</dict>
</dict></plist>\x00\x01suffix";
        fs::write(&profile, fake_cms).unwrap();

        let base: serde_json::Map<String, serde_json::Value> = serde_json::from_str(
            r#"{
              "com.apple.security.network.client": true,
              "com.apple.developer.networking.networkextension": ["packet-tunnel-provider"]
            }"#,
        )
        .unwrap();

        let out = dir.path().join("ext.entitlements");
        write_nsh_entitlements_plist(
            Some(&base),
            Some(&profile),
            "FALLBACK99",
            "io.augite.stranger.PacketTunnel",
            true,
            &out,
        )
        .unwrap();

        let val = plist::Value::from_file(&out).unwrap();
        let dict = val.as_dictionary().unwrap();
        assert_eq!(
            dict.get("com.apple.application-identifier")
                .and_then(|v| v.as_string()),
            Some("TEAM123456.io.augite.stranger.PacketTunnel")
        );
        assert_eq!(
            dict.get("com.apple.developer.team-identifier")
                .and_then(|v| v.as_string()),
            Some("TEAM123456")
        );
        assert_eq!(
            dict.get("com.apple.security.app-sandbox")
                .and_then(|v| v.as_boolean()),
            Some(true)
        );
        assert_eq!(
            dict.get("com.apple.developer.networking.networkextension")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_string()),
            Some("packet-tunnel-provider")
        );
    }

    #[test]
    fn strips_mas_updater_metadata() {
        let dir = tempdir().unwrap();
        let app = dir.path().join("Stranger.app");
        let nsh_res = app.join("Contents/Resources/nsh");
        fs::create_dir_all(&nsh_res).unwrap();
        let app_json = nsh_res.join("app.json");
        fs::write(
            &app_json,
            r#"{"name":"Stranger","id":"io.augite.stranger","updater":{"github":"meritozh/stranger"}}"#,
        )
        .unwrap();
        let updater_json = app.join("Contents/Resources/nsh-updater.json");
        fs::write(&updater_json, "{}").unwrap();

        strip_mas_updater_metadata(&app).unwrap();

        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&app_json).unwrap()).unwrap();
        assert!(parsed.get("updater").is_none());
        assert_eq!(parsed.get("id").and_then(|v| v.as_str()), Some("io.augite.stranger"));
        assert!(!updater_json.exists());
    }

    #[test]
    fn parses_xcodebuild_version_output() {
        assert_eq!(
            parse_xcodebuild_version("Xcode 27.3\nBuild version 27C47\n"),
            Some(("2730".into(), "27C47".into()))
        );
        assert_eq!(
            parse_xcodebuild_version("Xcode 16.2.1\nBuild version 16C5032a\n"),
            Some(("1621".into(), "16C5032a".into()))
        );
    }

    #[test]
    fn stamps_ios_extension_sdk_metadata_and_arm64_capability() {
        let dir = tempdir().unwrap();
        let plist_path = dir.path().join("Info.plist");
        fs::write(
            &plist_path,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>io.augite.stranger.PacketTunnel</string>
<key>CFBundleExecutable</key><string>PacketTunnel</string>
</dict></plist>"#,
        )
        .unwrap();

        let meta = XcodeSdkMetadata {
            build_machine_os_build: "26B131".into(),
            dt_platform_name: "iphoneos",
            dt_platform_version: "27.3".into(),
            dt_platform_build: "24C60".into(),
            dt_sdk_name: "iphoneos27.3".into(),
            dt_sdk_build: "24C60".into(),
            dt_xcode: "2730".into(),
            dt_xcode_build: "27C47".into(),
        };
        stamp_app_store_sdk_metadata(&plist_path, Platform::Ios, &meta).unwrap();

        let val = plist::Value::from_file(&plist_path).unwrap();
        let dict = val.as_dictionary().unwrap();
        assert_eq!(
            dict.get("DTPlatformName").and_then(|v| v.as_string()),
            Some("iphoneos")
        );
        assert_eq!(
            dict.get("DTSDKName").and_then(|v| v.as_string()),
            Some("iphoneos27.3")
        );
        assert_eq!(
            dict.get("DTXcode").and_then(|v| v.as_string()),
            Some("2730")
        );
        assert_eq!(
            dict.get("BuildMachineOSBuild").and_then(|v| v.as_string()),
            Some("26B131")
        );
        assert_eq!(
            dict.get("UIRequiredDeviceCapabilities")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_string()),
            Some("arm64")
        );
        assert_eq!(
            dict.get("CFBundleSupportedPlatforms")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_string()),
            Some("iPhoneOS")
        );
    }
}
