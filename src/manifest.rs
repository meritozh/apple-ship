use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::bundle::BUILD_STRIPPED_ENVS;
use crate::policy::{Channel, Platform};

pub const MANIFEST_FILE: &str = "apple-ship.toml";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectManifest {
    #[serde(default)]
    pub hooks: HooksConfig,
    #[serde(default)]
    pub assets: AssetsConfig,
    #[serde(default)]
    pub capabilities: CapabilitiesConfig,
    #[serde(default)]
    pub extensions: Vec<ExtensionConfig>,
    #[serde(skip)]
    toml_capabilities: CapabilitiesConfig,
    #[serde(skip)]
    has_nsh_inferred: bool,
    #[serde(skip)]
    nsh_macos: NshPlatformCapabilities,
    #[serde(skip)]
    nsh_ios: NshPlatformCapabilities,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetsConfig {
    #[serde(default, alias = "all", alias = "common")]
    pub paths: Vec<AssetEntry>,
    #[serde(default)]
    pub macos: Vec<AssetEntry>,
    #[serde(default)]
    pub ios: Vec<AssetEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AssetEntry {
    Path(String),
    Detailed(AssetMapping),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetMapping {
    #[serde(alias = "from", alias = "path")]
    pub src: String,
    #[serde(default, alias = "to")]
    pub dest: Option<String>,
    #[serde(default)]
    pub entitlements: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAsset {
    pub src: PathBuf,
    pub dest: PathBuf,
    pub entitlements: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct NshPlatformCapabilities {
    main: CapabilitiesConfig,
    extensions: Vec<NshExtensionCapabilities>,
}

impl NshPlatformCapabilities {
    fn is_empty(&self) -> bool {
        self.main.is_empty() && self.extensions.iter().all(|e| e.capabilities.is_empty())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct NshExtensionCapabilities {
    bundle_id: Option<String>,
    path: Option<String>,
    capabilities: CapabilitiesConfig,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HooksConfig {
    #[serde(default)]
    pub pre_build: Vec<String>,
    #[serde(default)]
    pub pre_build_macos: Vec<String>,
    #[serde(default)]
    pub pre_build_ios: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitiesConfig {
    #[serde(default)]
    pub app_groups: Vec<String>,
    #[serde(default)]
    pub network_extension: bool,
    #[serde(default)]
    pub extra: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionConfig {
    pub bundle_id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub info_plists: Vec<String>,
    #[serde(default)]
    pub capabilities: Option<CapabilitiesConfig>,
}

impl CapabilitiesConfig {
    pub fn is_empty(&self) -> bool {
        self.app_groups.is_empty() && !self.network_extension && self.extra.is_empty()
    }

    /// Return the App Group identifiers that must be granted by a provisioning profile on `platform`.
    ///
    /// On macOS, `$(TeamIdentifierPrefix)...` / `<TEAMID>....` groups are unprovisioned team-scoped
    /// containers and do not appear in `.provisionprofile`; only `group.*` identifiers are
    /// provisioned via App Store Connect / Developer Portal.
    pub fn required_profile_app_groups(&self, platform: Platform) -> Vec<&str> {
        self.app_groups
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .filter(|s| match platform {
                Platform::Ios => true,
                Platform::MacOs => s.starts_with("group."),
            })
            .collect()
    }

    /// True if `CapabilitiesConfig` declares entitlements on `platform` that can be verified inside
    /// a provisioning profile's `Entitlements` dictionary.
    pub fn has_verifiable_entitlements(&self, platform: Platform) -> bool {
        !self.required_profile_app_groups(platform).is_empty() || self.network_extension
    }

    /// Return the deduplicated list of App Store Connect `capabilityType` strings to enable.
    #[allow(dead_code)]
    pub fn asc_capability_types(&self) -> Vec<String> {
        self.asc_capability_types_with_app_groups(!self.app_groups.is_empty())
    }

    /// Return the deduplicated list of App Store Connect `capabilityType` strings to enable for `platform`.
    pub fn asc_capability_types_for(&self, platform: Platform) -> Vec<String> {
        self.asc_capability_types_with_app_groups(
            !self.required_profile_app_groups(platform).is_empty(),
        )
    }

    fn asc_capability_types_with_app_groups(&self, include_app_groups: bool) -> Vec<String> {
        let mut out = Vec::new();
        let mut push_unique = |s: &str| {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
                out.push(trimmed.to_string());
            }
        };
        if include_app_groups {
            push_unique("APP_GROUPS");
        }
        if self.network_extension {
            push_unique("NETWORK_EXTENSIONS");
        }
        for cap in &self.extra {
            push_unique(cap);
        }
        out
    }

    fn merge_from(&mut self, other: &CapabilitiesConfig) {
        for g in &other.app_groups {
            if !self.app_groups.contains(g) {
                self.app_groups.push(g.clone());
            }
        }
        if other.network_extension {
            self.network_extension = true;
        }
        for e in &other.extra {
            if !self.extra.contains(e) {
                self.extra.push(e.clone());
            }
        }
    }
}

impl ProjectManifest {
    /// Load optional `apple-ship.toml` from `app_dir`, and enrich capabilities from `nsh.json`
    /// entitlements if present.
    pub fn load(app_dir: &Path) -> Result<Self> {
        let path = app_dir.join(MANIFEST_FILE);
        let mut manifest = if path.is_file() {
            let text = fs::read_to_string(&path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            toml::from_str::<ProjectManifest>(&text)
                .with_context(|| format!("invalid {MANIFEST_FILE} at {}", path.display()))?
        } else {
            ProjectManifest::default()
        };

        manifest.toml_capabilities = manifest.capabilities.clone();

        if let Some((macos_caps, ios_caps)) = infer_nsh_platform_capabilities(app_dir) {
            if !macos_caps.is_empty() || !ios_caps.is_empty() {
                manifest.has_nsh_inferred = true;
                manifest.capabilities.merge_from(&macos_caps.main);
                for ext in &macos_caps.extensions {
                    manifest.capabilities.merge_from(&ext.capabilities);
                }
                manifest.capabilities.merge_from(&ios_caps.main);
                for ext in &ios_caps.extensions {
                    manifest.capabilities.merge_from(&ext.capabilities);
                }
                manifest.nsh_macos = macos_caps;
                manifest.nsh_ios = ios_caps;
            }
        }
        manifest.resolved_assets(Platform::MacOs)?;
        manifest.resolved_assets(Platform::Ios)?;
        Ok(manifest)
    }

    #[allow(dead_code)]
    pub fn has_assets(&self, platform: Platform) -> bool {
        if !self.assets.paths.is_empty() {
            return true;
        }
        match platform {
            Platform::MacOs => !self.assets.macos.is_empty(),
            Platform::Ios => !self.assets.ios.is_empty(),
        }
    }

    pub fn resolved_assets(&self, platform: Platform) -> Result<Vec<ResolvedAsset>> {
        let platform_entries = match platform {
            Platform::MacOs => &self.assets.macos,
            Platform::Ios => &self.assets.ios,
        };
        let mut resolved = Vec::with_capacity(self.assets.paths.len() + platform_entries.len());
        let mut seen_dests = HashSet::new();

        for entry in self.assets.paths.iter().chain(platform_entries.iter()) {
            let (raw_src, raw_dest, raw_entitlements) = match entry {
                AssetEntry::Path(s) => (s.as_str(), None, None),
                AssetEntry::Detailed(m) => {
                    (m.src.as_str(), m.dest.as_deref(), m.entitlements.as_deref())
                }
            };
            let src_trimmed = raw_src.trim();
            if src_trimmed.is_empty() {
                bail!("invalid {MANIFEST_FILE} [assets] entry: `src` must not be empty");
            }
            let dest_input = match raw_dest {
                Some(d) => {
                    let trimmed = d.trim();
                    if trimmed.is_empty() {
                        bail!(
                            "invalid {MANIFEST_FILE} [assets] entry for `{src_trimmed}`: `dest` must not be empty"
                        );
                    }
                    trimmed
                }
                None => src_trimmed,
            };
            let dest = normalize_asset_dest(dest_input, src_trimmed)?;
            if !seen_dests.insert(dest.clone()) {
                bail!(
                    "duplicate {MANIFEST_FILE} [assets] destination `{}` for platform {platform}",
                    dest.display()
                );
            }
            let entitlements = match raw_entitlements {
                Some(raw) => {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        bail!(
                            "invalid {MANIFEST_FILE} [assets] entry for `{src_trimmed}`: `entitlements` must not be empty"
                        );
                    }
                    Some(PathBuf::from(trimmed))
                }
                None => None,
            };
            resolved.push(ResolvedAsset {
                src: PathBuf::from(src_trimmed),
                dest,
                entitlements,
            });
        }

        Ok(resolved)
    }

    pub fn pre_build_commands(&self, platform: Platform) -> Vec<&str> {
        let mut cmds: Vec<&str> = self.hooks.pre_build.iter().map(|s| s.as_str()).collect();
        let platform_cmds = match platform {
            Platform::MacOs => &self.hooks.pre_build_macos,
            Platform::Ios => &self.hooks.pre_build_ios,
        };
        cmds.extend(platform_cmds.iter().map(|s| s.as_str()));
        cmds
    }

    /// True if macOS `developer-id` distribution requires a `MAC_APP_DIRECT` provisioning profile
    /// (e.g. Network Extensions, App Groups, or embedded App Extensions).
    pub fn needs_direct_profile(&self) -> bool {
        !self.capabilities.is_empty() || !self.extensions.is_empty()
    }

    /// Reject channel/entitlement combinations that Apple's provisioning profiles disallow
    /// before spending time creating ASC profiles or running build hooks.
    pub fn validate_channel(
        &self,
        app_dir: &Path,
        platform: Platform,
        channel: Channel,
    ) -> Result<()> {
        if platform == Platform::MacOs && channel == Channel::DeveloperId {
            if let Some(appex_ne) = find_macos_appex_network_extension(app_dir) {
                bail!(
                    "macOS `developer-id` (`MAC_APP_DIRECT`) provisioning profiles do not grant Network Extension App Extension entitlement `{appex_ne}` (only `*-systemextension` variants are allowed under Developer ID; see Apple TN3134).\n  - For App Extension (`.appex`) distribution, use `--channel app-store` (or `--channel development` locally).\n  - For Developer ID distribution, migrate the extension to a System Extension (`{appex_ne}-systemextension`)."
                );
            }
        }
        Ok(())
    }

    fn nsh_platform(&self, platform: Platform) -> &NshPlatformCapabilities {
        match platform {
            Platform::MacOs => &self.nsh_macos,
            Platform::Ios => &self.nsh_ios,
        }
    }

    pub fn capabilities_for_main(&self, platform: Platform) -> CapabilitiesConfig {
        if !self.has_nsh_inferred {
            return self.capabilities.clone();
        }
        let mut caps = self.toml_capabilities.clone();
        caps.merge_from(&self.nsh_platform(platform).main);
        caps
    }

    pub fn capabilities_for_extension_on(
        &self,
        ext: &ExtensionConfig,
        platform: Platform,
    ) -> CapabilitiesConfig {
        if let Some(explicit) = &ext.capabilities {
            return explicit.clone();
        }
        if !self.has_nsh_inferred {
            return self.capabilities.clone();
        }

        let mut caps = self.toml_capabilities.clone();
        let nsh_plat = self.nsh_platform(platform);
        if !nsh_plat.extensions.is_empty() {
            let ext_suffix = ext.bundle_id.rsplit('.').next();
            let mut matched_any = false;
            for nsh_ext in &nsh_plat.extensions {
                let id_match = nsh_ext.bundle_id.as_deref() == Some(ext.bundle_id.as_str());
                let stem_match = nsh_ext
                    .path
                    .as_deref()
                    .and_then(|p| Path::new(p).file_stem().and_then(|s| s.to_str()))
                    .is_some_and(|stem| {
                        ext.name
                            .as_deref()
                            .is_some_and(|n| n.eq_ignore_ascii_case(stem))
                            || ext_suffix.is_some_and(|seg| seg.eq_ignore_ascii_case(stem))
                    });
                let single_pair = nsh_plat.extensions.len() == 1 && self.extensions.len() == 1;
                if id_match || stem_match || single_pair {
                    caps.merge_from(&nsh_ext.capabilities);
                    matched_any = true;
                }
            }
            if !matched_any {
                for nsh_ext in &nsh_plat.extensions {
                    caps.merge_from(&nsh_ext.capabilities);
                }
            }
        } else {
            caps.merge_from(&nsh_plat.main);
        }
        caps
    }

    pub fn run_pre_build(
        &self,
        app_dir: &Path,
        platform: Platform,
        channel: Option<Channel>,
    ) -> Result<()> {
        let cmds = self.pre_build_commands(platform);
        for cmd_str in cmds {
            let trimmed = cmd_str.trim();
            if trimmed.is_empty() {
                continue;
            }
            println!("hook      {trimmed}");
            let mut cmd = Command::new("sh");
            cmd.arg("-c").arg(trimmed).current_dir(app_dir);
            for key in BUILD_STRIPPED_ENVS {
                cmd.env_remove(key);
            }
            cmd.env("APPLE_SHIP_PLATFORM", platform.as_str());
            if let Some(ch) = channel {
                cmd.env("APPLE_SHIP_CHANNEL", ch.as_str());
            }
            let status = cmd
                .status()
                .with_context(|| format!("failed to spawn pre_build hook `{trimmed}`"))?;
            if !status.success() {
                bail!("pre_build hook `{trimmed}` failed");
            }
        }
        Ok(())
    }
}

fn normalize_asset_dest(raw_dest: &str, src_label: &str) -> Result<PathBuf> {
    let mut cleaned = PathBuf::new();
    for component in Path::new(raw_dest).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(seg) => cleaned.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "invalid {MANIFEST_FILE} [assets] destination `{raw_dest}` (for `{src_label}`): dest must be a clean relative path inside the bundle resources directory"
                );
            }
        }
    }
    if cleaned.as_os_str().is_empty() {
        bail!(
            "invalid {MANIFEST_FILE} [assets] destination `{raw_dest}` (for `{src_label}`): dest must be a clean relative path inside the bundle resources directory"
        );
    }
    Ok(cleaned)
}

fn infer_nsh_platform_capabilities(
    app_dir: &Path,
) -> Option<(NshPlatformCapabilities, NshPlatformCapabilities)> {
    let text = fs::read_to_string(app_dir.join("nsh.json")).ok()?;
    let val: serde_json::Value = serde_json::from_str(&text).ok()?;
    let macos = parse_nsh_section_capabilities(app_dir, val.get("macos"));
    let ios = parse_nsh_section_capabilities(app_dir, val.get("ios"));
    Some((macos, ios))
}

fn parse_nsh_section_capabilities(
    app_dir: &Path,
    section: Option<&serde_json::Value>,
) -> NshPlatformCapabilities {
    let mut out = NshPlatformCapabilities::default();
    let Some(section) = section else {
        return out;
    };
    if let Some(ent) = section.get("entitlements") {
        collect_entitlements(ent, &mut out.main);
    }
    if let Some(exts) = section.get("extensions").and_then(|e| e.as_array()) {
        for ext in exts {
            let mut ext_caps = CapabilitiesConfig::default();
            if let Some(ent) = ext.get("entitlements") {
                collect_entitlements(ent, &mut ext_caps);
            }
            let path = ext
                .get("path")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let bundle_id = ["id", "bundleId", "bundle_id"]
                .iter()
                .find_map(|k| ext.get(*k).and_then(|v| v.as_str()))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    path.as_deref()
                        .and_then(|rel| read_appex_bundle_id(&app_dir.join(rel)))
                });
            out.extensions.push(NshExtensionCapabilities {
                bundle_id,
                path,
                capabilities: ext_caps,
            });
        }
    }
    out
}

fn read_appex_bundle_id(appex_dir: &Path) -> Option<String> {
    for candidate in [
        appex_dir.join("Info.plist"),
        appex_dir.join("Contents/Info.plist"),
    ] {
        if candidate.is_file() {
            if let Ok(val) = plist::Value::from_file(&candidate) {
                if let Some(bid) = val
                    .as_dictionary()
                    .and_then(|d| d.get("CFBundleIdentifier"))
                    .and_then(|v| v.as_string())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return Some(bid.to_string());
                }
            }
        }
    }
    None
}

fn collect_entitlements(ent: &serde_json::Value, caps: &mut CapabilitiesConfig) {
    if let Some(groups) = ent
        .get("com.apple.security.application-groups")
        .and_then(|v| v.as_array())
    {
        for g in groups.iter().filter_map(|v| v.as_str()) {
            if !caps.app_groups.iter().any(|x| x == g) {
                caps.app_groups.push(g.to_string());
            }
        }
    }
    if ent
        .get("com.apple.developer.networking.networkextension")
        .is_some()
    {
        caps.network_extension = true;
    }
}

/// Network Extension entitlements that Apple only permits in App Extensions (`.appex`),
/// i.e. Mac App Store (`MAC_APP_STORE`) and Development (`MAC_APP_DEVELOPMENT`) profiles —
/// never in Developer ID (`MAC_APP_DIRECT`) profiles.
const MACOS_APPEX_ONLY_NE_ENTITLEMENTS: &[&str] = &[
    "packet-tunnel-provider",
    "app-proxy-provider",
    "content-filter-provider",
    "dns-proxy",
];

fn find_macos_appex_network_extension(app_dir: &Path) -> Option<String> {
    let text = fs::read_to_string(app_dir.join("nsh.json")).ok()?;
    let val: serde_json::Value = serde_json::from_str(&text).ok()?;
    let macos = val.get("macos")?;

    let check_entitlements = |ent: &serde_json::Value| -> Option<String> {
        let arr = ent
            .get("com.apple.developer.networking.networkextension")
            .and_then(|v| v.as_array())?;
        for item in arr.iter().filter_map(|v| v.as_str()) {
            if MACOS_APPEX_ONLY_NE_ENTITLEMENTS.contains(&item) {
                return Some(item.to_string());
            }
        }
        None
    };

    if let Some(ent) = macos.get("entitlements") {
        if let Some(found) = check_entitlements(ent) {
            return Some(found);
        }
    }
    if let Some(exts) = macos.get("extensions").and_then(|e| e.as_array()) {
        for ext in exts {
            if let Some(ent) = ext.get("entitlements") {
                if let Some(found) = check_entitlements(ent) {
                    return Some(found);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn loads_default_when_missing() {
        let dir = tempdir().unwrap();
        let m = ProjectManifest::load(dir.path()).unwrap();
        assert_eq!(m, ProjectManifest::default());
        assert!(!m.needs_direct_profile());
    }

    #[test]
    fn parses_manifest_and_merges_nsh_entitlements() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join(MANIFEST_FILE),
            r#"
[hooks]
pre_build = ["./scripts/fetch-core.sh"]
pre_build_ios = ["./scripts/ios-only.sh"]

[[extensions]]
bundle_id = "com.stranger.app.PacketTunnel"
name = "Stranger Tunnel"
info_plists = ["apple/PacketTunnel/Info-iOS.plist"]
"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("nsh.json"),
            r#"{
  "name": "Stranger",
  "id": "com.stranger.app",
  "ios": {
    "entitlements": {
      "com.apple.security.application-groups": ["group.com.stranger.app"],
      "com.apple.developer.networking.networkextension": ["packet-tunnel-provider"]
    }
  }
}"#,
        )
        .unwrap();

        let m = ProjectManifest::load(dir.path()).unwrap();
        assert_eq!(
            m.pre_build_commands(Platform::MacOs),
            vec!["./scripts/fetch-core.sh"]
        );
        assert_eq!(
            m.pre_build_commands(Platform::Ios),
            vec!["./scripts/fetch-core.sh", "./scripts/ios-only.sh"]
        );
        assert!(m.needs_direct_profile());
        assert_eq!(m.capabilities.app_groups, vec!["group.com.stranger.app"]);
        assert!(m.capabilities.network_extension);
        assert_eq!(
            m.capabilities.asc_capability_types(),
            vec!["APP_GROUPS", "NETWORK_EXTENSIONS"]
        );
        assert_eq!(m.extensions.len(), 1);
        assert_eq!(m.extensions[0].bundle_id, "com.stranger.app.PacketTunnel");
    }

    #[test]
    fn runs_pre_build_hooks_with_platform_env() {
        let dir = tempdir().unwrap();
        let m = ProjectManifest {
            hooks: HooksConfig {
                pre_build: vec![
                    "echo \"$APPLE_SHIP_PLATFORM:$APPLE_SHIP_CHANNEL\" > hook.out".into(),
                ],
                ..Default::default()
            },
            ..Default::default()
        };
        m.run_pre_build(dir.path(), Platform::Ios, Some(Channel::Development))
            .unwrap();
        let out = fs::read_to_string(dir.path().join("hook.out")).unwrap();
        assert_eq!(out.trim(), "ios:development");
    }

    #[test]
    fn resolves_platform_and_extension_capabilities_without_cross_leak() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join(MANIFEST_FILE),
            r#"
[[extensions]]
bundle_id = "io.augite.stranger.PacketTunnel"
name = "Stranger Tunnel"

[[extensions]]
bundle_id = "io.augite.stranger.Share"
name = "Share"
"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("nsh.json"),
            r#"{
  "name": "Stranger",
  "id": "io.augite.stranger",
  "macos": {
    "entitlements": {
      "com.apple.security.application-groups": ["$(TeamIdentifierPrefix)io.augite.stranger"]
    }
  },
  "ios": {
    "entitlements": {
      "com.apple.security.application-groups": ["group.io.augite.stranger"]
    },
    "extensions": [
      {
        "path": "apple/ios-iphoneos/PacketTunnel.appex",
        "entitlements": {
          "com.apple.security.application-groups": ["group.io.augite.stranger"],
          "com.apple.developer.networking.networkextension": ["packet-tunnel-provider"]
        }
      },
      {
        "path": "apple/ios-iphoneos/Share.appex",
        "entitlements": {}
      }
    ]
  }
}"#,
        )
        .unwrap();

        let m = ProjectManifest::load(dir.path()).unwrap();

        let mac_main = m.capabilities_for_main(Platform::MacOs);
        assert_eq!(
            mac_main.app_groups,
            vec!["$(TeamIdentifierPrefix)io.augite.stranger"]
        );
        assert!(!mac_main.network_extension);
        assert!(mac_main
            .required_profile_app_groups(Platform::MacOs)
            .is_empty());
        assert!(!mac_main.has_verifiable_entitlements(Platform::MacOs));
        assert!(mac_main
            .asc_capability_types_for(Platform::MacOs)
            .is_empty());

        let ios_main = m.capabilities_for_main(Platform::Ios);
        assert_eq!(ios_main.app_groups, vec!["group.io.augite.stranger"]);
        assert!(!ios_main.network_extension);
        assert_eq!(
            ios_main.asc_capability_types_for(Platform::Ios),
            vec!["APP_GROUPS"]
        );

        let ios_tunnel = m.capabilities_for_extension_on(&m.extensions[0], Platform::Ios);
        assert_eq!(ios_tunnel.app_groups, vec!["group.io.augite.stranger"]);
        assert!(ios_tunnel.network_extension);

        let ios_share = m.capabilities_for_extension_on(&m.extensions[1], Platform::Ios);
        assert!(ios_share.is_empty());
        assert!(!ios_share.has_verifiable_entitlements(Platform::Ios));
    }

    #[test]
    fn matches_nsh_extension_by_appex_info_plist_bundle_id() {
        let dir = tempdir().unwrap();
        let appex_dir = dir.path().join("apple/CustomDir.appex");
        fs::create_dir_all(&appex_dir).unwrap();
        fs::write(
            appex_dir.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>io.augite.stranger.PacketTunnel</string>
</dict></plist>"#,
        )
        .unwrap();

        fs::write(
            dir.path().join(MANIFEST_FILE),
            r#"
[[extensions]]
bundle_id = "io.augite.stranger.PacketTunnel"
name = "Stranger Tunnel"

[[extensions]]
bundle_id = "io.augite.stranger.Widget"
name = "Widget"
"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("nsh.json"),
            r#"{
  "name": "Stranger",
  "id": "io.augite.stranger",
  "ios": {
    "extensions": [
      {
        "path": "apple/CustomDir.appex",
        "entitlements": {
          "com.apple.security.application-groups": ["group.io.augite.stranger"],
          "com.apple.developer.networking.networkextension": ["packet-tunnel-provider"]
        }
      },
      {
        "path": "apple/Widget.appex",
        "entitlements": {
          "com.apple.security.application-groups": ["group.io.augite.widget"]
        }
      }
    ]
  }
}"#,
        )
        .unwrap();

        let m = ProjectManifest::load(dir.path()).unwrap();
        let tunnel_caps = m.capabilities_for_extension_on(&m.extensions[0], Platform::Ios);
        assert_eq!(tunnel_caps.app_groups, vec!["group.io.augite.stranger"]);
        assert!(tunnel_caps.network_extension);

        let widget_caps = m.capabilities_for_extension_on(&m.extensions[1], Platform::Ios);
        assert_eq!(widget_caps.app_groups, vec!["group.io.augite.widget"]);
        assert!(!widget_caps.network_extension);
    }

    #[test]
    fn rejects_macos_developer_id_with_appex_network_extension() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("nsh.json"),
            r#"{
  "name": "Stranger",
  "id": "io.augite.stranger",
  "macos": {
    "entitlements": {
      "com.apple.developer.networking.networkextension": ["packet-tunnel-provider"]
    }
  }
}"#,
        )
        .unwrap();
        let m = ProjectManifest::load(dir.path()).unwrap();
        let err = m
            .validate_channel(dir.path(), Platform::MacOs, Channel::DeveloperId)
            .unwrap_err()
            .to_string();
        assert!(err.contains("packet-tunnel-provider"));
        assert!(err.contains("app-store"));
        m.validate_channel(dir.path(), Platform::MacOs, Channel::AppStore)
            .unwrap();
        m.validate_channel(dir.path(), Platform::MacOs, Channel::Development)
            .unwrap();
    }

    #[test]
    fn allows_macos_developer_id_with_system_extension() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("nsh.json"),
            r#"{
  "name": "Stranger",
  "id": "io.augite.stranger",
  "macos": {
    "entitlements": {
      "com.apple.developer.networking.networkextension": ["packet-tunnel-provider-systemextension"]
    }
  }
}"#,
        )
        .unwrap();
        let m = ProjectManifest::load(dir.path()).unwrap();
        m.validate_channel(dir.path(), Platform::MacOs, Channel::DeveloperId)
            .unwrap();
    }

    #[test]
    fn parses_assets_shorthand_mappings_aliases_and_platform_merging() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join(MANIFEST_FILE),
            r#"
[assets]
paths = [
  "./shared/data.json",
  { from = "shared/tool", to = "bin/tool", entitlements = "packaging/tool.entitlements" },
]
macos = [
  { src = "engines/bin/tensamo-tensa-host", dest = "engines/tensamo-tensa-host" },
  { path = "engines/splash-bundle", to = "engines/splash" },
]
ios = [
  "models/tiny.bin",
]
"#,
        )
        .unwrap();

        let m = ProjectManifest::load(dir.path()).unwrap();
        assert!(m.has_assets(Platform::MacOs));
        assert!(m.has_assets(Platform::Ios));

        let mac = m.resolved_assets(Platform::MacOs).unwrap();
        assert_eq!(
            mac,
            vec![
                ResolvedAsset {
                    src: PathBuf::from("./shared/data.json"),
                    dest: PathBuf::from("shared/data.json"),
                    entitlements: None,
                },
                ResolvedAsset {
                    src: PathBuf::from("shared/tool"),
                    dest: PathBuf::from("bin/tool"),
                    entitlements: Some(PathBuf::from("packaging/tool.entitlements")),
                },
                ResolvedAsset {
                    src: PathBuf::from("engines/bin/tensamo-tensa-host"),
                    dest: PathBuf::from("engines/tensamo-tensa-host"),
                    entitlements: None,
                },
                ResolvedAsset {
                    src: PathBuf::from("engines/splash-bundle"),
                    dest: PathBuf::from("engines/splash"),
                    entitlements: None,
                },
            ]
        );

        let ios = m.resolved_assets(Platform::Ios).unwrap();
        assert_eq!(
            ios,
            vec![
                ResolvedAsset {
                    src: PathBuf::from("./shared/data.json"),
                    dest: PathBuf::from("shared/data.json"),
                    entitlements: None,
                },
                ResolvedAsset {
                    src: PathBuf::from("shared/tool"),
                    dest: PathBuf::from("bin/tool"),
                    entitlements: Some(PathBuf::from("packaging/tool.entitlements")),
                },
                ResolvedAsset {
                    src: PathBuf::from("models/tiny.bin"),
                    dest: PathBuf::from("models/tiny.bin"),
                    entitlements: None,
                },
            ]
        );
    }

    #[test]
    fn rejects_invalid_asset_entries() {
        let cases = [
            (
                "[assets]\nmacos = [\"\"]\n",
                "must not be empty",
            ),
            (
                "[assets]\nmacos = [{ src = \"foo\", dest = \"../escape\" }]\n",
                "clean relative path",
            ),
            (
                "[assets]\nmacos = [{ src = \"foo\", dest = \"/abs/path\" }]\n",
                "clean relative path",
            ),
            (
                "[assets]\nmacos = [{ src = \"foo\", dest = \"./\" }]\n",
                "clean relative path",
            ),
            (
                "[assets]\npaths = [{ src = \"a\", dest = \"same/path\" }]\nmacos = [{ src = \"b\", dest = \"./same/path\" }]\n",
                "duplicate",
            ),
            (
                "[assets]\nmacos = [{ src = \"a\", entitlements = \"   \" }]\n",
                "entitlements",
            ),
        ];

        for (toml_str, needle) in cases {
            let dir = tempdir().unwrap();
            fs::write(dir.path().join(MANIFEST_FILE), toml_str).unwrap();
            let err = ProjectManifest::load(dir.path()).unwrap_err().to_string();
            assert!(
                err.contains(needle),
                "expected error containing `{needle}` for:\n{toml_str}\ngot: {err}"
            );
        }
    }

    #[test]
    fn load_succeeds_even_when_asset_src_does_not_exist_yet() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join(MANIFEST_FILE),
            r#"
[assets]
macos = [
  { src = "generated/not-built-yet", dest = "engines/host" },
]
"#,
        )
        .unwrap();
        let m = ProjectManifest::load(dir.path()).unwrap();
        assert_eq!(m.resolved_assets(Platform::MacOs).unwrap().len(), 1);
    }
}
