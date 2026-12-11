use std::fs;
use std::path::Path;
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
    pub capabilities: CapabilitiesConfig,
    #[serde(default)]
    pub extensions: Vec<ExtensionConfig>,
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

    /// Return the deduplicated list of App Store Connect `capabilityType` strings to enable.
    pub fn asc_capability_types(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut push_unique = |s: &str| {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !out.iter().any(|x| x == trimmed) {
                out.push(trimmed.to_string());
            }
        };
        if !self.app_groups.is_empty() {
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

        if let Some(inferred) = infer_capabilities_from_nsh_json(app_dir) {
            manifest.capabilities.merge_from(&inferred);
        }
        Ok(manifest)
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

    pub fn capabilities_for_extension(&self, ext: &ExtensionConfig) -> CapabilitiesConfig {
        ext.capabilities
            .clone()
            .unwrap_or_else(|| self.capabilities.clone())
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

fn infer_capabilities_from_nsh_json(app_dir: &Path) -> Option<CapabilitiesConfig> {
    let text = fs::read_to_string(app_dir.join("nsh.json")).ok()?;
    let val: serde_json::Value = serde_json::from_str(&text).ok()?;
    let mut caps = CapabilitiesConfig::default();

    for section in ["macos", "ios"] {
        if let Some(ent) = val.get(section).and_then(|s| s.get("entitlements")) {
            collect_entitlements(ent, &mut caps);
        }
        if let Some(exts) = val
            .get(section)
            .and_then(|s| s.get("extensions"))
            .and_then(|e| e.as_array())
        {
            for ext in exts {
                if let Some(ent) = ext.get("entitlements") {
                    collect_entitlements(ent, &mut caps);
                }
            }
        }
    }
    (!caps.is_empty()).then_some(caps)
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
}
