use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

use crate::manifest::CapabilitiesConfig;
use crate::policy::Platform;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileEntitlements {
    /// `Some(vec![])` when `com.apple.security.application-groups` exists as an empty array;
    /// `None` when the key is absent from the profile's `Entitlements` dictionary.
    pub app_groups: Option<Vec<String>>,
    pub network_extensions: Option<Vec<String>>,
    pub application_identifier: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileEntitlementGap {
    pub missing_app_groups: Vec<String>,
    pub granted_app_groups: Option<Vec<String>>,
    pub missing_network_extension: bool,
}

impl ProfileEntitlementGap {
    pub fn is_empty(&self) -> bool {
        self.missing_app_groups.is_empty() && !self.missing_network_extension
    }
}

pub fn inspect_profile_file(path: &Path) -> Result<ProfileEntitlements> {
    let bytes =
        fs::read(path).with_context(|| format!("failed to read profile {}", path.display()))?;
    parse_profile_entitlements(&bytes)
        .with_context(|| format!("failed to parse entitlements from {}", path.display()))
}

pub fn parse_profile_entitlements(bytes: &[u8]) -> Result<ProfileEntitlements> {
    let value = parse_profile_plist(bytes)?;
    let root = value
        .as_dictionary()
        .context("provisioning profile plist root is not a dictionary")?;
    let entitlements = root
        .get("Entitlements")
        .and_then(|v| v.as_dictionary())
        .context("provisioning profile plist is missing `Entitlements` dictionary")?;

    let app_groups = read_string_or_array(entitlements, "com.apple.security.application-groups");
    let network_extensions = read_string_or_array(
        entitlements,
        "com.apple.developer.networking.networkextension",
    );
    let application_identifier = entitlements
        .get("application-identifier")
        .or_else(|| entitlements.get("com.apple.application-identifier"))
        .and_then(|v| v.as_string())
        .map(str::to_string);

    Ok(ProfileEntitlements {
        app_groups,
        network_extensions,
        application_identifier,
    })
}

pub fn check_entitlements(
    entitlements: &ProfileEntitlements,
    required: &CapabilitiesConfig,
    platform: Platform,
) -> ProfileEntitlementGap {
    let mut missing_app_groups = Vec::new();
    let granted_slice = entitlements.app_groups.as_deref().unwrap_or(&[]);

    for req in required.required_profile_app_groups(platform) {
        let covered = granted_slice
            .iter()
            .any(|granted| app_group_matches(granted, req));
        if !covered && !missing_app_groups.iter().any(|x| x == req) {
            missing_app_groups.push(req.to_string());
        }
    }

    let missing_network_extension = required.network_extension
        && !entitlements
            .network_extensions
            .as_ref()
            .is_some_and(|v| !v.is_empty());

    ProfileEntitlementGap {
        missing_app_groups,
        granted_app_groups: entitlements.app_groups.clone(),
        missing_network_extension,
    }
}

pub fn check_profile_bytes_entitlements(
    bytes: &[u8],
    required: &CapabilitiesConfig,
    platform: Platform,
) -> Result<ProfileEntitlementGap> {
    if !required.has_verifiable_entitlements(platform) {
        return Ok(ProfileEntitlementGap::default());
    }
    let entitlements = parse_profile_entitlements(bytes)?;
    Ok(check_entitlements(&entitlements, required, platform))
}

fn parse_profile_plist(bytes: &[u8]) -> Result<plist::Value> {
    if let Some(slice) = extract_xml_plist_slice(bytes) {
        if let Ok(val) = plist::from_bytes::<plist::Value>(slice) {
            return Ok(val);
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(val) = decode_cms_with_security(bytes) {
            return Ok(val);
        }
    }

    if let Some(slice) = extract_xml_plist_slice(bytes) {
        return plist::from_bytes::<plist::Value>(slice)
            .context("failed to parse XML plist from provisioning profile");
    }

    bail!("provisioning profile does not contain a readable XML plist")
}

fn extract_xml_plist_slice(bytes: &[u8]) -> Option<&[u8]> {
    let start = find_subslice(bytes, b"<?xml").or_else(|| find_subslice(bytes, b"<plist"))?;
    let end_rel = find_subslice(&bytes[start..], b"</plist>")?;
    let end = start + end_rel + b"</plist>".len();
    Some(&bytes[start..end])
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(target_os = "macos")]
fn decode_cms_with_security(bytes: &[u8]) -> Result<plist::Value> {
    use std::io::Write;

    let mut child = Command::new("/usr/bin/security")
        .args(["cms", "-D"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn `/usr/bin/security cms -D`")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(bytes)
            .context("failed to write profile bytes to `security cms -D`")?;
    }

    let output = child
        .wait_with_output()
        .context("failed to wait on `security cms -D`")?;
    if !output.status.success() {
        bail!(
            "`security cms -D` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    plist::from_bytes::<plist::Value>(&output.stdout)
        .context("failed to parse plist output from `security cms -D`")
}

fn read_string_or_array(dict: &plist::Dictionary, key: &str) -> Option<Vec<String>> {
    let val = dict.get(key)?;
    if let Some(arr) = val.as_array() {
        let items = arr
            .iter()
            .filter_map(|v| v.as_string().map(str::to_string))
            .collect();
        return Some(items);
    }
    if let Some(s) = val.as_string() {
        return Some(vec![s.to_string()]);
    }
    None
}

fn app_group_matches(granted: &str, required: &str) -> bool {
    granted == required
        || granted == "*"
        || granted
            .strip_suffix('*')
            .is_some_and(|prefix| required.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profile_xml(extra_entitlements: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Name</key>
    <string>Test Profile</string>
    <key>Entitlements</key>
    <dict>
        <key>application-identifier</key>
        <string>N59353RP3W.io.augite.stranger.PacketTunnel</string>
{extra_entitlements}
    </dict>
</dict>
</plist>
"#
        )
        .into_bytes()
    }

    fn wrap_like_cms(xml: &[u8]) -> Vec<u8> {
        let mut out = vec![0x30, 0x82, 0x12, 0x34, 0x06, 0x09, 0x2a, 0x86, 0x00, 0x04];
        out.extend_from_slice(xml);
        out.extend_from_slice(&[0x31, 0x00, 0x04, 0x20, 0xde, 0xad, 0xbe, 0xef]);
        out
    }

    #[test]
    fn parses_empty_app_groups_array_and_reports_gap() {
        let xml = sample_profile_xml(
            r#"        <key>com.apple.security.application-groups</key>
        <array/>
        <key>com.apple.developer.networking.networkextension</key>
        <array>
            <string>packet-tunnel-provider</string>
        </array>"#,
        );
        for bytes in [xml.clone(), wrap_like_cms(&xml)] {
            let ent = parse_profile_entitlements(&bytes).unwrap();
            assert_eq!(ent.app_groups, Some(Vec::new()));
            assert_eq!(
                ent.network_extensions,
                Some(vec!["packet-tunnel-provider".to_string()])
            );
            assert_eq!(
                ent.application_identifier.as_deref(),
                Some("N59353RP3W.io.augite.stranger.PacketTunnel")
            );

            let req = CapabilitiesConfig {
                app_groups: vec!["group.io.augite.stranger".into()],
                network_extension: true,
                extra: Vec::new(),
            };
            let gap = check_profile_bytes_entitlements(&bytes, &req, Platform::Ios).unwrap();
            assert!(!gap.is_empty());
            assert_eq!(gap.granted_app_groups, Some(Vec::new()));
            assert_eq!(
                gap.missing_app_groups,
                vec!["group.io.augite.stranger".to_string()]
            );
            assert!(!gap.missing_network_extension);
        }
    }

    #[test]
    fn satisfied_profile_reports_empty_gap() {
        let bytes = wrap_like_cms(&sample_profile_xml(
            r#"        <key>com.apple.security.application-groups</key>
        <array>
            <string>group.io.augite.stranger</string>
        </array>
        <key>com.apple.developer.networking.networkextension</key>
        <array>
            <string>packet-tunnel-provider</string>
        </array>"#,
        ));
        let req = CapabilitiesConfig {
            app_groups: vec!["group.io.augite.stranger".into()],
            network_extension: true,
            extra: Vec::new(),
        };
        let gap = check_profile_bytes_entitlements(&bytes, &req, Platform::Ios).unwrap();
        assert!(gap.is_empty());
    }

    #[test]
    fn supports_wildcard_app_group_grants() {
        let ent_star = ProfileEntitlements {
            app_groups: Some(vec!["*".into()]),
            ..Default::default()
        };
        let ent_prefix = ProfileEntitlements {
            app_groups: Some(vec!["group.io.augite.*".into()]),
            ..Default::default()
        };
        let req = CapabilitiesConfig {
            app_groups: vec!["group.io.augite.stranger".into()],
            ..Default::default()
        };
        assert!(check_entitlements(&ent_star, &req, Platform::Ios).is_empty());
        assert!(check_entitlements(&ent_prefix, &req, Platform::Ios).is_empty());

        let mismatch_req = CapabilitiesConfig {
            app_groups: vec!["group.com.other.app".into()],
            ..Default::default()
        };
        assert_eq!(
            check_entitlements(&ent_prefix, &mismatch_req, Platform::Ios).missing_app_groups,
            vec!["group.com.other.app".to_string()]
        );
    }

    #[test]
    fn macos_ignores_team_prefixed_unprovisioned_app_groups() {
        let bytes = wrap_like_cms(&sample_profile_xml(""));
        let req = CapabilitiesConfig {
            app_groups: vec![
                "$(TeamIdentifierPrefix)io.augite.stranger".into(),
                "N59353RP3W.io.augite.stranger".into(),
            ],
            network_extension: false,
            extra: Vec::new(),
        };
        assert!(!req.has_verifiable_entitlements(Platform::MacOs));
        assert!(
            check_profile_bytes_entitlements(&bytes, &req, Platform::MacOs)
                .unwrap()
                .is_empty()
        );

        let ios_gap = check_profile_bytes_entitlements(&bytes, &req, Platform::Ios).unwrap();
        assert_eq!(ios_gap.missing_app_groups.len(), 2);

        let macos_group_req = CapabilitiesConfig {
            app_groups: vec![
                "$(TeamIdentifierPrefix)io.augite.stranger".into(),
                "group.io.augite.stranger".into(),
            ],
            network_extension: false,
            extra: Vec::new(),
        };
        let mac_gap =
            check_profile_bytes_entitlements(&bytes, &macos_group_req, Platform::MacOs).unwrap();
        assert_eq!(
            mac_gap.missing_app_groups,
            vec!["group.io.augite.stranger".to_string()]
        );
    }

    #[test]
    fn detects_missing_network_extension_entitlement() {
        let bytes = wrap_like_cms(&sample_profile_xml(
            r#"        <key>com.apple.security.application-groups</key>
        <array>
            <string>group.io.augite.stranger</string>
        </array>"#,
        ));
        let req = CapabilitiesConfig {
            app_groups: vec!["group.io.augite.stranger".into()],
            network_extension: true,
            extra: Vec::new(),
        };
        let gap = check_profile_bytes_entitlements(&bytes, &req, Platform::Ios).unwrap();
        assert!(!gap.is_empty());
        assert!(gap.missing_app_groups.is_empty());
        assert!(gap.missing_network_extension);
    }
}
