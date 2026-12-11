use crate::asc::{AscBundleIdPlatform, AscProfileType};
use crate::cert::CertRole;

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, clap::ValueEnum, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    #[value(name = "macos")]
    MacOs,
    #[value(name = "ios")]
    Ios,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MacOs => "macos",
            Self::Ios => "ios",
        }
    }

    pub fn profile_extension(self) -> &'static str {
        match self {
            Self::MacOs => "provisionprofile",
            Self::Ios => "mobileprovision",
        }
    }

    pub fn bundle_id_platform(self) -> AscBundleIdPlatform {
        match self {
            Self::MacOs => AscBundleIdPlatform::MacOs,
            Self::Ios => AscBundleIdPlatform::Ios,
        }
    }
}

impl std::fmt::Display for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, clap::ValueEnum, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Channel {
    #[value(name = "developer-id")]
    DeveloperId,
    #[value(name = "app-store")]
    AppStore,
    #[value(name = "adhoc")]
    Adhoc,
    #[value(name = "development")]
    Development,
}

impl Channel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DeveloperId => "developer-id",
            Self::AppStore => "app-store",
            Self::Adhoc => "adhoc",
            Self::Development => "development",
        }
    }
}

impl std::fmt::Display for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    #[value(name = "gpui")]
    Gpui,
    #[value(name = "nsh")]
    Nsh,
    #[value(name = "native")]
    Native,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gpui => "gpui",
            Self::Nsh => "nsh",
            Self::Native => "native",
        }
    }
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Legacy GitHub secret names (used when setting up without a Vault).
pub fn secrets_for_role(role: CertRole) -> Option<(&'static str, &'static str)> {
    match role {
        CertRole::DeveloperIdApplication => {
            Some(("APPLE_CERTIFICATE", "APPLE_CERTIFICATE_PASSWORD"))
        }
        CertRole::AppleDistribution => Some((
            "APPLE_CERTIFICATE_APP_STORE",
            "APPLE_CERTIFICATE_APP_STORE_PASSWORD",
        )),
        CertRole::DeveloperIdInstaller => Some((
            "APPLE_CERTIFICATE_INSTALLER",
            "APPLE_CERTIFICATE_INSTALLER_PASSWORD",
        )),
        CertRole::MacInstallerDistribution => Some((
            "APPLE_CERTIFICATE_MAC_INSTALLER",
            "APPLE_CERTIFICATE_MAC_INSTALLER_PASSWORD",
        )),
        CertRole::AppleDevelopment | CertRole::Unknown => None,
    }
}

pub fn ci_supports(platform: Platform, channel: Channel) -> bool {
    matches!(
        (platform, channel),
        (Platform::MacOs, Channel::DeveloperId | Channel::AppStore)
            | (Platform::Ios, Channel::AppStore | Channel::Adhoc)
    )
}

pub fn application_role(channel: Channel) -> CertRole {
    match channel {
        Channel::DeveloperId => CertRole::DeveloperIdApplication,
        Channel::AppStore | Channel::Adhoc => CertRole::AppleDistribution,
        Channel::Development => CertRole::AppleDevelopment,
    }
}

/// All certificate roles required to sign & package for (platform, channel).
pub fn required_cert_roles(platform: Platform, channel: Channel) -> Vec<CertRole> {
    match (platform, channel) {
        (Platform::MacOs, Channel::DeveloperId) => vec![CertRole::DeveloperIdApplication],
        (Platform::MacOs, Channel::AppStore) => vec![
            CertRole::AppleDistribution,
            CertRole::MacInstallerDistribution,
        ],
        (Platform::MacOs, Channel::Development) => vec![CertRole::AppleDevelopment],
        (Platform::MacOs, Channel::Adhoc) => vec![CertRole::AppleDistribution],
        (Platform::Ios, Channel::AppStore | Channel::Adhoc) => vec![CertRole::AppleDistribution],
        (Platform::Ios, Channel::Development) => vec![CertRole::AppleDevelopment],
        (Platform::Ios, Channel::DeveloperId) => Vec::new(),
    }
}

#[allow(dead_code)]
pub fn profile_type(platform: Platform, channel: Channel) -> Option<AscProfileType> {
    profile_type_for(platform, channel, false)
}

pub fn profile_type_for(
    platform: Platform,
    channel: Channel,
    needs_direct_profile: bool,
) -> Option<AscProfileType> {
    match (platform, channel) {
        (Platform::MacOs, Channel::DeveloperId) => {
            needs_direct_profile.then_some(AscProfileType::MacAppDirect)
        }
        (Platform::MacOs, Channel::AppStore) => Some(AscProfileType::MacAppStore),
        (Platform::MacOs, Channel::Development) => Some(AscProfileType::MacAppDevelopment),
        (Platform::MacOs, Channel::Adhoc) => None,
        (Platform::Ios, Channel::AppStore) => Some(AscProfileType::IosAppStore),
        (Platform::Ios, Channel::Adhoc) => Some(AscProfileType::IosAppAdhoc),
        (Platform::Ios, Channel::Development) => Some(AscProfileType::IosAppDevelopment),
        (Platform::Ios, Channel::DeveloperId) => None,
    }
}

pub fn profile_needs_devices(channel: Channel) -> bool {
    matches!(channel, Channel::Development | Channel::Adhoc)
}

/// The single signing cert in `infos` that this channel requires.
pub fn cert_matching_channel(
    channel: Channel,
    infos: &[crate::cert::CertInfo],
) -> Option<&crate::cert::CertInfo> {
    let want = application_role(channel);
    let mut matched = infos.iter().filter(|info| info.role == want);
    match (matched.next(), matched.next()) {
        (Some(one), None) => Some(one),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn developer_id_secrets() {
        assert_eq!(
            secrets_for_role(CertRole::DeveloperIdApplication),
            Some(("APPLE_CERTIFICATE", "APPLE_CERTIFICATE_PASSWORD"))
        );
    }

    #[test]
    fn app_store_uses_distribution_cert() {
        assert_eq!(
            application_role(Channel::AppStore),
            CertRole::AppleDistribution
        );
        assert_eq!(
            required_cert_roles(Platform::MacOs, Channel::AppStore),
            vec![
                CertRole::AppleDistribution,
                CertRole::MacInstallerDistribution
            ]
        );
        assert_eq!(
            required_cert_roles(Platform::Ios, Channel::AppStore),
            vec![CertRole::AppleDistribution]
        );
    }

    #[test]
    fn profile_type_mapping() {
        assert_eq!(profile_type(Platform::MacOs, Channel::DeveloperId), None);
        assert_eq!(
            profile_type(Platform::MacOs, Channel::AppStore),
            Some(AscProfileType::MacAppStore)
        );
        assert_eq!(
            profile_type(Platform::Ios, Channel::Development),
            Some(AscProfileType::IosAppDevelopment)
        );
        assert_eq!(
            profile_type(Platform::Ios, Channel::AppStore),
            Some(AscProfileType::IosAppStore)
        );
    }

    #[test]
    fn development_certs_have_no_ship_secrets() {
        assert_eq!(secrets_for_role(CertRole::AppleDevelopment), None);
    }

    #[test]
    fn matching_cert_is_channel_specific() {
        use crate::cert::{CertInfo, CertRole};
        let did = CertInfo {
            role: CertRole::DeveloperIdApplication,
            team_id: "N59353RP3W".into(),
            identity: "Developer ID Application: wanqiu gao (N59353RP3W)".into(),
            common_name: "Developer ID Application: wanqiu gao (N59353RP3W)".into(),
        };
        let dist = CertInfo {
            role: CertRole::AppleDistribution,
            team_id: "N59353RP3W".into(),
            identity: "Apple Distribution: wanqiu gao (N59353RP3W)".into(),
            common_name: "Apple Distribution: wanqiu gao (N59353RP3W)".into(),
        };
        let both = [did.clone(), dist.clone()];
        assert_eq!(
            cert_matching_channel(Channel::DeveloperId, &both)
                .unwrap()
                .role,
            CertRole::DeveloperIdApplication
        );
        assert_eq!(
            cert_matching_channel(Channel::AppStore, &both)
                .unwrap()
                .role,
            CertRole::AppleDistribution
        );
        assert!(cert_matching_channel(Channel::AppStore, &[did]).is_none());
        assert!(cert_matching_channel(Channel::DeveloperId, &[dist]).is_none());
    }
}
