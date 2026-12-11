use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use base64::Engine;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const DEFAULT_BASE_URL: &str = "https://api.appstoreconnect.apple.com";

#[derive(Clone)]
pub struct AscClient {
    issuer_id: String,
    key_id: String,
    signing_key: SigningKey,
    base_url: String,
    agent: ureq::Agent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AscCertificateType {
    Development,
    Distribution,
    IosDevelopment,
    IosDistribution,
    MacAppDevelopment,
    MacAppDistribution,
    MacInstallerDistribution,
    DeveloperIdApplication,
    #[serde(rename = "DEVELOPER_ID_APPLICATION_G2")]
    DeveloperIdApplicationG2,
    DeveloperIdInstaller,
    #[serde(rename = "DEVELOPER_ID_INSTALLER_G2")]
    DeveloperIdInstallerG2,
    DeveloperIdKext,
    #[serde(rename = "DEVELOPER_ID_KEXT_G2")]
    DeveloperIdKextG2,
    #[serde(other)]
    Unknown,
}

impl AscCertificateType {
    pub fn as_api_str(self) -> &'static str {
        match self {
            Self::Development => "DEVELOPMENT",
            Self::Distribution => "DISTRIBUTION",
            Self::IosDevelopment => "IOS_DEVELOPMENT",
            Self::IosDistribution => "IOS_DISTRIBUTION",
            Self::MacAppDevelopment => "MAC_APP_DEVELOPMENT",
            Self::MacAppDistribution => "MAC_APP_DISTRIBUTION",
            Self::MacInstallerDistribution => "MAC_INSTALLER_DISTRIBUTION",
            Self::DeveloperIdApplication => "DEVELOPER_ID_APPLICATION",
            Self::DeveloperIdApplicationG2 => "DEVELOPER_ID_APPLICATION_G2",
            Self::DeveloperIdInstaller => "DEVELOPER_ID_INSTALLER",
            Self::DeveloperIdInstallerG2 => "DEVELOPER_ID_INSTALLER_G2",
            Self::DeveloperIdKext => "DEVELOPER_ID_KEXT",
            Self::DeveloperIdKextG2 => "DEVELOPER_ID_KEXT_G2",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AscCertificate {
    pub id: String,
    pub name: String,
    pub certificate_type: AscCertificateType,
    pub certificate_type_raw: String,
    pub display_name: Option<String>,
    pub serial_number: String,
    pub expiration_date: Option<String>,
    pub certificate_content_b64: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum AscBundleIdPlatform {
    Ios,
    MacOs,
    Universal,
}

impl AscBundleIdPlatform {
    pub fn as_api_str(self) -> &'static str {
        match self {
            Self::Ios => "IOS",
            Self::MacOs => "MAC_OS",
            Self::Universal => "UNIVERSAL",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AscBundleId {
    pub id: String,
    pub identifier: String,
    pub name: String,
    pub platform: String,
    pub seed_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AscBundleIdCapability {
    pub id: String,
    pub capability_type: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AscDevicePlatform {
    Ios,
    MacOs,
}

impl AscDevicePlatform {
    pub fn as_api_str(self) -> &'static str {
        match self {
            Self::Ios => "IOS",
            Self::MacOs => "MAC_OS",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AscDevice {
    pub id: String,
    pub name: String,
    pub udid: String,
    pub platform: String,
    pub status: String,
    pub device_class: Option<String>,
    pub model: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum AscProfileType {
    IosAppDevelopment,
    IosAppAdhoc,
    IosAppStore,
    MacAppDevelopment,
    MacAppStore,
    MacAppDirect,
}

impl AscProfileType {
    pub fn as_api_str(self) -> &'static str {
        match self {
            Self::IosAppDevelopment => "IOS_APP_DEVELOPMENT",
            Self::IosAppAdhoc => "IOS_APP_ADHOC",
            Self::IosAppStore => "IOS_APP_STORE",
            Self::MacAppDevelopment => "MAC_APP_DEVELOPMENT",
            Self::MacAppStore => "MAC_APP_STORE",
            Self::MacAppDirect => "MAC_APP_DIRECT",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AscProfile {
    pub id: String,
    pub name: String,
    pub profile_type: String,
    pub profile_state: String,
    pub uuid: String,
    pub expiration_date: Option<String>,
    pub profile_content_b64: Option<String>,
    pub bundle_id_resource_id: Option<String>,
    pub bundle_id_identifier: Option<String>,
    pub certificate_ids: Vec<String>,
    pub device_ids: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CreateProfileRequest {
    pub name: String,
    pub profile_type: AscProfileType,
    pub bundle_id_resource_id: String,
    pub certificate_ids: Vec<String>,
    pub device_ids: Vec<String>,
}

impl AscClient {
    pub fn new(issuer_id: &str, key_id: &str, p8_pem: &str) -> Result<Self> {
        let issuer_id = issuer_id.trim();
        let key_id = key_id.trim();
        if issuer_id.is_empty() {
            bail!("App Store Connect Issuer ID cannot be empty");
        }
        if key_id.is_empty() {
            bail!("App Store Connect Key ID cannot be empty");
        }
        let signing_key = SigningKey::from_pkcs8_pem(p8_pem.trim()).context(
            "failed to parse App Store Connect .p8 private key (expected ES256 PKCS#8 PEM)",
        )?;
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(60)))
            .build();
        Ok(Self {
            issuer_id: issuer_id.to_string(),
            key_id: key_id.to_string(),
            signing_key,
            base_url: DEFAULT_BASE_URL.to_string(),
            agent: ureq::Agent::new_with_config(config),
        })
    }

    #[allow(dead_code)]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    #[allow(dead_code)]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    #[allow(dead_code)]
    pub fn issuer_id(&self) -> &str {
        &self.issuer_id
    }

    /// Generate a short-lived ES256 JWT valid for 15 minutes.
    pub fn build_jwt(&self) -> Result<String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before UNIX epoch")?
            .as_secs();
        self.build_jwt_at(now, 900)
    }

    pub fn build_jwt_at(&self, now_secs: u64, ttl_secs: u64) -> Result<String> {
        let header = json!({
            "alg": "ES256",
            "kid": self.key_id,
            "typ": "JWT",
        });
        let claims = json!({
            "iss": self.issuer_id,
            "iat": now_secs,
            "exp": now_secs + ttl_secs,
            "aud": "appstoreconnect-v1",
        });
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header_b64 = b64.encode(serde_json::to_vec(&header)?);
        let claims_b64 = b64.encode(serde_json::to_vec(&claims)?);
        let signing_input = format!("{header_b64}.{claims_b64}");
        let sig: Signature = self.signing_key.sign(signing_input.as_bytes());
        let sig_b64 = b64.encode(sig.to_bytes());
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    pub fn verify_credentials(&self) -> Result<()> {
        let _: Value = self.get_json("/v1/certificates?limit=1")?;
        Ok(())
    }

    pub fn list_certificates(&self) -> Result<Vec<AscCertificate>> {
        let items = self.get_paginated_data("/v1/certificates?limit=200")?;
        items.into_iter().map(parse_certificate).collect()
    }

    pub fn create_certificate(
        &self,
        cert_type: AscCertificateType,
        csr_pem: &str,
    ) -> Result<AscCertificate> {
        let body = json!({
            "data": {
                "type": "certificates",
                "attributes": {
                    "csrContent": csr_pem,
                    "certificateType": cert_type.as_api_str(),
                }
            }
        });
        let resp: Value = self.post_json("/v1/certificates", &body)?;
        let data = resp
            .get("data")
            .cloned()
            .context("ASC create certificate response missing `data`")?;
        parse_certificate(data)
    }

    pub fn revoke_certificate(&self, id: &str) -> Result<()> {
        self.delete(&format!("/v1/certificates/{id}"))
    }

    pub fn list_bundle_ids(&self, identifier_filter: Option<&str>) -> Result<Vec<AscBundleId>> {
        let path = match identifier_filter {
            Some(id) => format!(
                "/v1/bundleIds?limit=200&filter[identifier]={}",
                percent_encode_query(id)
            ),
            None => "/v1/bundleIds?limit=200".to_string(),
        };
        let items = self.get_paginated_data(&path)?;
        items.into_iter().map(parse_bundle_id).collect()
    }

    pub fn create_bundle_id(
        &self,
        identifier: &str,
        name: &str,
        platform: AscBundleIdPlatform,
    ) -> Result<AscBundleId> {
        let body = json!({
            "data": {
                "type": "bundleIds",
                "attributes": {
                    "identifier": identifier,
                    "name": name,
                    "platform": platform.as_api_str(),
                }
            }
        });
        let resp: Value = self.post_json("/v1/bundleIds", &body)?;
        let data = resp
            .get("data")
            .cloned()
            .context("ASC create bundleId response missing `data`")?;
        parse_bundle_id(data)
    }

    pub fn list_bundle_id_capabilities(
        &self,
        bundle_id_resource_id: &str,
    ) -> Result<Vec<AscBundleIdCapability>> {
        let path = format!("/v1/bundleIds/{bundle_id_resource_id}/bundleIdCapabilities?limit=200");
        let items = self.get_paginated_data(&path)?;
        items.into_iter().map(parse_bundle_id_capability).collect()
    }

    pub fn enable_bundle_id_capability(
        &self,
        bundle_id_resource_id: &str,
        capability_type: &str,
    ) -> Result<AscBundleIdCapability> {
        let body = json!({
            "data": {
                "type": "bundleIdCapabilities",
                "attributes": {
                    "capabilityType": capability_type,
                },
                "relationships": {
                    "bundleId": {
                        "data": {
                            "type": "bundleIds",
                            "id": bundle_id_resource_id,
                        }
                    }
                }
            }
        });
        let resp: Value = self.post_json("/v1/bundleIdCapabilities", &body)?;
        let data = resp
            .get("data")
            .cloned()
            .context("ASC enable capability response missing `data`")?;
        parse_bundle_id_capability(data)
    }

    pub fn list_devices(&self, platform: Option<AscDevicePlatform>) -> Result<Vec<AscDevice>> {
        let path = match platform {
            Some(p) => format!("/v1/devices?limit=200&filter[platform]={}", p.as_api_str()),
            None => "/v1/devices?limit=200".to_string(),
        };
        let items = self.get_paginated_data(&path)?;
        items.into_iter().map(parse_device).collect()
    }

    pub fn register_device(
        &self,
        name: &str,
        udid: &str,
        platform: AscDevicePlatform,
    ) -> Result<AscDevice> {
        let body = json!({
            "data": {
                "type": "devices",
                "attributes": {
                    "name": name,
                    "udid": udid,
                    "platform": platform.as_api_str(),
                }
            }
        });
        let resp: Value = self.post_json("/v1/devices", &body)?;
        let data = resp
            .get("data")
            .cloned()
            .context("ASC register device response missing `data`")?;
        parse_device(data)
    }

    pub fn list_profiles(&self) -> Result<Vec<AscProfile>> {
        let mut url =
            self.resolve_url("/v1/profiles?limit=200&include=bundleId,certificates,devices");
        let mut profiles = Vec::new();
        loop {
            let page: Value = self.get_json(&url)?;
            let included = page
                .get("included")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if let Some(arr) = page.get("data").and_then(|v| v.as_array()) {
                for item in arr {
                    profiles.push(parse_profile(item, &included)?);
                }
            }
            match page
                .get("links")
                .and_then(|l| l.get("next"))
                .and_then(|n| n.as_str())
            {
                Some(next) if !next.is_empty() => url = next.to_string(),
                _ => break,
            }
        }
        Ok(profiles)
    }

    pub fn create_profile(&self, req: &CreateProfileRequest) -> Result<AscProfile> {
        let cert_refs: Vec<Value> = req
            .certificate_ids
            .iter()
            .map(|id| json!({ "type": "certificates", "id": id }))
            .collect();
        let device_refs: Vec<Value> = req
            .device_ids
            .iter()
            .map(|id| json!({ "type": "devices", "id": id }))
            .collect();

        let mut relationships = serde_json::Map::new();
        relationships.insert(
            "bundleId".into(),
            json!({ "data": { "type": "bundleIds", "id": req.bundle_id_resource_id } }),
        );
        relationships.insert("certificates".into(), json!({ "data": cert_refs }));
        if !device_refs.is_empty() {
            relationships.insert("devices".into(), json!({ "data": device_refs }));
        }

        let body = json!({
            "data": {
                "type": "profiles",
                "attributes": {
                    "name": req.name,
                    "profileType": req.profile_type.as_api_str(),
                },
                "relationships": Value::Object(relationships),
            }
        });
        let resp: Value = self.post_json("/v1/profiles", &body)?;
        let included = resp
            .get("included")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let data = resp
            .get("data")
            .context("ASC create profile response missing `data`")?;
        parse_profile(data, &included)
    }

    pub fn delete_profile(&self, id: &str) -> Result<()> {
        self.delete(&format!("/v1/profiles/{id}"))
    }

    fn resolve_url(&self, path_or_url: &str) -> String {
        if path_or_url.starts_with("http://") || path_or_url.starts_with("https://") {
            path_or_url.to_string()
        } else {
            format!("{}{}", self.base_url, path_or_url)
        }
    }

    fn get_paginated_data(&self, path: &str) -> Result<Vec<Value>> {
        let mut url = self.resolve_url(path);
        let mut out = Vec::new();
        loop {
            let page: Value = self.get_json(&url)?;
            if let Some(arr) = page.get("data").and_then(|v| v.as_array()) {
                out.extend(arr.iter().cloned());
            }
            match page
                .get("links")
                .and_then(|l| l.get("next"))
                .and_then(|n| n.as_str())
            {
                Some(next) if !next.is_empty() => url = next.to_string(),
                _ => break,
            }
        }
        Ok(out)
    }

    fn get_json<T: for<'de> Deserialize<'de>>(&self, path_or_url: &str) -> Result<T> {
        let url = self.resolve_url(path_or_url);
        let token = self.build_jwt()?;
        let mut resp = self
            .agent
            .get(&url)
            .header("Authorization", &format!("Bearer {token}"))
            .header("Accept", "application/json")
            .call()
            .with_context(|| format!("GET {url} failed"))?;
        handle_json_response("GET", &url, &mut resp)
    }

    fn post_json<T: for<'de> Deserialize<'de>>(&self, path: &str, body: &Value) -> Result<T> {
        let url = self.resolve_url(path);
        let token = self.build_jwt()?;
        let mut resp = self
            .agent
            .post(&url)
            .header("Authorization", &format!("Bearer {token}"))
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .send_json(body)
            .with_context(|| format!("POST {url} failed"))?;
        handle_json_response("POST", &url, &mut resp)
    }

    fn delete(&self, path: &str) -> Result<()> {
        let url = self.resolve_url(path);
        let token = self.build_jwt()?;
        let mut resp = self
            .agent
            .delete(&url)
            .header("Authorization", &format!("Bearer {token}"))
            .call()
            .with_context(|| format!("DELETE {url} failed"))?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(());
        }
        let body = resp.body_mut().read_to_string().unwrap_or_default();
        bail!(
            "App Store Connect DELETE {url} failed ({status}): {}",
            format_asc_error(&body)
        );
    }
}

pub fn key_id_from_filename(path: &Path) -> Result<String> {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if let Some(id) = stem.strip_prefix("AuthKey_") {
        if !id.is_empty() {
            return Ok(id.to_string());
        }
    }
    bail!(
        "could not infer Key ID from {}. Pass --key-id <KEYID> or name the file AuthKey_<KEYID>.p8",
        path.display()
    );
}

fn handle_json_response<T: for<'de> Deserialize<'de>>(
    method: &str,
    url: &str,
    resp: &mut ureq::http::Response<ureq::Body>,
) -> Result<T> {
    let status = resp.status().as_u16();
    let text = resp
        .body_mut()
        .read_to_string()
        .with_context(|| format!("failed to read body for {method} {url}"))?;
    if !(200..300).contains(&status) {
        bail!(
            "App Store Connect {method} {url} failed ({status}): {}",
            format_asc_error(&text)
        );
    }
    serde_json::from_str(&text)
        .with_context(|| format!("failed to decode JSON from {method} {url}"))
}

fn format_asc_error(body: &str) -> String {
    let Ok(val) = serde_json::from_str::<Value>(body) else {
        return body.trim().to_string();
    };
    let Some(errors) = val.get("errors").and_then(|e| e.as_array()) else {
        return body.trim().to_string();
    };
    let parts: Vec<String> = errors
        .iter()
        .map(|err| {
            let title = err.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let detail = err.get("detail").and_then(|v| v.as_str()).unwrap_or("");
            let code = err.get("code").and_then(|v| v.as_str()).unwrap_or("");
            match (title.is_empty(), detail.is_empty(), code.is_empty()) {
                (false, false, false) => format!("{title} ({code}): {detail}"),
                (false, false, true) => format!("{title}: {detail}"),
                (false, true, _) => title.to_string(),
                (true, false, _) => detail.to_string(),
                (true, true, _) => err.to_string(),
            }
        })
        .collect();
    if parts.is_empty() {
        body.trim().to_string()
    } else {
        parts.join("; ")
    }
}

fn parse_certificate(item: Value) -> Result<AscCertificate> {
    let id = str_field(&item, "id")?;
    let attrs = item
        .get("attributes")
        .context("certificate missing attributes")?;
    let certificate_type_raw = attrs
        .get("certificateType")
        .and_then(|v| v.as_str())
        .unwrap_or("UNKNOWN")
        .to_string();
    let cert_type: AscCertificateType = attrs
        .get("certificateType")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or(AscCertificateType::Unknown);
    Ok(AscCertificate {
        id,
        name: attrs
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        certificate_type: cert_type,
        certificate_type_raw,
        display_name: attrs
            .get("displayName")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        serial_number: attrs
            .get("serialNumber")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_ascii_uppercase(),
        expiration_date: attrs
            .get("expirationDate")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        certificate_content_b64: attrs
            .get("certificateContent")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    })
}

fn parse_bundle_id(item: Value) -> Result<AscBundleId> {
    let id = str_field(&item, "id")?;
    let attrs = item
        .get("attributes")
        .context("bundleId missing attributes")?;
    Ok(AscBundleId {
        id,
        identifier: str_field(attrs, "identifier")?,
        name: attrs
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        platform: attrs
            .get("platform")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        seed_id: attrs
            .get("seedId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    })
}

fn parse_bundle_id_capability(item: Value) -> Result<AscBundleIdCapability> {
    let id = str_field(&item, "id")?;
    let attrs = item
        .get("attributes")
        .context("bundleIdCapability missing attributes")?;
    let capability_type = attrs
        .get("capabilityType")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    Ok(AscBundleIdCapability {
        id,
        capability_type,
    })
}

fn parse_device(item: Value) -> Result<AscDevice> {
    let id = str_field(&item, "id")?;
    let attrs = item
        .get("attributes")
        .context("device missing attributes")?;
    Ok(AscDevice {
        id,
        name: attrs
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        udid: str_field(attrs, "udid")?,
        platform: attrs
            .get("platform")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        status: attrs
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        device_class: attrs
            .get("deviceClass")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        model: attrs
            .get("model")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    })
}

fn parse_profile(item: &Value, included: &[Value]) -> Result<AscProfile> {
    let id = str_field(item, "id")?;
    let attrs = item
        .get("attributes")
        .context("profile missing attributes")?;
    let rels = item.get("relationships");

    let bundle_id_resource_id = rels
        .and_then(|r| r.get("bundleId"))
        .and_then(|b| b.get("data"))
        .and_then(|d| d.get("id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let bundle_id_identifier = bundle_id_resource_id.as_deref().and_then(|rid| {
        included.iter().find_map(|inc| {
            let is_bundle = inc.get("type").and_then(|t| t.as_str()) == Some("bundleIds");
            let same_id = inc.get("id").and_then(|i| i.as_str()) == Some(rid);
            if is_bundle && same_id {
                inc.get("attributes")
                    .and_then(|a| a.get("identifier"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            } else {
                None
            }
        })
    });

    let certificate_ids = rel_id_list(rels, "certificates");
    let device_ids = rel_id_list(rels, "devices");

    Ok(AscProfile {
        id,
        name: attrs
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        profile_type: attrs
            .get("profileType")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        profile_state: attrs
            .get("profileState")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        uuid: attrs
            .get("uuid")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string(),
        expiration_date: attrs
            .get("expirationDate")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        profile_content_b64: attrs
            .get("profileContent")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        bundle_id_resource_id,
        bundle_id_identifier,
        certificate_ids,
        device_ids,
    })
}

fn rel_id_list(rels: Option<&Value>, key: &str) -> Vec<String> {
    rels.and_then(|r| r.get(key))
        .and_then(|k| k.get("data"))
        .and_then(|d| d.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    item.get("id")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .collect()
        })
        .unwrap_or_default()
}

fn str_field(obj: &Value, key: &str) -> Result<String> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .with_context(|| format!("missing string field `{key}`"))
}

fn percent_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Verifier, VerifyingKey};
    use p256::pkcs8::EncodePrivateKey;

    fn test_p8_pem() -> (String, VerifyingKey) {
        let bytes = [7u8; 32];
        let sk = SigningKey::from_bytes((&bytes).into()).unwrap();
        let vk = *sk.verifying_key();
        let pem = sk.to_pkcs8_pem(p256::pkcs8::LineEnding::LF).unwrap();
        (pem.to_string(), vk)
    }

    #[test]
    fn builds_valid_es256_jwt() {
        let (pem, vk) = test_p8_pem();
        let client = AscClient::new("issuer-uuid-123", "KEYID12345", &pem).unwrap();
        let token = client.build_jwt_at(1_700_000_000, 900).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);

        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header: Value = serde_json::from_slice(&b64.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], "KEYID12345");
        assert_eq!(header["typ"], "JWT");

        let claims: Value = serde_json::from_slice(&b64.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["iss"], "issuer-uuid-123");
        assert_eq!(claims["iat"], 1_700_000_000);
        assert_eq!(claims["exp"], 1_700_000_900);
        assert_eq!(claims["aud"], "appstoreconnect-v1");

        let sig_bytes = b64.decode(parts[2]).unwrap();
        assert_eq!(sig_bytes.len(), 64);
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        vk.verify(signing_input.as_bytes(), &sig).unwrap();
    }

    #[test]
    fn parses_key_id_from_filename() {
        assert_eq!(
            key_id_from_filename(Path::new("/tmp/AuthKey_ABC1234567.p8")).unwrap(),
            "ABC1234567"
        );
        assert!(key_id_from_filename(Path::new("/tmp/key.p8")).is_err());
    }

    #[test]
    fn formats_asc_error_json() {
        let body = r#"{"errors":[{"status":"401","code":"NOT_AUTHORIZED","title":"Authentication credentials are missing or invalid.","detail":"Provide a properly configured and signed bearer token."}]}"#;
        let msg = format_asc_error(body);
        assert!(msg.contains("NOT_AUTHORIZED"));
        assert!(msg.contains("Provide a properly configured"));
    }

    #[test]
    fn parses_profile_with_included_bundle_id() {
        let item = json!({
            "id": "PROF1",
            "type": "profiles",
            "attributes": {
                "name": "apple-ship ios app-store com.demo.app",
                "profileType": "IOS_APP_STORE",
                "profileState": "ACTIVE",
                "uuid": "uuid-123",
                "expirationDate": "2027-01-01T00:00:00.000+00:00",
                "profileContent": "YWJj"
            },
            "relationships": {
                "bundleId": { "data": { "type": "bundleIds", "id": "BID1" } },
                "certificates": { "data": [{ "type": "certificates", "id": "CERT1" }] },
                "devices": { "data": [{ "type": "devices", "id": "DEV1" }] }
            }
        });
        let included = vec![json!({
            "id": "BID1",
            "type": "bundleIds",
            "attributes": { "identifier": "com.demo.app" }
        })];
        let profile = parse_profile(&item, &included).unwrap();
        assert_eq!(profile.id, "PROF1");
        assert_eq!(
            profile.bundle_id_identifier.as_deref(),
            Some("com.demo.app")
        );
        assert_eq!(profile.certificate_ids, vec!["CERT1"]);
        assert_eq!(profile.device_ids, vec!["DEV1"]);
    }
}
