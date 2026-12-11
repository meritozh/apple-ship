use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertRole {
    DeveloperIdApplication,
    AppleDistribution,
    DeveloperIdInstaller,
    MacInstallerDistribution,
    AppleDevelopment,
    Unknown,
}

impl CertRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DeveloperIdApplication => "Developer ID Application",
            Self::AppleDistribution => "Apple Distribution",
            Self::DeveloperIdInstaller => "Developer ID Installer",
            Self::MacInstallerDistribution => "Mac Installer Distribution",
            Self::AppleDevelopment => "Apple Development",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_release(self) -> bool {
        matches!(
            self,
            Self::DeveloperIdApplication
                | Self::AppleDistribution
                | Self::DeveloperIdInstaller
                | Self::MacInstallerDistribution
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertInfo {
    pub role: CertRole,
    pub team_id: String,
    pub identity: String,
    pub common_name: String,
}

#[derive(Debug, Error)]
pub enum CertError {
    #[error("certificate subject has no recognizable CN: {0}")]
    NoCommonName(String),
    #[error("could not find a 10-character Team ID in certificate subject: {0}")]
    NoTeamId(String),
}

pub fn classify_subject(subject: &str) -> Result<CertInfo, CertError> {
    let subject = subject.trim();
    let subject = subject.strip_prefix("subject=").unwrap_or(subject).trim();
    let cn = extract_cn(subject).ok_or_else(|| CertError::NoCommonName(subject.to_string()))?;
    let role = role_from_cn(&cn);
    let team_id = extract_team_id(subject, &cn).unwrap_or_default();
    if team_id.is_empty() && role.is_release() {
        return Err(CertError::NoTeamId(subject.to_string()));
    }
    Ok(CertInfo {
        role,
        identity: cn.clone(),
        common_name: cn,
        team_id,
    })
}

fn role_from_cn(cn: &str) -> CertRole {
    let cn = cn.trim();
    if cn.starts_with("Developer ID Application:") {
        CertRole::DeveloperIdApplication
    } else if cn.starts_with("Apple Distribution:")
        || cn.starts_with("3rd Party Mac Developer Application:")
    {
        CertRole::AppleDistribution
    } else if cn.starts_with("Developer ID Installer:") {
        CertRole::DeveloperIdInstaller
    } else if cn.starts_with("3rd Party Mac Developer Installer:")
        || cn.starts_with("Mac Installer Distribution:")
    {
        CertRole::MacInstallerDistribution
    } else if cn.starts_with("Apple Development:") || cn.starts_with("Mac Developer:") {
        CertRole::AppleDevelopment
    } else {
        CertRole::Unknown
    }
}

fn extract_cn(subject: &str) -> Option<String> {
    if let Some(rest) = subject.strip_prefix('/') {
        for part in rest.split('/') {
            if let Some(value) = part.strip_prefix("CN=") {
                return Some(value.to_string());
            }
        }
    }
    for part in split_dn(subject) {
        if let Some(value) = part.strip_prefix("CN=") {
            return Some(value.to_string());
        }
    }
    None
}

fn split_dn(subject: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let chars: Vec<char> = subject.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' {
            i += 2;
            continue;
        }
        if chars[i] == ',' {
            let byte_start = subject
                .char_indices()
                .nth(start)
                .map(|(b, _)| b)
                .unwrap_or(0);
            let byte_end = subject
                .char_indices()
                .nth(i)
                .map(|(b, _)| b)
                .unwrap_or(subject.len());
            parts.push(subject[byte_start..byte_end].trim());
            start = i + 1;
        }
        i += 1;
    }
    if start < chars.len() {
        let byte_start = subject
            .char_indices()
            .nth(start)
            .map(|(b, _)| b)
            .unwrap_or(0);
        parts.push(subject[byte_start..].trim());
    }
    parts
}

fn extract_team_id(subject: &str, cn: &str) -> Option<String> {
    for part in split_dn(subject)
        .into_iter()
        .chain(subject.trim_start_matches('/').split('/').map(|s| s.trim()))
    {
        if let Some(ou) = part.strip_prefix("OU=") {
            if is_team_id(ou) {
                return Some(ou.to_string());
            }
        }
    }
    team_id_from_parens(cn)
}

fn team_id_from_parens(cn: &str) -> Option<String> {
    let start = cn.rfind('(')?;
    let end = cn.rfind(')')?;
    if end <= start + 1 {
        return None;
    }
    let inner = &cn[start + 1..end];
    is_team_id(inner).then(|| inner.to_string())
}

fn is_team_id(s: &str) -> bool {
    s.len() == 10 && s.chars().all(|c| c.is_ascii_alphanumeric())
}

pub fn is_intermediate_cn(cn: &str) -> bool {
    let cn = cn.to_ascii_lowercase();
    cn.contains("worldwide developer relations")
        || cn.contains("apple root")
        || cn.contains("developer authentication")
        || cn.contains("apple intermediate")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetailedCertInfo {
    pub info: CertInfo,
    pub serial: String,
    pub not_after: Option<String>,
}

impl CertRole {
    pub fn to_asc_create_type(self) -> Option<crate::asc::AscCertificateType> {
        use crate::asc::AscCertificateType;
        match self {
            Self::AppleDevelopment => Some(AscCertificateType::Development),
            Self::AppleDistribution => Some(AscCertificateType::Distribution),
            Self::MacInstallerDistribution => Some(AscCertificateType::MacInstallerDistribution),
            Self::DeveloperIdApplication => Some(AscCertificateType::DeveloperIdApplication),
            Self::DeveloperIdInstaller => Some(AscCertificateType::DeveloperIdInstaller),
            Self::Unknown => None,
        }
    }

    pub fn matches_asc_type(self, ty: crate::asc::AscCertificateType) -> bool {
        use crate::asc::AscCertificateType;
        match self {
            Self::AppleDevelopment => matches!(
                ty,
                AscCertificateType::Development
                    | AscCertificateType::IosDevelopment
                    | AscCertificateType::MacAppDevelopment
            ),
            Self::AppleDistribution => matches!(
                ty,
                AscCertificateType::Distribution
                    | AscCertificateType::IosDistribution
                    | AscCertificateType::MacAppDistribution
            ),
            Self::MacInstallerDistribution => {
                matches!(ty, AscCertificateType::MacInstallerDistribution)
            }
            Self::DeveloperIdApplication => {
                matches!(
                    ty,
                    AscCertificateType::DeveloperIdApplication
                        | AscCertificateType::DeveloperIdApplicationG2
                )
            }
            Self::DeveloperIdInstaller => matches!(
                ty,
                AscCertificateType::DeveloperIdInstaller
                    | AscCertificateType::DeveloperIdInstallerG2
            ),
            Self::Unknown => false,
        }
    }
}

pub fn normalize_serial(serial: &str) -> String {
    let cleaned: String = serial
        .trim()
        .trim_start_matches("serial=")
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let trimmed = cleaned.trim_start_matches('0');
    if trimmed.is_empty() && !cleaned.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn inspect_p12_detailed(path: &Path, password: &str) -> Result<Vec<DetailedCertInfo>> {
    let pem = openssl_pkcs12_certs(path, password)?;
    let mut infos = Vec::new();
    for cert_pem in split_pem_certs(&pem) {
        let detailed = inspect_pem_cert(&cert_pem)?;
        if is_intermediate_cn(&detailed.info.common_name) || detailed.info.role == CertRole::Unknown
        {
            continue;
        }
        infos.push(detailed);
    }
    if infos.is_empty() {
        bail!(
            "{} contains no Developer ID, Apple Distribution, Development, or Installer certificate",
            path.display()
        );
    }
    Ok(infos)
}

pub fn inspect_der_cert(der: &[u8]) -> Result<DetailedCertInfo> {
    let pem = der_to_pem(der)?;
    inspect_pem_cert(&pem)
}

fn inspect_pem_cert(pem: &str) -> Result<DetailedCertInfo> {
    let mut child = Command::new("openssl")
        .args([
            "x509", "-noout", "-subject", "-serial", "-enddate", "-nameopt", "RFC2253",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("failed to spawn openssl x509")?;
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .context("openssl stdin")?
            .write_all(pem.as_bytes())?;
    }
    let output = child.wait_with_output().context("openssl x509")?;
    if !output.status.success() {
        bail!(
            "openssl x509 failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut subject = None;
    let mut serial = None;
    let mut not_after = None;
    for line in stdout.lines() {
        let line = line.trim();
        if line.starts_with("subject=") {
            subject = Some(line.to_string());
        } else if let Some(val) = line.strip_prefix("serial=") {
            serial = Some(normalize_serial(val));
        } else if let Some(val) = line.strip_prefix("notAfter=") {
            not_after = Some(val.trim().to_string());
        }
    }
    let subject = subject.context("openssl x509 output missing subject")?;
    let info = classify_subject(&subject)?;
    let serial = serial.context("openssl x509 output missing serial")?;
    Ok(DetailedCertInfo {
        info,
        serial,
        not_after,
    })
}

fn der_to_pem(der: &[u8]) -> Result<String> {
    let mut child = Command::new("openssl")
        .args(["x509", "-inform", "DER", "-outform", "PEM"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("failed to spawn openssl x509 DER->PEM")?;
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .context("openssl stdin")?
            .write_all(der)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!(
            "openssl x509 DER->PEM failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

pub fn generate_csr_and_key(common_name: &str) -> Result<(String, String)> {
    let dir = std::env::temp_dir().join(format!("apple-ship-csr-{}", std::process::id()));
    fs::create_dir_all(&dir)?;
    let key_path = dir.join("private.key");
    let csr_path = dir.join("request.csr");
    let subj = format!("/CN={common_name}");
    let output = Command::new("openssl")
        .args([
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            &key_path.to_string_lossy(),
            "-out",
            &csr_path.to_string_lossy(),
            "-subj",
            &subj,
        ])
        .output()
        .context("failed to run openssl req")?;
    let result = if output.status.success() {
        let key_pem = fs::read_to_string(&key_path)?;
        let csr_pem = fs::read_to_string(&csr_path)?;
        Ok((key_pem, csr_pem))
    } else {
        Err(anyhow::anyhow!(
            "openssl req failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    };
    let _ = fs::remove_dir_all(&dir);
    result
}

pub fn build_p12(key_pem: &str, cert_der: &[u8], password: &str) -> Result<Vec<u8>> {
    let cert_pem = der_to_pem(cert_der)?;
    build_p12_from_pem(key_pem, &cert_pem, password)
}

/// If `path` is a multi-certificate PKCS#12 archive (for example, exported from
/// Keychain Access with multiple certificates sharing one keypair / `localKeyID`),
/// macOS `security import` can silently drop earlier certificates that share the
/// same `localKeyID`. Extract only the certificate matching `target_serial` and
/// its matching private key into a clean single-identity `.p12`.
///
/// Returns `Ok(None)` when `path` already contains at most one certificate.
pub fn extract_single_identity_p12(
    path: &Path,
    password: &str,
    target_serial: &str,
) -> Result<Option<Vec<u8>>> {
    let certs_pem = openssl_pkcs12_all_certs(path, password)?;
    let certs = split_pem_certs(&certs_pem);
    if certs.len() <= 1 {
        return Ok(None);
    }

    let want = normalize_serial(target_serial);
    let mut matched_cert: Option<String> = None;
    for cert_pem in &certs {
        if let Ok(detailed) = inspect_pem_cert(cert_pem) {
            if normalize_serial(&detailed.serial) == want {
                matched_cert = Some(cert_pem.clone());
                break;
            }
        }
    }
    let cert_pem = matched_cert.with_context(|| {
        format!(
            "certificate serial {want} not found inside multi-cert {}",
            path.display()
        )
    })?;

    let target_pubkey = openssl_cert_pubkey(&cert_pem)?;
    let keys_pem = openssl_pkcs12_keys(path, password)?;
    let keys = split_pem_private_keys(&keys_pem);
    let mut matched_key: Option<String> = None;
    for key_pem in keys {
        if let Ok(pub_key) = openssl_pkey_pubkey(&key_pem) {
            if pub_key == target_pubkey {
                matched_key = Some(key_pem);
                break;
            }
        }
    }
    let key_pem = matched_key.with_context(|| {
        format!(
            "matching private key for serial {want} not found in {}",
            path.display()
        )
    })?;

    let repacked = build_p12_from_pem(&key_pem, &cert_pem, password)?;
    Ok(Some(repacked))
}

fn build_p12_from_pem(key_pem: &str, cert_pem: &str, password: &str) -> Result<Vec<u8>> {
    use std::os::unix::fs::PermissionsExt;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("apple-ship-p12-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&dir)?;
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    let key_path = dir.join("private.key");
    let cert_path = dir.join("cert.pem");
    let p12_path = dir.join("out.p12");
    fs::write(&key_path, key_pem)?;
    let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
    fs::write(&cert_path, cert_pem)?;

    let mut args = vec![
        "pkcs12".to_string(),
        "-export".to_string(),
        "-inkey".to_string(),
        key_path.to_string_lossy().into_owned(),
        "-in".to_string(),
        cert_path.to_string_lossy().into_owned(),
        "-out".to_string(),
        p12_path.to_string_lossy().into_owned(),
        "-passout".to_string(),
        "env:APPLE_SHIP_P12_PASS".to_string(),
    ];
    if openssl_pkcs12_needs_legacy(&openssl_version_line()?) {
        args.push("-legacy".to_string());
    }

    let output = Command::new("openssl")
        .args(&args)
        .env("APPLE_SHIP_P12_PASS", password)
        .output()
        .context("failed to run openssl pkcs12 -export")?;
    let result = if output.status.success() {
        Ok(fs::read(&p12_path)?)
    } else {
        Err(anyhow::anyhow!(
            "openssl pkcs12 -export failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    };
    let _ = fs::remove_dir_all(&dir);
    result
}

fn openssl_pkcs12_all_certs(path: &Path, password: &str) -> Result<String> {
    let mut args = vec![
        "pkcs12".to_string(),
        "-in".to_string(),
        path.to_string_lossy().into_owned(),
        "-nokeys".to_string(),
        "-passin".to_string(),
        "env:APPLE_SHIP_P12_PASS".to_string(),
    ];
    if openssl_pkcs12_needs_legacy(&openssl_version_line()?) {
        args.push("-legacy".to_string());
    }
    let output = Command::new("openssl")
        .args(&args)
        .env("APPLE_SHIP_P12_PASS", password)
        .output()
        .context("failed to run openssl pkcs12 -nokeys")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("openssl pkcs12 could not read {}: {stderr}", path.display());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn openssl_pkcs12_keys(path: &Path, password: &str) -> Result<String> {
    let mut args = vec![
        "pkcs12".to_string(),
        "-in".to_string(),
        path.to_string_lossy().into_owned(),
        "-nocerts".to_string(),
        "-nodes".to_string(),
        "-passin".to_string(),
        "env:APPLE_SHIP_P12_PASS".to_string(),
    ];
    if openssl_pkcs12_needs_legacy(&openssl_version_line()?) {
        args.push("-legacy".to_string());
    }
    let output = Command::new("openssl")
        .args(&args)
        .env("APPLE_SHIP_P12_PASS", password)
        .output()
        .context("failed to run openssl pkcs12 -nocerts")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "openssl pkcs12 could not read private keys from {}: {stderr}",
            path.display()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn split_pem_private_keys(pem: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut current = String::new();
    let mut in_key = false;
    for line in pem.lines() {
        if line.contains("BEGIN ") && line.contains("PRIVATE KEY") {
            in_key = true;
            current.clear();
            current.push_str(line);
            current.push('\n');
            continue;
        }
        if in_key {
            current.push_str(line);
            current.push('\n');
            if line.contains("END ") && line.contains("PRIVATE KEY") {
                keys.push(std::mem::take(&mut current));
                in_key = false;
            }
        }
    }
    keys
}

fn openssl_cert_pubkey(cert_pem: &str) -> Result<Vec<u8>> {
    let mut child = Command::new("openssl")
        .args(["x509", "-noout", "-pubkey"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("failed to spawn openssl x509 -pubkey")?;
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .context("openssl stdin")?
            .write_all(cert_pem.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!(
            "openssl x509 -pubkey failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(output.stdout)
}

fn openssl_pkey_pubkey(key_pem: &str) -> Result<Vec<u8>> {
    let mut child = Command::new("openssl")
        .args(["pkey", "-pubout"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("failed to spawn openssl pkey -pubout")?;
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .context("openssl stdin")?
            .write_all(key_pem.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!(
            "openssl pkey -pubout failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(output.stdout)
}

pub fn generate_random_password() -> Result<String> {
    let output = Command::new("openssl")
        .args(["rand", "-hex", "20"])
        .output()
        .context("failed to run openssl rand")?;
    if !output.status.success() {
        bail!(
            "openssl rand failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub fn inspect_p12(path: &Path, password: &str) -> Result<Vec<CertInfo>> {
    let pem = openssl_pkcs12_certs(path, password)?;
    let mut infos = Vec::new();
    for der_or_pem in split_pem_certs(&pem) {
        let subject = openssl_subject_from_pem(&der_or_pem)?;
        match classify_subject(&subject) {
            Ok(info) if is_intermediate_cn(&info.common_name) || info.role == CertRole::Unknown => {
                continue;
            }
            Ok(info) => infos.push(info),
            Err(CertError::NoCommonName(_)) => continue,
            Err(err) => return Err(err.into()),
        }
    }
    if infos.is_empty() {
        bail!(
            "{} contains no Developer ID, Apple Distribution, or Installer certificate",
            path.display()
        );
    }
    Ok(infos)
}

fn openssl_subject_from_file(path: &Path) -> Result<String> {
    for inform in ["PEM", "DER"] {
        let output = Command::new("openssl")
            .args([
                "x509",
                "-noout",
                "-subject",
                "-nameopt",
                "RFC2253",
                "-inform",
                inform,
                "-in",
                &path.to_string_lossy(),
            ])
            .output()
            .context("failed to run openssl x509")?;
        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).trim().to_string());
        }
    }
    bail!("could not parse {} as PEM or DER X.509", path.display());
}

/// If `path` is a .p12, return it. If it is a directory, pick the unique .p12
/// whose sibling .cer/.crt/.pem matches `want`. Does not open PKCS#12 files
/// (those need a password).
pub fn resolve_p12(path: &Path, want: CertRole) -> Result<PathBuf> {
    let path = path
        .canonicalize()
        .with_context(|| format!("certificate path not found: {}", path.display()))?;
    if path.is_file() {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "p12" || ext == "pfx" {
            return Ok(path);
        }
        bail!(
            "{} is not a PKCS#12 file. Pass a .p12 or a folder of certificates.",
            path.display()
        );
    }
    if !path.is_dir() {
        bail!("{} is not a file or directory", path.display());
    }

    let mut matches: Vec<PathBuf> = Vec::new();
    let mut inspected = Vec::new();
    for entry in fs::read_dir(&path).with_context(|| format!("read {}", path.display()))? {
        let entry = entry?;
        let file = entry.path();
        if !file.is_file() {
            continue;
        }
        let ext = file
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(ext.as_str(), "cer" | "crt" | "der" | "pem") {
            continue;
        }
        inspected.push(file.file_name().unwrap().to_string_lossy().into_owned());
        let subject = openssl_subject_from_file(&file)?;
        let info = match classify_subject(&subject) {
            Ok(info) => info,
            Err(_) => continue,
        };
        if is_intermediate_cn(&info.common_name) || info.role != want {
            continue;
        }
        let stem = file.file_stem().context("certificate file name")?;
        let p12 = ["p12", "pfx"]
            .iter()
            .map(|ext| {
                let mut p = file.with_file_name(stem);
                p.set_extension(ext);
                p
            })
            .find(|p| p.is_file());
        let Some(p12) = p12 else {
            bail!(
                "found {} in {} but there is no sibling .p12 with the private key",
                file.file_name().unwrap_or_default().to_string_lossy(),
                path.display()
            );
        };
        matches.push(p12);
    }

    match matches.as_slice() {
        [one] => Ok(one.clone()),
        [] => bail!(
            "no {} certificate in {}. Inspected: {}",
            want.as_str(),
            path.display(),
            if inspected.is_empty() {
                "(no .cer/.crt/.pem files)".to_string()
            } else {
                inspected.join(", ")
            }
        ),
        many => bail!(
            "multiple {} certificates in {}: {}",
            want.as_str(),
            path.display(),
            many.iter()
                .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn openssl_pkcs12_needs_legacy(version_line: &str) -> bool {
    let line = version_line.trim();
    let Some(rest) = line.strip_prefix("OpenSSL ") else {
        return false;
    };
    rest.split('.')
        .next()
        .and_then(|major| major.parse::<u32>().ok())
        .is_some_and(|major| major >= 3)
}

fn openssl_version_line() -> Result<String> {
    let output = Command::new("openssl")
        .arg("version")
        .output()
        .context("failed to run openssl version")?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn openssl_pkcs12_certs(path: &Path, password: &str) -> Result<String> {
    let mut args = vec![
        "pkcs12".to_string(),
        "-in".to_string(),
        path.to_string_lossy().into_owned(),
        "-nokeys".to_string(),
        "-clcerts".to_string(),
        "-passin".to_string(),
        "env:APPLE_SHIP_P12_PASS".to_string(),
    ];
    if openssl_pkcs12_needs_legacy(&openssl_version_line()?) {
        args.push("-legacy".to_string());
    }
    let output = Command::new("openssl")
        .args(&args)
        .env("APPLE_SHIP_P12_PASS", password)
        .output()
        .context("failed to run openssl pkcs12")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("openssl pkcs12 could not read {}: {stderr}", path.display());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn split_pem_certs(pem: &str) -> Vec<String> {
    let mut certs = Vec::new();
    let mut current = String::new();
    let mut in_cert = false;
    for line in pem.lines() {
        if line.contains("BEGIN CERTIFICATE") {
            in_cert = true;
            current.clear();
            current.push_str(line);
            current.push('\n');
            continue;
        }
        if in_cert {
            current.push_str(line);
            current.push('\n');
            if line.contains("END CERTIFICATE") {
                certs.push(std::mem::take(&mut current));
                in_cert = false;
            }
        }
    }
    certs
}

fn openssl_subject_from_pem(pem: &str) -> Result<String> {
    let mut child = Command::new("openssl")
        .args(["x509", "-noout", "-subject", "-nameopt", "RFC2253"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("failed to spawn openssl x509")?;
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .context("openssl stdin")?
            .write_all(pem.as_bytes())?;
    }
    let output = child.wait_with_output().context("openssl x509")?;
    if !output.status.success() {
        bail!(
            "openssl x509 failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_developer_id_rfc2253() {
        let s =
            "CN=Developer ID Application: wanqiu gao (N59353RP3W),OU=N59353RP3W,O=wanqiu gao,C=US";
        let info = classify_subject(s).unwrap();
        assert_eq!(info.role, CertRole::DeveloperIdApplication);
        assert_eq!(info.team_id, "N59353RP3W");
        assert_eq!(
            info.identity,
            "Developer ID Application: wanqiu gao (N59353RP3W)"
        );
    }

    #[test]
    fn classify_developer_id_with_uid() {
        let s = "C=US,O=wanqiu gao,OU=N59353RP3W,CN=Developer ID Application: wanqiu gao (N59353RP3W),UID=N59353RP3W";
        let info = classify_subject(s).unwrap();
        assert_eq!(info.role, CertRole::DeveloperIdApplication);
        assert_eq!(info.team_id, "N59353RP3W");
    }

    #[test]
    fn classify_distribution_slash_form() {
        let s = "subject=/CN=Apple Distribution: wanqiu gao (N59353RP3W)/OU=N59353RP3W/O=wanqiu gao/C=US";
        let info = classify_subject(s).unwrap();
        assert_eq!(info.role, CertRole::AppleDistribution);
        assert_eq!(info.team_id, "N59353RP3W");
    }

    #[test]
    fn classify_development() {
        let s = "CN=Apple Development: ah841814092@gmail.com (ZJUFZ2R7YR),OU=ZJUFZ2R7YR,O=wanqiu gao,C=US";
        let info = classify_subject(s).unwrap();
        assert_eq!(info.role, CertRole::AppleDevelopment);
        assert!(!info.role.is_release());
    }

    #[test]
    fn classify_installer() {
        let s =
            "CN=Developer ID Installer: wanqiu gao (N59353RP3W),OU=N59353RP3W,O=wanqiu gao,C=US";
        let info = classify_subject(s).unwrap();
        assert_eq!(info.role, CertRole::DeveloperIdInstaller);
    }

    #[test]
    fn classify_mac_installer_distribution() {
        let s = "CN=3rd Party Mac Developer Installer: wanqiu gao (N59353RP3W),OU=N59353RP3W,O=wanqiu gao,C=US";
        let info = classify_subject(s).unwrap();
        assert_eq!(info.role, CertRole::MacInstallerDistribution);
    }

    #[test]
    fn openssl3_needs_legacy_libressl_does_not() {
        assert!(openssl_pkcs12_needs_legacy(
            "OpenSSL 3.6.4 25 Aug 2026 (Library: OpenSSL 3.6.4 25 Aug 2026)"
        ));
        assert!(!openssl_pkcs12_needs_legacy("LibreSSL 3.3.6"));
        assert!(!openssl_pkcs12_needs_legacy("OpenSSL 1.1.1w  11 Sep 2023"));
    }

    #[test]
    fn unknown_cn_is_unknown() {
        let s = "CN=Apple Worldwide Developer Relations Certification Authority,OU=G3,O=Apple Inc.,C=US";
        let info = classify_subject(s).unwrap();
        assert_eq!(info.role, CertRole::Unknown);
        assert!(is_intermediate_cn(&info.common_name));
    }

    fn write_cer(dir: &std::path::Path, stem: &str, cn: &str) {
        let key = dir.join(format!("{stem}.key"));
        let cer = dir.join(format!("{stem}.cer"));
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                &key.to_string_lossy(),
                "-out",
                &cer.to_string_lossy(),
                "-days",
                "1",
                "-subj",
                &format!("/CN={cn}/OU=N59353RP3W/O=Test/C=US"),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::write(dir.join(format!("{stem}.p12")), b"placeholder").unwrap();
    }

    #[test]
    fn resolve_p12_file_passthrough() {
        let dir = tempfile::tempdir().unwrap();
        let p12 = dir.path().join("one.p12");
        std::fs::write(&p12, b"placeholder").unwrap();
        let got = resolve_p12(&p12, CertRole::DeveloperIdApplication).unwrap();
        assert_eq!(got, p12.canonicalize().unwrap());
    }

    #[test]
    fn resolve_p12_picks_cer_matching_channel() {
        let dir = tempfile::tempdir().unwrap();
        write_cer(
            dir.path(),
            "developerID_application",
            "Developer ID Application: Test (N59353RP3W)",
        );
        write_cer(
            dir.path(),
            "distribution",
            "Apple Distribution: Test (N59353RP3W)",
        );
        let did = resolve_p12(dir.path(), CertRole::DeveloperIdApplication).unwrap();
        assert_eq!(
            did.file_name().unwrap().to_str().unwrap(),
            "developerID_application.p12"
        );
        let dist = resolve_p12(dir.path(), CertRole::AppleDistribution).unwrap();
        assert_eq!(
            dist.file_name().unwrap().to_str().unwrap(),
            "distribution.p12"
        );
    }

    #[test]
    fn resolve_p12_errors_without_matching_cer() {
        let dir = tempfile::tempdir().unwrap();
        write_cer(
            dir.path(),
            "distribution",
            "Apple Distribution: Test (N59353RP3W)",
        );
        let err = resolve_p12(dir.path(), CertRole::DeveloperIdApplication).unwrap_err();
        assert!(err.to_string().contains("Developer ID Application"));
    }

    #[test]
    fn resolve_p12_errors_when_cer_has_no_sibling_p12() {
        let dir = tempfile::tempdir().unwrap();
        write_cer(
            dir.path(),
            "developerID_application",
            "Developer ID Application: Test (N59353RP3W)",
        );
        std::fs::remove_file(dir.path().join("developerID_application.p12")).unwrap();
        let err = resolve_p12(dir.path(), CertRole::DeveloperIdApplication).unwrap_err();
        assert!(err.to_string().contains("sibling .p12"));
    }

    #[test]
    fn normalizes_hex_serials() {
        assert_eq!(normalize_serial("serial=00A1:b2:C3"), "A1B2C3");
        assert_eq!(normalize_serial("0000"), "0");
        assert_eq!(normalize_serial("1F2E3D"), "1F2E3D");
    }

    #[test]
    fn builds_and_inspects_p12_roundtrip() {
        let (key_pem, csr_pem) =
            generate_csr_and_key("Apple Distribution: Test (N59353RP3W)").unwrap();
        assert!(key_pem.contains("PRIVATE KEY"));
        assert!(csr_pem.contains("CERTIFICATE REQUEST"));

        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("k.pem");
        let cer_der = dir.path().join("c.der");
        fs::write(&key_path, &key_pem).unwrap();
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-key",
                &key_path.to_string_lossy(),
                "-outform",
                "DER",
                "-out",
                &cer_der.to_string_lossy(),
                "-days",
                "30",
                "-subj",
                "/CN=Apple Distribution: Test (N59353RP3W)/OU=N59353RP3W/O=Test/C=US",
            ])
            .status()
            .unwrap();
        assert!(status.success());

        let der_bytes = fs::read(&cer_der).unwrap();
        let p12 = build_p12(&key_pem, &der_bytes, "test-pass-123").unwrap();
        let p12_path = dir.path().join("bundle.p12");
        fs::write(&p12_path, &p12).unwrap();

        let detailed = inspect_p12_detailed(&p12_path, "test-pass-123").unwrap();
        assert_eq!(detailed.len(), 1);
        assert_eq!(detailed[0].info.role, CertRole::AppleDistribution);
        assert_eq!(detailed[0].info.team_id, "N59353RP3W");
        assert!(!detailed[0].serial.is_empty());
    }

    #[test]
    fn extract_single_identity_p12_splits_multi_cert_shared_key() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("shared.key");
        let cert_a = dir.path().join("devid.pem");
        let cert_b = dir.path().join("dist.pem");
        let combined_certs = dir.path().join("both.pem");
        let multi_p12 = dir.path().join("multi.p12");

        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-set_serial",
                "0x11223344",
                "-subj",
                "/CN=Developer ID Application: Test (TEAM123456)/OU=TEAM123456",
                "-keyout",
                &key_path.to_string_lossy(),
                "-out",
                &cert_a.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success());

        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-key",
                &key_path.to_string_lossy(),
                "-days",
                "1",
                "-set_serial",
                "0x55667788",
                "-subj",
                "/CN=Apple Distribution: Test (TEAM123456)/OU=TEAM123456",
                "-out",
                &cert_b.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success());

        let _ = &combined_certs;
        let mut args = vec![
            "pkcs12".to_string(),
            "-export".to_string(),
            "-inkey".to_string(),
            key_path.to_string_lossy().into_owned(),
            "-in".to_string(),
            cert_a.to_string_lossy().into_owned(),
            "-certfile".to_string(),
            cert_b.to_string_lossy().into_owned(),
            "-out".to_string(),
            multi_p12.to_string_lossy().into_owned(),
            "-passout".to_string(),
            "pass:secret123".to_string(),
        ];
        if openssl_pkcs12_needs_legacy(&openssl_version_line().unwrap()) {
            args.push("-legacy".to_string());
        }
        assert!(Command::new("openssl")
            .args(&args)
            .status()
            .unwrap()
            .success());

        let repacked = extract_single_identity_p12(&multi_p12, "secret123", "11223344")
            .unwrap()
            .expect("multi-cert p12 should be repacked");
        let single_path = dir.path().join("single.p12");
        fs::write(&single_path, repacked).unwrap();

        let detailed = inspect_p12_detailed(&single_path, "secret123").unwrap();
        assert_eq!(detailed.len(), 1);
        assert_eq!(detailed[0].serial, "11223344");
        assert_eq!(detailed[0].info.role, CertRole::DeveloperIdApplication);

        assert!(
            extract_single_identity_p12(&single_path, "secret123", "11223344")
                .unwrap()
                .is_none()
        );
    }
}
