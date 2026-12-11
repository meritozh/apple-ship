use std::collections::HashMap;
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use base64::Engine;

use crate::account;
use crate::asc::{AscCertificate, AscClient};
use crate::cert::{self, CertRole};
use crate::macos;
use crate::vault::{self, Vault, VaultCert, VaultCertMeta};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum CertTypeArg {
    #[value(name = "development")]
    Development,
    #[value(name = "distribution")]
    Distribution,
    #[value(name = "mac-installer")]
    MacInstaller,
    #[value(name = "developer-id")]
    DeveloperId,
    #[value(name = "all")]
    All,
}

impl CertTypeArg {
    pub fn roles(self) -> Vec<CertRole> {
        match self {
            Self::Development => vec![CertRole::AppleDevelopment],
            Self::Distribution => vec![CertRole::AppleDistribution],
            Self::MacInstaller => vec![CertRole::MacInstallerDistribution],
            Self::DeveloperId => vec![CertRole::DeveloperIdApplication],
            Self::All => vec![
                CertRole::AppleDevelopment,
                CertRole::AppleDistribution,
                CertRole::MacInstallerDistribution,
                CertRole::DeveloperIdApplication,
            ],
        }
    }
}

pub struct SyncOptions {
    pub account: Option<String>,
    pub cert_type: CertTypeArg,
    pub create: bool,
    pub install: bool,
}

#[derive(Clone, Debug)]
pub struct SyncedCert {
    pub vault_cert: VaultCert,
    pub asc_id: String,
}

pub fn list(account_name: Option<&str>) -> Result<()> {
    let (acc_name, vault) = account::open_vault(account_name)?;
    let manifest = vault.read_manifest()?;
    let asc = vault.asc_client()?;

    let vault_certs = vault.list_certs()?;
    let asc_certs = asc.list_certificates()?;
    let asc_by_serial: HashMap<String, &AscCertificate> = asc_certs
        .iter()
        .map(|c| (cert::normalize_serial(&c.serial_number), c))
        .collect();

    println!(
        "account   {acc_name}  team={}  vault={}",
        manifest.team_id,
        vault.url()
    );
    println!("\nVault certificates ({}):", vault_certs.len());
    if vault_certs.is_empty() {
        println!("  (none)");
    } else {
        for vc in &vault_certs {
            let norm = cert::normalize_serial(&vc.meta.serial);
            let status = match asc_by_serial.get(&norm) {
                Some(remote) => format!(
                    "ACTIVE (asc={}, exp={})",
                    remote.id,
                    remote.expiration_date.as_deref().unwrap_or("?")
                ),
                None => "NOT FOUND IN ASC (revoked/expired?)".to_string(),
            };
            println!(
                "  {:<28} serial={:<20} {status}\n    CN: {}",
                vc.meta.role, vc.meta.serial, vc.meta.common_name
            );
        }
    }

    println!("\nApp Store Connect certificates ({}):", asc_certs.len());
    if asc_certs.is_empty() {
        println!("  (none)");
    } else {
        let vault_serials: std::collections::HashSet<String> = vault_certs
            .iter()
            .map(|c| cert::normalize_serial(&c.meta.serial))
            .collect();
        for ac in &asc_certs {
            let norm = cert::normalize_serial(&ac.serial_number);
            let in_vault = if vault_serials.contains(&norm) {
                "in-vault"
            } else {
                "remote-only"
            };
            let label = ac
                .display_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&ac.name);
            println!(
                "  {:<28} id={:<12} serial={:<32} exp={:<26} [{in_vault}]  {label}",
                ac.certificate_type_raw,
                ac.id,
                ac.serial_number,
                ac.expiration_date.as_deref().unwrap_or("?")
            );
        }
    }
    Ok(())
}

pub fn import(account_name: Option<&str>, path: PathBuf, password_stdin: bool) -> Result<()> {
    let (_acc_name, vault) = account::open_vault(account_name)?;
    let manifest = vault.read_manifest()?;
    let asc = vault.asc_client()?;

    if !path.is_file() {
        bail!("certificate file not found: {}", path.display());
    }
    let password = if password_stdin {
        read_stdin_password()?
    } else {
        prompt_password(&path)?
    };
    let detailed = cert::inspect_p12_detailed(&path, &password)?;
    let asc_certs = asc.list_certificates().unwrap_or_default();
    let p12_bytes = fs::read(&path)?;

    let mut imported = 0usize;
    for item in &detailed {
        if !item.info.team_id.is_empty() && item.info.team_id != manifest.team_id {
            bail!(
                "certificate `{}` belongs to team {}, but this vault is for team {}",
                item.info.common_name,
                item.info.team_id,
                manifest.team_id
            );
        }
        let norm_serial = cert::normalize_serial(&item.serial);
        let remote = asc_certs
            .iter()
            .find(|c| cert::normalize_serial(&c.serial_number) == norm_serial);
        let meta = VaultCertMeta {
            role: vault::role_slug(item.info.role).to_string(),
            serial: norm_serial,
            asc_id: remote.map(|c| c.id.clone()),
            common_name: item.info.common_name.clone(),
            team_id: if item.info.team_id.is_empty() {
                manifest.team_id.clone()
            } else {
                item.info.team_id.clone()
            },
            expires_at: remote
                .and_then(|c| c.expiration_date.clone())
                .or_else(|| item.not_after.clone()),
            password: password.clone(),
        };
        vault.put_cert(&meta, &p12_bytes)?;
        println!(
            "imported  {:<26} serial={}  cn={}",
            meta.role, meta.serial, meta.common_name
        );
        imported += 1;
    }

    if imported == 0 {
        bail!("no supported certificates found in {}", path.display());
    }
    vault.commit_and_push(&format!("Import {imported} certificate(s)"))?;
    println!("ok        pushed {imported} certificate(s) to vault");
    Ok(())
}

pub fn revoke(account_name: Option<&str>, id: &str) -> Result<()> {
    let (_acc_name, vault) = account::open_vault(account_name)?;
    let asc = vault.asc_client()?;
    asc.revoke_certificate(id)?;
    println!("revoked   ASC certificate {id}");
    if vault.remove_cert_by_asc_id(id)? {
        vault.commit_and_push(&format!("Remove revoked certificate {id}"))?;
        println!("vault     removed matching certificate {id} from vault");
    }
    Ok(())
}

pub fn sync(opts: SyncOptions) -> Result<()> {
    let (_acc_name, vault) = account::open_vault(opts.account.as_deref())?;
    let asc = vault.asc_client()?;
    let roles = opts.cert_type.roles();

    for role in roles {
        let allow_create_dev_id = opts.create;
        match ensure_cert_in_vault(&vault, &asc, role, allow_create_dev_id) {
            Ok(synced) => {
                println!(
                    "cert      {:<26} serial={}  asc={}  ok",
                    synced.vault_cert.meta.role, synced.vault_cert.meta.serial, synced.asc_id
                );
                if opts.install {
                    macos::install_p12_to_login_keychain(
                        &synced.vault_cert.p12_path,
                        &synced.vault_cert.meta.password,
                    )?;
                    println!(
                        "installed {} into login keychain",
                        synced.vault_cert.meta.common_name
                    );
                }
            }
            Err(err)
                if opts.cert_type == CertTypeArg::All
                    && role == CertRole::DeveloperIdApplication =>
            {
                println!("skip      developer-id: {err}");
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Ensure a valid certificate for `role` exists in both Vault and App Store Connect.
/// Creates one via ASC API if missing (with safety guard for Developer ID certs).
pub fn ensure_cert_in_vault(
    vault: &Vault,
    asc: &AscClient,
    role: CertRole,
    allow_create_developer_id: bool,
) -> Result<SyncedCert> {
    let manifest = vault.read_manifest()?;
    let slug = vault::role_slug(role);
    let asc_certs = asc.list_certificates()?;
    let vault_certs = vault.list_certs()?;

    // 1. Reuse an existing Vault certificate that is still active on ASC.
    for vc in vault_certs.into_iter().filter(|c| c.meta.role == slug) {
        let norm = cert::normalize_serial(&vc.meta.serial);
        if let Some(remote) = asc_certs.iter().find(|c| {
            cert::normalize_serial(&c.serial_number) == norm
                && role.matches_asc_type(c.certificate_type)
        }) {
            if vc.meta.asc_id.as_deref() != Some(remote.id.as_str()) {
                let mut updated = vc.meta.clone();
                updated.asc_id = Some(remote.id.clone());
                if updated.expires_at.is_none() {
                    updated.expires_at = remote.expiration_date.clone();
                }
                let p12_bytes = fs::read(&vc.p12_path)?;
                vault.put_cert(&updated, &p12_bytes)?;
                let _ = vault
                    .commit_and_push(&format!("Update metadata for {slug} {}", updated.serial));
            }
            return Ok(SyncedCert {
                vault_cert: vc,
                asc_id: remote.id.clone(),
            });
        }
    }

    // 2. Safety guard for Developer ID certificates (max 5 per team, cannot self-revoke).
    if matches!(
        role,
        CertRole::DeveloperIdApplication | CertRole::DeveloperIdInstaller
    ) && !allow_create_developer_id
    {
        bail!(
            "no active {} certificate in vault. Developer ID certificates are limited and cannot be self-revoked: either import your existing .p12 with `apple-ship cert import <file.p12>`, or pass `--create` to explicitly issue a new one.",
            role.as_str()
        );
    }

    // 3. Issue a new certificate via ASC API and store private key + cert in Vault.
    let asc_type = role
        .to_asc_create_type()
        .with_context(|| format!("cannot issue certificate of role {}", role.as_str()))?;
    println!("asc       issuing new {} certificate...", role.as_str());
    let (key_pem, csr_pem) = cert::generate_csr_and_key(&format!("apple-ship {}", role.as_str()))?;
    let created = asc.create_certificate(asc_type, &csr_pem)?;
    let cert_b64 = created
        .certificate_content_b64
        .as_deref()
        .context("ASC create certificate response missing certificateContent")?;
    let cert_der = base64::engine::general_purpose::STANDARD
        .decode(cert_b64.trim())
        .context("failed to decode ASC certificateContent base64")?;

    let detailed = cert::inspect_der_cert(&cert_der)?;
    if !detailed.info.team_id.is_empty() && detailed.info.team_id != manifest.team_id {
        println!(
            "vault     updating team_id in vault.toml ({} -> {}) from Apple certificate",
            manifest.team_id, detailed.info.team_id
        );
        vault.update_team_id(&detailed.info.team_id)?;
    }
    let password = cert::generate_random_password()?;
    let p12_bytes = cert::build_p12(&key_pem, &cert_der, &password)?;

    let serial = if !created.serial_number.is_empty() {
        cert::normalize_serial(&created.serial_number)
    } else {
        detailed.serial
    };
    let meta = VaultCertMeta {
        role: slug.to_string(),
        serial: serial.clone(),
        asc_id: Some(created.id.clone()),
        common_name: detailed.info.common_name,
        team_id: if detailed.info.team_id.is_empty() {
            manifest.team_id
        } else {
            detailed.info.team_id
        },
        expires_at: created.expiration_date.or(detailed.not_after),
        password,
    };
    let p12_path = vault.put_cert(&meta, &p12_bytes)?;
    vault.commit_and_push(&format!("Add {} certificate {}", role.as_str(), serial))?;

    Ok(SyncedCert {
        vault_cert: VaultCert { meta, p12_path },
        asc_id: created.id,
    })
}

fn prompt_password(path: &Path) -> Result<String> {
    if !io::stdin().is_terminal() {
        bail!(
            "need PKCS#12 password for {} but stdin is not a TTY. Pass --password-stdin.",
            path.display()
        );
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let pw = rpassword::prompt_password(format!(
        "Enter PKCS#12 password for {name} (input hidden): "
    ))?;
    Ok(pw)
}

fn read_stdin_password() -> Result<String> {
    let mut buf = String::new();
    io::stdin().read_to_string(&mut buf)?;
    Ok(buf.trim_end_matches(['\n', '\r']).to_string())
}
