use std::fs;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};

use base64::Engine;

use crate::account::{self, AccountEntry};
use crate::asc::{self, AscClient};
use crate::cert;
use crate::vault::Vault;

pub struct AddOptions {
    pub name: String,
    pub vault: String,
    pub issuer: Option<String>,
    pub key: Option<PathBuf>,
    pub key_id: Option<String>,
    pub team: Option<String>,
    pub no_verify: bool,
}

pub fn add(opts: AddOptions) -> Result<()> {
    account::validate_name(&opts.name)?;
    let cache_dir = account::vault_cache_dir(&opts.name)?;
    let vault = Vault::open(&opts.vault, &cache_dir)?;

    let (manifest, p8_pem, initialized_now) = if vault.is_initialized() {
        let manifest = vault.read_manifest()?;
        let p8_pem = vault.read_api_key_p8()?;
        println!(
            "vault     loaded existing vault (team={}, key={})",
            manifest.team_id, manifest.api_key_id
        );
        (manifest, p8_pem, false)
    } else {
        let issuer = opts.issuer.ok_or_else(|| {
            anyhow::anyhow!(
                "vault is empty and needs initialization. Pass --issuer <UUID>, --key <AuthKey.p8>, and --team <TEAM_ID>."
            )
        })?;
        let key_path = opts.key.ok_or_else(|| {
            anyhow::anyhow!("vault is empty and needs initialization. Pass --key <AuthKey.p8>.")
        })?;
        let key_id = match opts.key_id {
            Some(id) if !id.trim().is_empty() => id.trim().to_string(),
            _ => asc::key_id_from_filename(&key_path)?,
        };
        let p8_pem = fs::read_to_string(&key_path)
            .with_context(|| format!("failed to read ASC API key {}", key_path.display()))?;

        // Validate key format before touching the vault.
        let client = AscClient::new(&issuer, &key_id, &p8_pem)?;
        let detected_team = if !opts.no_verify {
            println!("asc       verifying App Store Connect API credentials...");
            client.verify_credentials()?;
            println!("asc       verified ({key_id})");
            detect_team_id(&client)
        } else {
            None
        };

        let team = match (opts.team, detected_team) {
            (Some(given), Some(detected)) if !given.trim().eq_ignore_ascii_case(&detected) => {
                bail!(
                    "--team ({given}) does not match the Team ID detected from your App Store Connect account ({detected})."
                );
            }
            (Some(given), _) => given,
            (None, Some(detected)) => {
                println!("asc       auto-detected Team ID: {detected}");
                detected
            }
            (None, None) => bail!(
                "could not auto-detect Team ID from App Store Connect; pass --team <TEAM_ID>."
            ),
        };
        validate_team_id(&team)?;
        if team.trim().eq_ignore_ascii_case(&key_id) {
            bail!(
                "--team ({team}) matches your API Key ID ({key_id}). Pass your 10-character Apple Developer Membership Team ID instead."
            );
        }

        let manifest = vault.init_manifest(&team, &issuer, &key_id, &p8_pem)?;
        vault.commit_and_push(&format!(
            "Initialize apple-ship vault (team {})",
            manifest.team_id
        ))?;
        println!(
            "vault     initialized and pushed (team={}, key={})",
            manifest.team_id, manifest.api_key_id
        );
        (manifest, p8_pem, true)
    };

    if !initialized_now && !opts.no_verify {
        let client = AscClient::new(&manifest.issuer_id, &manifest.api_key_id, &p8_pem)?;
        println!("asc       verifying App Store Connect API credentials...");
        client.verify_credentials()?;
        println!("asc       verified ({})", manifest.api_key_id);
    }

    let mut cfg = account::load_config()?;
    cfg.accounts
        .insert(opts.name.clone(), AccountEntry { vault: opts.vault });
    if cfg.default.is_none() {
        cfg.default = Some(opts.name.clone());
    }
    account::save_config(&cfg)?;

    let is_default = cfg.default.as_deref() == Some(opts.name.as_str());
    println!(
        "ok        account `{}` saved{} (team {})",
        opts.name,
        if is_default { " [default]" } else { "" },
        manifest.team_id
    );
    Ok(())
}

pub fn list() -> Result<()> {
    let cfg = account::load_config()?;
    if cfg.accounts.is_empty() {
        println!("No accounts configured.");
        println!("Run `apple-ship account add <name> --vault <git-url>` to add one.");
        return Ok(());
    }
    for (name, entry) in &cfg.accounts {
        let marker = if cfg.default.as_deref() == Some(name.as_str()) {
            "*"
        } else {
            " "
        };
        let team = account::vault_cache_dir(name)
            .ok()
            .and_then(|dir| fs::read_to_string(dir.join(crate::vault::VAULT_MANIFEST_FILE)).ok())
            .and_then(|text| toml::from_str::<crate::vault::VaultManifest>(&text).ok())
            .map(|m| format!("team={}", m.team_id))
            .unwrap_or_else(|| "not synced".to_string());
        println!("{marker} {name:<16} {team:<18} {}", entry.vault);
    }
    Ok(())
}

pub fn use_account(name: &str) -> Result<()> {
    let mut cfg = account::load_config()?;
    if !cfg.accounts.contains_key(name) {
        bail!("account `{name}` not found");
    }
    cfg.default = Some(name.to_string());
    account::save_config(&cfg)?;
    println!("ok        default account is now `{name}`");
    Ok(())
}

pub fn remove(name: &str) -> Result<()> {
    let mut cfg = account::load_config()?;
    if cfg.accounts.remove(name).is_none() {
        bail!("account `{name}` not found");
    }
    if cfg.default.as_deref() == Some(name) {
        cfg.default = cfg.accounts.keys().next().cloned();
    }
    account::save_config(&cfg)?;
    if let Ok(cache_dir) = account::vault_cache_dir(name) {
        if cache_dir.exists() {
            let _ = fs::remove_dir_all(&cache_dir);
        }
    }
    println!("ok        removed local account `{name}` (remote vault untouched)");
    Ok(())
}

fn detect_team_id(client: &AscClient) -> Option<String> {
    if let Ok(certs) = client.list_certificates() {
        for c in certs {
            let Some(b64) = c.certificate_content_b64.as_deref() else {
                continue;
            };
            let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
                continue;
            };
            if let Ok(detailed) = cert::inspect_der_cert(&der) {
                if !detailed.info.team_id.is_empty() {
                    return Some(detailed.info.team_id);
                }
            }
        }
    }
    if let Ok(bundles) = client.list_bundle_ids(None) {
        for b in bundles {
            if let Some(seed) = b.seed_id {
                if validate_team_id(&seed).is_ok() {
                    return Some(seed);
                }
            }
        }
    }
    None
}

fn validate_team_id(team: &str) -> Result<()> {
    let team = team.trim();
    if team.len() != 10 || !team.chars().all(|c| c.is_ascii_alphanumeric()) {
        bail!("invalid Apple Team ID `{team}` (expected 10 alphanumeric characters)");
    }
    Ok(())
}
