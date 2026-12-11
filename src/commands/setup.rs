use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use base64::Engine;

use crate::account;
use crate::asc;
use crate::cert::{self, CertInfo};
use crate::commands::{cert as cmd_cert, profile as cmd_profile};
use crate::config;
use crate::detect;
use crate::github;
use crate::macos;
use crate::policy::{self, Channel, Kind, Platform};
use crate::workflow;

pub struct Options {
    pub account: Option<String>,
    pub platform: Platform,
    pub channel: Channel,
    pub cert: Option<PathBuf>,
    pub vault_key: Option<PathBuf>,
    pub create_cert: bool,
    pub kind: Option<Kind>,
    pub password_stdin: bool,
    pub apple_id: Option<String>,
    pub api_key: Option<PathBuf>,
    pub api_issuer: Option<String>,
}

pub fn run(opts: Options) -> Result<()> {
    github::require_auth()?;
    let repo = github::current_repo()?;
    let cwd = env::current_dir()?;
    let root = config::find_root(&cwd)?;
    let kind = match opts.kind {
        Some(k) => k,
        None => detect::detect_kind(&root)?,
    };

    if let Some(cert_arg) = opts.cert {
        return run_legacy_cert_setup(
            &root,
            &repo.name_with_owner,
            kind,
            opts.platform,
            opts.channel,
            cert_arg,
            opts.password_stdin,
            opts.apple_id,
            opts.api_key,
            opts.api_issuer,
        );
    }

    run_vault_setup(&root, &repo.name_with_owner, kind, &opts)
}

fn run_vault_setup(root: &Path, repo: &str, kind: Kind, opts: &Options) -> Result<()> {
    let (acc_name, vault) = account::open_vault(opts.account.as_deref())?;
    let manifest = vault.read_manifest()?;
    let asc_client = vault.asc_client()?;
    let resolved = detect::resolve_config(root, kind, &manifest.team_id)?;

    // 1. Sync required certificates into Vault.
    for role in policy::required_cert_roles(opts.platform, opts.channel) {
        let synced = cmd_cert::ensure_cert_in_vault(&vault, &asc_client, role, opts.create_cert)?;
        println!(
            "cert      {:<26} serial={}  ok",
            synced.vault_cert.meta.role, synced.vault_cert.meta.serial
        );
    }

    // 2. Sync required provisioning profile into Vault (e.g., macOS/iOS App Store, iOS AdHoc).
    if policy::profile_type(opts.platform, opts.channel).is_some() {
        let prof = cmd_profile::ensure_profile_in_vault(
            &vault,
            &asc_client,
            opts.platform,
            opts.channel,
            &resolved.bundle_id,
            &resolved.product_name,
            opts.create_cert,
        )?;
        println!(
            "profile   {:<6} {:<12} {}  uuid={}  ok",
            prof.meta.platform, prof.meta.channel, prof.meta.bundle_id, prof.meta.uuid
        );
    }

    // 3. Prepare read-only SSH deploy key for Vault Mode A.
    let vault_ssh_url = to_ssh_vault_url(vault.url());
    let deploy_private_key =
        ensure_vault_deploy_key(&acc_name, vault.url(), opts.vault_key.as_deref())?;

    // 4. Write only the 2 Vault secrets into the target repo's `release` environment.
    github::ensure_environment(repo)?;
    github::set_secret(repo, "APPLE_VAULT_REPO", &vault_ssh_url)?;
    github::set_secret(repo, "APPLE_VAULT_KEY", &deploy_private_key)?;
    println!("secret    APPLE_VAULT_REPO  ({vault_ssh_url})");
    println!("secret    APPLE_VAULT_KEY   (read-only deploy key)");

    if opts.platform == Platform::MacOs && opts.channel == Channel::AppStore && kind != Kind::Native
    {
        write_app_store_entitlements(root, &manifest.team_id, &resolved.bundle_id)?;
    }

    let wf_file = write_workflow(root, opts.platform, kind, opts.channel)?;
    println!(
        "ok        {wf_file} configured for {} {} ({repo}, kind={kind}, account={acc_name})",
        opts.platform, opts.channel
    );
    println!("next      commit and push {wf_file}, then dispatch the workflow on GitHub");
    Ok(())
}

fn ensure_vault_deploy_key(
    account_name: &str,
    vault_url: &str,
    explicit_key: Option<&Path>,
) -> Result<String> {
    if let Some(path) = explicit_key {
        return fs::read_to_string(path)
            .with_context(|| format!("failed to read --vault-key {}", path.display()));
    }

    let keys_dir = account::config_dir()?.join("deploy-keys");
    fs::create_dir_all(&keys_dir)?;
    let priv_path = keys_dir.join(format!("{account_name}.ed25519"));
    let pub_path = keys_dir.join(format!("{account_name}.ed25519.pub"));

    if !priv_path.is_file() || !pub_path.is_file() {
        let _ = fs::remove_file(&priv_path);
        let _ = fs::remove_file(&pub_path);
        let status = Command::new("ssh-keygen")
            .args([
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                &format!("apple-ship-ci-{account_name}"),
                "-f",
                &priv_path.to_string_lossy(),
            ])
            .output()
            .context("failed to run ssh-keygen")?;
        if !status.status.success() {
            bail!(
                "ssh-keygen failed: {}",
                String::from_utf8_lossy(&status.stderr).trim()
            );
        }
        println!("deploykey generated {}", priv_path.display());
    }

    let pub_key = fs::read_to_string(&pub_path)?;
    if let Some(vault_slug) = github::parse_github_repo_slug(vault_url) {
        let title = format!("apple-ship CI ({account_name}, read-only)");
        match github::ensure_read_only_deploy_key(&vault_slug, &title, &pub_key) {
            Ok(true) => println!("deploykey registered read-only key on {vault_slug}"),
            Ok(false) => println!("deploykey already registered on {vault_slug}"),
            Err(err) => {
                eprintln!(
                    "warning: could not auto-register deploy key on {vault_slug}: {err}\nAdd this read-only deploy key manually to {vault_slug}:\n{}",
                    pub_key.trim()
                );
            }
        }
    } else {
        eprintln!(
            "note: vault `{vault_url}` is not a GitHub URL; ensure this read-only SSH public key has pull access:\n{}",
            pub_key.trim()
        );
    }

    fs::read_to_string(&priv_path)
        .with_context(|| format!("failed to read deploy key {}", priv_path.display()))
}

fn to_ssh_vault_url(url: &str) -> String {
    if let Some(slug) = github::parse_github_repo_slug(url) {
        return format!("git@github.com:{slug}.git");
    }
    url.to_string()
}

#[allow(clippy::too_many_arguments)]
fn run_legacy_cert_setup(
    root: &Path,
    repo: &str,
    kind: Kind,
    platform: Platform,
    channel: Channel,
    cert_arg: PathBuf,
    password_stdin: bool,
    apple_id: Option<String>,
    api_key: Option<PathBuf>,
    api_issuer: Option<String>,
) -> Result<()> {
    let cert_path = cert::resolve_p12(&cert_arg, policy::application_role(channel))?;
    println!("using     {}", cert_path.display());

    let password = if password_stdin {
        read_stdin_password()?
    } else {
        prompt_p12_password(&cert_path)?
    };
    let infos = cert::inspect_p12(&cert_path, &password)?;
    let info = matching_cert(channel, &infos)?;
    print_info(&cert_path, info);

    let resolved = detect::resolve_config(root, kind, &info.team_id)?;

    github::ensure_environment(repo)?;
    let (cert_secret, pass_secret) =
        policy::secrets_for_role(info.role).expect("release application certs have secret names");
    let p12_bytes = fs::read(&cert_path)?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(p12_bytes);
    github::set_secret(repo, cert_secret, &b64)?;
    github::set_secret(repo, pass_secret, &password)?;
    github::set_secret(repo, "APPLE_TEAM_ID", &info.team_id)?;
    github::set_secret(repo, "APPLE_SIGNING_IDENTITY", &info.identity)?;
    println!("secret    {cert_secret}  ({})", info.role.as_str());

    configure_notary(repo, channel, apple_id, api_key, api_issuer)?;

    if platform == Platform::MacOs && channel == Channel::AppStore {
        write_app_store_entitlements(root, &info.team_id, &resolved.bundle_id)?;
    }
    let wf_file = write_workflow(root, platform, kind, channel)?;

    println!("ok        {wf_file} configured for {platform} {channel} ({repo}, kind={kind})");
    println!("next      commit and push {wf_file}, then dispatch the workflow on GitHub");
    Ok(())
}

fn configure_notary(
    repo: &str,
    channel: Channel,
    apple_id: Option<String>,
    api_key: Option<PathBuf>,
    api_issuer: Option<String>,
) -> Result<()> {
    if channel != Channel::DeveloperId {
        return Ok(());
    }
    let secrets = github::list_secrets(repo)?;
    let has_apple_id = secrets.iter().any(|s| s == "APPLE_ID")
        && secrets.iter().any(|s| s == "APPLE_APP_SPECIFIC_PASSWORD");
    let has_api = ["APPLE_API_KEY", "APPLE_API_ISSUER", "APPLE_API_KEY_P8"]
        .iter()
        .all(|name| secrets.iter().any(|s| s == *name));
    if has_apple_id || has_api {
        println!("notary    already configured");
        return Ok(());
    }
    if let Some(api_key) = api_key {
        let issuer =
            api_issuer.ok_or_else(|| anyhow::anyhow!("--api-key requires --api-issuer"))?;
        let key_id = asc::key_id_from_filename(&api_key)?;
        let pem = fs::read_to_string(&api_key)?;
        github::set_secret(repo, "APPLE_API_KEY", &key_id)?;
        github::set_secret(repo, "APPLE_API_ISSUER", &issuer)?;
        github::set_secret(repo, "APPLE_API_KEY_P8", pem.trim())?;
        println!("notary    APPLE_API_KEY ({key_id})");
        return Ok(());
    }
    let email = match apple_id {
        Some(e) => e,
        None => prompt_line("Apple ID email: ")?,
    };
    if email.is_empty() {
        anyhow::bail!("Apple ID is required to notarize Developer ID builds");
    }
    if !io::stdin().is_terminal() {
        anyhow::bail!("need an app-specific password but stdin is not a TTY");
    }
    let password = rpassword::prompt_password("App-specific password (input hidden): ")?;
    if password.is_empty() {
        anyhow::bail!("app-specific password was empty");
    }
    github::set_secret(repo, "APPLE_ID", &email)?;
    github::set_secret(repo, "APPLE_APP_SPECIFIC_PASSWORD", &password)?;
    println!("notary    APPLE_ID");
    Ok(())
}

fn prompt_line(prompt: &str) -> Result<String> {
    if !io::stdin().is_terminal() {
        anyhow::bail!("need {prompt}but stdin is not a TTY");
    }
    eprint!("{prompt}");
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn matching_cert(channel: Channel, infos: &[CertInfo]) -> Result<&CertInfo> {
    if let Some(info) = policy::cert_matching_channel(channel, infos) {
        return Ok(info);
    }
    let have = infos
        .iter()
        .map(|i| i.role.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    bail!(
        "--channel {channel} requires a {} certificate; this file contains: {have}",
        policy::application_role(channel).as_str()
    );
}

fn print_info(path: &Path, info: &CertInfo) {
    println!(
        "cert      {}  {}  team {}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        info.role.as_str(),
        info.team_id
    );
}

fn prompt_p12_password(path: &Path) -> Result<String> {
    if !io::stdin().is_terminal() {
        bail!(
            "need a PKCS#12 password for {} but stdin is not a TTY. Re-run in a real terminal, or pass --password-stdin.",
            path.display()
        );
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let password = rpassword::prompt_password(format!(
        "Enter PKCS#12 password for {name} (input hidden): "
    ))?;
    if password.is_empty() {
        bail!("PKCS#12 password for {name} was empty");
    }
    Ok(password)
}

fn read_stdin_password() -> Result<String> {
    let mut buf = String::new();
    io::stdin().read_to_string(&mut buf)?;
    let password = buf.trim_end_matches(['\n', '\r']).to_string();
    if password.is_empty() {
        bail!("stdin password was empty");
    }
    Ok(password)
}

fn write_app_store_entitlements(root: &Path, team_id: &str, bundle_id: &str) -> Result<()> {
    let dir = root.join("packaging");
    fs::create_dir_all(&dir)?;
    let path = dir.join("app-store.entitlements");
    if !path.exists() {
        fs::write(
            &path,
            macos::app_store_entitlements_template(team_id, bundle_id),
        )?;
        println!("wrote     {}", path.display());
    }
    Ok(())
}

fn write_workflow(
    root: &Path,
    platform: Platform,
    kind: Kind,
    channel: Channel,
) -> Result<&'static str> {
    let rel = config::workflow_file(platform);
    let path = root.join(rel);
    let mut channels = workflow::read_channels(&path);
    if !channels.contains(&channel) {
        channels.push(channel);
        channels.sort_by_key(|c| match c {
            Channel::DeveloperId => 0,
            Channel::AppStore => 1,
            Channel::Adhoc => 2,
            Channel::Development => 3,
        });
    }
    fs::create_dir_all(path.parent().unwrap())?;
    fs::write(
        &path,
        workflow::render_for_platform(platform, kind, &channels),
    )?;
    println!(
        "workflow  wrote {rel}  platform={platform}  channels={}",
        channels
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
            .join(",")
    );
    Ok(rel)
}
