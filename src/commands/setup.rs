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

const LEGACY_APPLE_SECRETS: &[&str] = &[
    "APPLE_CERTIFICATE",
    "APPLE_CERTIFICATE_PASSWORD",
    "APPLE_CERTIFICATE_APP_STORE",
    "APPLE_CERTIFICATE_APP_STORE_PASSWORD",
    "APPLE_CERTIFICATE_INSTALLER",
    "APPLE_CERTIFICATE_INSTALLER_PASSWORD",
    "APPLE_CERTIFICATE_MAC_INSTALLER",
    "APPLE_CERTIFICATE_MAC_INSTALLER_PASSWORD",
    "APPLE_SIGNING_IDENTITY",
    "APPLE_TEAM_ID",
    "APPLE_ID",
    "APPLE_APP_SPECIFIC_PASSWORD",
    "APPLE_PASSWORD",
    "APPLE_API_KEY",
    "APPLE_API_ISSUER",
    "APPLE_API_KEY_P8",
];

pub struct Options {
    pub account: Option<String>,
    pub dir: Option<PathBuf>,
    pub platforms: Vec<Platform>,
    pub channel: Channel,
    pub cert: Option<PathBuf>,
    pub vault_key: Option<PathBuf>,
    pub create_cert: bool,
    pub clean: bool,
    pub kind: Option<Kind>,
    pub password_stdin: bool,
    pub apple_id: Option<String>,
    pub api_key: Option<PathBuf>,
    pub api_issuer: Option<String>,
}

pub fn run(opts: Options) -> Result<()> {
    let platforms = policy::normalize_platforms(opts.platforms.clone());
    if platforms.is_empty() {
        bail!("at least one --platform must be specified");
    }
    for &platform in &platforms {
        if !policy::ci_supports(platform, opts.channel) {
            bail!(
                "apple-ship setup does not support platform={platform} channel={}",
                opts.channel
            );
        }
    }

    github::require_auth()?;
    let repo = github::current_repo()?;
    let cwd = env::current_dir()?;
    let layout = config::resolve_layout(&cwd, opts.dir.as_deref())?;
    let kind = match opts.kind {
        Some(k) => k,
        None => detect::detect_kind(&layout.app_dir)?,
    };
    let project_manifest = crate::manifest::ProjectManifest::load(&layout.app_dir)?;
    for &platform in &platforms {
        project_manifest.validate_channel(&layout.app_dir, platform, opts.channel)?;
    }
    if let Some(rel) = &layout.app_rel {
        println!("app       {rel} (kind={kind})");
    }

    if let Some(cert_arg) = opts.cert {
        return run_legacy_cert_setup(
            &layout,
            &repo.name_with_owner,
            kind,
            &platforms,
            opts.channel,
            cert_arg,
            opts.password_stdin,
            opts.apple_id,
            opts.api_key,
            opts.api_issuer,
        );
    }

    run_vault_setup(
        &layout,
        &repo.name_with_owner,
        kind,
        &platforms,
        &project_manifest,
        &opts,
    )
}

fn run_vault_setup(
    layout: &config::RepoLayout,
    repo: &str,
    kind: Kind,
    platforms: &[Platform],
    project_manifest: &crate::manifest::ProjectManifest,
    opts: &Options,
) -> Result<()> {
    let (acc_name, vault) = account::open_vault(opts.account.as_deref())?;
    let manifest = vault.read_manifest()?;
    let asc_client = vault.asc_client()?;
    let resolved = detect::resolve_config(&layout.app_dir, kind, &manifest.team_id)?;

    // 1. Sync required certificates into Vault (deduplicated across all platforms).
    for role in policy::required_cert_roles_for_platforms(platforms, opts.channel) {
        let synced = cmd_cert::ensure_cert_in_vault(&vault, &asc_client, role, opts.create_cert)?;
        println!(
            "cert      {:<26} serial={}  ok",
            synced.vault_cert.meta.role, synced.vault_cert.meta.serial
        );
    }

    // 2. Sync required provisioning profile(s) into Vault (main app + extensions, including MAC_APP_DIRECT if needed).
    for &platform in platforms {
        for prof in cmd_profile::ensure_all_profiles_in_vault(
            &vault,
            &asc_client,
            platform,
            opts.channel,
            &resolved,
            project_manifest,
            opts.create_cert,
            false,
        )? {
            println!(
                "profile   {:<6} {:<12} {}  uuid={}  ok",
                prof.meta.platform, prof.meta.channel, prof.meta.bundle_id, prof.meta.uuid
            );
        }
    }

    // 3. Prepare read-only SSH deploy key for Vault Mode A.
    let vault_ssh_url = to_ssh_vault_url(vault.url());
    let deploy_private_key =
        ensure_vault_deploy_key(&acc_name, vault.url(), opts.vault_key.as_deref())?;

    // 4. Write only the 2 Vault secrets into the target repo's `release` environment
    //    and restrict the environment to default branch + v* tags when supported.
    github::ensure_environment(repo)?;
    match github::protect_release_environment(repo) {
        Ok(branch) => {
            println!("protect   environment `release` restricted to branch `{branch}` and tag `v*`")
        }
        Err(err) => println!(
            "note      could not set branch/tag restriction on `release` environment: {err}"
        ),
    }
    github::set_secret(repo, "APPLE_VAULT_REPO", &vault_ssh_url)?;
    github::set_secret(repo, "APPLE_VAULT_KEY", &deploy_private_key)?;
    println!("secret    APPLE_VAULT_REPO  ({vault_ssh_url})");
    println!("secret    APPLE_VAULT_KEY   (read-only deploy key)");

    // 5. Remove legacy APPLE_* secrets from the `release` environment (and repo level with --clean).
    cleanup_legacy_secrets(repo, opts.clean)?;

    let mut wf_files = Vec::with_capacity(platforms.len());
    for &platform in platforms {
        if platform == Platform::MacOs && opts.channel == Channel::AppStore && kind != Kind::Native
        {
            write_app_store_entitlements(&layout.app_dir, &manifest.team_id, &resolved.bundle_id)?;
        }

        let wf_file = write_workflow(
            &layout.repo_root,
            platform,
            kind,
            opts.channel,
            layout.app_rel.as_deref(),
            opts.clean,
        )?;
        wf_files.push(wf_file);
    }

    // 6. Detect (and with --clean, remove) stale legacy Apple shipping workflows.
    cleanup_stale_workflows(&layout.repo_root, opts.clean)?;

    let wf_summary = wf_files.join(", ");
    let platform_summary = policy::format_platforms(platforms);
    println!(
        "ok        {wf_summary} configured for {platform_summary} {} ({repo}, kind={kind}, account={acc_name})",
        opts.channel
    );
    println!("next      commit and push {wf_summary}, then dispatch the workflow on GitHub");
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&keys_dir, fs::Permissions::from_mode(0o700));
    }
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
    layout: &config::RepoLayout,
    repo: &str,
    kind: Kind,
    platforms: &[Platform],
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

    let resolved = detect::resolve_config(&layout.app_dir, kind, &info.team_id)?;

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

    let mut wf_files = Vec::with_capacity(platforms.len());
    for &platform in platforms {
        if platform == Platform::MacOs && channel == Channel::AppStore {
            write_app_store_entitlements(&layout.app_dir, &info.team_id, &resolved.bundle_id)?;
        }
        let wf_file = write_workflow(
            &layout.repo_root,
            platform,
            kind,
            channel,
            layout.app_rel.as_deref(),
            false,
        )?;
        wf_files.push(wf_file);
    }

    let wf_summary = wf_files.join(", ");
    let platform_summary = policy::format_platforms(platforms);
    println!(
        "ok        {wf_summary} configured for {platform_summary} {channel} ({repo}, kind={kind})"
    );
    println!("next      commit and push {wf_summary}, then dispatch the workflow on GitHub");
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

fn cleanup_legacy_secrets(repo: &str, clean_repo_level: bool) -> Result<()> {
    let env_secrets = github::list_secrets(repo)?;
    for name in &env_secrets {
        if LEGACY_APPLE_SECRETS.contains(&name.as_str()) {
            github::delete_secret(repo, name)?;
            println!("cleaned   env secret {name}");
        }
    }

    let repo_secrets = github::list_repo_secrets(repo)?;
    for name in &repo_secrets {
        if !LEGACY_APPLE_SECRETS.contains(&name.as_str()) {
            continue;
        }
        if clean_repo_level {
            github::delete_repo_secret(repo, name)?;
            println!("cleaned   repo secret {name}");
        } else {
            println!("stale     repo secret {name} (re-run with --clean to delete)");
        }
    }
    Ok(())
}

fn find_stale_workflows(root: &Path) -> Vec<PathBuf> {
    let wf_dir = root.join(".github/workflows");
    let Ok(entries) = fs::read_dir(&wf_dir) else {
        return Vec::new();
    };
    let mut stale = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "yml" && ext != "yaml" {
            continue;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "macos-ship.yml" || name == "ios-ship.yml" {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if looks_like_legacy_apple_workflow(&text) {
            stale.push(path);
        }
    }
    stale.sort();
    stale
}

fn looks_like_legacy_apple_workflow(text: &str) -> bool {
    text.contains("APPLE_CERTIFICATE")
        || text.contains("apple-ship ci")
        || text.contains("reusable-ship.yml")
        || text.starts_with("# Generated by apple-ship.")
}

fn cleanup_stale_workflows(root: &Path, remove: bool) -> Result<()> {
    for path in find_stale_workflows(root) {
        let rel = path.strip_prefix(root).unwrap_or(&path);
        if remove {
            fs::remove_file(&path)?;
            println!("removed   {}", rel.display());
        } else {
            println!(
                "stale     {} (legacy Apple shipping workflow; re-run with --clean to remove)",
                rel.display()
            );
        }
    }
    Ok(())
}

fn write_workflow(
    root: &Path,
    platform: Platform,
    kind: Kind,
    channel: Channel,
    dir: Option<&str>,
    reset_channels: bool,
) -> Result<&'static str> {
    let rel = config::workflow_file(platform);
    let path = root.join(rel);
    let mut channels = if reset_channels {
        Vec::new()
    } else {
        workflow::read_channels(&path)
    };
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
        workflow::render_for_platform(platform, kind, &channels, dir),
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn detects_and_cleans_stale_apple_workflows_only() {
        let dir = tempdir().unwrap();
        let wf_dir = dir.path().join(".github/workflows");
        fs::create_dir_all(&wf_dir).unwrap();
        fs::write(wf_dir.join("ci.yml"), "name: CI\non: push\n").unwrap();
        fs::write(
            wf_dir.join("macos-ship.yml"),
            "# Generated by apple-ship.\nname: macOS Ship\n",
        )
        .unwrap();
        fs::write(
            wf_dir.join("ios-ship.yml"),
            "# Generated by apple-ship.\nname: iOS Ship\n",
        )
        .unwrap();
        fs::write(
            wf_dir.join("release.yml"),
            "name: Release\nenv:\n  APPLE_CERTIFICATE: ${{ secrets.APPLE_CERTIFICATE }}\n",
        )
        .unwrap();

        let stale = find_stale_workflows(dir.path());
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].file_name().unwrap(), "release.yml");

        cleanup_stale_workflows(dir.path(), true).unwrap();
        assert!(!wf_dir.join("release.yml").exists());
        assert!(wf_dir.join("ci.yml").exists());
        assert!(wf_dir.join("macos-ship.yml").exists());
        assert!(wf_dir.join("ios-ship.yml").exists());
    }
}
