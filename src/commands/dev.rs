use std::env;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::account;
use crate::bundle::BUILD_STRIPPED_ENVS;
use crate::cert::CertRole;
use crate::commands::{cert, ship};
use crate::config;
use crate::detect;
use crate::macos::TempKeychain;
use crate::manifest::ProjectManifest;
use crate::policy::{Kind, Platform};
use crate::vault;

pub struct DevOptions {
    pub account: Option<String>,
    pub dir: Option<PathBuf>,
    pub platform: Platform,
    pub no_hooks: bool,
    pub args: Vec<String>,
}

pub fn run(opts: DevOptions) -> Result<()> {
    let cwd = env::current_dir()?;
    let layout = config::resolve_layout(&cwd, opts.dir.as_deref())?;
    let root = layout.app_dir;
    let kind = detect::detect_kind(&root)?;
    if kind != Kind::Nsh {
        bail!("`apple-ship dev` currently supports NSH apps (detected kind={kind})");
    }

    let project_manifest = ProjectManifest::load(&root)?;
    if !opts.no_hooks {
        project_manifest.run_pre_build(&root, opts.platform, None)?;
    }

    // Keep TempKeychain alive for the entire `nsh run` session (macOS only; iOS simulator is unsigned).
    let _keychain_guard: Option<TempKeychain>;
    let mut cmd = Command::new("nsh");
    for key in BUILD_STRIPPED_ENVS {
        cmd.env_remove(key);
    }

    match opts.platform {
        Platform::MacOs => {
            let (_acc_name, vault) = account::open_vault(opts.account.as_deref())?;
            let manifest = vault.read_manifest()?;
            let slug = vault::role_slug(CertRole::AppleDevelopment);
            let dev_cert = match vault
                .list_certs()?
                .into_iter()
                .find(|c| c.meta.role == slug)
            {
                Some(found) => found,
                None => {
                    let asc = vault.asc_client()?;
                    cert::ensure_cert_in_vault(&vault, &asc, CertRole::AppleDevelopment, false)?
                        .vault_cert
                }
            };

            let keychain = TempKeychain::create()?;
            ship::import_vault_cert(&keychain, &dev_cert)?;
            let identity = keychain
                .find_identity("Apple Development:", &manifest.team_id)
                .unwrap_or_else(|_| dev_cert.meta.common_name.clone());

            println!("dev       nsh run --target macos --sign \"{identity}\"");
            cmd.args(["run", "--target", "macos", "--sign", &identity]);
            _keychain_guard = Some(keychain);
        }
        Platform::Ios => {
            println!("dev       nsh run --target ios (iOS Simulator)");
            cmd.args(["run", "--target", "ios"]);
            _keychain_guard = None;
        }
    }

    cmd.args(&opts.args).current_dir(&root);

    // Install a no-op SIGINT handler in this parent process so Ctrl+C cleanly terminates
    // the child `nsh` process (POSIX resets caught handlers to SIG_DFL on exec) while
    // letting `TempKeychain::drop` run and restore the user's keychain search list.
    install_sigint_catcher();

    let status = cmd.status().context("failed to run `nsh run`")?;
    drop(_keychain_guard);

    if !status.success() && !was_interrupted(&status) {
        bail!("nsh run exited with status {status}");
    }
    Ok(())
}

#[cfg(unix)]
fn install_sigint_catcher() {
    extern "C" {
        fn signal(sig: i32, handler: usize) -> usize;
    }
    extern "C" fn handle_signal(_sig: i32) {}
    const SIGHUP: i32 = 1;
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;
    unsafe {
        let handler = handle_signal as *const () as usize;
        signal(SIGHUP, handler);
        signal(SIGINT, handler);
        signal(SIGTERM, handler);
    }
}

#[cfg(not(unix))]
fn install_sigint_catcher() {}

#[cfg(unix)]
fn was_interrupted(status: &std::process::ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt;
    matches!(status.signal(), Some(1 | 2 | 15)) || matches!(status.code(), Some(129 | 130 | 143))
}

#[cfg(not(unix))]
fn was_interrupted(_status: &std::process::ExitStatus) -> bool {
    false
}
