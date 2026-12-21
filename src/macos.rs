use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use base64::Engine;

use crate::policy::Channel;

pub fn env_nonempty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|s| !s.trim().is_empty())
}

pub fn require_github_actions() -> Result<()> {
    if env_nonempty("GITHUB_ACTIONS").as_deref() != Some("true") {
        bail!("apple-ship ci only runs on GitHub Actions.");
    }
    Ok(())
}

pub fn import_certificate_p12(p12_b64: &str, password: &str) -> Result<PathBuf> {
    let tmp = std::env::var("RUNNER_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let p12_path = tmp.join("apple-ship-cert.p12");
    let keychain = tmp.join("apple-ship.keychain-db");
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(p12_b64.trim().as_bytes())
        .or_else(|_| {
            let stripped: String = p12_b64.chars().filter(|c| !c.is_whitespace()).collect();
            base64::engine::general_purpose::STANDARD.decode(stripped.as_bytes())
        })
        .context("APPLE_CERTIFICATE is not valid base64")?;
    fs::write(&p12_path, bytes)?;

    let keychain_password =
        env_nonempty("KEYCHAIN_PASSWORD").unwrap_or_else(|| format!("ks-{}", std::process::id()));
    if keychain.exists() {
        let _ = run_allow_fail(
            "security",
            &["delete-keychain", &keychain.to_string_lossy()],
        );
    }
    run(
        "security",
        &[
            "create-keychain",
            "-p",
            &keychain_password,
            &keychain.to_string_lossy(),
        ],
    )?;
    run(
        "security",
        &[
            "set-keychain-settings",
            "-lut",
            "21600",
            &keychain.to_string_lossy(),
        ],
    )?;
    run(
        "security",
        &[
            "unlock-keychain",
            "-p",
            &keychain_password,
            &keychain.to_string_lossy(),
        ],
    )?;
    run(
        "security",
        &[
            "import",
            &p12_path.to_string_lossy(),
            "-k",
            &keychain.to_string_lossy(),
            "-P",
            password,
            "-A",
            "-T",
            "/usr/bin/codesign",
            "-f",
            "pkcs12",
        ],
    )?;
    run(
        "security",
        &[
            "set-key-partition-list",
            "-S",
            "apple-tool:,apple:,codesign:",
            "-s",
            "-k",
            &keychain_password,
            &keychain.to_string_lossy(),
        ],
    )?;
    run(
        "security",
        &[
            "list-keychain",
            "-d",
            "user",
            "-s",
            &keychain.to_string_lossy(),
        ],
    )?;
    let _ = fs::remove_file(&p12_path);
    Ok(keychain)
}

pub fn find_identity(channel: Channel, team_id: &str) -> Result<String> {
    if let Some(explicit) = env_nonempty("APPLE_SIGNING_IDENTITY") {
        return Ok(explicit);
    }
    let needle = match channel {
        Channel::DeveloperId => "Developer ID Application:",
        Channel::AppStore | Channel::Adhoc => "Apple Distribution:",
        Channel::Development => "Apple Development:",
    };
    let output = Command::new("security")
        .args(["find-identity", "-v", "-p", "codesigning"])
        .output()
        .context("security find-identity")?;
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        if !line.contains(needle) || !line.contains(team_id) {
            continue;
        }
        if let Some(start) = line.find('"') {
            if let Some(end) = line.rfind('"') {
                if end > start {
                    return Ok(line[start + 1..end].to_string());
                }
            }
        }
    }
    bail!("no {needle} identity for team {team_id} in the keychain");
}

#[allow(dead_code)]
pub fn codesign_path(
    identity: &str,
    path: &Path,
    entitlements: Option<&Path>,
    hardened: bool,
) -> Result<()> {
    codesign_path_with_keychain(identity, path, entitlements, hardened, None)
}

pub fn codesign_path_with_keychain(
    identity: &str,
    path: &Path,
    entitlements: Option<&Path>,
    hardened: bool,
    keychain: Option<&Path>,
) -> Result<()> {
    let mut args = vec![
        "--force".to_string(),
        "--sign".to_string(),
        identity.to_string(),
        "--timestamp".to_string(),
    ];
    if let Some(kc) = keychain {
        args.push("--keychain".into());
        args.push(kc.to_string_lossy().into_owned());
    }
    if hardened {
        args.push("--options".into());
        args.push("runtime".into());
    }
    if let Some(ent) = entitlements {
        args.push("--entitlements".into());
        args.push(ent.to_string_lossy().into_owned());
    }
    args.push(path.to_string_lossy().into_owned());
    let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    run("codesign", &args_ref)?;
    run(
        "codesign",
        &[
            "--verify",
            "--strict",
            "--verbose=2",
            &path.to_string_lossy(),
        ],
    )?;
    Ok(())
}

pub fn codesign_paths_with_keychain(
    identity: &str,
    paths: &[PathBuf],
    entitlements: Option<&Path>,
    hardened: bool,
    keychain: Option<&Path>,
) -> Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    for chunk in paths.chunks(32) {
        let mut args = vec![
            "--force".to_string(),
            "--sign".to_string(),
            identity.to_string(),
            "--timestamp".to_string(),
        ];
        if let Some(kc) = keychain {
            args.push("--keychain".into());
            args.push(kc.to_string_lossy().into_owned());
        }
        if hardened {
            args.push("--options".into());
            args.push("runtime".into());
        }
        if let Some(ent) = entitlements {
            args.push("--entitlements".into());
            args.push(ent.to_string_lossy().into_owned());
        }
        for p in chunk {
            args.push(p.to_string_lossy().into_owned());
        }
        let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        run("codesign", &args_ref)?;

        let mut verify_args = vec!["--verify".to_string(), "--strict".to_string()];
        for p in chunk {
            verify_args.push(p.to_string_lossy().into_owned());
        }
        let verify_ref: Vec<&str> = verify_args.iter().map(|s| s.as_str()).collect();
        run("codesign", &verify_ref)?;
    }
    Ok(())
}

pub fn codesign_path_preserve_entitlements(
    identity: &str,
    path: &Path,
    hardened: bool,
    keychain: Option<&Path>,
) -> Result<()> {
    let mut args = vec![
        "--force".to_string(),
        "--sign".to_string(),
        identity.to_string(),
        "--timestamp".to_string(),
        "--preserve-metadata=entitlements".to_string(),
    ];
    if let Some(kc) = keychain {
        args.push("--keychain".into());
        args.push(kc.to_string_lossy().into_owned());
    }
    if hardened {
        args.push("--options".into());
        args.push("runtime".into());
    }
    args.push(path.to_string_lossy().into_owned());
    let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    run("codesign", &args_ref)?;
    run(
        "codesign",
        &[
            "--verify",
            "--strict",
            "--verbose=2",
            &path.to_string_lossy(),
        ],
    )?;
    Ok(())
}

pub fn codesign_verify_deep(path: &Path) -> Result<()> {
    run(
        "codesign",
        &[
            "--verify",
            "--deep",
            "--strict",
            "--verbose=2",
            &path.to_string_lossy(),
        ],
    )?;
    Ok(())
}

pub fn create_dmg(app: &Path, dmg: &Path, volume_name: &str) -> Result<()> {
    crate::dmg::create_dmg(app, dmg, volume_name)
}

pub fn notarize(dmg: &Path, team_id: &str) -> Result<()> {
    let mut args = vec![
        "notarytool".to_string(),
        "submit".to_string(),
        dmg.to_string_lossy().into_owned(),
        "--wait".to_string(),
    ];
    if let (Some(key_id), Some(issuer), Some(p8)) = (
        env_nonempty("APPLE_API_KEY"),
        env_nonempty("APPLE_API_ISSUER"),
        env_nonempty("APPLE_API_KEY_P8"),
    ) {
        let tmp = std::env::var("RUNNER_TEMP")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir());
        let key_path = tmp.join("AuthKey.p8");
        fs::write(&key_path, p8)?;
        args.extend([
            "--key".into(),
            key_path.to_string_lossy().into_owned(),
            "--key-id".into(),
            key_id,
            "--issuer".into(),
            issuer,
        ]);
    } else if let (Some(apple_id), Some(password)) = (
        env_nonempty("APPLE_ID"),
        env_nonempty("APPLE_APP_SPECIFIC_PASSWORD").or_else(|| env_nonempty("APPLE_PASSWORD")),
    ) {
        args.extend([
            "--apple-id".into(),
            apple_id,
            "--password".into(),
            password,
            "--team-id".into(),
            team_id.to_string(),
        ]);
    } else {
        bail!(
            "notarization credentials missing. Set APPLE_ID + APPLE_APP_SPECIFIC_PASSWORD, or APPLE_API_KEY + APPLE_API_ISSUER + APPLE_API_KEY_P8."
        );
    }
    let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    run("xcrun", &args_ref)?;
    Ok(())
}

pub fn staple(path: &Path) -> Result<()> {
    run("xcrun", &["stapler", "staple", &path.to_string_lossy()])?;
    Ok(())
}

pub fn write_github_output(key: &str, value: &str) -> Result<()> {
    println!("{key}={value}");
    if let Some(path) = env_nonempty("GITHUB_OUTPUT") {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        writeln!(file, "{key}={value}")?;
    }
    Ok(())
}

pub fn write_github_output_multiline(key: &str, values: &[String]) -> Result<()> {
    let joined = values.join("\n");
    println!("{key}={}", values.join(", "));
    if let Some(path) = env_nonempty("GITHUB_OUTPUT") {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        let mut delimiter = String::from("__APPLE_SHIP_EOF__");
        while joined.contains(&delimiter) {
            delimiter.push('_');
        }
        writeln!(file, "{key}<<{delimiter}")?;
        writeln!(file, "{joined}")?;
        writeln!(file, "{delimiter}")?;
    }
    Ok(())
}

pub fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(cmd)
        .args(args)
        .output()
        .with_context(|| format!("failed to spawn {cmd}"))?;
    if !output.status.success() {
        bail!(
            "{cmd} {} failed: {}",
            redact_args(args).join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn redact_args(args: &[&str]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for &arg in args {
        if redact_next {
            out.push("***".to_string());
            redact_next = false;
            continue;
        }
        if matches!(arg, "-P" | "-p" | "--password" | "--key") {
            out.push(arg.to_string());
            redact_next = true;
            continue;
        }
        if looks_secret(arg) {
            out.push("***".to_string());
        } else {
            out.push(arg.to_string());
        }
    }
    out
}

fn run_allow_fail(cmd: &str, args: &[&str]) -> Result<()> {
    let _ = Command::new(cmd).args(args).output();
    Ok(())
}

fn looks_secret(arg: &str) -> bool {
    arg.len() > 24 && !arg.starts_with('-') && !arg.contains('/') && !arg.contains('.')
}

pub fn default_entitlements() -> &'static str {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
</dict>
</plist>
"#
}

pub fn app_store_entitlements_template(team_id: &str, bundle_id: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.app-sandbox</key>
    <true/>
    <key>com.apple.application-identifier</key>
    <string>{team_id}.{bundle_id}</string>
    <key>com.apple.developer.team-identifier</key>
    <string>{team_id}</string>
</dict>
</plist>
"#
    )
}

/// Disposable temporary keychain that never modifies `login.keychain-db`.
/// Prepends itself to the user's keychain search list while alive, sweeps any
/// orphaned temp keychains left behind by crashed/killed prior runs, and on Drop
/// removes only itself from the live search list and deletes its keychain file.
pub struct TempKeychain {
    path: PathBuf,
    password: String,
    fallback_search_list: Vec<String>,
}

impl TempKeychain {
    pub fn create() -> Result<Self> {
        let tmp = temp_keychain_dir();
        fs::create_dir_all(&tmp)?;

        // Sweep orphaned temp keychains whose owning PID is no longer alive.
        cleanup_stale_temp_keychains(&tmp);

        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = tmp.join(format!(
            "apple-ship-{}-{nonce}.keychain-db",
            std::process::id()
        ));
        let password = env_nonempty("KEYCHAIN_PASSWORD")
            .unwrap_or_else(|| format!("as-{}-{nonce}", std::process::id()));

        let previous_search_list = current_user_keychains();

        if path.exists() {
            let _ = run_allow_fail("security", &["delete-keychain", &path.to_string_lossy()]);
        }
        run(
            "security",
            &["create-keychain", "-p", &password, &path.to_string_lossy()],
        )?;
        run(
            "security",
            &[
                "set-keychain-settings",
                "-lut",
                "21600",
                &path.to_string_lossy(),
            ],
        )?;
        run(
            "security",
            &["unlock-keychain", "-p", &password, &path.to_string_lossy()],
        )?;

        let mut new_list = vec![path.to_string_lossy().into_owned()];
        for existing in &previous_search_list {
            if existing != &new_list[0] {
                new_list.push(existing.clone());
            }
        }
        set_user_keychains(&new_list)?;

        Ok(Self {
            path,
            password,
            fallback_search_list: previous_search_list,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn import_p12_file(&self, p12_path: &Path, p12_password: &str) -> Result<()> {
        run(
            "security",
            &[
                "import",
                &p12_path.to_string_lossy(),
                "-k",
                &self.path.to_string_lossy(),
                "-P",
                p12_password,
                "-A",
                "-T",
                "/usr/bin/codesign",
                "-T",
                "/usr/bin/productsign",
                "-T",
                "/usr/bin/productbuild",
                "-T",
                "/usr/bin/security",
                "-f",
                "pkcs12",
            ],
        )?;
        run(
            "security",
            &[
                "set-key-partition-list",
                "-S",
                "apple-tool:,apple:,codesign:",
                "-s",
                "-k",
                &self.password,
                &self.path.to_string_lossy(),
            ],
        )?;
        Ok(())
    }

    pub fn find_identity(&self, prefix: &str, team_id: &str) -> Result<String> {
        let output = Command::new("security")
            .args([
                "find-identity",
                "-v",
                "-p",
                "codesigning",
                &self.path.to_string_lossy(),
            ])
            .output()
            .context("security find-identity")?;
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            if !line.contains(prefix) || (!team_id.is_empty() && !line.contains(team_id)) {
                continue;
            }
            if let Some(start) = line.find('"') {
                if let Some(end) = line.rfind('"') {
                    if end > start {
                        return Ok(line[start + 1..end].to_string());
                    }
                }
            }
        }
        // Fallback: non-codesigning identities (e.g. Mac Installer Distribution) use `find-identity -v`.
        let output = Command::new("security")
            .args(["find-identity", "-v", &self.path.to_string_lossy()])
            .output()
            .context("security find-identity -v")?;
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            if !line.contains(prefix) || (!team_id.is_empty() && !line.contains(team_id)) {
                continue;
            }
            if let Some(start) = line.find('"') {
                if let Some(end) = line.rfind('"') {
                    if end > start {
                        return Ok(line[start + 1..end].to_string());
                    }
                }
            }
        }
        bail!("no `{prefix}` identity for team {team_id} in temporary keychain");
    }
}

impl Drop for TempKeychain {
    fn drop(&mut self) {
        let self_str = self.path.to_string_lossy().into_owned();
        let current = current_user_keychains();
        let mut remaining: Vec<String> = current
            .into_iter()
            .filter(|entry| entry != &self_str && !is_dead_temp_keychain(Path::new(entry)))
            .collect();
        if remaining.is_empty() {
            remaining = self
                .fallback_search_list
                .iter()
                .filter(|entry| *entry != &self_str && !is_dead_temp_keychain(Path::new(entry)))
                .cloned()
                .collect();
        }
        if !remaining.is_empty() {
            let _ = set_user_keychains(&remaining);
        }
        let _ = run_allow_fail(
            "security",
            &["delete-keychain", &self.path.to_string_lossy()],
        );
        let _ = fs::remove_file(&self.path);
    }
}

fn temp_keychain_dir() -> PathBuf {
    std::env::var("RUNNER_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir())
}

fn set_user_keychains(list: &[String]) -> Result<()> {
    let mut args: Vec<&str> = vec!["list-keychains", "-d", "user", "-s"];
    for item in list {
        args.push(item.as_str());
    }
    run("security", &args).map(|_| ())
}

/// Remove any orphaned `apple-ship-<PID>-*.keychain-db` files and search-list entries
/// left behind by processes that crashed or were killed with SIGKILL.
/// Live concurrent `apple-ship` processes are never touched.
pub fn cleanup_stale_temp_keychains(tmp_dir: &Path) {
    let current = current_user_keychains();
    let mut stale_paths: Vec<PathBuf> = Vec::new();
    let mut kept_list: Vec<String> = Vec::with_capacity(current.len());

    for entry in &current {
        let p = Path::new(entry);
        if is_dead_temp_keychain(p) {
            stale_paths.push(p.to_path_buf());
        } else {
            kept_list.push(entry.clone());
        }
    }

    if let Ok(entries) = fs::read_dir(tmp_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if is_dead_temp_keychain(&p) && !stale_paths.contains(&p) {
                stale_paths.push(p);
            }
        }
    }

    if !stale_paths.is_empty() && kept_list.len() < current.len() && !kept_list.is_empty() {
        let _ = set_user_keychains(&kept_list);
    }
    for stale in stale_paths {
        let _ = run_allow_fail("security", &["delete-keychain", &stale.to_string_lossy()]);
        let _ = fs::remove_file(&stale);
    }
}

fn is_dead_temp_keychain(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let Some(pid) = parse_temp_keychain_pid(name) else {
        return false;
    };
    !is_pid_alive(pid)
}

fn parse_temp_keychain_pid(filename: &str) -> Option<u32> {
    let rest = filename.strip_prefix("apple-ship-")?;
    let stem = rest.strip_suffix(".keychain-db")?;
    let (pid_str, nonce) = stem.split_once('-')?;
    if nonce.is_empty() {
        return None;
    }
    pid_str.parse::<u32>().ok().filter(|&p| p > 0)
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    if pid == std::process::id() {
        return true;
    }
    let rc = unsafe { kill(pid as i32, 0) };
    if rc == 0 {
        return true;
    }
    // ESRCH (3 on macOS/Linux) means no such process; EPERM means process exists.
    std::io::Error::last_os_error().raw_os_error() != Some(3)
}

#[cfg(not(unix))]
fn is_pid_alive(_pid: u32) -> bool {
    true
}

fn current_user_keychains() -> Vec<String> {
    let Ok(output) = Command::new("security")
        .args(["list-keychains", "-d", "user"])
        .output()
    else {
        return Vec::new();
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim().trim_matches('"');
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        })
        .collect()
}

pub fn install_p12_to_login_keychain(p12_path: &Path, p12_password: &str) -> Result<()> {
    let home = std::env::var("HOME").context("HOME is not set")?;
    let login = PathBuf::from(&home).join("Library/Keychains/login.keychain-db");
    let keychain_arg = if login.exists() {
        login
    } else {
        PathBuf::from(&home).join("Library/Keychains/login.keychain")
    };
    run(
        "security",
        &[
            "import",
            &p12_path.to_string_lossy(),
            "-k",
            &keychain_arg.to_string_lossy(),
            "-P",
            p12_password,
            "-T",
            "/usr/bin/codesign",
            "-T",
            "/usr/bin/productsign",
            "-T",
            "/usr/bin/productbuild",
            "-f",
            "pkcs12",
        ],
    )?;
    Ok(())
}

/// Install a provisioning profile where Xcode and xcodebuild expect it.
pub fn install_profile_to_xcode(profile_src: &Path, uuid: &str, ext: &str) -> Result<Vec<PathBuf>> {
    let home = std::env::var("HOME").context("HOME is not set")?;
    let dirs = [
        PathBuf::from(&home).join("Library/Developer/Xcode/UserData/Provisioning Profiles"),
        PathBuf::from(&home).join("Library/MobileDevice/Provisioning Profiles"),
    ];
    let mut written = Vec::new();
    for dir in dirs {
        fs::create_dir_all(&dir)?;
        let dest = dir.join(format!("{uuid}.{ext}"));
        fs::copy(profile_src, &dest)?;
        written.push(dest);
    }
    Ok(written)
}

pub fn notarize_with_asc_key(
    dmg: &Path,
    key_id: &str,
    issuer_id: &str,
    p8_pem: &str,
) -> Result<()> {
    let tmp = std::env::var("RUNNER_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let key_path = tmp.join(format!(
        "apple-ship-notary-{}-{key_id}.p8",
        std::process::id()
    ));
    fs::write(&key_path, p8_pem)?;
    let res = run(
        "xcrun",
        &[
            "notarytool",
            "submit",
            &dmg.to_string_lossy(),
            "--wait",
            "--key",
            &key_path.to_string_lossy(),
            "--key-id",
            key_id,
            "--issuer",
            issuer_id,
        ],
    );
    let _ = fs::remove_file(&key_path);
    res.map(|_| ())
}

pub fn upload_to_app_store(
    artifact: &Path,
    platform: crate::policy::Platform,
    key_id: &str,
    issuer_id: &str,
    p8_pem: &str,
) -> Result<()> {
    let tmp = std::env::var("RUNNER_TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let keys_dir = tmp.join(format!("apple-ship-altool-keys-{}", std::process::id()));
    fs::create_dir_all(&keys_dir)?;
    let key_path = keys_dir.join(format!("AuthKey_{key_id}.p8"));
    fs::write(&key_path, p8_pem)?;

    let platform_type = match platform {
        crate::policy::Platform::MacOs => "macos",
        crate::policy::Platform::Ios => "ios",
    };
    let output = Command::new("xcrun")
        .args([
            "altool",
            "--upload-app",
            "-f",
            &artifact.to_string_lossy(),
            "--type",
            platform_type,
            "--apiKey",
            key_id,
            "--apiIssuer",
            issuer_id,
        ])
        .env("API_PRIVATE_KEYS_DIR", &keys_dir)
        .output()
        .context("failed to run `xcrun altool --upload-app`")?;
    let _ = fs::remove_dir_all(&keys_dir);
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        bail!(
            "xcrun altool --upload-app failed: {}",
            if stderr.is_empty() { stdout } else { stderr }
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_env_is_none() {
        assert_eq!(env_nonempty("APPLE_SHIP_TEST_UNSET_VAR_XYZ"), None);
    }

    #[test]
    fn redacts_short_passwords_after_secret_flags() {
        let args = [
            "import",
            "cert.p12",
            "-P",
            "short",
            "-p",
            "pw123",
            "--password",
            "abc",
        ];
        let redacted = redact_args(&args);
        assert_eq!(
            redacted,
            vec![
                "import",
                "cert.p12",
                "-P",
                "***",
                "-p",
                "***",
                "--password",
                "***"
            ]
        );
    }

    #[test]
    fn parses_temp_keychain_pid_and_checks_liveness() {
        assert_eq!(
            parse_temp_keychain_pid("apple-ship-12345-9999999.keychain-db"),
            Some(12345)
        );
        assert_eq!(parse_temp_keychain_pid("login.keychain-db"), None);
        assert_eq!(parse_temp_keychain_pid("apple-ship.keychain-db"), None);
        assert!(is_pid_alive(std::process::id()));
        // PID 99_999_999 cannot exist on macOS (PID_MAX is 99999).
        assert!(!is_pid_alive(99_999_999));
    }
}
