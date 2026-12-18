use std::env;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

use crate::config;
use crate::detect;
use crate::policy::Kind;
use crate::stamp;
use crate::version::{self, SemVer};

pub fn run(spec: &str, kind: Option<Kind>, explicit_dir: Option<&Path>) -> Result<()> {
    let cwd = env::current_dir()?;
    let layout = config::resolve_layout(&cwd, explicit_dir)?;
    require_clean(&layout.repo_root)?;

    let kind = match kind {
        Some(k) => k,
        None => detect::detect_kind(&layout.app_dir)?,
    };
    let mut cfg = detect::resolve_config(&layout.app_dir, kind, "")?;
    let next = apply_release_bump(&mut cfg, spec)?;

    let changed = stamp::stamp(&layout.app_dir, &cfg)?;
    if changed.is_empty() {
        bail!("no version files were updated");
    }

    let tag = format!("v{next}");
    stage_changed_files(&layout.repo_root, &changed)?;
    git(
        &layout.repo_root,
        &["commit", "-m", &format!("Release {tag}")],
    )?;
    git(&layout.repo_root, &["tag", &tag])?;
    git(&layout.repo_root, &["push", "origin", "HEAD"])?;
    git(&layout.repo_root, &["push", "origin", &tag])?;
    println!("released  {tag}  (build {})", cfg.build);
    println!("next      GitHub Actions macOS Ship should start on tag {tag}");
    Ok(())
}

fn apply_release_bump(cfg: &mut crate::config::Config, spec: &str) -> Result<SemVer> {
    let current = SemVer::parse(&cfg.version)?;
    let next = current.bump(version::parse_spec(spec)?)?;
    cfg.version = next.to_string();
    cfg.build = 1;
    Ok(next)
}

fn relative_to_repo(repo_root: &Path, path: &Path) -> Option<PathBuf> {
    if let Ok(rel) = path.strip_prefix(repo_root) {
        return Some(rel.to_path_buf());
    }
    let canon_root = repo_root.canonicalize().ok()?;
    let canon_path = path.canonicalize().ok()?;
    canon_path
        .strip_prefix(&canon_root)
        .ok()
        .map(Path::to_path_buf)
}

fn is_git_tracked(repo_root: &Path, rel: &Path) -> bool {
    Command::new("git")
        .args(["ls-files", "--error-unmatch", "--"])
        .arg(rel)
        .current_dir(repo_root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn stage_changed_files(repo_root: &Path, changed: &[PathBuf]) -> Result<()> {
    for path in changed {
        if path.file_name() == Some(OsStr::new("Cargo.lock")) {
            let Some(rel) = relative_to_repo(repo_root, path) else {
                continue;
            };
            if !is_git_tracked(repo_root, &rel) {
                continue;
            }
            git(repo_root, &["add", "--", &rel.to_string_lossy()])?;
        } else {
            let rel = relative_to_repo(repo_root, path).unwrap_or_else(|| path.to_path_buf());
            git(repo_root, &["add", "--", &rel.to_string_lossy()])?;
        }
    }
    Ok(())
}

fn require_clean(root: &Path) -> Result<()> {
    let output = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(root)
        .output()
        .context("git status")?;
    if !output.status.success() {
        bail!("git status failed");
    }
    let text = String::from_utf8_lossy(&output.stdout);
    if !text.trim().is_empty() {
        bail!("working tree is dirty; commit or stash before `apple-ship release`");
    }
    Ok(())
}

fn git(root: &std::path::Path, args: &[&str]) -> Result<()> {
    let status = Command::new("git")
        .args(args)
        .current_dir(root)
        .status()
        .with_context(|| format!("git {}", args.join(" ")))?;
    if !status.success() {
        bail!("git {} failed", args.join(" "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    use tempfile::tempdir;

    use crate::config::{Config, GpuiConfig};

    fn init_git_repo(root: &Path) {
        git(root, &["init"]).unwrap();
        git(root, &["config", "user.name", "Test User"]).unwrap();
        git(root, &["config", "user.email", "test@example.com"]).unwrap();
    }

    fn write_sample_crate(root: &Path) {
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
    }

    fn generate_lockfile(root: &Path) {
        let output = Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(root)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "cargo generate-lockfile failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn gpui_cfg(version: &str) -> Config {
        Config {
            kind: Kind::Gpui,
            team_id: String::new(),
            bundle_id: "com.demo.app".into(),
            product_name: "demo".into(),
            version: version.into(),
            build: 1,
            gpui: Some(GpuiConfig {
                bin: "demo".into(),
                package: None,
                cargo_toml: "Cargo.toml".into(),
                info_plist: None,
                icon: None,
                entitlements: None,
            }),
            nsh: None,
            native: None,
        }
    }

    fn staged_files(root: &Path) -> Vec<String> {
        let output = Command::new("git")
            .args(["diff", "--cached", "--name-only"])
            .current_dir(root)
            .output()
            .unwrap();
        assert!(output.status.success());
        let mut files: Vec<String> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        files.sort();
        files
    }

    #[test]
    fn stage_changed_files_stages_tracked_cargo_lock() {
        let dir = tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        init_git_repo(&root);
        write_sample_crate(&root);
        generate_lockfile(&root);
        git(&root, &["add", "."]).unwrap();
        git(&root, &["commit", "-m", "init"]).unwrap();

        let changed = stamp::stamp(&root, &gpui_cfg("0.2.0")).unwrap();
        stage_changed_files(&root, &changed).unwrap();

        assert_eq!(staged_files(&root), vec!["Cargo.lock", "Cargo.toml"]);
    }

    #[test]
    fn stage_changed_files_skips_gitignored_untracked_cargo_lock() {
        let dir = tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        init_git_repo(&root);
        write_sample_crate(&root);
        fs::write(root.join(".gitignore"), "Cargo.lock\n").unwrap();
        git(&root, &["add", ".gitignore", "Cargo.toml", "src/main.rs"]).unwrap();
        git(&root, &["commit", "-m", "init"]).unwrap();
        generate_lockfile(&root);

        let changed = stamp::stamp(&root, &gpui_cfg("0.2.0")).unwrap();
        stage_changed_files(&root, &changed).unwrap();

        let lock_text = fs::read_to_string(root.join("Cargo.lock")).unwrap();
        assert!(lock_text.contains("version = \"0.2.0\""));
        assert_eq!(staged_files(&root), vec!["Cargo.toml"]);
    }

    #[test]
    fn stage_changed_files_stages_force_tracked_cargo_lock() {
        let dir = tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        init_git_repo(&root);
        write_sample_crate(&root);
        fs::write(root.join(".gitignore"), "Cargo.lock\n").unwrap();
        generate_lockfile(&root);
        git(&root, &["add", ".gitignore", "Cargo.toml", "src/main.rs"]).unwrap();
        git(&root, &["add", "-f", "Cargo.lock"]).unwrap();
        git(&root, &["commit", "-m", "init"]).unwrap();

        let changed = stamp::stamp(&root, &gpui_cfg("0.2.0")).unwrap();
        stage_changed_files(&root, &changed).unwrap();

        assert_eq!(staged_files(&root), vec!["Cargo.lock", "Cargo.toml"]);
    }

    #[test]
    fn apply_release_bump_resets_build_number_to_one() {
        let mut cfg = gpui_cfg("1.0.0");
        cfg.build = 7;

        let next = apply_release_bump(&mut cfg, "patch").unwrap();
        assert_eq!(next.to_string(), "1.0.1");
        assert_eq!(cfg.version, "1.0.1");
        assert_eq!(cfg.build, 1);

        cfg.build = 0;
        let next = apply_release_bump(&mut cfg, "minor").unwrap();
        assert_eq!(next.to_string(), "1.1.0");
        assert_eq!(cfg.version, "1.1.0");
        assert_eq!(cfg.build, 1);
    }
}
