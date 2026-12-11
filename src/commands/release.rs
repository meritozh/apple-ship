use std::env;
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::config;
use crate::detect;
use crate::policy::Kind;
use crate::stamp;
use crate::version::{self, SemVer};

pub fn run(spec: &str, kind: Option<Kind>, explicit_dir: Option<&std::path::Path>) -> Result<()> {
    let cwd = env::current_dir()?;
    let layout = config::resolve_layout(&cwd, explicit_dir)?;
    require_clean(&layout.repo_root)?;

    let kind = match kind {
        Some(k) => k,
        None => detect::detect_kind(&layout.app_dir)?,
    };
    let mut cfg = detect::resolve_config(&layout.app_dir, kind, "")?;
    let current = SemVer::parse(&cfg.version)?;
    let next = current.bump(version::parse_spec(spec)?)?;
    cfg.version = next.to_string();
    cfg.build += 1;

    let changed = stamp::stamp(&layout.app_dir, &cfg)?;
    if changed.is_empty() {
        bail!("no version files were updated");
    }

    let tag = format!("v{next}");
    for path in &changed {
        let rel = path.strip_prefix(&layout.repo_root).unwrap_or(path);
        git(&layout.repo_root, &["add", "--", &rel.to_string_lossy()])?;
    }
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

fn require_clean(root: &std::path::Path) -> Result<()> {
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
