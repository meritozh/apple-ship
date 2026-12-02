use std::env;
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::config;
use crate::detect;
use crate::policy::Kind;
use crate::stamp;
use crate::version::{self, SemVer};

pub fn run(spec: &str, kind: Option<Kind>) -> Result<()> {
    let cwd = env::current_dir()?;
    let root = config::find_root(&cwd)?;
    require_clean(&root)?;

    let kind = match kind {
        Some(k) => k,
        None => detect::detect_kind(&root)?,
    };
    let mut cfg = detect::resolve_config(&root, kind, "")?;
    let current = SemVer::parse(&cfg.version)?;
    let next = current.bump(version::parse_spec(spec)?)?;
    cfg.version = next.to_string();
    cfg.build += 1;

    let changed = stamp::stamp(&root, &cfg)?;
    if changed.is_empty() {
        bail!("no version files were updated");
    }

    let tag = format!("v{next}");
    for path in &changed {
        let rel = path.strip_prefix(&root).unwrap_or(path);
        git(&root, &["add", "--", &rel.to_string_lossy()])?;
    }
    git(&root, &["commit", "-m", &format!("Release {tag}")])?;
    git(&root, &["tag", &tag])?;
    git(&root, &["push", "origin", "HEAD"])?;
    git(&root, &["push", "origin", &tag])?;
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
