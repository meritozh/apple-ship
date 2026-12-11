use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::policy::{Kind, Platform};

pub const WORKFLOW_FILE: &str = ".github/workflows/macos-ship.yml";
pub const IOS_WORKFLOW_FILE: &str = ".github/workflows/ios-ship.yml";
pub const RELEASE_ENV: &str = "release";

pub fn workflow_file(platform: Platform) -> &'static str {
    match platform {
        Platform::MacOs => WORKFLOW_FILE,
        Platform::Ios => IOS_WORKFLOW_FILE,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoLayout {
    /// Git repository root (where `.github/workflows/` lives and where `git` commands run).
    pub repo_root: PathBuf,
    /// Directory containing the app manifest (`nsh.json`, `Cargo.toml`, `project.yml`, etc.).
    pub app_dir: PathBuf,
    /// Relative POSIX path of `app_dir` inside `repo_root`, or `None` when `app_dir == repo_root`.
    pub app_rel: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub kind: Kind,
    pub team_id: String,
    pub bundle_id: String,
    pub product_name: String,
    pub version: String,
    pub build: u64,
    pub gpui: Option<GpuiConfig>,
    pub nsh: Option<NshConfig>,
    pub native: Option<NativeConfig>,
}

#[derive(Clone, Debug)]
pub struct GpuiConfig {
    pub bin: String,
    pub package: Option<String>,
    pub cargo_toml: String,
    pub info_plist: Option<String>,
    pub icon: Option<String>,
    pub entitlements: Option<String>,
}

#[derive(Clone, Debug)]
pub struct NshConfig {
    pub nsh_json: Option<String>,
    pub cargo_toml: Option<String>,
    pub entitlements: Option<String>,
    pub has_updater: bool,
    pub updater_github: Option<String>,
}

#[derive(Clone, Debug)]
pub struct NativeConfig {
    pub project: Option<String>,
    pub workspace: Option<String>,
    pub scheme: String,
}

pub fn find_root(start: &Path) -> Result<PathBuf> {
    let mut dir = start.canonicalize().unwrap_or_else(|_| start.to_path_buf());
    loop {
        if dir.join(".git").exists() {
            return Ok(dir);
        }
        match dir.parent() {
            Some(parent) => dir = parent.to_path_buf(),
            None => anyhow::bail!("could not find a git root above {}", start.display()),
        }
    }
}

/// Resolve the Git repository root and the app directory.
///
/// - If `explicit_dir` is provided (and non-empty), resolve it relative to `cwd` (falling back
///   to `repo_root`) and require that it is a directory inside `repo_root`.
/// - If `explicit_dir` is omitted and `cwd` is a subdirectory containing an app manifest
///   (`nsh.json`, `project.yml`, `*.xcodeproj`, `*.xcworkspace`, or a GPUI/NSH `Cargo.toml`),
///   use `cwd` automatically; otherwise fall back to `repo_root`.
pub fn resolve_layout(cwd: &Path, explicit_dir: Option<&Path>) -> Result<RepoLayout> {
    let cwd_canon = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    let repo_root = find_root(&cwd_canon)?;

    let explicit_clean = explicit_dir.and_then(|p| {
        let s = p.to_string_lossy();
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
    });

    let app_dir = match explicit_clean {
        Some(dir) => {
            let candidate = if dir.is_absolute() {
                dir
            } else {
                let from_cwd = cwd_canon.join(&dir);
                if from_cwd.exists() {
                    from_cwd
                } else {
                    repo_root.join(&dir)
                }
            };
            let canon = candidate
                .canonicalize()
                .with_context(|| format!("app directory not found: {}", candidate.display()))?;
            if !canon.is_dir() {
                bail!("--dir {} is not a directory", canon.display());
            }
            if !canon.starts_with(&repo_root) {
                bail!(
                    "--dir {} must be inside the git repository {}",
                    canon.display(),
                    repo_root.display()
                );
            }
            canon
        }
        None => {
            if cwd_canon != repo_root && has_app_marker(&cwd_canon) {
                cwd_canon
            } else if !has_app_marker(&repo_root) {
                workflow_configured_dir(&repo_root).unwrap_or_else(|| repo_root.clone())
            } else {
                repo_root.clone()
            }
        }
    };

    let app_rel = app_dir.strip_prefix(&repo_root).ok().and_then(|rel| {
        let s = rel.to_string_lossy().replace('\\', "/");
        (!s.is_empty()).then_some(s)
    });

    Ok(RepoLayout {
        repo_root,
        app_dir,
        app_rel,
    })
}

/// If the repo root itself is not an app, inspect generated shipping workflows
/// for a unique configured `dir:` so commands like `release`, `deploy`, `ship`,
/// and `profile sync` work from the repo root without repeating `--dir`.
fn workflow_configured_dir(repo_root: &Path) -> Option<PathBuf> {
    let mut dirs = Vec::new();
    for wf in [WORKFLOW_FILE, IOS_WORKFLOW_FILE] {
        let path = repo_root.join(wf);
        if let Some(rel) = crate::workflow::read_dir(&path) {
            let candidate = repo_root.join(&rel);
            if let Ok(canon) = candidate.canonicalize() {
                if canon.is_dir() && canon.starts_with(repo_root) && !dirs.contains(&canon) {
                    dirs.push(canon);
                }
            }
        }
    }
    if dirs.len() == 1 {
        dirs.into_iter().next()
    } else {
        None
    }
}

fn has_app_marker(dir: &Path) -> bool {
    if dir.join("nsh.json").is_file() || dir.join("project.yml").is_file() {
        return true;
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Some(ext) = entry.path().extension().and_then(|e| e.to_str()) {
                if ext == "xcodeproj" || ext == "xcworkspace" {
                    return true;
                }
            }
        }
    }
    if let Ok(text) = fs::read_to_string(dir.join("Cargo.toml")) {
        if text.lines().any(|line| {
            let l = line.trim();
            !l.starts_with('#')
                && (l.starts_with("gpui")
                    || l.contains("gpui =")
                    || l.starts_with("nsh-core")
                    || l.starts_with("nsh-base")
                    || l.starts_with("nsh-app"))
        }) {
            return true;
        }
    }
    false
}

impl Config {
    pub fn gpui(&self) -> Result<&GpuiConfig> {
        self.gpui
            .as_ref()
            .context("missing GPUI configuration for kind = \"gpui\"")
    }

    pub fn nsh(&self) -> Result<&NshConfig> {
        self.nsh
            .as_ref()
            .context("missing NSH configuration for kind = \"nsh\"")
    }

    pub fn native(&self) -> Result<&NativeConfig> {
        self.native
            .as_ref()
            .context("missing native configuration for kind = \"native\"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn resolves_subdir_automatically_when_cwd_has_nsh_json() {
        let dir = tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::create_dir(root.join(".git")).unwrap();
        let browser = root.join("browser");
        fs::create_dir(&browser).unwrap();
        fs::write(
            browser.join("nsh.json"),
            r#"{"name":"Browser","id":"dev.test.browser"}"#,
        )
        .unwrap();

        let from_sub = resolve_layout(&browser, None).unwrap();
        assert_eq!(from_sub.repo_root, root);
        assert_eq!(from_sub.app_dir, browser);
        assert_eq!(from_sub.app_rel.as_deref(), Some("browser"));

        let from_root_with_flag = resolve_layout(&root, Some(Path::new("browser"))).unwrap();
        assert_eq!(from_root_with_flag, from_sub);

        let from_root_empty_flag = resolve_layout(&root, Some(Path::new(""))).unwrap();
        assert_eq!(from_root_empty_flag.app_dir, root);
        assert_eq!(from_root_empty_flag.app_rel, None);
    }

    #[test]
    fn falls_back_to_repo_root_from_non_app_subdir() {
        let dir = tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::create_dir(root.join(".git")).unwrap();
        let docs = root.join("docs");
        fs::create_dir(&docs).unwrap();

        let layout = resolve_layout(&docs, None).unwrap();
        assert_eq!(layout.repo_root, root);
        assert_eq!(layout.app_dir, root);
        assert_eq!(layout.app_rel, None);
    }

    #[test]
    fn resolves_subdir_from_workflow_dir_when_run_at_repo_root() {
        let dir = tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::create_dir(root.join(".git")).unwrap();
        let browser = root.join("browser");
        fs::create_dir(&browser).unwrap();
        fs::write(
            browser.join("nsh.json"),
            r#"{"name":"Browser","id":"dev.test.browser"}"#,
        )
        .unwrap();
        let wf_dir = root.join(".github/workflows");
        fs::create_dir_all(&wf_dir).unwrap();
        fs::write(
            wf_dir.join("macos-ship.yml"),
            "jobs:
  ship:
    with:
      kind: nsh
      dir: browser
",
        )
        .unwrap();

        let from_root = resolve_layout(&root, None).unwrap();
        assert_eq!(from_root.repo_root, root);
        assert_eq!(from_root.app_dir, browser);
        assert_eq!(from_root.app_rel.as_deref(), Some("browser"));
    }
}
