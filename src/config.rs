use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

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
