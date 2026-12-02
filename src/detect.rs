use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::config::{Config, GpuiConfig, NativeConfig, NshConfig};
use crate::policy::Kind;

pub fn detect_kind(root: &Path) -> Result<Kind> {
    let mut kinds = Vec::new();
    if has_nsh(root) {
        kinds.push(Kind::Nsh);
    }
    if has_native(root) {
        kinds.push(Kind::Native);
    }
    if has_gpui(root) {
        kinds.push(Kind::Gpui);
    }
    match kinds.as_slice() {
        [kind] => Ok(*kind),
        [] => bail!(
            "could not detect app kind in {}. Pass --kind gpui|nsh|native.",
            root.display()
        ),
        many => bail!(
            "ambiguous app kind in {}: {}. Pass --kind gpui|nsh|native.",
            root.display(),
            many.iter()
                .map(|k| k.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

pub fn resolve_config(root: &Path, kind: Kind, team_id: &str) -> Result<Config> {
    match kind {
        Kind::Gpui => resolve_gpui(root, team_id),
        Kind::Nsh => resolve_nsh(root, team_id),
        Kind::Native => resolve_native(root, team_id),
    }
}

fn has_nsh(root: &Path) -> bool {
    if root.join("nsh.json").is_file() {
        return true;
    }
    cargo_mentions_nsh(&root.join("Cargo.toml"))
        || walk_cargo_tomls(root, 3)
            .iter()
            .any(|p| cargo_mentions_nsh(p))
}

fn cargo_mentions_nsh(path: &Path) -> bool {
    fs::read_to_string(path)
        .map(|text| {
            text.lines().any(|line| {
                let line = line.trim();
                !line.starts_with('#')
                    && (line.starts_with("nsh-core")
                        || line.starts_with("nsh-base")
                        || line.starts_with("nsh-app")
                        || line.starts_with("nsh =")
                        || line.contains("nsh-core ="))
            })
        })
        .unwrap_or(false)
}

fn has_native(root: &Path) -> bool {
    if root.join("project.yml").is_file() {
        return true;
    }
    glob_exists(root, "xcodeproj") || glob_exists(root, "xcworkspace")
}

fn has_gpui(root: &Path) -> bool {
    cargo_mentions_gpui(&root.join("Cargo.toml"))
        || walk_cargo_tomls(root, 3)
            .iter()
            .any(|p| cargo_mentions_gpui(p))
}

fn cargo_mentions_gpui(path: &Path) -> bool {
    fs::read_to_string(path)
        .map(|text| {
            text.lines().any(|line| {
                let line = line.trim();
                !line.starts_with('#') && (line.starts_with("gpui") || line.contains("gpui ="))
            })
        })
        .unwrap_or(false)
}

fn glob_exists(root: &Path, ext: &str) -> bool {
    let Ok(entries) = fs::read_dir(root) else {
        return false;
    };
    entries.flatten().any(|e| {
        e.path()
            .extension()
            .and_then(|x| x.to_str())
            .is_some_and(|x| x == ext)
    })
}

fn skip_dir(name: &std::ffi::OsStr) -> bool {
    name == "target"
        || name == ".git"
        || name == ".delta"
        || name == "node_modules"
        || name == "build"
        || name == "Pods"
        || name.to_str().is_some_and(|s| s.ends_with(".app"))
}

fn walk_cargo_tomls(root: &Path, depth: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn rec(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
        if depth == 0 {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            if skip_dir(&name) {
                continue;
            }
            if path.is_dir() {
                rec(&path, depth - 1, out);
            } else if name == "Cargo.toml" {
                out.push(path);
            }
        }
    }
    rec(root, depth, &mut out);
    out.sort();
    out
}

struct CargoMeta {
    package: Option<String>,
    bin: String,
    product_name: Option<String>,
    bundle_id: Option<String>,
    version: Option<String>,
    version_manifest: PathBuf,
}

fn read_cargo_meta(root: &Path) -> Result<CargoMeta> {
    let root_cargo = root.join("Cargo.toml");
    let member_cargo = walk_cargo_tomls(root, 4)
        .into_iter()
        .find(|p| *p != root_cargo && cargo_mentions_gpui(p));

    let app_cargo = match member_cargo {
        Some(ref p) => p.clone(),
        None if root_cargo.is_file() => root_cargo.clone(),
        None => bail!("could not find Cargo.toml in {}", root.display()),
    };

    let app_text = fs::read_to_string(&app_cargo)
        .with_context(|| format!("failed to read {}", app_cargo.display()))?;
    let app_doc: toml::Value = toml::from_str(&app_text)
        .with_context(|| format!("invalid Cargo.toml at {}", app_cargo.display()))?;

    let root_doc: Option<toml::Value> = if root_cargo.is_file() {
        let text = fs::read_to_string(&root_cargo)
            .with_context(|| format!("failed to read {}", root_cargo.display()))?;
        Some(
            toml::from_str(&text)
                .with_context(|| format!("invalid Cargo.toml at {}", root_cargo.display()))?,
        )
    } else {
        None
    };

    let pkg_name = app_doc
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(|n| n.as_str())
        .map(|s| s.to_string());

    let package = if app_cargo != root_cargo {
        pkg_name.clone()
    } else {
        None
    };

    let bin = app_doc
        .get("bin")
        .and_then(|b| b.as_array())
        .and_then(|arr| arr.first())
        .and_then(|entry| entry.get("name"))
        .and_then(|n| n.as_str())
        .map(|s| s.to_string())
        .or_else(|| pkg_name.clone())
        .or_else(|| {
            root.file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "app".to_string());

    let ship_meta = app_doc
        .get("package")
        .and_then(|p| p.get("metadata"))
        .and_then(|m| m.get("apple-ship"));
    let product_name = ship_meta
        .and_then(|m| m.get("product_name"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let bundle_id = ship_meta
        .and_then(|m| m.get("bundle_id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let app_version = app_doc
        .get("package")
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let root_workspace_version = root_doc
        .as_ref()
        .and_then(|d| d.get("workspace"))
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let root_pkg_version = root_doc
        .as_ref()
        .and_then(|d| d.get("package"))
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let (version, version_manifest) = if let Some(v) = app_version {
        (Some(v), app_cargo.clone())
    } else if let Some(v) = root_workspace_version {
        (Some(v), root_cargo.clone())
    } else if let Some(v) = root_pkg_version {
        (Some(v), root_cargo.clone())
    } else {
        (None, app_cargo.clone())
    };

    Ok(CargoMeta {
        package,
        bin,
        product_name,
        bundle_id,
        version,
        version_manifest,
    })
}

fn sanitize_bundle_component(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "app".to_string()
    } else {
        trimmed.to_string()
    }
}

fn resolve_gpui(root: &Path, team_id: &str) -> Result<Config> {
    let cargo = read_cargo_meta(root)?;
    let plist_path = find_info_plist_optional(root)?;
    let plist_meta = match &plist_path {
        Some(p) => Some(read_plist_identity(p)?),
        None => None,
    };

    let bin = plist_meta
        .as_ref()
        .and_then(|m| m.executable.clone())
        .unwrap_or_else(|| cargo.bin.clone());
    let product_name = plist_meta
        .as_ref()
        .map(|m| m.product_name.clone())
        .or(cargo.product_name)
        .unwrap_or_else(|| cargo.bin.clone());
    let bundle_id = plist_meta
        .as_ref()
        .map(|m| m.bundle_id.clone())
        .or(cargo.bundle_id)
        .unwrap_or_else(|| format!("com.{}.app", sanitize_bundle_component(&bin)));
    let version = cargo
        .version
        .or_else(|| plist_meta.as_ref().map(|m| m.version.clone()))
        .unwrap_or_else(|| "0.0.0".to_string());
    let build = plist_meta.as_ref().map(|m| m.build).unwrap_or(0);
    let icon = find_icns(root)?;
    let entitlements = root.join("packaging/developer-id.entitlements");
    let entitlements = entitlements.is_file().then(|| rel(root, &entitlements));

    Ok(Config {
        kind: Kind::Gpui,
        team_id: team_id.to_string(),
        bundle_id,
        product_name,
        version,
        build,
        gpui: Some(GpuiConfig {
            bin,
            package: cargo.package,
            cargo_toml: rel(root, &cargo.version_manifest),
            info_plist: plist_path.map(|p| rel(root, &p)),
            icon: icon.map(|p| rel(root, &p)),
            entitlements,
        }),
        nsh: None,
        native: None,
    })
}

fn resolve_nsh(root: &Path, team_id: &str) -> Result<Config> {
    let nsh_json_path = root.join("nsh.json");
    let nsh_json: Option<serde_json::Value> = if nsh_json_path.is_file() {
        let text = fs::read_to_string(&nsh_json_path)
            .with_context(|| format!("failed to read {}", nsh_json_path.display()))?;
        Some(
            serde_json::from_str(&text)
                .with_context(|| format!("invalid nsh.json at {}", nsh_json_path.display()))?,
        )
    } else {
        None
    };

    let rust_root = nsh_json
        .as_ref()
        .and_then(|v| v.get("rust"))
        .and_then(|v| v.as_str())
        .map(|s| root.join(s))
        .unwrap_or_else(|| root.to_path_buf());

    let cargo_meta = read_cargo_meta_optional(&rust_root, root)?;

    let product_name = nsh_json
        .as_ref()
        .and_then(|v| v.get("name"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| cargo_meta.as_ref().and_then(|c| c.product_name.clone()))
        .or_else(|| cargo_meta.as_ref().map(|c| c.bin.clone()))
        .or_else(|| {
            root.file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "App".to_string());

    let bundle_id = nsh_json
        .as_ref()
        .and_then(|v| v.get("id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| cargo_meta.as_ref().and_then(|c| c.bundle_id.clone()))
        .unwrap_or_else(|| format!("com.{}.app", sanitize_bundle_component(&product_name)));

    let version = cargo_meta
        .as_ref()
        .and_then(|c| c.version.clone())
        .or_else(|| {
            nsh_json
                .as_ref()
                .and_then(|v| v.get("version"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "0.0.0".to_string());

    let build = nsh_json
        .as_ref()
        .and_then(|v| v.get("build"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let entitlements = root.join("packaging/developer-id.entitlements");
    let entitlements = entitlements.is_file().then(|| rel(root, &entitlements));

    Ok(Config {
        kind: Kind::Nsh,
        team_id: team_id.to_string(),
        bundle_id,
        product_name,
        version,
        build,
        gpui: None,
        nsh: Some(NshConfig {
            nsh_json: nsh_json_path.is_file().then(|| rel(root, &nsh_json_path)),
            cargo_toml: cargo_meta
                .as_ref()
                .filter(|c| c.version.is_some())
                .map(|c| rel(root, &c.version_manifest)),
            entitlements,
        }),
        native: None,
    })
}

fn read_cargo_meta_optional(rust_root: &Path, repo_root: &Path) -> Result<Option<CargoMeta>> {
    if rust_root.join("Cargo.toml").is_file() {
        return Ok(Some(read_cargo_meta(rust_root)?));
    }
    if rust_root != repo_root && repo_root.join("Cargo.toml").is_file() {
        return Ok(Some(read_cargo_meta(repo_root)?));
    }
    Ok(None)
}

fn resolve_native(root: &Path, team_id: &str) -> Result<Config> {
    let mut bundle_id = "com.example.app".to_string();
    let mut product_name = root
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("App")
        .to_string();
    let mut scheme = product_name.clone();
    let mut project = None;
    let mut workspace = None;
    let mut version = "0.0.0".to_string();
    let mut build = 0u64;

    let yml = root.join("project.yml");
    if yml.is_file() {
        let text = fs::read_to_string(&yml)?;
        if let Some(name) = yaml_scalar(&text, "name") {
            product_name = name.clone();
            scheme = name;
        }
        if let Some(prefix) = yaml_scalar(&text, "bundleIdPrefix") {
            bundle_id = format!("{prefix}.{}", product_name.to_ascii_lowercase());
        }
        if let Some(id) = find_line_value(&text, "PRODUCT_BUNDLE_IDENTIFIER:") {
            bundle_id = id.trim_matches('"').to_string();
        }
        if let Some(v) = find_line_value(&text, "MARKETING_VERSION:") {
            version = v.trim_matches('"').to_string();
        }
        if let Some(b) = find_line_value(&text, "CURRENT_PROJECT_VERSION:") {
            if let Ok(n) = b.trim_matches('"').parse::<u64>() {
                build = n;
            }
        }
    }

    if let Some(ws) = first_with_ext(root, "xcworkspace") {
        if !ws
            .to_string_lossy()
            .contains(".xcodeproj/project.xcworkspace")
        {
            workspace = Some(rel(root, &ws));
        }
    }
    if let Some(proj) = first_with_ext(root, "xcodeproj") {
        project = Some(rel(root, &proj));
        if scheme == product_name {
            if let Some(stem) = proj.file_stem().and_then(|s| s.to_str()) {
                if scheme == root.file_name().and_then(|n| n.to_str()).unwrap_or("") {
                    scheme = stem.to_string();
                    product_name = stem.to_string();
                }
            }
        }
    }

    Ok(Config {
        kind: Kind::Native,
        team_id: team_id.to_string(),
        bundle_id,
        product_name,
        version,
        build,
        gpui: None,
        nsh: None,
        native: Some(NativeConfig {
            project,
            workspace,
            scheme,
        }),
    })
}

struct PlistMeta {
    bundle_id: String,
    product_name: String,
    executable: Option<String>,
    version: String,
    build: u64,
}

fn read_plist_identity(plist_path: &Path) -> Result<PlistMeta> {
    let value = plist::Value::from_file(plist_path)
        .with_context(|| format!("invalid Info.plist {}", plist_path.display()))?;
    let dict = value
        .as_dictionary()
        .context("Info.plist root is not a dict")?;
    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .unwrap_or("com.example.app")
        .to_string();
    let product_name = dict
        .get("CFBundleDisplayName")
        .or_else(|| dict.get("CFBundleName"))
        .and_then(|v| v.as_string())
        .unwrap_or("App")
        .to_string();
    let executable = dict
        .get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .map(|s| s.to_string());
    let version = dict
        .get("CFBundleShortVersionString")
        .and_then(|v| v.as_string())
        .unwrap_or("0.0.0")
        .to_string();
    let build = dict
        .get("CFBundleVersion")
        .and_then(|v| v.as_string())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    Ok(PlistMeta {
        bundle_id,
        product_name,
        executable,
        version,
        build,
    })
}

fn find_info_plist_optional(root: &Path) -> Result<Option<PathBuf>> {
    let mut found = Vec::new();
    collect_named(root, 5, "Info.plist", &mut found);
    match found.len() {
        0 => Ok(None),
        1 => Ok(Some(found.remove(0))),
        _ => bail!(
            "multiple Info.plist files found: {}",
            found
                .iter()
                .map(|p| rel(root, p))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn find_icns(root: &Path) -> Result<Option<PathBuf>> {
    let mut found = Vec::new();
    fn rec(dir: &Path, depth: usize, found: &mut Vec<PathBuf>) {
        if depth == 0 {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            if skip_dir(&name) {
                continue;
            }
            if path.is_dir() {
                rec(&path, depth - 1, found);
            } else if path.extension().and_then(|e| e.to_str()) == Some("icns") {
                found.push(path);
            }
        }
    }
    rec(root, 5, &mut found);
    match found.len() {
        0 => Ok(None),
        1 => Ok(Some(found.remove(0))),
        _ => bail!(
            "multiple .icns files found: {}",
            found
                .iter()
                .map(|p| rel(root, p))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn collect_named(root: &Path, depth: usize, filename: &str, found: &mut Vec<PathBuf>) {
    fn rec(dir: &Path, depth: usize, filename: &str, found: &mut Vec<PathBuf>) {
        if depth == 0 {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            if skip_dir(&name) {
                continue;
            }
            if path.is_dir() {
                rec(&path, depth - 1, filename, found);
            } else if name == filename {
                found.push(path);
            }
        }
    }
    rec(root, depth, filename, found);
}

fn first_with_ext(root: &Path, ext: &str) -> Option<PathBuf> {
    fs::read_dir(root)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some(ext))
}

fn yaml_scalar(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix(key) {
            let rest = rest.trim().trim_start_matches(':').trim();
            if !rest.is_empty() && !rest.starts_with('\n') {
                return Some(rest.trim_matches('"').to_string());
            }
        }
    }
    None
}

fn find_line_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let line = line.trim();
        line.strip_prefix(key)
            .map(|v| v.trim().trim_matches('"').to_string())
            .filter(|v| !v.is_empty())
    })
}

fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn detects_gpui_without_info_plist() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"1.2.3\"\n\n[dependencies]\ngpui = \"0.2\"\n",
        )
        .unwrap();
        assert_eq!(detect_kind(dir.path()).unwrap(), Kind::Gpui);
        let cfg = resolve_gpui(dir.path(), "N59353RP3W").unwrap();
        assert_eq!(cfg.bundle_id, "com.demo.app");
        assert_eq!(cfg.product_name, "demo");
        assert_eq!(cfg.version, "1.2.3");
        let gpui = cfg.gpui.unwrap();
        assert_eq!(gpui.bin, "demo");
        assert_eq!(gpui.package, None);
        assert_eq!(gpui.cargo_toml, "Cargo.toml");
        assert_eq!(gpui.info_plist, None);
    }

    #[test]
    fn detects_gpui_workspace_version_from_root_cargo_toml() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/daggy-app\"]\n\n[workspace.package]\nversion = \"2.3.4\"\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("crates/daggy-app")).unwrap();
        fs::write(
            dir.path().join("crates/daggy-app/Cargo.toml"),
            "[package]\nname = \"daggy-app\"\nversion.workspace = true\n\n[[bin]]\nname = \"daggy\"\n\n[dependencies]\ngpui = \"0.2\"\n",
        )
        .unwrap();
        assert_eq!(detect_kind(dir.path()).unwrap(), Kind::Gpui);
        let cfg = resolve_gpui(dir.path(), "N59353RP3W").unwrap();
        assert_eq!(cfg.version, "2.3.4");
        assert_eq!(cfg.product_name, "daggy");
        assert_eq!(cfg.bundle_id, "com.daggy.app");
        let gpui = cfg.gpui.unwrap();
        assert_eq!(gpui.bin, "daggy");
        assert_eq!(gpui.package.as_deref(), Some("daggy-app"));
        assert_eq!(gpui.cargo_toml, "Cargo.toml");
        assert_eq!(gpui.info_plist, None);
    }

    #[test]
    fn prefers_cargo_toml_version_even_when_info_plist_exists() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.5.0\"\n\n[dependencies]\ngpui = \"0.2\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.custom.demo</string>
<key>CFBundleName</key><string>DemoApp</string>
<key>CFBundleExecutable</key><string>demo</string>
<key>CFBundleShortVersionString</key><string>0.1.0</string>
</dict></plist>"#,
        )
        .unwrap();
        let cfg = resolve_gpui(dir.path(), "N59353RP3W").unwrap();
        assert_eq!(cfg.bundle_id, "com.custom.demo");
        assert_eq!(cfg.product_name, "DemoApp");
        assert_eq!(cfg.version, "0.5.0");
        assert_eq!(cfg.gpui.unwrap().info_plist.as_deref(), Some("Info.plist"));
    }

    #[test]
    fn ignores_delta_worktrees_and_app_bundles() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.2.0\"\n\n[dependencies]\ngpui = \"0.2\"\n",
        )
        .unwrap();
        let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.demo.app</string>
<key>CFBundleName</key><string>demo</string>
<key>CFBundleExecutable</key><string>demo</string>
</dict></plist>"#;
        fs::create_dir_all(dir.path().join("crates/demo")).unwrap();
        fs::write(dir.path().join("crates/demo/Info.plist"), plist).unwrap();
        fs::create_dir_all(dir.path().join(".delta/worktrees/x/crates/demo")).unwrap();
        fs::write(
            dir.path().join(".delta/worktrees/x/crates/demo/Info.plist"),
            plist.replace("com.demo.app", "com.wrong.app"),
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("target/release/demo.app/Contents")).unwrap();
        fs::write(
            dir.path()
                .join("target/release/demo.app/Contents/Info.plist"),
            plist.replace("com.demo.app", "com.bundle.app"),
        )
        .unwrap();
        let cfg = resolve_gpui(dir.path(), "N59353RP3W").unwrap();
        assert_eq!(cfg.bundle_id, "com.demo.app");
        assert_eq!(
            cfg.gpui.unwrap().info_plist.as_deref(),
            Some("crates/demo/Info.plist")
        );
    }

    #[test]
    fn detects_native_from_xcodegen() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("project.yml"),
            "name: Sotto\noptions:\n  bundleIdPrefix: com.meritozh\n",
        )
        .unwrap();
        assert_eq!(detect_kind(dir.path()).unwrap(), Kind::Native);
        let cfg = resolve_native(dir.path(), "N59353RP3W").unwrap();
        assert_eq!(cfg.product_name, "Sotto");
        assert!(cfg.bundle_id.contains("sotto"));
    }

    #[test]
    fn detects_nsh_from_nsh_json_and_cargo_toml() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("nsh.json"),
            r#"{"name":"MyNshApp","id":"com.example.nsh","version":"0.1.0","build":3,"rust":"."}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"my-nsh\"\nversion = \"0.2.0\"\n\n[dependencies]\nnsh-core = \"0.7\"\n",
        )
        .unwrap();
        assert_eq!(detect_kind(dir.path()).unwrap(), Kind::Nsh);
        let cfg = resolve_nsh(dir.path(), "N59353RP3W").unwrap();
        assert_eq!(cfg.product_name, "MyNshApp");
        assert_eq!(cfg.bundle_id, "com.example.nsh");
        assert_eq!(cfg.version, "0.2.0");
        assert_eq!(cfg.build, 3);
        let nsh = cfg.nsh.unwrap();
        assert_eq!(nsh.nsh_json.as_deref(), Some("nsh.json"));
        assert_eq!(nsh.cargo_toml.as_deref(), Some("Cargo.toml"));
    }

    #[test]
    fn detects_nsh_from_nsh_json_only() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("nsh.json"),
            r#"{"name":"TsxApp","id":"com.example.tsx","version":"1.0.0"}"#,
        )
        .unwrap();
        assert_eq!(detect_kind(dir.path()).unwrap(), Kind::Nsh);
        let cfg = resolve_nsh(dir.path(), "N59353RP3W").unwrap();
        assert_eq!(cfg.product_name, "TsxApp");
        assert_eq!(cfg.bundle_id, "com.example.tsx");
        assert_eq!(cfg.version, "1.0.0");
        assert_eq!(cfg.nsh.unwrap().cargo_toml, None);
    }

    #[test]
    fn ambiguous_when_gpui_and_native_both_present() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[dependencies]\ngpui = \"0.2\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("project.yml"),
            "name: Sotto\noptions:\n  bundleIdPrefix: com.meritozh\n",
        )
        .unwrap();
        let err = detect_kind(dir.path()).unwrap_err();
        assert!(err.to_string().contains("ambiguous"));
    }
}
