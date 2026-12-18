use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::config::Config;
use crate::policy::Kind;

pub struct StampedBackup {
    files: Vec<(PathBuf, Vec<u8>)>,
}

impl StampedBackup {
    fn new() -> Self {
        Self { files: Vec::new() }
    }

    fn record(&mut self, path: &Path) -> Result<()> {
        if self.files.iter().any(|(p, _)| p == path) {
            return Ok(());
        }
        let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        self.files.push((path.to_path_buf(), bytes));
        Ok(())
    }

    pub fn restore(self) -> Result<()> {
        for (path, bytes) in self.files {
            fs::write(&path, bytes).with_context(|| format!("restore {}", path.display()))?;
        }
        Ok(())
    }
}

pub fn stamp(root: &Path, config: &Config) -> Result<Vec<PathBuf>> {
    let mut changed = match config.kind {
        Kind::Gpui => stamp_gpui(root, config)?,
        Kind::Nsh => stamp_nsh(root, config)?,
        Kind::Native => stamp_native(root, config)?,
    };
    let manifest = crate::manifest::ProjectManifest::load(root)?;
    for ext in &manifest.extensions {
        for rel in &ext.info_plists {
            let plist_path = root.join(rel);
            if plist_path.is_file() {
                write_plist_versions(&plist_path, &config.version, config.build)?;
                if !changed.contains(&plist_path) {
                    changed.push(plist_path);
                }
            }
        }
    }
    Ok(changed)
}

/// Stamp only the build number (`nsh.json` `build`, `Info.plist` `CFBundleVersion`,
/// `project.yml` `CURRENT_PROJECT_VERSION`, and extension `info_plists`) without
/// changing the marketing version or touching `Cargo.toml` / `Cargo.lock`.
///
/// Returns the list of updated paths along with a byte-level backup that can be
/// restored if a subsequent build step fails.
pub fn stamp_build_with_backup(
    root: &Path,
    config: &Config,
) -> Result<(Vec<PathBuf>, StampedBackup)> {
    if config.build == 0 {
        bail!("build number must be greater than 0");
    }
    let mut backup = StampedBackup::new();
    let mut changed = match config.kind {
        Kind::Gpui => stamp_gpui_build(root, config, &mut backup)?,
        Kind::Nsh => stamp_nsh_build(root, config, &mut backup)?,
        Kind::Native => stamp_native_build(root, config, &mut backup)?,
    };
    let manifest = crate::manifest::ProjectManifest::load(root)?;
    for ext in &manifest.extensions {
        for rel in &ext.info_plists {
            let plist_path = root.join(rel);
            if plist_path.is_file() {
                backup.record(&plist_path)?;
                write_plist_build(&plist_path, config.build)?;
                if !changed.contains(&plist_path) {
                    changed.push(plist_path);
                }
            }
        }
    }
    if changed.is_empty() {
        bail!(
            "cannot persist bumped build number for {} project: no version/build file found",
            config.kind
        );
    }
    Ok((changed, backup))
}

fn stamp_nsh_build(
    root: &Path,
    config: &Config,
    backup: &mut StampedBackup,
) -> Result<Vec<PathBuf>> {
    let nsh = config.nsh()?;
    let Some(rel) = &nsh.nsh_json else {
        bail!("NSH build number bumping requires nsh.json");
    };
    let path = root.join(rel);
    if !path.is_file() {
        bail!("NSH build number bumping requires {}", path.display());
    }
    backup.record(&path)?;
    set_nsh_json_build(&path, config.build)?;
    Ok(vec![path])
}

fn stamp_gpui_build(
    root: &Path,
    config: &Config,
    backup: &mut StampedBackup,
) -> Result<Vec<PathBuf>> {
    let gpui = config.gpui()?;
    let mut changed = Vec::new();
    if let Some(info_plist) = &gpui.info_plist {
        let plist_path = root.join(info_plist);
        if plist_path.is_file() {
            backup.record(&plist_path)?;
            write_plist_build(&plist_path, config.build)?;
            changed.push(plist_path);
        }
    }
    Ok(changed)
}

fn stamp_native_build(
    root: &Path,
    config: &Config,
    backup: &mut StampedBackup,
) -> Result<Vec<PathBuf>> {
    let yml = root.join("project.yml");
    if !yml.is_file() {
        bail!("native build number bumping requires project.yml (XcodeGen)");
    }
    backup.record(&yml)?;
    let text = fs::read_to_string(&yml)?;
    let updated = set_yaml_scalar(
        &text,
        "CURRENT_PROJECT_VERSION",
        &config.build.to_string(),
    )?;
    fs::write(&yml, updated)?;
    Ok(vec![yml])
}

fn stamp_nsh(root: &Path, config: &Config) -> Result<Vec<PathBuf>> {
    let nsh = config.nsh()?;
    let mut changed = Vec::new();
    if let Some(rel) = &nsh.cargo_toml {
        let cargo = root.join(rel);
        if cargo.is_file() {
            stamp_cargo_toml(&cargo, &config.version, &mut changed)?;
        }
    }
    if let Some(rel) = &nsh.nsh_json {
        let path = root.join(rel);
        if path.is_file() {
            set_nsh_json_version(&path, &config.version, config.build)?;
            changed.push(path);
        }
    }
    if changed.is_empty() {
        bail!("NSH version stamping requires Cargo.toml or nsh.json");
    }
    Ok(changed)
}

fn set_nsh_json_version(path: &Path, version: &str, build: u64) -> Result<()> {
    let text = fs::read_to_string(path)?;
    let mut v: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("invalid JSON {}", path.display()))?;
    let obj = v
        .as_object_mut()
        .with_context(|| format!("{} root is not an object", path.display()))?;
    obj.insert("version".into(), serde_json::Value::String(version.into()));
    if obj.contains_key("build") || build > 0 {
        obj.insert("build".into(), serde_json::Value::Number(build.into()));
    }
    let mut out = serde_json::to_string_pretty(&v)?;
    out.push('\n');
    fs::write(path, out)?;
    Ok(())
}

fn set_nsh_json_build(path: &Path, build: u64) -> Result<()> {
    let text = fs::read_to_string(path)?;
    if let Some(updated) = replace_top_level_json_u64(&text, "build", build) {
        fs::write(path, updated)?;
        return Ok(());
    }
    let mut v: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("invalid JSON {}", path.display()))?;
    let obj = v
        .as_object_mut()
        .with_context(|| format!("{} root is not an object", path.display()))?;
    obj.insert("build".into(), serde_json::Value::Number(build.into()));
    let mut out = serde_json::to_string_pretty(&v)?;
    out.push('\n');
    fs::write(path, out)?;
    Ok(())
}

fn replace_top_level_json_u64(text: &str, key: &str, new_val: u64) -> Option<String> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut depth = 0usize;

    let skip_ws = |idx: &mut usize| {
        while *idx < len && bytes[*idx].is_ascii_whitespace() {
            *idx += 1;
        }
    };

    let read_string = |idx: &mut usize| -> Option<String> {
        if *idx >= len || bytes[*idx] != b'"' {
            return None;
        }
        let start = *idx;
        *idx += 1;
        while *idx < len {
            match bytes[*idx] {
                b'\\' => {
                    *idx += 2;
                }
                b'"' => {
                    *idx += 1;
                    return serde_json::from_str::<String>(&text[start..*idx]).ok();
                }
                _ => {
                    *idx += 1;
                }
            }
        }
        None
    };

    while i < len {
        skip_ws(&mut i);
        if i >= len {
            break;
        }
        match bytes[i] {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.checked_sub(1)?;
                i += 1;
            }
            b'"' => {
                let s = read_string(&mut i)?;
                if depth == 1 {
                    let after_str = i;
                    skip_ws(&mut i);
                    if i < len && bytes[i] == b':' {
                        i += 1;
                        skip_ws(&mut i);
                        if s == key {
                            let num_start = i;
                            while i < len && bytes[i].is_ascii_digit() {
                                i += 1;
                            }
                            if i > num_start
                                && (i == len
                                    || matches!(
                                        bytes[i],
                                        b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n'
                                    ))
                            {
                                let mut out = String::with_capacity(text.len() + 4);
                                out.push_str(&text[..num_start]);
                                out.push_str(&new_val.to_string());
                                out.push_str(&text[i..]);
                                let parsed: serde_json::Value = serde_json::from_str(&out).ok()?;
                                if parsed.get(key).and_then(|v| v.as_u64()) == Some(new_val) {
                                    return Some(out);
                                }
                            }
                            return None;
                        }
                    } else {
                        i = after_str;
                    }
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    None
}

fn stamp_gpui(root: &Path, config: &Config) -> Result<Vec<PathBuf>> {
    let gpui = config.gpui()?;
    let mut changed = Vec::new();
    let cargo = root.join(&gpui.cargo_toml);
    stamp_cargo_toml(&cargo, &config.version, &mut changed)?;
    if let Some(info_plist) = &gpui.info_plist {
        let plist_path = root.join(info_plist);
        if plist_path.is_file() {
            write_plist_versions(&plist_path, &config.version, config.build)?;
            changed.push(plist_path);
        }
    }
    Ok(changed)
}

fn stamp_cargo_toml(cargo: &Path, version: &str, changed: &mut Vec<PathBuf>) -> Result<()> {
    let text = fs::read_to_string(cargo)
        .with_context(|| format!("missing Cargo.toml at {}", cargo.display()))?;
    let updated = set_cargo_version(&text, version)?;
    if updated != text {
        fs::write(cargo, updated)?;
        let cargo_buf = cargo.to_path_buf();
        if !changed.contains(&cargo_buf) {
            changed.push(cargo_buf);
        }
        if let Some(lock) = sync_cargo_lock(cargo)? {
            if !changed.contains(&lock) {
                changed.push(lock);
            }
        }
    }
    Ok(())
}

fn manifest_dir(cargo_toml: &Path) -> &Path {
    cargo_toml
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn has_ancestor_cargo_lock(start_dir: &Path) -> bool {
    let start = start_dir
        .canonicalize()
        .unwrap_or_else(|_| start_dir.to_path_buf());
    start
        .ancestors()
        .any(|dir| dir.join("Cargo.toml").is_file() && dir.join("Cargo.lock").is_file())
}

fn find_cargo_lock(cargo_toml: &Path) -> Result<Option<PathBuf>> {
    let manifest_path = cargo_toml
        .canonicalize()
        .unwrap_or_else(|_| cargo_toml.to_path_buf());
    let dir = manifest_dir(&manifest_path);

    let locate_res = Command::new("cargo")
        .args([
            "locate-project",
            "--workspace",
            "--message-format",
            "plain",
            "--manifest-path",
        ])
        .arg(&manifest_path)
        .current_dir(dir)
        .output();

    match locate_res {
        Ok(output) if output.status.success() => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let trimmed = stdout.trim();
            if !trimmed.is_empty() {
                let ws_manifest = PathBuf::from(trimmed);
                let lock = ws_manifest.parent().map(|p| p.join("Cargo.lock"));
                return Ok(lock
                    .filter(|p| p.is_file())
                    .map(|p| p.canonicalize().unwrap_or(p)));
            }
        }
        Ok(output) => {
            if has_ancestor_cargo_lock(dir) {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                bail!(
                    "failed to locate Cargo workspace for {}: {}",
                    cargo_toml.display(),
                    stderr
                );
            }
            return Ok(None);
        }
        Err(err) => {
            if has_ancestor_cargo_lock(dir) {
                return Err(err).with_context(|| {
                    format!(
                        "failed to spawn `cargo locate-project` for {}",
                        cargo_toml.display()
                    )
                });
            }
            return Ok(None);
        }
    }

    if has_ancestor_cargo_lock(dir) {
        bail!(
            "`cargo locate-project` returned empty output for {}",
            cargo_toml.display()
        );
    }
    Ok(None)
}

fn run_cargo_update_workspace(cargo_toml: &Path, offline: bool) -> Result<std::process::Output> {
    let dir = manifest_dir(cargo_toml);
    let mut cmd = Command::new("cargo");
    cmd.args(["update", "--workspace"]);
    if offline {
        cmd.arg("--offline");
    }
    cmd.arg("--manifest-path").arg(cargo_toml);
    cmd.current_dir(dir);
    cmd.output().with_context(|| {
        format!(
            "failed to run `cargo update --workspace` for {}",
            cargo_toml.display()
        )
    })
}

fn sync_cargo_lock(cargo_toml: &Path) -> Result<Option<PathBuf>> {
    let manifest_path = cargo_toml
        .canonicalize()
        .unwrap_or_else(|_| cargo_toml.to_path_buf());
    let Some(lock_path) = find_cargo_lock(&manifest_path)? else {
        return Ok(None);
    };
    let before = fs::read(&lock_path)
        .with_context(|| format!("failed to read {}", lock_path.display()))?;

    let mut output = run_cargo_update_workspace(&manifest_path, true)?;
    if !output.status.success() {
        output = run_cargo_update_workspace(&manifest_path, false)?;
    }
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        bail!(
            "failed to update {} via `cargo update --workspace`: {}",
            lock_path.display(),
            detail
        );
    }

    let after = fs::read(&lock_path)
        .with_context(|| format!("failed to read {}", lock_path.display()))?;
    Ok((after != before).then_some(lock_path))
}

fn stamp_native(root: &Path, config: &Config) -> Result<Vec<PathBuf>> {
    let yml = root.join("project.yml");
    if !yml.is_file() {
        bail!("native version stamping requires project.yml (XcodeGen)");
    }
    let text = fs::read_to_string(&yml)?;
    let mut updated = set_yaml_scalar(&text, "MARKETING_VERSION", &config.version)?;
    updated = set_yaml_scalar(
        &updated,
        "CURRENT_PROJECT_VERSION",
        &config.build.to_string(),
    )?;
    fs::write(&yml, updated)?;
    Ok(vec![yml])
}

pub fn write_plist_versions(path: &Path, version: &str, build: u64) -> Result<()> {
    let mut value =
        plist::Value::from_file(path).with_context(|| format!("read {}", path.display()))?;
    let dict = value
        .as_dictionary_mut()
        .context("Info.plist root is not a dict")?;
    dict.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String(version.to_string()),
    );
    if build > 0 {
        dict.insert(
            "CFBundleVersion".into(),
            plist::Value::String(build.to_string()),
        );
    }
    value
        .to_file_xml(path)
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

pub fn write_plist_build(path: &Path, build: u64) -> Result<()> {
    let mut value =
        plist::Value::from_file(path).with_context(|| format!("read {}", path.display()))?;
    let dict = value
        .as_dictionary_mut()
        .context("Info.plist root is not a dict")?;
    dict.insert(
        "CFBundleVersion".into(),
        plist::Value::String(build.to_string()),
    );
    value
        .to_file_xml(path)
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

pub fn set_cargo_version(text: &str, version: &str) -> Result<String> {
    for section in ["[workspace.package]", "[package]"] {
        if let Some(updated) = replace_in_section(text, section, "version", version) {
            return Ok(updated);
        }
    }
    bail!("Cargo.toml has no [workspace.package] or [package] version field")
}

fn replace_in_section(text: &str, header: &str, key: &str, value: &str) -> Option<String> {
    let start = text.find(header)?;
    let after = start + header.len();
    let end = text[after..]
        .find("\n[")
        .map(|i| after + i)
        .unwrap_or(text.len());
    let section = &text[start..end];
    let pattern = format!("{key} = \"");
    let rel = section.find(&pattern)?;
    let value_start = rel + pattern.len();
    let rest = &section[value_start..];
    let value_end = rest.find('"')?;
    let abs_start = start + value_start;
    let abs_end = abs_start + value_end;
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..abs_start]);
    out.push_str(value);
    out.push_str(&text[abs_end..]);
    Some(out)
}

fn set_yaml_scalar(text: &str, key: &str, value: &str) -> Result<String> {
    let needle = format!("{key}:");
    let mut found = false;
    let mut lines = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix(&needle) {
            let indent_len = line.len() - trimmed.len();
            let indent = &line[..indent_len];
            let quote = if rest.trim().starts_with('"') {
                "\""
            } else {
                ""
            };
            lines.push(format!("{indent}{key}: {quote}{value}{quote}"));
            found = true;
        } else {
            lines.push(line.to_string());
        }
    }
    if !found {
        bail!("project.yml has no {key}");
    }
    let mut out = lines.join("\n");
    if text.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{GpuiConfig, NshConfig};
    use tempfile::tempdir;

    #[test]
    fn cargo_workspace_package_version() {
        let text = "[workspace]\n\n[workspace.package]\nversion = \"1.0.1\"\nedition = \"2021\"\n\n[dependencies]\nrkyv = { version = \"0.8\" }\n";
        let out = set_cargo_version(text, "1.0.2").unwrap();
        assert!(out.contains("version = \"1.0.2\""));
        assert!(out.contains("rkyv = { version = \"0.8\" }"));
        assert!(out.contains("edition = \"2021\""));
    }

    #[test]
    fn yaml_marketing_version() {
        let text = "settings:\n  base:\n    MARKETING_VERSION: \"1.1.2\"\n    CURRENT_PROJECT_VERSION: \"4\"\n";
        let out = set_yaml_scalar(text, "MARKETING_VERSION", "1.1.3").unwrap();
        let out = set_yaml_scalar(&out, "CURRENT_PROJECT_VERSION", "5").unwrap();
        assert!(out.contains("MARKETING_VERSION: \"1.1.3\""));
        assert!(out.contains("CURRENT_PROJECT_VERSION: \"5\""));
    }

    fn generate_lockfile(dir: &Path) {
        let output = Command::new("cargo")
            .args(["generate-lockfile", "--offline"])
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "cargo generate-lockfile failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn lockfile_package_version(lock_path: &Path, package_name: &str) -> String {
        let text = fs::read_to_string(lock_path).unwrap();
        let doc: toml::Value = toml::from_str(&text).unwrap();
        doc["package"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"].as_str() == Some(package_name))
            .unwrap()["version"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn stamp_gpui_works_without_info_plist() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        let cfg = Config {
            kind: Kind::Gpui,
            team_id: String::new(),
            bundle_id: "com.demo.app".into(),
            product_name: "demo".into(),
            version: "0.2.0".into(),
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
        };
        let changed = stamp(dir.path(), &cfg).unwrap();
        assert_eq!(changed, vec![dir.path().join("Cargo.toml")]);
        assert!(!dir.path().join("Cargo.lock").exists());
        let updated = fs::read_to_string(dir.path().join("Cargo.toml")).unwrap();
        assert!(updated.contains("version = \"0.2.0\""));
    }

    #[test]
    fn stamp_nsh_updates_cargo_toml_and_nsh_json() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"my-nsh\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("nsh.json"),
            "{\"name\":\"MyNsh\",\"id\":\"com.example.nsh\",\"version\":\"0.1.0\",\"build\":1}\n",
        )
        .unwrap();
        let cfg = Config {
            kind: Kind::Nsh,
            team_id: String::new(),
            bundle_id: "com.example.nsh".into(),
            product_name: "MyNsh".into(),
            version: "0.2.0".into(),
            build: 2,
            gpui: None,
            nsh: Some(NshConfig {
                nsh_json: Some("nsh.json".into()),
                cargo_toml: Some("Cargo.toml".into()),
                entitlements: None,
                has_updater: false,
                updater_github: None,
            }),
            native: None,
        };
        let changed = stamp(dir.path(), &cfg).unwrap();
        assert_eq!(changed.len(), 2);
        assert!(!dir.path().join("Cargo.lock").exists());
        let cargo = fs::read_to_string(dir.path().join("Cargo.toml")).unwrap();
        assert!(cargo.contains("version = \"0.2.0\""));
        let json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.path().join("nsh.json")).unwrap())
                .unwrap();
        assert_eq!(json["version"], "0.2.0");
        assert_eq!(json["build"], 2);
    }

    #[test]
    fn stamp_gpui_updates_cargo_lock() {
        let dir = tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        generate_lockfile(&root);
        assert_eq!(
            lockfile_package_version(&root.join("Cargo.lock"), "demo"),
            "0.1.0"
        );

        let cfg = Config {
            kind: Kind::Gpui,
            team_id: String::new(),
            bundle_id: "com.demo.app".into(),
            product_name: "demo".into(),
            version: "0.2.0".into(),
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
        };
        let changed = stamp(&root, &cfg).unwrap();
        assert!(changed.contains(&root.join("Cargo.toml")));
        assert!(changed.contains(&root.join("Cargo.lock")));
        assert_eq!(
            lockfile_package_version(&root.join("Cargo.lock"), "demo"),
            "0.2.0"
        );
    }

    #[test]
    fn stamp_workspace_updates_all_inherited_members_in_cargo_lock() {
        let dir = tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("crates/core/src")).unwrap();
        fs::create_dir_all(root.join("crates/app/src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/core\", \"crates/app\"]\nresolver = \"2\"\n\n[workspace.package]\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/core/Cargo.toml"),
            "[package]\nname = \"demo-core\"\nversion.workspace = true\nedition.workspace = true\n",
        )
        .unwrap();
        fs::write(root.join("crates/core/src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(
            root.join("crates/app/Cargo.toml"),
            "[package]\nname = \"demo-app\"\nversion.workspace = true\nedition.workspace = true\n\n[dependencies]\ndemo-core = { path = \"../core\" }\n",
        )
        .unwrap();
        fs::write(
            root.join("crates/app/src/main.rs"),
            "fn main() { demo_core::ok(); }\n",
        )
        .unwrap();
        generate_lockfile(&root);

        let cfg = Config {
            kind: Kind::Gpui,
            team_id: String::new(),
            bundle_id: "com.demo.app".into(),
            product_name: "demo-app".into(),
            version: "0.2.0".into(),
            build: 1,
            gpui: Some(GpuiConfig {
                bin: "demo-app".into(),
                package: Some("demo-app".into()),
                cargo_toml: "Cargo.toml".into(),
                info_plist: None,
                icon: None,
                entitlements: None,
            }),
            nsh: None,
            native: None,
        };
        let changed = stamp(&root, &cfg).unwrap();
        assert!(changed.contains(&root.join("Cargo.toml")));
        assert!(changed.contains(&root.join("Cargo.lock")));
        assert_eq!(
            lockfile_package_version(&root.join("Cargo.lock"), "demo-core"),
            "0.2.0"
        );
        assert_eq!(
            lockfile_package_version(&root.join("Cargo.lock"), "demo-app"),
            "0.2.0"
        );
    }

    #[test]
    fn stamp_workspace_member_updates_ancestor_cargo_lock() {
        let dir = tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let app_dir = root.join("crates/app");
        fs::create_dir_all(app_dir.join("src")).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/app\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        fs::write(
            app_dir.join("Cargo.toml"),
            "[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(app_dir.join("src/main.rs"), "fn main() {}\n").unwrap();
        generate_lockfile(&root);

        let cfg = Config {
            kind: Kind::Gpui,
            team_id: String::new(),
            bundle_id: "com.demo.app".into(),
            product_name: "demo-app".into(),
            version: "0.2.0".into(),
            build: 1,
            gpui: Some(GpuiConfig {
                bin: "demo-app".into(),
                package: None,
                cargo_toml: "Cargo.toml".into(),
                info_plist: None,
                icon: None,
                entitlements: None,
            }),
            nsh: None,
            native: None,
        };
        let changed = stamp(&app_dir, &cfg).unwrap();
        assert!(changed.contains(&app_dir.join("Cargo.toml")));
        assert!(changed.contains(&root.join("Cargo.lock")));
        assert!(!app_dir.join("Cargo.lock").exists());
        assert_eq!(
            lockfile_package_version(&root.join("Cargo.lock"), "demo-app"),
            "0.2.0"
        );
    }

    #[test]
    fn stamp_nsh_updates_subdir_cargo_lock() {
        let dir = tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let rust_dir = root.join("rust");
        fs::create_dir_all(rust_dir.join("src")).unwrap();
        fs::write(
            rust_dir.join("Cargo.toml"),
            "[package]\nname = \"my-nsh\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(rust_dir.join("src/lib.rs"), "pub fn hello() {}\n").unwrap();
        fs::write(
            root.join("nsh.json"),
            "{\"name\":\"MyNsh\",\"id\":\"com.example.nsh\",\"rust\":\"rust\",\"version\":\"0.1.0\",\"build\":1}\n",
        )
        .unwrap();
        generate_lockfile(&rust_dir);

        let cfg = Config {
            kind: Kind::Nsh,
            team_id: String::new(),
            bundle_id: "com.example.nsh".into(),
            product_name: "MyNsh".into(),
            version: "0.2.0".into(),
            build: 2,
            gpui: None,
            nsh: Some(NshConfig {
                nsh_json: Some("nsh.json".into()),
                cargo_toml: Some("rust/Cargo.toml".into()),
                entitlements: None,
                has_updater: false,
                updater_github: None,
            }),
            native: None,
        };
        let changed = stamp(&root, &cfg).unwrap();
        assert!(changed.contains(&rust_dir.join("Cargo.toml")));
        assert!(changed.contains(&rust_dir.join("Cargo.lock")));
        assert!(changed.contains(&root.join("nsh.json")));
        assert_eq!(
            lockfile_package_version(&rust_dir.join("Cargo.lock"), "my-nsh"),
            "0.2.0"
        );
    }

    #[test]
    fn stamp_build_nsh_preserves_formatting_and_updates_extensions() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let orig_nsh = "{\n  \"name\": \"Stranger\",\n  \"id\": \"io.augite.stranger\",\n  \"version\": \"1.0.0\",\n  \"build\": 1,\n  \"nested\": { \"build\": 99 }\n}\n";
        fs::write(root.join("nsh.json"), orig_nsh).unwrap();
        fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"stranger\"\nversion = \"1.0.0\"\n",
        )
        .unwrap();
        fs::write(
            root.join("apple-ship.toml"),
            "[[extensions]]\nbundle_id = \"io.augite.stranger.PacketTunnel\"\ninfo_plists = [\"ext/Info.plist\"]\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("ext")).unwrap();
        let orig_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleShortVersionString</key><string>1.0.0</string>
<key>CFBundleVersion</key><string>1</string>
</dict></plist>"#;
        fs::write(root.join("ext/Info.plist"), orig_plist).unwrap();

        let cfg = Config {
            kind: Kind::Nsh,
            team_id: String::new(),
            bundle_id: "io.augite.stranger".into(),
            product_name: "Stranger".into(),
            version: "1.0.0".into(),
            build: 2,
            gpui: None,
            nsh: Some(NshConfig {
                nsh_json: Some("nsh.json".into()),
                cargo_toml: Some("Cargo.toml".into()),
                entitlements: None,
                has_updater: false,
                updater_github: None,
            }),
            native: None,
        };

        let (changed, backup) = stamp_build_with_backup(root, &cfg).unwrap();
        assert_eq!(
            changed,
            vec![root.join("nsh.json"), root.join("ext/Info.plist")]
        );
        let updated_nsh = fs::read_to_string(root.join("nsh.json")).unwrap();
        assert_eq!(
            updated_nsh,
            "{\n  \"name\": \"Stranger\",\n  \"id\": \"io.augite.stranger\",\n  \"version\": \"1.0.0\",\n  \"build\": 2,\n  \"nested\": { \"build\": 99 }\n}\n"
        );
        let ext_plist = plist::Value::from_file(root.join("ext/Info.plist")).unwrap();
        let dict = ext_plist.as_dictionary().unwrap();
        assert_eq!(
            dict.get("CFBundleShortVersionString")
                .and_then(|v| v.as_string()),
            Some("1.0.0")
        );
        assert_eq!(
            dict.get("CFBundleVersion").and_then(|v| v.as_string()),
            Some("2")
        );

        backup.restore().unwrap();
        assert_eq!(fs::read_to_string(root.join("nsh.json")).unwrap(), orig_nsh);
        assert_eq!(
            fs::read_to_string(root.join("ext/Info.plist")).unwrap(),
            orig_plist
        );
    }

    #[test]
    fn stamp_build_nsh_inserts_missing_build_key() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join("nsh.json"),
            "{\"name\":\"Demo\",\"id\":\"com.example.demo\",\"version\":\"1.0.0\"}\n",
        )
        .unwrap();
        let cfg = Config {
            kind: Kind::Nsh,
            team_id: String::new(),
            bundle_id: "com.example.demo".into(),
            product_name: "Demo".into(),
            version: "1.0.0".into(),
            build: 1,
            gpui: None,
            nsh: Some(NshConfig {
                nsh_json: Some("nsh.json".into()),
                cargo_toml: None,
                entitlements: None,
                has_updater: false,
                updater_github: None,
            }),
            native: None,
        };
        let (changed, _backup) = stamp_build_with_backup(root, &cfg).unwrap();
        assert_eq!(changed, vec![root.join("nsh.json")]);
        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(root.join("nsh.json")).unwrap()).unwrap();
        assert_eq!(parsed["build"], 1);
        assert_eq!(parsed["version"], "1.0.0");
    }

    #[test]
    fn stamp_build_native_updates_only_project_version() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let orig = "settings:\n  base:\n    MARKETING_VERSION: \"1.0.0\"\n    CURRENT_PROJECT_VERSION: \"3\"\n";
        fs::write(root.join("project.yml"), orig).unwrap();
        let cfg = Config {
            kind: Kind::Native,
            team_id: String::new(),
            bundle_id: "com.example.native".into(),
            product_name: "Demo".into(),
            version: "1.0.0".into(),
            build: 4,
            gpui: None,
            nsh: None,
            native: Some(crate::config::NativeConfig {
                project: None,
                workspace: None,
                scheme: "Demo".into(),
            }),
        };
        let (changed, backup) = stamp_build_with_backup(root, &cfg).unwrap();
        assert_eq!(changed, vec![root.join("project.yml")]);
        let updated = fs::read_to_string(root.join("project.yml")).unwrap();
        assert!(updated.contains("MARKETING_VERSION: \"1.0.0\""));
        assert!(updated.contains("CURRENT_PROJECT_VERSION: \"4\""));

        backup.restore().unwrap();
        assert_eq!(fs::read_to_string(root.join("project.yml")).unwrap(), orig);
    }
}
