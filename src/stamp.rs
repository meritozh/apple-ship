use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::config::Config;
use crate::policy::Kind;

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

fn stamp_nsh(root: &Path, config: &Config) -> Result<Vec<PathBuf>> {
    let nsh = config.nsh()?;
    let mut changed = Vec::new();
    if let Some(rel) = &nsh.cargo_toml {
        let cargo = root.join(rel);
        if cargo.is_file() {
            let text = fs::read_to_string(&cargo)
                .with_context(|| format!("missing Cargo.toml at {}", cargo.display()))?;
            let updated = set_cargo_version(&text, &config.version)?;
            if updated != text {
                fs::write(&cargo, updated)?;
                changed.push(cargo);
            }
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

fn stamp_gpui(root: &Path, config: &Config) -> Result<Vec<PathBuf>> {
    let gpui = config.gpui()?;
    let mut changed = Vec::new();
    let cargo = root.join(&gpui.cargo_toml);
    let text = fs::read_to_string(&cargo)
        .with_context(|| format!("missing Cargo.toml at {}", cargo.display()))?;
    let updated = set_cargo_version(&text, &config.version)?;
    if updated != text {
        fs::write(&cargo, updated)?;
        changed.push(cargo);
    }
    if let Some(info_plist) = &gpui.info_plist {
        let plist_path = root.join(info_plist);
        if plist_path.is_file() {
            write_plist_versions(&plist_path, &config.version, config.build)?;
            changed.push(plist_path);
        }
    }
    Ok(changed)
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
        let cargo = fs::read_to_string(dir.path().join("Cargo.toml")).unwrap();
        assert!(cargo.contains("version = \"0.2.0\""));
        let json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.path().join("nsh.json")).unwrap())
                .unwrap();
        assert_eq!(json["version"], "0.2.0");
        assert_eq!(json["build"], 2);
    }
}
