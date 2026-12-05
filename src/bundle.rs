use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::config::{Config, NativeConfig};
use crate::macos::{self, codesign_path, create_dmg, find_identity, notarize, staple};
use crate::policy::{Channel, Kind};
use crate::stamp;

pub fn ship_developer_id(root: &Path, config: &Config) -> Result<PathBuf> {
    match config.kind {
        Kind::Gpui => ship_gpui(root, config),
        Kind::Nsh => ship_nsh(root, config),
        Kind::Native => ship_native(root, config),
    }
}

pub fn warm_cache(root: &Path, config: &Config) -> Result<()> {
    match config.kind {
        Kind::Gpui => {
            build_gpui(root, config)?;
            Ok(())
        }
        Kind::Nsh => {
            let out_dir = root.join("target/apple-ship");
            let nsh_out = out_dir.join("nsh-out");
            build_nsh(root, &nsh_out)?;
            if out_dir.exists() {
                let _ = fs::remove_dir_all(&out_dir);
            }
            Ok(())
        }
        Kind::Native => Ok(()),
    }
}

fn build_nsh(root: &Path, nsh_out: &Path) -> Result<()> {
    if nsh_out.exists() {
        fs::remove_dir_all(nsh_out)?;
    }
    fs::create_dir_all(nsh_out)?;

    let status = Command::new("nsh")
        .args(["package", "--target", "macos", "--out"])
        .arg(nsh_out)
        .current_dir(root)
        .status()
        .context("nsh package --target macos")?;
    if !status.success() {
        bail!("nsh package --target macos failed");
    }
    Ok(())
}

fn ship_nsh(root: &Path, config: &Config) -> Result<PathBuf> {
    let nsh = config.nsh()?;
    let out_dir = root.join("target/apple-ship");
    let nsh_out = out_dir.join("nsh-out");
    build_nsh(root, &nsh_out)?;

    let app = find_app_recursive(&nsh_out)
        .or_else(|_| find_app_recursive(&root.join(".nsh/out")))
        .or_else(|_| find_app_recursive(&root.join("dist")))?;

    let plist_path = app.join("Contents/Info.plist");
    if plist_path.is_file() {
        stamp::write_plist_versions(&plist_path, &config.version, config.build)?;
    }

    let identity = find_identity(Channel::DeveloperId, &config.team_id)?;
    let entitlements = entitlements_path(root, &out_dir, nsh.entitlements.as_deref())?;

    let frameworks_dir = app.join("Contents/Frameworks");
    if frameworks_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&frameworks_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let ext = path.extension().and_then(|e| e.to_str());
                if matches!(ext, Some("framework" | "dylib" | "so")) {
                    codesign_path(&identity, &path, None, true)?;
                }
            }
        }
    }

    if let Ok(executable) = executable_name(&plist_path) {
        let bin_path = app.join("Contents/MacOS").join(&executable);
        if bin_path.is_file() {
            codesign_path(&identity, &bin_path, Some(&entitlements), true)?;
        }
    }
    codesign_path(&identity, &app, Some(&entitlements), true)?;

    let dmg = out_dir.join(format!("{}.dmg", config.product_name));
    create_dmg(&app, &dmg, &config.product_name)?;
    codesign_path(&identity, &dmg, None, false)?;
    notarize(&dmg, &config.team_id)?;
    staple(&dmg)?;
    Ok(dmg)
}

fn find_app_recursive(dir: &Path) -> Result<PathBuf> {
    fn rec(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("app") {
                out.push(path);
            } else if path.is_dir() {
                rec(&path, out);
            }
        }
    }
    let mut apps = Vec::new();
    rec(dir, &mut apps);
    apps.sort();
    apps.into_iter()
        .next()
        .with_context(|| format!("nsh package produced no .app under {}", dir.display()))
}

fn build_gpui(root: &Path, config: &Config) -> Result<PathBuf> {
    let gpui = config.gpui()?;
    let mut build = Command::new("cargo");
    build.arg("build").arg("--release").current_dir(root);
    if let Some(package) = &gpui.package {
        build.arg("-p").arg(package);
    }
    build.arg("--bin").arg(&gpui.bin);
    let status = build.status().context("cargo build")?;
    if !status.success() {
        bail!("cargo build --release failed");
    }
    let bin_path = root.join("target/release").join(&gpui.bin);
    if !bin_path.is_file() {
        bail!("release binary not found at {}", bin_path.display());
    }
    Ok(bin_path)
}

fn ship_gpui(root: &Path, config: &Config) -> Result<PathBuf> {
    let gpui = config.gpui()?;
    let bin_path = build_gpui(root, config)?;

    let out_dir = root.join("target/apple-ship");
    fs::create_dir_all(&out_dir)?;
    let app = out_dir.join(format!("{}.app", config.product_name));
    let executable = assemble_gpui_app(root, config, &bin_path, &app)?;

    let identity = find_identity(Channel::DeveloperId, &config.team_id)?;
    let entitlements = entitlements_path(root, &out_dir, gpui.entitlements.as_deref())?;
    codesign_path(
        &identity,
        &app.join("Contents/MacOS").join(&executable),
        Some(&entitlements),
        true,
    )?;
    codesign_path(&identity, &app, Some(&entitlements), true)?;

    let dmg = out_dir.join(format!("{}.dmg", config.product_name));
    create_dmg(&app, &dmg, &config.product_name)?;
    codesign_path(&identity, &dmg, None, false)?;
    notarize(&dmg, &config.team_id)?;
    staple(&dmg)?;
    Ok(dmg)
}

fn assemble_gpui_app(root: &Path, config: &Config, bin: &Path, dest: &Path) -> Result<String> {
    let gpui = config.gpui()?;
    if dest.exists() {
        fs::remove_dir_all(dest)?;
    }
    let macos = dest.join("Contents/MacOS");
    let resources = dest.join("Contents/Resources");
    fs::create_dir_all(&macos)?;
    fs::create_dir_all(&resources)?;

    let dest_plist = dest.join("Contents/Info.plist");
    let icon_src = gpui
        .icon
        .as_ref()
        .map(|rel| root.join(rel))
        .filter(|p| p.is_file());

    let executable = if let Some(info_plist) = &gpui.info_plist {
        let plist_src = root.join(info_plist);
        fs::copy(&plist_src, &dest_plist)
            .with_context(|| format!("copy {}", plist_src.display()))?;
        stamp::write_plist_versions(&dest_plist, &config.version, config.build)?;
        executable_name(&dest_plist).unwrap_or_else(|_| gpui.bin.clone())
    } else {
        let icon_name = icon_src
            .as_deref()
            .and_then(|p| p.file_stem())
            .and_then(|s| s.to_str());
        write_generated_plist(&dest_plist, config, &gpui.bin, icon_name)?;
        gpui.bin.clone()
    };

    let dest_bin = macos.join(&executable);
    fs::copy(bin, &dest_bin)?;
    let mut perms = fs::metadata(&dest_bin)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&dest_bin, perms)?;

    if let Some(icon) = &gpui.icon {
        let src = root.join(icon);
        if src.is_file() {
            let name = icon_dest_name(&dest_plist, &src);
            fs::copy(&src, resources.join(name))?;
        } else {
            eprintln!("warning: icon {} missing", src.display());
        }
    }
    Ok(executable)
}

fn write_generated_plist(
    dest: &Path,
    config: &Config,
    executable: &str,
    icon_name: Option<&str>,
) -> Result<()> {
    let build_version = macos::env_nonempty("GITHUB_RUN_NUMBER")
        .or_else(|| (config.build > 0).then(|| config.build.to_string()))
        .unwrap_or_else(|| config.version.clone());

    let mut dict = plist::Dictionary::new();
    dict.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String(config.bundle_id.clone()),
    );
    dict.insert(
        "CFBundleName".into(),
        plist::Value::String(config.product_name.clone()),
    );
    dict.insert(
        "CFBundleDisplayName".into(),
        plist::Value::String(config.product_name.clone()),
    );
    dict.insert(
        "CFBundleExecutable".into(),
        plist::Value::String(executable.to_string()),
    );
    dict.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String(config.version.clone()),
    );
    dict.insert(
        "CFBundleVersion".into(),
        plist::Value::String(build_version),
    );
    dict.insert(
        "CFBundlePackageType".into(),
        plist::Value::String("APPL".into()),
    );
    dict.insert(
        "LSMinimumSystemVersion".into(),
        plist::Value::String("13.0".into()),
    );
    dict.insert(
        "NSHighResolutionCapable".into(),
        plist::Value::Boolean(true),
    );
    if let Some(icon) = icon_name {
        dict.insert(
            "CFBundleIconFile".into(),
            plist::Value::String(icon.to_string()),
        );
    }
    plist::Value::Dictionary(dict)
        .to_file_xml(dest)
        .with_context(|| format!("write generated Info.plist {}", dest.display()))?;
    Ok(())
}

fn executable_name(plist_path: &Path) -> Result<String> {
    let value = plist::Value::from_file(plist_path)?;
    let dict = value
        .as_dictionary()
        .context("Info.plist root is not a dict")?;
    dict.get("CFBundleExecutable")
        .and_then(|v| v.as_string())
        .map(|s| s.to_string())
        .context("Info.plist missing CFBundleExecutable")
}

fn icon_dest_name(plist_path: &Path, icon: &Path) -> String {
    let fallback = icon.file_name().unwrap().to_string_lossy().into_owned();
    let Ok(value) = plist::Value::from_file(plist_path) else {
        return fallback;
    };
    let Some(dict) = value.as_dictionary() else {
        return fallback;
    };
    match dict
        .get("CFBundleIconFile")
        .and_then(|v| v.as_string())
        .map(|s| s.to_string())
    {
        Some(name) if name.ends_with(".icns") => name,
        Some(name) => format!("{name}.icns"),
        None => fallback,
    }
}

fn entitlements_path(root: &Path, out_dir: &Path, configured: Option<&str>) -> Result<PathBuf> {
    if let Some(rel) = configured {
        let path = root.join(rel);
        if path.is_file() {
            return Ok(path);
        }
        bail!("entitlements file not found: {}", path.display());
    }
    let repo_entitlements = root.join("packaging/developer-id.entitlements");
    if repo_entitlements.is_file() {
        return Ok(repo_entitlements);
    }
    let path = out_dir.join("developer-id.entitlements");
    fs::create_dir_all(out_dir)?;
    fs::write(&path, macos::default_entitlements())?;
    Ok(path)
}

fn ship_native(root: &Path, config: &Config) -> Result<PathBuf> {
    let native = config.native()?;
    let archive = root.join("build/apple-ship.xcarchive");
    if archive.exists() {
        fs::remove_dir_all(&archive)?;
    }
    let mut archive_cmd = Command::new("xcodebuild");
    archive_cmd
        .arg("archive")
        .arg("-scheme")
        .arg(&native.scheme)
        .arg("-configuration")
        .arg("Release")
        .arg("-archivePath")
        .arg(&archive)
        .arg("-destination")
        .arg("generic/platform=macOS")
        .arg(format!("DEVELOPMENT_TEAM={}", config.team_id));
    add_project_args(&mut archive_cmd, root, native);
    let status = archive_cmd.current_dir(root).status()?;
    if !status.success() {
        bail!("xcodebuild archive failed");
    }

    let export_dir = root.join("build/apple-ship-export");
    if export_dir.exists() {
        fs::remove_dir_all(&export_dir)?;
    }
    fs::create_dir_all(&export_dir)?;
    let plist_path = root.join("build/ExportOptions-developer-id.plist");
    fs::write(
        &plist_path,
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key>
    <string>developer-id</string>
    <key>teamID</key>
    <string>{}</string>
    <key>signingStyle</key>
    <string>automatic</string>
</dict>
</plist>
"#,
            config.team_id
        ),
    )?;
    let status = Command::new("xcodebuild")
        .args([
            "-exportArchive",
            "-archivePath",
            &archive.to_string_lossy(),
            "-exportPath",
            &export_dir.to_string_lossy(),
            "-exportOptionsPlist",
            &plist_path.to_string_lossy(),
        ])
        .current_dir(root)
        .status()?;
    if !status.success() {
        bail!("xcodebuild -exportArchive failed");
    }

    let app = find_app(&export_dir)?;
    let out_dir = root.join("target/apple-ship");
    fs::create_dir_all(&out_dir)?;
    let dmg = out_dir.join(format!("{}.dmg", config.product_name));
    create_dmg(&app, &dmg, &config.product_name)?;
    let identity = find_identity(Channel::DeveloperId, &config.team_id)?;
    codesign_path(&identity, &dmg, None, false)?;
    notarize(&dmg, &config.team_id)?;
    staple(&dmg)?;
    Ok(dmg)
}

fn add_project_args(cmd: &mut Command, root: &Path, native: &NativeConfig) {
    if let Some(ws) = &native.workspace {
        cmd.arg("-workspace").arg(root.join(ws));
    } else if let Some(proj) = &native.project {
        cmd.arg("-project").arg(root.join(proj));
    }
}

fn find_app(dir: &Path) -> Result<PathBuf> {
    let mut apps = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("app") {
                apps.push(path);
            }
        }
    }
    apps.into_iter()
        .next()
        .with_context(|| format!("export produced no .app in {}", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GpuiConfig;
    use crate::policy::Kind;
    use tempfile::tempdir;

    #[test]
    fn assembles_gpui_bundle_with_existing_plist() {
        let dir = tempdir().unwrap();
        let plist = dir.path().join("Info.plist");
        fs::write(
            &plist,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>demo</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>CFBundleIdentifier</key><string>com.demo.app</string>
</dict></plist>"#,
        )
        .unwrap();
        let bin = dir.path().join("demo");
        fs::write(&bin, b"fake").unwrap();
        let cfg = Config {
            kind: Kind::Gpui,
            team_id: "N59353RP3W".into(),
            bundle_id: "com.demo.app".into(),
            product_name: "demo".into(),
            version: "0.3.0".into(),
            build: 1,
            gpui: Some(GpuiConfig {
                bin: "demo".into(),
                package: None,
                cargo_toml: "Cargo.toml".into(),
                info_plist: Some("Info.plist".into()),
                icon: None,
                entitlements: None,
            }),
            nsh: None,
            native: None,
        };
        let app = dir.path().join("demo.app");
        let exec = assemble_gpui_app(dir.path(), &cfg, &bin, &app).unwrap();
        assert_eq!(exec, "demo");
        assert!(app.join("Contents/MacOS/demo").is_file());
        let written = plist::Value::from_file(app.join("Contents/Info.plist")).unwrap();
        let dict = written.as_dictionary().unwrap();
        assert_eq!(
            dict.get("CFBundleShortVersionString")
                .and_then(|v| v.as_string()),
            Some("0.3.0")
        );
    }

    #[test]
    fn assembles_gpui_bundle_generating_plist_when_missing() {
        let dir = tempdir().unwrap();
        let bin = dir.path().join("demo");
        fs::write(&bin, b"fake").unwrap();
        let icon = dir.path().join("AppIcon.icns");
        fs::write(&icon, b"icns").unwrap();
        let cfg = Config {
            kind: Kind::Gpui,
            team_id: "N59353RP3W".into(),
            bundle_id: "com.demo.app".into(),
            product_name: "demo".into(),
            version: "1.4.2".into(),
            build: 0,
            gpui: Some(GpuiConfig {
                bin: "demo".into(),
                package: None,
                cargo_toml: "Cargo.toml".into(),
                info_plist: None,
                icon: Some("AppIcon.icns".into()),
                entitlements: None,
            }),
            nsh: None,
            native: None,
        };
        let app = dir.path().join("demo.app");
        let exec = assemble_gpui_app(dir.path(), &cfg, &bin, &app).unwrap();
        assert_eq!(exec, "demo");
        assert!(app.join("Contents/MacOS/demo").is_file());
        assert!(app.join("Contents/Resources/AppIcon.icns").is_file());
        let written = plist::Value::from_file(app.join("Contents/Info.plist")).unwrap();
        let dict = written.as_dictionary().unwrap();
        assert_eq!(
            dict.get("CFBundleIdentifier").and_then(|v| v.as_string()),
            Some("com.demo.app")
        );
        assert_eq!(
            dict.get("CFBundleShortVersionString")
                .and_then(|v| v.as_string()),
            Some("1.4.2")
        );
        assert_eq!(
            dict.get("CFBundleExecutable").and_then(|v| v.as_string()),
            Some("demo")
        );
        assert_eq!(
            dict.get("CFBundleIconFile").and_then(|v| v.as_string()),
            Some("AppIcon")
        );
    }
}
