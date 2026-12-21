use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::macos;
use crate::manifest::ResolvedAsset;
use crate::policy::Platform;

pub struct EmbeddedAsset {
    pub dest: PathBuf,
    pub entitlements: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MachoKind {
    Executable,
    Library,
}

pub fn embed_bundle_assets(
    app: &Path,
    root: &Path,
    platform: Platform,
    assets: &[ResolvedAsset],
) -> Result<Vec<EmbeddedAsset>> {
    if assets.is_empty() {
        return Ok(Vec::new());
    }
    let base_dir = match platform {
        Platform::MacOs => app.join("Contents/Resources"),
        Platform::Ios => app.to_path_buf(),
    };
    fs::create_dir_all(&base_dir)
        .with_context(|| format!("create bundle resources dir {}", base_dir.display()))?;

    let mut embedded = Vec::with_capacity(assets.len());
    for asset in assets {
        let src = if asset.src.is_absolute() {
            asset.src.clone()
        } else {
            root.join(&asset.src)
        };
        let src_meta = fs::metadata(&src).with_context(|| {
            format!(
                "embedded asset source not found: {} (configured in apple-ship.toml [assets])",
                src.display()
            )
        })?;
        let dest = base_dir.join(&asset.dest);
        remove_existing_path(&dest)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create parent dir {}", parent.display()))?;
        }
        if src_meta.is_dir() {
            copy_dir_recursive(&src, &dest)?;
        } else if src_meta.is_file() {
            copy_file_preserving_mode(&src, &dest)?;
        } else {
            bail!(
                "unsupported embedded asset source type (expected file or directory): {}",
                src.display()
            );
        }

        clear_extended_attributes(&dest)?;

        let dest_rel = match platform {
            Platform::MacOs => Path::new("Contents/Resources").join(&asset.dest),
            Platform::Ios => asset.dest.clone(),
        };
        println!("asset     {} -> {}", asset.src.display(), dest_rel.display());

        let entitlements = asset
            .entitlements
            .as_ref()
            .map(|p| if p.is_absolute() { p.clone() } else { root.join(p) });
        embedded.push(EmbeddedAsset { dest, entitlements });
    }
    Ok(embedded)
}

pub fn sign_embedded_assets(
    embedded: &[EmbeddedAsset],
    identity: &str,
    app_entitlements: Option<&Path>,
    hardened: bool,
    is_app_store: bool,
    keychain: Option<&Path>,
) -> Result<()> {
    if embedded.is_empty() {
        return Ok(());
    }

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_dir =
        std::env::temp_dir().join(format!("apple-ship-asset-ent-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&tmp_dir)?;

    let res = (|| -> Result<()> {
        let derived_ent_path = tmp_dir.join("helper.entitlements");
        let has_derived_ent = if hardened || is_app_store {
            write_helper_entitlements(app_entitlements, is_app_store, &derived_ent_path)?
        } else {
            false
        };

        for item in embedded {
            let mut libraries = Vec::new();
            let mut executables = Vec::new();
            let mut nested_bundles = Vec::new();
            collect_signable_items(&item.dest, &mut libraries, &mut executables, &mut nested_bundles)?;

            sort_deepest_first(&mut libraries);
            sort_deepest_first(&mut executables);
            sort_deepest_first(&mut nested_bundles);

            let total = libraries.len() + executables.len() + nested_bundles.len();
            if total == 0 {
                continue;
            }

            for path in libraries.iter().chain(executables.iter()) {
                ensure_owner_writable(path)?;
            }

            let exec_entitlements = match &item.entitlements {
                Some(path) => {
                    if !path.is_file() {
                        bail!(
                            "embedded asset entitlements file not found: {}",
                            path.display()
                        );
                    }
                    Some(path.as_path())
                }
                None if has_derived_ent => Some(derived_ent_path.as_path()),
                None => None,
            };

            macos::codesign_paths_with_keychain(identity, &libraries, None, hardened, keychain)?;
            macos::codesign_paths_with_keychain(
                identity,
                &executables,
                exec_entitlements,
                hardened,
                keychain,
            )?;
            for bundle in &nested_bundles {
                macos::codesign_path_with_keychain(identity, bundle, None, hardened, keychain)?;
            }

            println!(
                "sign      signed {total} Mach-O binaries inside {}",
                item.dest.display()
            );
        }
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp_dir);
    res
}

pub(crate) fn write_helper_entitlements(
    base_entitlements: Option<&Path>,
    is_app_store: bool,
    dest: &Path,
) -> Result<bool> {
    if is_app_store {
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "com.apple.security.app-sandbox".into(),
            plist::Value::Boolean(true),
        );
        dict.insert(
            "com.apple.security.inherit".into(),
            plist::Value::Boolean(true),
        );
        plist::Value::Dictionary(dict)
            .to_file_xml(dest)
            .with_context(|| format!("write helper entitlements {}", dest.display()))?;
        return Ok(true);
    }

    let Some(base) = base_entitlements else {
        return Ok(false);
    };
    if !base.is_file() {
        return Ok(false);
    }
    let val = plist::Value::from_file(base)
        .with_context(|| format!("read entitlements {}", base.display()))?;
    let Some(src_dict) = val.as_dictionary() else {
        return Ok(false);
    };
    let mut filtered = plist::Dictionary::new();
    for (k, v) in src_dict {
        if k.starts_with("com.apple.security.cs.") {
            filtered.insert(k.clone(), v.clone());
        }
    }
    if filtered.is_empty() {
        return Ok(false);
    }
    plist::Value::Dictionary(filtered)
        .to_file_xml(dest)
        .with_context(|| format!("write helper entitlements {}", dest.display()))?;
    Ok(true)
}

pub(crate) fn classify_macho(path: &Path) -> Result<Option<MachoKind>> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(None);
    }
    if meta.len() < 16 {
        return Ok(None);
    }
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut buf = [0u8; 28];
    let n = read_up_to(&mut file, &mut buf)?;
    if n < 16 {
        return Ok(None);
    }
    let magic = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let filetype = match magic {
        0xFEEDFACE | 0xFEEDFACF => Some(u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]])),
        0xCEFAEDFE | 0xCFFAEDFE => Some(u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]])),
        0xCAFEBABE => {
            // Fat 32-bit BE Mach-O shares magic with Java `.class` files; real fat binaries
            // have a small positive nfat_arch count (Java class major version starts at 45+).
            let nfat_arch = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
            if !(1..=32).contains(&nfat_arch) || n < 20 {
                return Ok(None);
            }
            let slice_offset = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]) as u64;
            read_thin_macho_filetype(&mut file, slice_offset)?
        }
        0xCAFEBABF => {
            let nfat_arch = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
            if !(1..=32).contains(&nfat_arch) || n < 24 {
                return Ok(None);
            }
            let slice_offset = u64::from_be_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]);
            read_thin_macho_filetype(&mut file, slice_offset)?
        }
        0xBEBAFECA => {
            let nfat_arch = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
            if !(1..=32).contains(&nfat_arch) || n < 20 {
                return Ok(None);
            }
            let slice_offset = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]) as u64;
            read_thin_macho_filetype(&mut file, slice_offset)?
        }
        0xBFBAFECA => {
            let nfat_arch = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
            if !(1..=32).contains(&nfat_arch) || n < 24 {
                return Ok(None);
            }
            let slice_offset = u64::from_le_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]);
            read_thin_macho_filetype(&mut file, slice_offset)?
        }
        _ => None,
    };

    Ok(match filetype {
        Some(2) => Some(MachoKind::Executable),
        Some(6 | 7 | 8 | 11) => Some(MachoKind::Library),
        _ => None,
    })
}

fn read_thin_macho_filetype(file: &mut File, offset: u64) -> Result<Option<u32>> {
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return Ok(None);
    }
    let mut hdr = [0u8; 16];
    let n = read_up_to(file, &mut hdr)?;
    if n < 16 {
        return Ok(None);
    }
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    Ok(match magic {
        0xFEEDFACE | 0xFEEDFACF => Some(u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]])),
        0xCEFAEDFE | 0xCFFAEDFE => Some(u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]])),
        _ => None,
    })
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let read = file.read(&mut buf[total..])?;
        if read == 0 {
            break;
        }
        total += read;
    }
    Ok(total)
}

fn collect_signable_items(
    path: &Path,
    libraries: &mut Vec<PathBuf>,
    executables: &mut Vec<PathBuf>,
    nested_bundles: &mut Vec<PathBuf>,
) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat {}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        for entry in fs::read_dir(path).with_context(|| format!("read dir {}", path.display()))? {
            let entry = entry?;
            collect_signable_items(&entry.path(), libraries, executables, nested_bundles)?;
        }
        if is_nested_bundle(path) {
            nested_bundles.push(path.to_path_buf());
        }
        return Ok(());
    }
    if let Some(kind) = classify_macho(path)? {
        match kind {
            MachoKind::Executable => executables.push(path.to_path_buf()),
            MachoKind::Library => libraries.push(path.to_path_buf()),
        }
    }
    Ok(())
}

fn is_nested_bundle(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    if !matches!(
        ext,
        "framework" | "app" | "appex" | "xpc" | "plugin" | "bundle"
    ) {
        return false;
    }
    path.join("Contents/Info.plist").is_file()
        || path.join("Info.plist").is_file()
        || path.join("Resources/Info.plist").is_file()
        || path.join("Versions").is_dir()
}

fn sort_deepest_first(paths: &mut [PathBuf]) {
    paths.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });
}

fn remove_existing_path(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                fs::remove_dir_all(path)
                    .with_context(|| format!("remove existing dir {}", path.display()))?;
            } else {
                fs::remove_file(path)
                    .with_context(|| format!("remove existing file {}", path.display()))?;
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).with_context(|| format!("stat {}", path.display())),
    }
    Ok(())
}

fn copy_file_preserving_mode(src: &Path, dest: &Path) -> Result<()> {
    fs::copy(src, dest)
        .with_context(|| format!("copy {} -> {}", src.display(), dest.display()))?;
    let mode = fs::metadata(src)?.permissions().mode();
    fs::set_permissions(dest, fs::Permissions::from_mode(mode))
        .with_context(|| format!("set permissions on {}", dest.display()))?;
    Ok(())
}

fn copy_dir_recursive(src: &Path, dest: &Path) -> Result<()> {
    let src_mode = fs::metadata(src)?.permissions().mode();
    fs::create_dir_all(dest).with_context(|| format!("create dir {}", dest.display()))?;
    fs::set_permissions(dest, fs::Permissions::from_mode(src_mode | 0o700))
        .with_context(|| format!("set writable mode on {}", dest.display()))?;

    for entry in fs::read_dir(src).with_context(|| format!("read dir {}", src.display()))? {
        let entry = entry?;
        let child_src = entry.path();
        let child_dest = dest.join(entry.file_name());
        let child_meta = fs::symlink_metadata(&child_src)
            .with_context(|| format!("stat {}", child_src.display()))?;
        let ft = child_meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(&child_src)
                .with_context(|| format!("read symlink {}", child_src.display()))?;
            std::os::unix::fs::symlink(&target, &child_dest).with_context(|| {
                format!(
                    "create symlink {} -> {}",
                    child_dest.display(),
                    target.display()
                )
            })?;
        } else if ft.is_dir() {
            copy_dir_recursive(&child_src, &child_dest)?;
        } else if ft.is_file() {
            copy_file_preserving_mode(&child_src, &child_dest)?;
        }
    }

    fs::set_permissions(dest, fs::Permissions::from_mode(src_mode))
        .with_context(|| format!("restore permissions on {}", dest.display()))?;
    Ok(())
}

fn ensure_owner_writable(path: &Path) -> Result<()> {
    let mode = fs::metadata(path)?.permissions().mode();
    if mode & 0o200 == 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o200))
            .with_context(|| format!("make writable {}", path.display()))?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn clear_extended_attributes(path: &Path) -> Result<()> {
    let output = match std::process::Command::new("/usr/bin/xattr")
        .args(["-crs"])
        .arg(path)
        .output()
    {
        Ok(out) => out,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err).context("failed to run /usr/bin/xattr"),
    };
    if !output.status.success() {
        bail!(
            "/usr/bin/xattr -crs {} failed: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn clear_extended_attributes(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn thin_macho_64_le(filetype: u32) -> Vec<u8> {
        let mut bytes = vec![0u8; 32];
        bytes[0..4].copy_from_slice(&0xCFFAEDFEu32.to_be_bytes());
        bytes[12..16].copy_from_slice(&filetype.to_le_bytes());
        bytes
    }

    fn fat_macho_32_be(inner: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; 64];
        bytes[0..4].copy_from_slice(&0xCAFEBABEu32.to_be_bytes());
        bytes[4..8].copy_from_slice(&1u32.to_be_bytes());
        let slice_offset = 64u32;
        bytes[16..20].copy_from_slice(&slice_offset.to_be_bytes());
        bytes.extend_from_slice(inner);
        bytes
    }

    #[test]
    fn embeds_files_and_dirs_preserving_modes_and_symlinks() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("project");
        let app = tmp.path().join("Demo.app");
        fs::create_dir_all(root.join("engines/bin")).unwrap();
        fs::create_dir_all(root.join("engines/splash/python/bin")).unwrap();

        let host = root.join("engines/bin/host");
        fs::write(&host, b"#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(&host, fs::Permissions::from_mode(0o755)).unwrap();

        let py_real = root.join("engines/splash/python/bin/python3.13");
        fs::write(&py_real, b"real-python").unwrap();
        fs::set_permissions(&py_real, fs::Permissions::from_mode(0o755)).unwrap();
        let py_link = root.join("engines/splash/python/bin/python3");
        std::os::unix::fs::symlink("python3.13", &py_link).unwrap();

        // Seed stale destination file to verify overwrite.
        let stale = app.join("Contents/Resources/engines/host");
        fs::create_dir_all(stale.parent().unwrap()).unwrap();
        fs::write(&stale, b"stale").unwrap();

        let assets = vec![
            ResolvedAsset {
                src: PathBuf::from("engines/bin/host"),
                dest: PathBuf::from("engines/host"),
                entitlements: None,
            },
            ResolvedAsset {
                src: PathBuf::from("engines/splash"),
                dest: PathBuf::from("engines/splash"),
                entitlements: None,
            },
        ];

        let embedded = embed_bundle_assets(&app, &root, Platform::MacOs, &assets).unwrap();
        assert_eq!(embedded.len(), 2);

        let dest_host = app.join("Contents/Resources/engines/host");
        assert_eq!(fs::read(&dest_host).unwrap(), b"#!/bin/sh\necho hi\n");
        assert_eq!(
            fs::metadata(&dest_host).unwrap().permissions().mode() & 0o777,
            0o755
        );

        let dest_link = app.join("Contents/Resources/engines/splash/python/bin/python3");
        let link_meta = fs::symlink_metadata(&dest_link).unwrap();
        assert!(link_meta.file_type().is_symlink());
        assert_eq!(fs::read_link(&dest_link).unwrap(), PathBuf::from("python3.13"));

        let missing = vec![ResolvedAsset {
            src: PathBuf::from("engines/does-not-exist"),
            dest: PathBuf::from("engines/missing"),
            entitlements: None,
        }];
        let err = embed_bundle_assets(&app, &root, Platform::MacOs, &missing)
            .err()
            .expect("expected missing asset error")
            .to_string();
        assert!(err.contains("embedded asset source not found"));
    }

    #[test]
    fn classifies_macho_binaries_and_ignores_java_class() {
        let dir = tempdir().unwrap();

        let exe = dir.path().join("exe");
        fs::write(&exe, thin_macho_64_le(2)).unwrap();
        assert_eq!(classify_macho(&exe).unwrap(), Some(MachoKind::Executable));

        let dylib = dir.path().join("libfoo.dylib");
        fs::write(&dylib, thin_macho_64_le(6)).unwrap();
        assert_eq!(classify_macho(&dylib).unwrap(), Some(MachoKind::Library));

        let bundle = dir.path().join("mod.so");
        fs::write(&bundle, thin_macho_64_le(8)).unwrap();
        assert_eq!(classify_macho(&bundle).unwrap(), Some(MachoKind::Library));

        let obj = dir.path().join("foo.o");
        fs::write(&obj, thin_macho_64_le(1)).unwrap();
        assert_eq!(classify_macho(&obj).unwrap(), None);

        let fat_exe = dir.path().join("universal");
        fs::write(&fat_exe, fat_macho_32_be(&thin_macho_64_le(2))).unwrap();
        assert_eq!(
            classify_macho(&fat_exe).unwrap(),
            Some(MachoKind::Executable)
        );

        let mut java_class = vec![0u8; 32];
        java_class[0..4].copy_from_slice(&0xCAFEBABEu32.to_be_bytes());
        java_class[4..6].copy_from_slice(&0u16.to_be_bytes());
        java_class[6..8].copy_from_slice(&61u16.to_be_bytes());
        let cls = dir.path().join("Demo.class");
        fs::write(&cls, java_class).unwrap();
        assert_eq!(classify_macho(&cls).unwrap(), None);

        let text = dir.path().join("hello.txt");
        fs::write(&text, b"hello world").unwrap();
        assert_eq!(classify_macho(&text).unwrap(), None);

        let tiny = dir.path().join("tiny");
        fs::write(&tiny, b"hi").unwrap();
        assert_eq!(classify_macho(&tiny).unwrap(), None);
    }

    #[test]
    fn writes_helper_entitlements_for_developer_id_and_app_store() {
        let dir = tempdir().unwrap();
        let base = dir.path().join("base.entitlements");
        fs::write(
            &base,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.security.cs.allow-jit</key><true/>
  <key>com.apple.security.cs.disable-library-validation</key><true/>
  <key>com.apple.application-identifier</key><string>TEAM123.dev.test.app</string>
  <key>com.apple.developer.team-identifier</key><string>TEAM123</string>
  <key>com.apple.security.application-groups</key><array><string>group.dev.test.app</string></array>
</dict></plist>"#,
        )
        .unwrap();

        let dev_out = dir.path().join("dev-helper.entitlements");
        assert!(write_helper_entitlements(Some(&base), false, &dev_out).unwrap());
        let dev_val = plist::Value::from_file(&dev_out).unwrap();
        let dev_dict = dev_val.as_dictionary().unwrap();
        assert_eq!(dev_dict.len(), 2);
        assert_eq!(
            dev_dict
                .get("com.apple.security.cs.allow-jit")
                .and_then(|v| v.as_boolean()),
            Some(true)
        );
        assert_eq!(
            dev_dict
                .get("com.apple.security.cs.disable-library-validation")
                .and_then(|v| v.as_boolean()),
            Some(true)
        );
        assert!(!dev_dict.contains_key("com.apple.application-identifier"));
        assert!(!dev_dict.contains_key("com.apple.developer.team-identifier"));
        assert!(!dev_dict.contains_key("com.apple.security.application-groups"));

        let mas_out = dir.path().join("mas-helper.entitlements");
        assert!(write_helper_entitlements(Some(&base), true, &mas_out).unwrap());
        let mas_val = plist::Value::from_file(&mas_out).unwrap();
        let mas_dict = mas_val.as_dictionary().unwrap();
        assert_eq!(mas_dict.len(), 2);
        assert_eq!(
            mas_dict
                .get("com.apple.security.app-sandbox")
                .and_then(|v| v.as_boolean()),
            Some(true)
        );
        assert_eq!(
            mas_dict
                .get("com.apple.security.inherit")
                .and_then(|v| v.as_boolean()),
            Some(true)
        );
    }
}
