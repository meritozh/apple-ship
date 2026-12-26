use std::env;
use std::fs;
use std::path::Path;

use anyhow::{bail, Result};

use crate::config;
use crate::detect;
use crate::policy::{self, Channel, Kind, Platform};
use crate::workflow;

pub fn run(
    platforms: Vec<Platform>,
    kind: Option<Kind>,
    channel: Option<Channel>,
    explicit_dir: Option<&Path>,
) -> Result<()> {
    let cwd = env::current_dir()?;
    run_in_dir(&cwd, platforms, kind, channel, explicit_dir)
}

fn run_in_dir(
    cwd: &Path,
    platforms: Vec<Platform>,
    kind: Option<Kind>,
    channel: Option<Channel>,
    explicit_dir: Option<&Path>,
) -> Result<()> {
    let platforms = policy::normalize_platforms(platforms);
    if platforms.is_empty() {
        bail!("at least one --platform must be specified");
    }
    if let Some(ch) = channel {
        for &platform in &platforms {
            if !policy::ci_supports(platform, ch) {
                bail!("apple-ship refresh does not support platform={platform} channel={ch}");
            }
        }
    }

    let mut written = Vec::with_capacity(platforms.len());
    for platform in platforms {
        let mut layout = config::resolve_layout(cwd, explicit_dir)?;
        let rel = config::workflow_file(platform);
        let path = layout.repo_root.join(rel);

        // If run from repo root without --dir, preserve existing `dir:` in workflow if present.
        if explicit_dir.is_none() && layout.app_rel.is_none() {
            if let Some(existing_dir) = workflow::read_dir(&path) {
                layout = config::resolve_layout(&layout.repo_root, Some(Path::new(&existing_dir)))?;
            }
        }

        let kind = match kind {
            Some(k) => k,
            None => detect::detect_kind(&layout.app_dir)?,
        };

        let mut channels = workflow::read_channels(&path);
        if let Some(ch) = channel {
            if !channels.contains(&ch) {
                channels.push(ch);
            }
        }
        if channels.is_empty() {
            channels.push(match platform {
                Platform::MacOs => Channel::DeveloperId,
                Platform::Ios => Channel::AppStore,
            });
        }
        channels.sort_by_key(|c| match c {
            Channel::DeveloperId => 0,
            Channel::AppStore => 1,
            Channel::Adhoc => 2,
            Channel::Development => 3,
        });

        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(
            &path,
            workflow::render_for_platform(platform, kind, &channels, layout.app_rel.as_deref()),
        )?;
        println!(
            "workflow  wrote {rel}  platform={platform}  kind={kind}  channels={}",
            channels
                .iter()
                .map(|c| c.as_str())
                .collect::<Vec<_>>()
                .join(",")
        );
        written.push(rel);
    }

    println!("next      commit and push {}", written.join(", "));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::tempdir;

    #[test]
    fn refresh_writes_both_workflows_for_multiple_platforms() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        assert!(Command::new("git")
            .args(["init", "-q"])
            .current_dir(root)
            .status()
            .unwrap()
            .success());
        fs::write(
            root.join("nsh.json"),
            r#"{"name":"Demo","id":"com.example.demo","version":"0.1.0"}"#,
        )
        .unwrap();

        run_in_dir(
            root,
            vec![Platform::MacOs, Platform::Ios, Platform::MacOs],
            None,
            None,
            None,
        )
        .unwrap();

        let mac_wf = fs::read_to_string(root.join(".github/workflows/macos-ship.yml")).unwrap();
        let ios_wf = fs::read_to_string(root.join(".github/workflows/ios-ship.yml")).unwrap();
        assert!(mac_wf.contains("name: macOS Ship"));
        assert!(mac_wf.contains("- developer-id"));
        assert!(ios_wf.contains("name: iOS Ship"));
        assert!(ios_wf.contains("platform: ios"));
        assert!(ios_wf.contains("- app-store"));
    }

    #[test]
    fn refresh_rejects_unsupported_channel_before_writing_any_workflow() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        assert!(Command::new("git")
            .args(["init", "-q"])
            .current_dir(root)
            .status()
            .unwrap()
            .success());
        fs::write(
            root.join("nsh.json"),
            r#"{"name":"Demo","id":"com.example.demo","version":"0.1.0"}"#,
        )
        .unwrap();

        let err = run_in_dir(
            root,
            vec![Platform::MacOs, Platform::Ios],
            None,
            Some(Channel::DeveloperId),
            None,
        )
        .unwrap_err();
        assert!(err
            .to_string()
            .contains("platform=ios channel=developer-id"));
        assert!(!root.join(".github/workflows/macos-ship.yml").exists());
        assert!(!root.join(".github/workflows/ios-ship.yml").exists());
    }
}
