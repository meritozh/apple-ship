use std::env;
use std::fs;

use anyhow::Result;

use crate::config;
use crate::detect;
use crate::policy::{Channel, Kind, Platform};
use crate::workflow;

pub fn run(
    platform: Platform,
    kind: Option<Kind>,
    channel: Option<Channel>,
    explicit_dir: Option<&std::path::Path>,
) -> Result<()> {
    let cwd = env::current_dir()?;
    let mut layout = config::resolve_layout(&cwd, explicit_dir)?;
    let rel = config::workflow_file(platform);
    let path = layout.repo_root.join(rel);

    // If run from repo root without --dir, preserve existing `dir:` in workflow if present.
    if explicit_dir.is_none() && layout.app_rel.is_none() {
        if let Some(existing_dir) = workflow::read_dir(&path) {
            layout = config::resolve_layout(
                &layout.repo_root,
                Some(std::path::Path::new(&existing_dir)),
            )?;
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
    println!("next      commit and push {rel}");
    Ok(())
}
