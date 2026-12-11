use std::env;
use std::fs;

use anyhow::Result;

use crate::config;
use crate::detect;
use crate::policy::{Channel, Kind, Platform};
use crate::workflow;

pub fn run(platform: Platform, kind: Option<Kind>, channel: Option<Channel>) -> Result<()> {
    let cwd = env::current_dir()?;
    let root = config::find_root(&cwd)?;
    let kind = match kind {
        Some(k) => k,
        None => detect::detect_kind(&root)?,
    };

    let rel = config::workflow_file(platform);
    let path = root.join(rel);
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
        workflow::render_for_platform(platform, kind, &channels),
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
