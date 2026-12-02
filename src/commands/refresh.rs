use std::env;
use std::fs;

use anyhow::Result;

use crate::config::{self, WORKFLOW_FILE};
use crate::detect;
use crate::policy::{Channel, Kind};
use crate::workflow;

pub fn run(kind: Option<Kind>, channel: Option<Channel>) -> Result<()> {
    let cwd = env::current_dir()?;
    let root = config::find_root(&cwd)?;
    let kind = match kind {
        Some(k) => k,
        None => detect::detect_kind(&root)?,
    };

    let path = root.join(WORKFLOW_FILE);
    let mut channels = workflow::read_channels(&path);
    if let Some(ch) = channel {
        if !channels.contains(&ch) {
            channels.push(ch);
        }
    }
    if channels.is_empty() {
        channels.push(Channel::DeveloperId);
    }
    channels.sort_by_key(|c| match c {
        Channel::DeveloperId => 0,
        Channel::AppStore => 1,
    });

    fs::create_dir_all(path.parent().unwrap())?;
    fs::write(&path, workflow::render(kind, &channels))?;
    println!(
        "workflow  wrote {WORKFLOW_FILE}  kind={kind}  channels={}",
        channels
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
            .join(",")
    );
    println!("next      commit and push {WORKFLOW_FILE}");
    Ok(())
}
