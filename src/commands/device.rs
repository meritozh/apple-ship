use std::collections::HashSet;

use anyhow::{bail, Result};

use crate::account;
use crate::asc::{AscClient, AscDevice, AscDevicePlatform};
use crate::device::{self, LocalDevice};

pub fn list(account_name: Option<&str>) -> Result<()> {
    let (acc_name, vault) = account::open_vault(account_name)?;
    let asc = vault.asc_client()?;
    let remote_devices = asc.list_devices(None)?;
    let local_devices = device::list_physical_ios_devices().unwrap_or_default();

    let remote_udids: HashSet<String> = remote_devices
        .iter()
        .map(|d| d.udid.to_ascii_uppercase())
        .collect();

    println!("account   {acc_name}");
    println!(
        "\nConnected/paired physical iOS devices ({}):",
        local_devices.len()
    );
    if local_devices.is_empty() {
        println!("  (none detected via xcrun devicectl)");
    } else {
        for d in &local_devices {
            let reg = if remote_udids.contains(&d.udid.to_ascii_uppercase()) {
                "registered"
            } else {
                "UNREGISTERED"
            };
            println!(
                "  {:<24} udid={}  model={:<18} state={:<12} [{reg}]",
                d.name,
                d.udid,
                d.model.as_deref().unwrap_or("?"),
                d.connection_state
            );
        }
    }

    println!(
        "\nApp Store Connect registered devices ({}):",
        remote_devices.len()
    );
    if remote_devices.is_empty() {
        println!("  (none)");
    } else {
        for d in &remote_devices {
            println!(
                "  {:<24} udid={}  platform={:<6} status={:<8} model={}",
                d.name,
                d.udid,
                d.platform,
                d.status,
                d.model.as_deref().unwrap_or("?")
            );
        }
    }
    Ok(())
}

pub fn add(account_name: Option<&str>, udid: Option<String>, name: Option<String>) -> Result<()> {
    let (_acc_name, vault) = account::open_vault(account_name)?;
    let asc = vault.asc_client()?;

    if let Some(udid) = udid {
        let device_name = sanitize_device_name(name.as_deref().unwrap_or("iOS Device"));
        let existing = asc.list_devices(Some(AscDevicePlatform::Ios))?;
        if let Some(found) = existing.iter().find(|d| d.udid.eq_ignore_ascii_case(&udid)) {
            println!(
                "device    already registered: {} ({}) [{}]",
                found.name, found.udid, found.status
            );
            return Ok(());
        }
        let created = asc.register_device(&device_name, &udid, AscDevicePlatform::Ios)?;
        println!(
            "ok        registered {} ({}) id={}",
            created.name, created.udid, created.id
        );
        return Ok(());
    }

    // No UDID provided: scan connected physical iOS devices and register missing ones.
    let local_devices = device::list_physical_ios_devices()?;
    if local_devices.is_empty() {
        bail!(
            "no physical iOS devices detected. Connect an iPhone/iPad via USB or pass `<UDID>` explicitly."
        );
    }

    let mut added = 0usize;
    for local in &local_devices {
        if !local.is_available() {
            continue;
        }
        let (dev, newly) = ensure_device_registered(&asc, local)?;
        if newly {
            println!(
                "ok        registered {} ({}) id={}",
                dev.name, dev.udid, dev.id
            );
            added += 1;
        } else {
            println!("device    already registered: {} ({})", dev.name, dev.udid);
        }
    }
    if added == 0 {
        println!("ok        all available connected devices are already registered");
    }
    Ok(())
}

/// Ensure a physical local iOS device is registered in App Store Connect.
/// Returns `(AscDevice, newly_registered)`.
pub fn ensure_device_registered(asc: &AscClient, local: &LocalDevice) -> Result<(AscDevice, bool)> {
    let existing = asc.list_devices(Some(AscDevicePlatform::Ios))?;
    if let Some(found) = existing
        .into_iter()
        .find(|d| d.udid.eq_ignore_ascii_case(&local.udid))
    {
        if !found.status.eq_ignore_ascii_case("ENABLED") {
            bail!(
                "device {} ({}) is registered in App Store Connect but status is `{}`",
                found.name,
                found.udid,
                found.status
            );
        }
        return Ok((found, false));
    }
    let clean_name = sanitize_device_name(&local.name);
    let created = asc.register_device(&clean_name, &local.udid, AscDevicePlatform::Ios)?;
    Ok((created, true))
}

pub fn sanitize_device_name(raw: &str) -> String {
    let normalized = raw
        .replace(['\u{2018}', '\u{2019}'], "'")
        .replace(['\u{201C}', '\u{201D}'], "");
    let cleaned: String = normalized
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '\'' | '.'))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "iOS Device".to_string()
    } else {
        trimmed.chars().take(50).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_unicode_device_names() {
        assert_eq!(
            sanitize_device_name("ByteDance’s iPhone"),
            "ByteDance's iPhone"
        );
        assert_eq!(sanitize_device_name("高晚秋’s iPhone"), "'s iPhone");
        assert_eq!(sanitize_device_name("📱🎉"), "iOS Device");
    }
}
