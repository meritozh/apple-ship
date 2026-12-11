use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalDevice {
    pub core_device_id: String,
    pub udid: String,
    pub name: String,
    pub model: Option<String>,
    pub platform: String,
    pub reality: String,
    pub connection_state: String,
    pub transport_type: Option<String>,
    pub pairing_state: Option<String>,
}

impl LocalDevice {
    pub fn is_physical_ios(&self) -> bool {
        self.reality.eq_ignore_ascii_case("physical")
            && matches!(
                self.platform.to_ascii_lowercase().as_str(),
                "ios" | "ipados"
            )
    }

    /// True if the device appears reachable (paired and not marked unavailable).
    pub fn is_available(&self) -> bool {
        let state = self.connection_state.to_ascii_lowercase();
        let paired = self
            .pairing_state
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case("paired"))
            .unwrap_or(true);
        paired && state != "unavailable" && !state.is_empty()
    }
}

pub fn list_physical_ios_devices() -> Result<Vec<LocalDevice>> {
    let tmp =
        std::env::temp_dir().join(format!("apple-ship-devicectl-{}.json", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let output = Command::new("xcrun")
        .args(["devicectl", "list", "devices", "--json-output"])
        .arg(&tmp)
        .output()
        .context("failed to run `xcrun devicectl list devices` (Xcode 15+ required)")?;
    if !output.status.success() {
        let _ = fs::remove_file(&tmp);
        bail!(
            "xcrun devicectl list devices failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let json_text = fs::read_to_string(&tmp)
        .with_context(|| format!("failed to read devicectl output {}", tmp.display()))?;
    let _ = fs::remove_file(&tmp);

    let all = parse_devicectl_devices_json(&json_text)?;
    Ok(all.into_iter().filter(|d| d.is_physical_ios()).collect())
}

pub fn parse_devicectl_devices_json(text: &str) -> Result<Vec<LocalDevice>> {
    let root: Value =
        serde_json::from_str(text).context("failed to parse devicectl JSON output")?;
    let devices = root
        .get("result")
        .and_then(|r| r.get("devices"))
        .and_then(|d| d.as_array())
        .context("devicectl JSON missing result.devices")?;

    let mut out = Vec::new();
    for item in devices {
        let core_device_id = item
            .get("identifier")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();

        let props = item.get("properties");
        let hw_new = props.and_then(|p| p.get("hardware"));
        let hw_old = item.get("hardwareProperties");
        let state_new = props.and_then(|p| p.get("state"));
        let dev_old = item.get("deviceProperties");
        let conn_new = props.and_then(|p| p.get("connection"));
        let conn_old = item.get("connectionProperties");

        let udid = str_opt(hw_new, "udid")
            .or_else(|| str_opt(hw_old, "udid"))
            .unwrap_or_default();
        if udid.is_empty() {
            continue;
        }
        let name = str_opt(state_new, "name")
            .or_else(|| str_opt(dev_old, "name"))
            .unwrap_or_else(|| udid.clone());
        let model = str_opt(hw_new, "marketingName")
            .or_else(|| str_opt(hw_old, "marketingName"))
            .or_else(|| str_opt(hw_new, "productType"))
            .or_else(|| str_opt(hw_old, "productType"));
        let platform = str_opt(hw_new, "platform")
            .or_else(|| str_opt(hw_old, "platform"))
            .unwrap_or_default();
        let reality = str_opt(hw_new, "reality")
            .or_else(|| str_opt(hw_old, "reality"))
            .unwrap_or_default();
        let connection_state = str_opt(conn_new, "state")
            .or_else(|| str_opt(conn_old, "tunnelState"))
            .unwrap_or_default();
        let transport_type =
            str_opt(conn_new, "transportType").or_else(|| str_opt(conn_old, "transportType"));
        let pairing_state =
            str_opt(conn_new, "pairingState").or_else(|| str_opt(conn_old, "pairingState"));

        out.push(LocalDevice {
            core_device_id,
            udid,
            name,
            model,
            platform,
            reality,
            connection_state,
            transport_type,
            pairing_state,
        });
    }
    Ok(out)
}

pub fn select_device(devices: &[LocalDevice], requested: Option<&str>) -> Result<LocalDevice> {
    if let Some(query) = requested {
        let q = query.trim();
        let matched: Vec<&LocalDevice> = devices
            .iter()
            .filter(|d| {
                d.udid.eq_ignore_ascii_case(q)
                    || d.core_device_id.eq_ignore_ascii_case(q)
                    || d.name.eq_ignore_ascii_case(q)
                    || d.name.to_lowercase().contains(&q.to_lowercase())
            })
            .collect();
        return match matched.as_slice() {
            [one] => Ok((*one).clone()),
            [] => bail!("no physical iOS device matching `{q}` found"),
            many => bail!(
                "multiple physical iOS devices match `{q}`: {}",
                many.iter()
                    .map(|d| format!("{} ({})", d.name, d.udid))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        };
    }

    let available: Vec<&LocalDevice> = devices.iter().filter(|d| d.is_available()).collect();
    match available.as_slice() {
        [one] => Ok((*one).clone()),
        [] => {
            if devices.is_empty() {
                bail!("no physical iOS devices found. Connect an iPhone/iPad via USB or Wi-Fi and trust this Mac.");
            }
            bail!(
                "no available physical iOS devices (found unavailable: {}). Unlock and connect your device, or pass --device <name|udid>.",
                devices
                    .iter()
                    .map(|d| format!("{} [{}]", d.name, d.connection_state))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        many => {
            // Prefer wired over wireless when multiple devices are available.
            let wired: Vec<&LocalDevice> = many
                .iter()
                .copied()
                .filter(|d| d.transport_type.as_deref() == Some("wired"))
                .collect();
            if wired.len() == 1 {
                return Ok(wired[0].clone());
            }
            bail!(
                "multiple iOS devices available: {}. Pass --device <name|udid>.",
                many.iter()
                    .map(|d| format!("{} ({})", d.name, d.udid))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
}

pub fn install_app(device: &LocalDevice, app_or_ipa: &Path) -> Result<()> {
    let target = if !device.core_device_id.is_empty() {
        device.core_device_id.as_str()
    } else {
        device.udid.as_str()
    };
    let status = Command::new("xcrun")
        .args(["devicectl", "device", "install", "app", "--device", target])
        .arg(app_or_ipa)
        .status()
        .context("failed to run `xcrun devicectl device install app`")?;
    if !status.success() {
        bail!(
            "failed to install {} onto {} ({})",
            app_or_ipa.display(),
            device.name,
            device.udid
        );
    }
    Ok(())
}

pub fn launch_app(device: &LocalDevice, bundle_id: &str) -> Result<()> {
    let target = if !device.core_device_id.is_empty() {
        device.core_device_id.as_str()
    } else {
        device.udid.as_str()
    };
    let status = Command::new("xcrun")
        .args([
            "devicectl",
            "device",
            "process",
            "launch",
            "--device",
            target,
            bundle_id,
        ])
        .status()
        .context("failed to run `xcrun devicectl device process launch`")?;
    if !status.success() {
        bail!(
            "failed to launch {bundle_id} on {} ({})",
            device.name,
            device.udid
        );
    }
    Ok(())
}

fn str_opt(val: Option<&Value>, key: &str) -> Option<String> {
    val?.get(key)?.as_str().map(|s| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_devicectl_json_and_filters_physical_ios() {
        let sample = r#"{
            "result": {
                "devices": [
                    {
                        "identifier": "CORE-1",
                        "properties": {
                            "connection": { "pairingState": "paired", "state": "unavailable" },
                            "hardware": { "marketingName": "iPhone 11 Pro Max", "platform": "iOS", "reality": "physical", "udid": "00008030-AAA" },
                            "state": { "name": "Old iPhone" }
                        }
                    },
                    {
                        "identifier": "SIM-1",
                        "properties": {
                            "connection": { "pairingState": "paired", "state": "connected", "transportType": "sameMachine" },
                            "hardware": { "marketingName": "iPhone 18 Pro", "platform": "iOS", "reality": "simulated", "udid": "SIM-UUID" },
                            "state": { "name": "iPhone 18 Pro" }
                        }
                    },
                    {
                        "identifier": "CORE-2",
                        "properties": {
                            "connection": { "pairingState": "paired", "state": "disconnected", "transportType": "wired" },
                            "hardware": { "marketingName": "iPhone 13 Pro", "platform": "iOS", "reality": "physical", "udid": "00008110-BBB" },
                            "state": { "name": "My iPhone" }
                        }
                    }
                ]
            }
        }"#;
        let all = parse_devicectl_devices_json(sample).unwrap();
        assert_eq!(all.len(), 3);
        let physical: Vec<LocalDevice> = all.into_iter().filter(|d| d.is_physical_ios()).collect();
        assert_eq!(physical.len(), 2);
        assert!(!physical[0].is_available());
        assert!(physical[1].is_available());

        let selected = select_device(&physical, None).unwrap();
        assert_eq!(selected.udid, "00008110-BBB");
        assert_eq!(selected.core_device_id, "CORE-2");

        let by_name = select_device(&physical, Some("Old")).unwrap();
        assert_eq!(by_name.udid, "00008030-AAA");
    }
}
