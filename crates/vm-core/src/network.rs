use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

/// Type of virtual network segment modeled after VMware's Virtual Network Editor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VirtualNetKind {
    HostOnly,
    Nat,
    Bridged,
    IsolatedLan,
}

/// Configurable virtual network profile stored in `networks.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualNetworkProfile {
    pub name: String,
    pub kind: VirtualNetKind,
    pub bridge_name: String,
    pub subnet_cidr: Option<String>,
    pub dhcp_enabled: bool,
    pub uplink_iface: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualNetworkConfigSet {
    pub networks: Vec<VirtualNetworkProfile>,
}

impl Default for VirtualNetworkConfigSet {
    fn default() -> Self {
        Self {
            networks: vec![
                VirtualNetworkProfile {
                    name: "vmnet0".into(),
                    kind: VirtualNetKind::Bridged,
                    bridge_name: "br0".into(),
                    subnet_cidr: None,
                    dhcp_enabled: false,
                    uplink_iface: Some("eth0".into()),
                    description: "Bridged trực tiếp ra card mạng vật lý".into(),
                },
                VirtualNetworkProfile {
                    name: "vmnet1".into(),
                    kind: VirtualNetKind::HostOnly,
                    bridge_name: "cawere-ho0".into(),
                    subnet_cidr: Some("192.168.180.1/24".into()),
                    dhcp_enabled: true,
                    uplink_iface: None,
                    description: "Mạng nội bộ Host-Only cô lập cho phân tích mã độc".into(),
                },
                VirtualNetworkProfile {
                    name: "vmnet8".into(),
                    kind: VirtualNetKind::Nat,
                    bridge_name: "cawere-nat0".into(),
                    subnet_cidr: Some("192.168.190.1/24".into()),
                    dhcp_enabled: true,
                    uplink_iface: Some("eth0".into()),
                    description: "NAT có internet qua Host Linux".into(),
                },
                VirtualNetworkProfile {
                    name: "lab-isolated".into(),
                    kind: VirtualNetKind::IsolatedLan,
                    bridge_name: "cawere-iso0".into(),
                    subnet_cidr: Some("10.10.99.0/24".into()),
                    dhcp_enabled: false,
                    uplink_iface: None,
                    description: "LAN cô lập hoàn toàn giữa các VM (không chạm Host)".into(),
                },
            ],
        }
    }
}

impl VirtualNetworkConfigSet {
    pub fn load_or_default(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        Ok(toml::from_str(&raw)?)
    }

    pub fn save_toml(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let body = toml::to_string_pretty(self)?;
        fs::write(path, body)?;
        Ok(())
    }

    pub fn upsert(&mut self, profile: VirtualNetworkProfile) -> Result<()> {
        if profile.name.trim().is_empty() || profile.bridge_name.trim().is_empty() {
            return Err(CoreError::InvalidConfig(
                "Network name and bridge_name must not be empty".into(),
            ));
        }
        if let Some(existing) = self.networks.iter_mut().find(|n| n.name == profile.name) {
            *existing = profile;
        } else {
            self.networks.push(profile);
        }
        Ok(())
    }
}

/// Host network interface entry discovered from `/sys/class/net`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostNetInterface {
    pub name: String,
    pub operstate: String,
    pub mac_address: String,
    pub is_bridge: bool,
    pub is_wireless: bool,
}

/// Generates a reproducible Linux `ip` / `nft` setup script for a virtual network profile.
pub fn build_network_up_script(profile: &VirtualNetworkProfile, tap_ifname: Option<&str>) -> String {
    let mut lines = vec![
        "#!/usr/bin/env bash".to_string(),
        "set -euo pipefail".to_string(),
        format!("# CAwere Virtual Network: {} ({:?})", profile.name, profile.kind),
    ];

    match profile.kind {
        VirtualNetKind::IsolatedLan => {
            lines.push(
                "# Isolated LAN uses QEMU socket multicast; no Host bridge/TAP required.".into(),
            );
        }
        VirtualNetKind::Bridged => {
            let br = &profile.bridge_name;
            lines.push(format!("ip link show {br} >/dev/null 2>&1 || ip link add name {br} type bridge"));
            lines.push(format!("ip link set {br} up"));
            if let Some(uplink) = &profile.uplink_iface {
                lines.push(format!("ip link set {uplink} master {br} || true"));
            }
        }
        VirtualNetKind::HostOnly | VirtualNetKind::Nat => {
            let br = &profile.bridge_name;
            lines.push(format!("ip link show {br} >/dev/null 2>&1 || ip link add name {br} type bridge"));
            if let Some(cidr) = &profile.subnet_cidr {
                lines.push(format!("ip addr replace {cidr} dev {br}"));
            }
            lines.push(format!("ip link set {br} up"));

            if profile.kind == VirtualNetKind::Nat {
                lines.push("sysctl -w net.ipv4.ip_forward=1 >/dev/null".into());
                if let Some(uplink) = &profile.uplink_iface {
                    lines.push(format!(
                        "nft add table ip cawere_nat 2>/dev/null || true"
                    ));
                    lines.push(
                        "nft 'add chain ip cawere_nat postrouting { type nat hook postrouting priority 100 ; }' 2>/dev/null || true"
                            .into(),
                    );
                    lines.push(format!(
                        "nft add rule ip cawere_nat postrouting iifname \"{br}\" oifname \"{uplink}\" masquerade"
                    ));
                }
            }
        }
    }

    if let Some(tap) = tap_ifname {
        if profile.kind != VirtualNetKind::IsolatedLan {
            let br = &profile.bridge_name;
            lines.push(format!("ip link show {tap} >/dev/null 2>&1 || ip tuntap add dev {tap} mode tap user \"$USER\""));
            lines.push(format!("ip link set {tap} master {br}"));
            lines.push(format!("ip link set {tap} up"));
        }
    }

    lines.join("\n")
}

/// Generates cleanup commands to tear down a TAP interface and/or bridge.
pub fn build_network_down_script(
    profile: &VirtualNetworkProfile,
    tap_ifname: Option<&str>,
) -> String {
    let mut lines = vec![
        "#!/usr/bin/env bash".to_string(),
        "set -euo pipefail".to_string(),
    ];
    if let Some(tap) = tap_ifname {
        lines.push(format!("ip link del {tap} 2>/dev/null || true"));
    }
    if matches!(profile.kind, VirtualNetKind::HostOnly | VirtualNetKind::Nat) {
        lines.push(format!("ip link del {} 2>/dev/null || true", profile.bridge_name));
    }
    if profile.kind == VirtualNetKind::Nat {
        lines.push("nft delete table ip cawere_nat 2>/dev/null || true".into());
    }
    lines.join("\n")
}

/// Scans `/sys/class/net` on Linux hosts to list physical NICs and existing bridges.
pub fn discover_host_interfaces() -> Vec<HostNetInterface> {
    let net_root = Path::new("/sys/class/net");
    let Ok(entries) = fs::read_dir(net_root) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "lo" {
            continue;
        }
        out.push(HostNetInterface {
            name,
            operstate: read_trimmed(&path.join("operstate")).unwrap_or_else(|| "unknown".into()),
            mac_address: read_trimmed(&path.join("address")).unwrap_or_default(),
            is_bridge: path.join("bridge").is_dir(),
            is_wireless: path.join("wireless").is_dir(),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn networks_toml_path(library_root: &Path) -> PathBuf {
    library_root.join("networks.toml")
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}
