use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CoreError, Result};
use crate::stealth::{HardwarePreset, StealthLevel, StealthProfile};

/// Supported Guest OS families for optimized defaults (RTC, NIC, Hyper-V).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GuestOs {
    #[default]
    Windows11,
    Windows10,
    Linux,
    Other,
}

impl GuestOs {
    pub fn is_windows(self) -> bool {
        matches!(self, Self::Windows11 | Self::Windows10)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuConfig {
    pub sockets: u32,
    pub cores: u32,
    pub threads: u32,
}

impl Default for CpuConfig {
    fn default() -> Self {
        Self {
            sockets: 1,
            cores: 4,
            threads: 1,
        }
    }
}

impl CpuConfig {
    pub fn total_vcpus(&self) -> u32 {
        self.sockets.saturating_mul(self.cores).saturating_mul(self.threads)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryConfig {
    pub size_mb: u64,
    pub ballooning: bool,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            size_mb: 8192,
            ballooning: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DiskFormat {
    #[default]
    Qcow2,
    Raw,
}

impl DiskFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Qcow2 => "qcow2",
            Self::Raw => "raw",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DiskBus {
    #[default]
    Nvme,
    Sata,
    Scsi,
    Virtio,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskConfig {
    pub id: String,
    pub path: PathBuf,
    pub format: DiskFormat,
    pub bus: DiskBus,
    pub size_gb: u64,
    pub model_override: Option<String>,
    pub serial_override: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CdromBus {
    #[default]
    Sata,
    Ide,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdromConfig {
    pub iso_path: Option<PathBuf>,
    pub bus: CdromBus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NetworkMode {
    Nat,
    #[default]
    HostOnly,
    IsolatedLan {
        segment_name: String,
    },
    Bridged {
        bridge_name: String,
    },
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NicModel {
    #[default]
    E1000e,
    E1000,
    Rtl8139,
    VirtioNet,
}

impl NicModel {
    pub fn qemu_device(self) -> &'static str {
        match self {
            Self::E1000e => "e1000e",
            Self::E1000 => "e1000",
            Self::Rtl8139 => "rtl8139",
            Self::VirtioNet => "virtio-net-pci",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub id: String,
    pub mode: NetworkMode,
    pub model: NicModel,
    pub mac_address: String,
    pub tap_ifname: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DisplayBackend {
    #[default]
    Spice,
    Vnc,
    Gtk,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VgaModel {
    #[default]
    Qxl,
    Std,
    VirtioGpu,
    VmwareSvga,
}

impl VgaModel {
    pub fn qemu_device(self) -> &'static str {
        match self {
            Self::Qxl => "qxl-vga",
            Self::Std => "VGA",
            Self::VirtioGpu => "virtio-vga",
            Self::VmwareSvga => "vmware-svga",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayConfig {
    pub backend: DisplayBackend,
    pub vga: VgaModel,
    /// Unix socket path (for SPICE/VNC) or TCP address/port (e.g. `127.0.0.1:5901`).
    pub endpoint: String,
    pub gl_acceleration: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbPassthrough {
    pub vendor_id: String,
    pub product_id: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PciPassthrough {
    /// PCI Bus:Device.Function address, e.g. `"0000:01:00.0"`.
    pub bdf: String,
    pub multifunction: bool,
    pub rombar: bool,
}

/// Complete VM definition persisted as `<vm_dir>/vm.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmConfig {
    pub id: Uuid,
    pub name: String,
    pub folder: String,
    pub os_type: GuestOs,
    #[serde(default)]
    pub notes: String,
    pub cpu: CpuConfig,
    pub memory: MemoryConfig,
    #[serde(default)]
    pub disks: Vec<DiskConfig>,
    pub cdrom: Option<CdromConfig>,
    #[serde(default)]
    pub networks: Vec<NetworkConfig>,
    pub display: DisplayConfig,
    #[serde(default)]
    pub usb_devices: Vec<UsbPassthrough>,
    #[serde(default)]
    pub pci_passthrough: Vec<PciPassthrough>,
    pub qmp_socket_path: PathBuf,
    pub tpm_socket_path: Option<PathBuf>,
    pub stealth: StealthProfile,
}

impl VmConfig {
    /// Deterministic localhost TCP port in `44000..54000` derived from a VM UUID (for Windows QMP).
    pub fn default_qmp_port_for(id: Uuid) -> u16 {
        44000 + (id.as_u128() % 10000) as u16
    }

    /// Deterministic VNC display number in `10..90` (`5910..5989`) derived from a VM UUID.
    pub fn default_vnc_display_for(id: Uuid) -> u16 {
        10 + (id.as_u128() % 80) as u16
    }

    /// Returns `Some("host:port")` when `qmp_socket_path` encodes a TCP QMP endpoint (`tcp:127.0.0.1:4444`).
    pub fn qmp_tcp_addr(&self) -> Option<String> {
        let raw = self.qmp_socket_path.to_string_lossy();
        if let Some(rest) = raw.strip_prefix("tcp:") {
            if !rest.trim().is_empty() {
                return Some(rest.trim().to_string());
            }
        }
        if raw.parse::<std::net::SocketAddr>().is_ok() {
            return Some(raw.into_owned());
        }
        None
    }

    /// Creates a new `VmConfig` with sensible VMware-like + security-lab defaults.
    pub fn new(
        name: impl Into<String>,
        vm_dir: impl AsRef<Path>,
        os_type: GuestOs,
        preset: HardwarePreset,
        stealth_level: StealthLevel,
    ) -> Self {
        let id = Uuid::new_v4();
        let name = name.into();
        let vm_dir = vm_dir.as_ref();
        let stealth = StealthProfile::from_preset(preset, stealth_level);

        let folder = match os_type {
            GuestOs::Windows11 | GuestOs::Windows10 => "Windows Targets".to_string(),
            GuestOs::Linux => "Linux Targets".to_string(),
            GuestOs::Other => "Malware Lab".to_string(),
        };

        let mac_address = stealth.peripherals.mac_oui_vendor.generate_mac();
        let short_id = &id.to_string()[..8];

        Self {
            id,
            name,
            folder,
            os_type,
            notes: String::new(),
            cpu: CpuConfig::default(),
            memory: MemoryConfig::default(),
            disks: vec![DiskConfig {
                id: "disk0".into(),
                path: vm_dir.join("disk0.qcow2"),
                format: DiskFormat::Qcow2,
                bus: DiskBus::Nvme,
                size_gb: 64,
                model_override: None,
                serial_override: None,
            }],
            cdrom: Some(CdromConfig {
                iso_path: None,
                bus: CdromBus::Sata,
            }),
            networks: vec![NetworkConfig {
                id: "net0".into(),
                mode: NetworkMode::HostOnly,
                model: NicModel::E1000e,
                mac_address,
                tap_ifname: Some(format!("cawere-{short_id}")),
            }],
            display: DisplayConfig {
                backend: DisplayBackend::Spice,
                vga: VgaModel::Qxl,
                endpoint: vm_dir.join("spice.sock").to_string_lossy().into_owned(),
                gl_acceleration: false,
            },
            usb_devices: Vec::new(),
            pci_passthrough: Vec::new(),
            qmp_socket_path: vm_dir.join("qmp.sock"),
            tpm_socket_path: None,
            stealth,
        }
    }

    /// Loads `VmConfig` from a `.toml` file.
    pub fn load_toml(path: impl AsRef<Path>) -> Result<Self> {
        let raw = fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates configuration invariants and saves `VmConfig` to a `.toml` file.
    pub fn save_toml(&self, path: impl AsRef<Path>) -> Result<()> {
        self.validate()?;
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

    /// Checks configuration sanity before generating QEMU flags or saving.
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(CoreError::InvalidConfig("VM name must not be empty".into()));
        }
        if self.cpu.sockets == 0 || self.cpu.cores == 0 || self.cpu.threads == 0 {
            return Err(CoreError::InvalidConfig(
                "CPU sockets, cores, and threads must all be >= 1".into(),
            ));
        }
        if self.memory.size_mb < 256 {
            return Err(CoreError::InvalidConfig(
                "Memory size must be at least 256 MB".into(),
            ));
        }
        for net in &self.networks {
            if !is_valid_mac(&net.mac_address) {
                return Err(CoreError::InvalidConfig(format!(
                    "Invalid MAC address '{}' on interface '{}'",
                    net.mac_address, net.id
                )));
            }
        }
        self.stealth.validate()?;
        Ok(())
    }

    /// Produces a cloned `VmConfig` with fresh VM UUID, socket paths, MAC addresses,
    /// and (for Full Clone) randomized SMBIOS/peripheral serials.
    pub fn clone_metadata(
        &self,
        new_name: impl Into<String>,
        new_vm_dir: impl AsRef<Path>,
        new_disk_path: impl AsRef<Path>,
        regenerate_hardware_serials: bool,
    ) -> Self {
        let mut cloned = self.clone();
        let new_id = Uuid::new_v4();
        let short_id = &new_id.to_string()[..8];
        let new_dir = new_vm_dir.as_ref();

        cloned.id = new_id;
        cloned.name = new_name.into();
        cloned.qmp_socket_path = if self.qmp_tcp_addr().is_some() || cfg!(windows) {
            PathBuf::from(format!(
                "tcp:127.0.0.1:{}",
                Self::default_qmp_port_for(new_id)
            ))
        } else {
            new_dir.join("qmp.sock")
        };

        if matches!(
            cloned.display.backend,
            DisplayBackend::Spice | DisplayBackend::Vnc
        ) {
            if cloned.display.endpoint.ends_with(".sock") {
                let sock_name = if cloned.display.backend == DisplayBackend::Spice {
                    "spice.sock"
                } else {
                    "vnc.sock"
                };
                cloned.display.endpoint = new_dir.join(sock_name).to_string_lossy().into_owned();
            } else if cloned.display.backend == DisplayBackend::Vnc {
                cloned.display.endpoint = format!(
                    "127.0.0.1:{}",
                    Self::default_vnc_display_for(new_id)
                );
            } else if cloned.display.backend == DisplayBackend::Spice {
                cloned.display.endpoint = format!(
                    "127.0.0.1:{}",
                    5930 + (new_id.as_u128() % 80) as u16
                );
            }
        }

        if let Some(first_disk) = cloned.disks.first_mut() {
            first_disk.path = new_disk_path.as_ref().to_path_buf();
        }

        for (idx, net) in cloned.networks.iter_mut().enumerate() {
            net.mac_address = cloned.stealth.peripherals.mac_oui_vendor.generate_mac();
            if net.tap_ifname.is_some() {
                net.tap_ifname = Some(format!("cawere-{short_id}-{idx}"));
            }
        }

        if regenerate_hardware_serials {
            cloned.stealth.randomize_identifiers();
        } else {
            // Even in a Linked Clone, system UUID should be unique to avoid lab collisions.
            cloned.stealth.smbios.uuid = Uuid::new_v4();
        }

        cloned
    }
}

fn is_valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
}
