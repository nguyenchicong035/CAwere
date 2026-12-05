use std::path::PathBuf;

use rand::Rng;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{DiskBus, NetworkMode, NicModel, VmConfig};
use crate::error::{CoreError, Result};

/// Default QEMU/KVM/Bochs/VMware signature strings that malware and anti-cheat probes check.
const KNOWN_VM_SIGNATURES: &[&str] = &[
    "qemu",
    "bochs",
    "bxpc",
    "kvmkvmkvm",
    "red hat",
    "virtio",
    "seabios",
    "52:54:00",
    "vmware",
    "vbox",
];

/// Overall intensity of anti-fingerprinting mitigations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StealthLevel {
    /// No spoofing; uses standard QEMU/KVM defaults.
    Disabled,
    /// Spoofs SMBIOS, ACPI OEM IDs, MAC OUI, storage model/serial, and hides hypervisor bit.
    #[default]
    Balanced,
    /// Balanced + strict sandbox isolation, OVMF UEFI, vmport=off, and timing hardening.
    Paranoid,
}

/// Built-in hardware identity presets mimicking real physical OEM machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HardwarePreset {
    #[default]
    DellXps15,
    LenovoThinkPadX1,
    AsusRogStrix,
    MsiCreatorZ16,
    Custom,
}

/// SMBIOS / DMI table spoofing values (Types 0, 1, 2, 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmbiosProfile {
    pub bios_vendor: String,
    pub bios_version: String,
    pub bios_date: String,

    pub manufacturer: String,
    pub product_name: String,
    pub version: String,
    pub serial_number: String,
    pub uuid: Uuid,
    pub sku: String,
    pub family: String,

    pub board_manufacturer: String,
    pub board_product: String,
    pub board_version: String,
    pub board_serial: String,
    pub board_asset_tag: String,

    pub chassis_manufacturer: String,
    pub chassis_type: u8,
    pub chassis_serial: String,
    pub chassis_asset_tag: String,
}

impl SmbiosProfile {
    /// Generates fresh randomized serial numbers and system UUID while preserving OEM identity.
    pub fn randomize_serials(&mut self) {
        self.uuid = Uuid::new_v4();
        self.serial_number = random_alnum(10);
        self.board_serial = format!(".{}.CN0{}.", random_alnum(7), random_alnum(5));
        self.chassis_serial = random_alnum(10);
    }
}

/// ACPI table identity overrides to eliminate `BOCHS` / `BXPC` / `QEMU` strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpiProfile {
    pub spoof_oem_ids: bool,
    /// Up to 6 ASCII characters (e.g., `"DELL  "`).
    pub oem_id: String,
    /// Up to 8 ASCII characters (e.g., `"CBX3    "`).
    pub oem_table_id: String,
    /// Optional paths to custom `.aml`/`.bin` ACPI tables (e.g., SLIC/MSDM).
    #[serde(default)]
    pub custom_acpi_tables: Vec<PathBuf>,
}

/// Vendor OUI presets for NIC MAC address generation (avoids QEMU's `52:54:00`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MacOuiVendor {
    #[default]
    Intel,
    Realtek,
    Dell,
    Lenovo,
    Custom([u8; 3]),
}

impl MacOuiVendor {
    /// Returns a 3-byte unicast OUI prefix (LSB of byte 0 is guaranteed 0).
    pub fn oui_bytes(self) -> [u8; 3] {
        match self {
            Self::Intel => [0xD8, 0xBB, 0xC1],
            Self::Realtek => [0x00, 0xE0, 0x4C],
            Self::Dell => [0xF8, 0xB1, 0x56],
            Self::Lenovo => [0x00, 0x09, 0x2D],
            Self::Custom(mut bytes) => {
                // Ensure unicast (clear I/G bit)
                bytes[0] &= 0xFE;
                bytes
            }
        }
    }

    /// Generates a random valid unicast MAC address under this vendor's OUI.
    pub fn generate_mac(self) -> String {
        let oui = self.oui_bytes();
        let mut rng = rand::thread_rng();
        format!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            oui[0],
            oui[1],
            oui[2],
            rng.gen::<u8>(),
            rng.gen::<u8>(),
            rng.gen::<u8>()
        )
    }
}

/// Storage and optical peripheral spoofing parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeripheralSpoofConfig {
    pub disk_vendor: String,
    pub disk_model: String,
    pub disk_serial: String,
    pub cdrom_model: String,
    pub cdrom_serial: String,
    pub mac_oui_vendor: MacOuiVendor,
}

impl PeripheralSpoofConfig {
    pub fn randomize_serials(&mut self) {
        self.disk_serial = format!("S6Z1NJ0{}", random_alnum(7));
        self.cdrom_serial = format!("K9B{}", random_alnum(9));
    }
}

/// CPUID and hypervisor visibility settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuStealthConfig {
    /// Hides the hypervisor present bit (`CPUID.1:ECX[31]`) via `kvm=off`.
    pub hide_hypervisor_bit: bool,
    /// Enables Hyper-V enlightenments for Windows stability with a spoofed vendor ID.
    pub hyperv_enlightenments: bool,
    /// Custom 12-character Hyper-V vendor ID (replaces `KVMKVMKVM`).
    pub hv_vendor_id: String,
    /// Passes host CPU features (`-cpu host`) instead of generic QEMU CPU models.
    pub host_passthrough: bool,
    /// Disables virtual PMU (`pmu=off`) to reduce performance counter anomalies.
    pub pmu_off: bool,
    /// Exposes L3 cache topology (`l3-cache=on`) to match physical CPUs.
    pub expose_l3_cache: bool,
}

/// Timing, firmware, and QEMU machine backdoor hardening.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimingAndFirmwareConfig {
    /// Uses custom OVMF (UEFI) firmware rather than SeaBIOS.
    pub uefi_ovmf: bool,
    pub ovmf_code_path: Option<PathBuf>,
    pub ovmf_vars_path: Option<PathBuf>,
    /// Exposes invariant TSC (`+invtsc`) and stable timekeeping flags.
    pub stable_tsc: bool,
    /// Keeps HPET enabled (recommended for Windows timing checks).
    pub hpet_enabled: bool,
    /// Disables VMware backdoor I/O port 0x5658 (`vmport=off`).
    pub disable_vmport: bool,
}

/// Strict malware-lab isolation controls between Host and Guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrictSandboxConfig {
    pub enabled: bool,
    pub disable_clipboard: bool,
    pub disable_file_transfer: bool,
    pub disable_shared_folders: bool,
    pub warn_on_external_network: bool,
}

/// Complete Anti-Fingerprinting / Stealth profile attached to a VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthProfile {
    pub level: StealthLevel,
    pub preset: HardwarePreset,
    pub smbios: SmbiosProfile,
    pub acpi: AcpiProfile,
    pub peripherals: PeripheralSpoofConfig,
    pub cpu: CpuStealthConfig,
    pub timing_firmware: TimingAndFirmwareConfig,
    pub strict_sandbox: StrictSandboxConfig,
}

impl Default for StealthProfile {
    fn default() -> Self {
        Self::from_preset(HardwarePreset::DellXps15, StealthLevel::Paranoid)
    }
}

impl StealthProfile {
    /// Builds a realistic, ready-to-use `StealthProfile` from an OEM hardware preset.
    pub fn from_preset(preset: HardwarePreset, level: StealthLevel) -> Self {
        let (smbios, acpi, peripherals, hv_vendor) = match preset {
            HardwarePreset::DellXps15 | HardwarePreset::Custom => (
                SmbiosProfile {
                    bios_vendor: "Dell Inc.".into(),
                    bios_version: "1.14.0".into(),
                    bios_date: "04/12/2025".into(),
                    manufacturer: "Dell Inc.".into(),
                    product_name: "XPS 15 9530".into(),
                    version: "1.0".into(),
                    serial_number: random_alnum(7),
                    uuid: Uuid::new_v4(),
                    sku: "0BEB".into(),
                    family: "XPS".into(),
                    board_manufacturer: "Dell Inc.".into(),
                    board_product: "0N92K8".into(),
                    board_version: "A00".into(),
                    board_serial: format!(".{}.CN0{}.", random_alnum(7), random_alnum(5)),
                    board_asset_tag: "Not Specified".into(),
                    chassis_manufacturer: "Dell Inc.".into(),
                    chassis_type: 10, // Notebook
                    chassis_serial: random_alnum(7),
                    chassis_asset_tag: "Not Specified".into(),
                },
                AcpiProfile {
                    spoof_oem_ids: level != StealthLevel::Disabled,
                    oem_id: "DELL  ".into(),
                    oem_table_id: "CBX3    ".into(),
                    custom_acpi_tables: Vec::new(),
                },
                PeripheralSpoofConfig {
                    disk_vendor: "Samsung".into(),
                    disk_model: "Samsung SSD 990 PRO 1TB".into(),
                    disk_serial: format!("S6Z1NJ0{}", random_alnum(7)),
                    cdrom_model: "HL-DT-ST DVDRAM GUE1N".into(),
                    cdrom_serial: format!("K9B{}", random_alnum(9)),
                    mac_oui_vendor: MacOuiVendor::Intel,
                },
                "GenuineIntel".to_string(),
            ),
            HardwarePreset::LenovoThinkPadX1 => (
                SmbiosProfile {
                    bios_vendor: "LENOVO".into(),
                    bios_version: "N3XET52W (1.27 )".into(),
                    bios_date: "05/20/2025".into(),
                    manufacturer: "LENOVO".into(),
                    product_name: "21HM002GUS".into(),
                    version: "ThinkPad X1 Carbon Gen 11".into(),
                    serial_number: format!("PF{}", random_alnum(6)),
                    uuid: Uuid::new_v4(),
                    sku: "LENOVO_MT_21HM_BU_Think_FM_ThinkPad X1 Carbon Gen 11".into(),
                    family: "ThinkPad X1 Carbon Gen 11".into(),
                    board_manufacturer: "LENOVO".into(),
                    board_product: "21HM002GUS".into(),
                    board_version: "SDK0T76463 WIN".into(),
                    board_serial: format!("L1HF{}", random_alnum(7)),
                    board_asset_tag: "Not Available".into(),
                    chassis_manufacturer: "LENOVO".into(),
                    chassis_type: 10,
                    chassis_serial: format!("PF{}", random_alnum(6)),
                    chassis_asset_tag: "No Asset Information".into(),
                },
                AcpiProfile {
                    spoof_oem_ids: level != StealthLevel::Disabled,
                    oem_id: "LENOVO".into(),
                    oem_table_id: "TP-N3X  ".into(),
                    custom_acpi_tables: Vec::new(),
                },
                PeripheralSpoofConfig {
                    disk_vendor: "SKHynix".into(),
                    disk_model: "SKHynix_HFS001TEJ9X101N".into(),
                    disk_serial: format!("CY38N{}", random_alnum(9)),
                    cdrom_model: "PLDS DVD-RW DA8AESH".into(),
                    cdrom_serial: format!("DX{}", random_alnum(10)),
                    mac_oui_vendor: MacOuiVendor::Lenovo,
                },
                "GenuineIntel".to_string(),
            ),
            HardwarePreset::AsusRogStrix => (
                SmbiosProfile {
                    bios_vendor: "American Megatrends Inc.".into(),
                    bios_version: "G614JV.328".into(),
                    bios_date: "03/18/2025".into(),
                    manufacturer: "ASUSTeK COMPUTER INC.".into(),
                    product_name: "ROG Strix G16 G614JV".into(),
                    version: "1.0".into(),
                    serial_number: format!("R4NRKD{}", random_alnum(9)),
                    uuid: Uuid::new_v4(),
                    sku: "ASUS-NotebookSKU".into(),
                    family: "ROG Strix".into(),
                    board_manufacturer: "ASUSTeK COMPUTER INC.".into(),
                    board_product: "G614JV".into(),
                    board_version: "1.0".into(),
                    board_serial: format!("BSN{}", random_alnum(12)),
                    board_asset_tag: "ATN12345678901234567".into(),
                    chassis_manufacturer: "ASUSTeK COMPUTER INC.".into(),
                    chassis_type: 10,
                    chassis_serial: format!("R4NRKD{}", random_alnum(9)),
                    chassis_asset_tag: "No Asset Tag".into(),
                },
                AcpiProfile {
                    spoof_oem_ids: level != StealthLevel::Disabled,
                    oem_id: "_ASUS_".into(),
                    oem_table_id: "Notebook".into(),
                    custom_acpi_tables: Vec::new(),
                },
                PeripheralSpoofConfig {
                    disk_vendor: "WDC".into(),
                    disk_model: "WD_BLACK SN850X 1000GB".into(),
                    disk_serial: format!("2348{}", random_alnum(8)),
                    cdrom_model: "ASUS SDRW-08D2S-U".into(),
                    cdrom_serial: format!("AS{}", random_alnum(10)),
                    mac_oui_vendor: MacOuiVendor::Realtek,
                },
                "GenuineIntel".to_string(),
            ),
            HardwarePreset::MsiCreatorZ16 => (
                SmbiosProfile {
                    bios_vendor: "American Megatrends International, LLC.".into(),
                    bios_version: "E1572IMS.10A".into(),
                    bios_date: "02/11/2025".into(),
                    manufacturer: "Micro-Star International Co., Ltd.".into(),
                    product_name: "Creator Z16 A12UET".into(),
                    version: "REV:1.0".into(),
                    serial_number: format!("K2203N{}", random_alnum(8)),
                    uuid: Uuid::new_v4(),
                    sku: "1572.1".into(),
                    family: "Creator".into(),
                    board_manufacturer: "Micro-Star International Co., Ltd.".into(),
                    board_product: "MS-1572".into(),
                    board_version: "REV:1.0".into(),
                    board_serial: format!("BSS-0123456789{}", random_alnum(4)),
                    board_asset_tag: "Default string".into(),
                    chassis_manufacturer: "Micro-Star International Co., Ltd.".into(),
                    chassis_type: 10,
                    chassis_serial: format!("K2203N{}", random_alnum(8)),
                    chassis_asset_tag: "Default string".into(),
                },
                AcpiProfile {
                    spoof_oem_ids: level != StealthLevel::Disabled,
                    oem_id: "MSI_NB".into(),
                    oem_table_id: "MEGABOOK".into(),
                    custom_acpi_tables: Vec::new(),
                },
                PeripheralSpoofConfig {
                    disk_vendor: "Micron".into(),
                    disk_model: "Micron_3400_MTFDKBA1T0TFH".into(),
                    disk_serial: format!("22313{}", random_alnum(7)),
                    cdrom_model: "HL-DT-ST DVDRAM GP65NB60".into(),
                    cdrom_serial: format!("M9N{}", random_alnum(9)),
                    mac_oui_vendor: MacOuiVendor::Intel,
                },
                "GenuineIntel".to_string(),
            ),
        };

        let enabled = level != StealthLevel::Disabled;
        let paranoid = level == StealthLevel::Paranoid;

        Self {
            level,
            preset,
            smbios,
            acpi,
            peripherals,
            cpu: CpuStealthConfig {
                hide_hypervisor_bit: enabled,
                hyperv_enlightenments: enabled,
                hv_vendor_id: hv_vendor,
                host_passthrough: enabled,
                pmu_off: paranoid,
                expose_l3_cache: enabled,
            },
            timing_firmware: TimingAndFirmwareConfig {
                uefi_ovmf: enabled,
                ovmf_code_path: None,
                ovmf_vars_path: None,
                stable_tsc: paranoid,
                hpet_enabled: true,
                disable_vmport: enabled,
            },
            strict_sandbox: StrictSandboxConfig {
                enabled: paranoid,
                disable_clipboard: paranoid,
                disable_file_transfer: paranoid,
                disable_shared_folders: paranoid,
                warn_on_external_network: paranoid,
            },
        }
    }

    /// Regenerates machine-unique serial numbers and UUID (used for Full Clone).
    pub fn randomize_identifiers(&mut self) {
        self.smbios.randomize_serials();
        self.peripherals.randomize_serials();
    }

    /// Validates StealthProfile constraints before building QEMU arguments.
    pub fn validate(&self) -> Result<()> {
        if self.level == StealthLevel::Disabled {
            return Ok(());
        }
        if self.cpu.hyperv_enlightenments && self.cpu.hv_vendor_id.len() > 12 {
            return Err(CoreError::InvalidConfig(format!(
                "hv_vendor_id '{}' exceeds QEMU/Hyper-V 12-character limit",
                self.cpu.hv_vendor_id
            )));
        }
        if self.acpi.spoof_oem_ids && self.acpi.oem_id.len() > 6 {
            return Err(CoreError::InvalidConfig(format!(
                "ACPI OEM ID '{}' exceeds 6 characters",
                self.acpi.oem_id
            )));
        }
        if self.acpi.spoof_oem_ids && self.acpi.oem_table_id.len() > 8 {
            return Err(CoreError::InvalidConfig(format!(
                "ACPI OEM Table ID '{}' exceeds 8 characters",
                self.acpi.oem_table_id
            )));
        }
        Ok(())
    }

    /// Audits the full VM configuration for virtualization fingerprints and sandbox leaks.
    pub fn audit(&self, vm: &VmConfig) -> StealthAuditReport {
        let mut findings = Vec::new();

        // 1. SMBIOS signature check
        let smbios_fields = [
            ("bios_vendor", self.smbios.bios_vendor.as_str()),
            ("manufacturer", self.smbios.manufacturer.as_str()),
            ("product_name", self.smbios.product_name.as_str()),
            ("board_manufacturer", self.smbios.board_manufacturer.as_str()),
            ("chassis_manufacturer", self.smbios.chassis_manufacturer.as_str()),
        ];
        let smbios_leak = smbios_fields
            .iter()
            .find(|(_, v)| contains_vm_signature(v));
        findings.push(match smbios_leak {
            Some((field, val)) => AuditFinding::fail(
                "SMBIOS / DMI Strings",
                format!("Field '{field}' contains virtualization signature: '{val}'"),
            ),
            None if self.level == StealthLevel::Disabled => AuditFinding::warn(
                "SMBIOS / DMI Strings",
                "Stealth level is Disabled; QEMU defaults will be exposed to Guest",
            ),
            None => AuditFinding::pass(
                "SMBIOS / DMI Strings",
                format!(
                    "Spoofed as {} {}",
                    self.smbios.manufacturer, self.smbios.product_name
                ),
            ),
        });

        // 2. ACPI OEM ID check
        if self.level != StealthLevel::Disabled && self.acpi.spoof_oem_ids {
            if contains_vm_signature(&self.acpi.oem_id)
                || contains_vm_signature(&self.acpi.oem_table_id)
            {
                findings.push(AuditFinding::fail(
                    "ACPI OEM Tables",
                    "ACPI OEM ID or Table ID contains BOCHS/BXPC/QEMU signature",
                ));
            } else {
                findings.push(AuditFinding::pass(
                    "ACPI OEM Tables",
                    format!(
                        "OEM ID '{}' / Table ID '{}' configured (custom tables: {})",
                        self.acpi.oem_id.trim(),
                        self.acpi.oem_table_id.trim(),
                        self.acpi.custom_acpi_tables.len()
                    ),
                ));
            }
        } else {
            findings.push(AuditFinding::warn(
                "ACPI OEM Tables",
                "ACPI OEM spoofing disabled; Guest may see BOCHS/BXPC strings",
            ));
        }

        // 3. CPUID / Hypervisor bit
        if self.cpu.hide_hypervisor_bit {
            if self.cpu.hyperv_enlightenments && contains_vm_signature(&self.cpu.hv_vendor_id) {
                findings.push(AuditFinding::fail(
                    "CPUID / Hyper-V Vendor",
                    format!("hv_vendor_id '{}' exposes hypervisor signature", self.cpu.hv_vendor_id),
                ));
            } else {
                findings.push(AuditFinding::pass(
                    "CPUID / Hyper-V Vendor",
                    format!(
                        "kvm=off enabled; hv_vendor_id='{}'",
                        self.cpu.hv_vendor_id
                    ),
                ));
            }
        } else {
            findings.push(AuditFinding::fail(
                "CPUID / Hyper-V Vendor",
                "hide_hypervisor_bit is OFF (CPUID.1:ECX[31] exposes hypervisor presence)",
            ));
        }

        // 4. VMware backdoor I/O port & Firmware
        if self.timing_firmware.disable_vmport && self.timing_firmware.uefi_ovmf {
            findings.push(AuditFinding::pass(
                "Firmware & VMware Backdoor",
                "OVMF UEFI enabled and vmport=off strips port 0x5658 backdoor",
            ));
        } else {
            findings.push(AuditFinding::warn(
                "Firmware & VMware Backdoor",
                "Enable both uefi_ovmf and disable_vmport to avoid SeaBIOS / port 0x5658 leaks",
            ));
        }

        // 5. Storage bus & model check
        let virtio_disks = vm
            .disks
            .iter()
            .filter(|d| d.bus == DiskBus::Virtio)
            .count();
        if virtio_disks > 0 {
            findings.push(AuditFinding::warn(
                "Storage Bus & Model",
                format!(
                    "{virtio_disks} disk(s) use VirtIO bus (exposes Red Hat/VirtIO drivers); prefer NVMe or SATA"
                ),
            ));
        } else if contains_vm_signature(&self.peripherals.disk_model) {
            findings.push(AuditFinding::fail(
                "Storage Bus & Model",
                "Spoofed disk model contains VM signature",
            ));
        } else {
            findings.push(AuditFinding::pass(
                "Storage Bus & Model",
                format!(
                    "Emulating '{}' (serial {}) over non-VirtIO bus",
                    self.peripherals.disk_model, self.peripherals.disk_serial
                ),
            ));
        }

        // 6. NIC & MAC OUI check
        let mac_issue = vm.networks.iter().find(|n| {
            n.mac_address.to_ascii_lowercase().starts_with("52:54:00")
                || n.model == NicModel::VirtioNet
        });
        match mac_issue {
            Some(nic) if nic.mac_address.to_ascii_lowercase().starts_with("52:54:00") => {
                findings.push(AuditFinding::fail(
                    "Network MAC OUI",
                    format!("NIC '{}' uses default QEMU OUI 52:54:00", nic.mac_address),
                ));
            }
            Some(nic) => {
                findings.push(AuditFinding::warn(
                    "Network MAC OUI",
                    format!(
                        "NIC '{}' uses VirtioNet (exposes Red Hat VirtIO NIC); prefer e1000e",
                        nic.mac_address
                    ),
                ));
            }
            None => {
                findings.push(AuditFinding::pass(
                    "Network MAC OUI",
                    "All NICs use realistic hardware models and non-QEMU MAC OUIs",
                ));
            }
        }

        // 7. Strict Sandbox isolation check
        if self.strict_sandbox.enabled {
            let exposed_net = vm.networks.iter().any(|n| {
                matches!(n.mode, NetworkMode::Bridged { .. } | NetworkMode::Nat)
            });
            if !self.strict_sandbox.disable_clipboard || !self.strict_sandbox.disable_shared_folders {
                findings.push(AuditFinding::warn(
                    "Strict Sandbox Isolation",
                    "Strict sandbox is enabled but clipboard or shared folders are not fully locked",
                ));
            } else if exposed_net && self.strict_sandbox.warn_on_external_network {
                findings.push(AuditFinding::warn(
                    "Strict Sandbox Isolation",
                    "Clipboard/file-transfer locked, but VM has NAT/Bridged external network attached",
                ));
            } else {
                findings.push(AuditFinding::pass(
                    "Strict Sandbox Isolation",
                    "Clipboard, file transfer, shared folders, and external network are isolated",
                ));
            }
        } else {
            findings.push(AuditFinding::warn(
                "Strict Sandbox Isolation",
                "Strict Sandbox Mode is disabled (recommended for live malware analysis)",
            ));
        }

        let total = findings.len() as f32;
        let points: f32 = findings
            .iter()
            .map(|f| match f.status {
                AuditStatus::Pass => 1.0,
                AuditStatus::Warn => 0.5,
                AuditStatus::Fail => 0.0,
            })
            .sum();
        let score = if total > 0.0 {
            ((points / total) * 100.0).round() as u8
        } else {
            0
        };

        StealthAuditReport {
            vm_name: vm.name.clone(),
            stealth_level: self.level,
            preset: self.preset,
            score,
            findings,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    pub category: String,
    pub status: AuditStatus,
    pub message: String,
}

impl AuditFinding {
    fn pass(category: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            category: category.into(),
            status: AuditStatus::Pass,
            message: message.into(),
        }
    }

    fn warn(category: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            category: category.into(),
            status: AuditStatus::Warn,
            message: message.into(),
        }
    }

    fn fail(category: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            category: category.into(),
            status: AuditStatus::Fail,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthAuditReport {
    pub vm_name: String,
    pub stealth_level: StealthLevel,
    pub preset: HardwarePreset,
    pub score: u8,
    pub findings: Vec<AuditFinding>,
}

fn contains_vm_signature(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    KNOWN_VM_SIGNATURES.iter().any(|sig| lower.contains(sig))
}

fn random_alnum(len: usize) -> String {
    const CHARSET: &[u8] = b"0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| {
            let idx = rng.gen_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}
