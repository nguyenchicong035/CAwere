pub mod config;
pub mod devices;
pub mod disk;
pub mod env;
pub mod error;
pub mod lab;
pub mod network;
pub mod ovmf_patch;
pub mod qemu;
pub mod stealth;

pub use config::{
    CdromBus, CdromConfig, CpuConfig, DiskBus, DiskConfig, DiskFormat, DisplayBackend,
    DisplayConfig, GuestOs, MemoryConfig, NetworkConfig, NetworkMode, NicModel, PciPassthrough,
    UsbPassthrough, VgaModel, VmConfig,
};
pub use devices::{
    discover_pci_devices, discover_pci_devices_in, discover_usb_devices, discover_usb_devices_in,
    HostPciDevice, HostUsbDevice,
};
pub use disk::{DiskImageInfo, DiskSnapshotInfo, QemuImgManager};
pub use env::{EnvReport, LinuxEnvChecker, OvmfPair};
pub use error::{CoreError, Result};
pub use lab::{build_tcpdump_args, DetonationConfig, DetonationReport, LabEventRecord};
pub use network::{
    build_network_down_script, build_network_up_script, discover_host_interfaces,
    networks_toml_path, HostNetInterface, VirtualNetKind, VirtualNetworkConfigSet,
    VirtualNetworkProfile,
};
pub use ovmf_patch::{
    audit_ovmf_bytes, audit_ovmf_file, default_ovmf_replacements, patch_ovmf_bytes,
    patch_ovmf_copy, OvmfAuditReport, OvmfStringFinding,
};
pub use qemu::{build_spoofed_ssdt_table, write_spoofed_ssdt_file, QemuCommandBuilder, QemuLaunchSpec};
pub use stealth::{
    AcpiProfile, AuditFinding, AuditStatus, CpuStealthConfig, HardwarePreset, MacOuiVendor,
    PeripheralSpoofConfig, SmbiosProfile, StealthAuditReport, StealthLevel, StealthProfile,
    StrictSandboxConfig, TimingAndFirmwareConfig,
};
