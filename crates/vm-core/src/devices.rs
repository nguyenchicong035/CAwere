use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// USB device discovered from Linux `/sys/bus/usb/devices` for QEMU passthrough.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostUsbDevice {
    pub sysfs_id: String,
    pub vendor_id: String,
    pub product_id: String,
    pub manufacturer: String,
    pub product: String,
    pub serial: Option<String>,
}

/// PCI device & IOMMU group discovered from Linux `/sys/bus/pci/devices` for VFIO passthrough.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPciDevice {
    pub bdf: String,
    pub vendor_id: String,
    pub device_id: String,
    pub class_hex: String,
    pub driver: Option<String>,
    pub iommu_group: Option<u32>,
    pub group_device_count: usize,
    pub vfio_ready: bool,
}

/// Lists physical USB devices attached to the Linux host (`/sys/bus/usb/devices`).
pub fn discover_usb_devices() -> Vec<HostUsbDevice> {
    discover_usb_devices_in(Path::new("/sys/bus/usb/devices"))
}

pub fn discover_usb_devices_in(root: &Path) -> Vec<HostUsbDevice> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };

    let mut devices = Vec::new();
    for entry in entries.flatten() {
        let sysfs_id = entry.file_name().to_string_lossy().into_owned();
        // Skip root hubs (`usb1`) and interface sub-nodes (`1-2:1.0`)
        if sysfs_id.starts_with("usb") || sysfs_id.contains(':') {
            continue;
        }
        let dir = entry.path();
        let Some(vendor_id) = read_trimmed(&dir.join("idVendor")) else {
            continue;
        };
        let Some(product_id) = read_trimmed(&dir.join("idProduct")) else {
            continue;
        };
        devices.push(HostUsbDevice {
            sysfs_id,
            vendor_id,
            product_id,
            manufacturer: read_trimmed(&dir.join("manufacturer"))
                .unwrap_or_else(|| "Unknown Vendor".into()),
            product: read_trimmed(&dir.join("product")).unwrap_or_else(|| "USB Device".into()),
            serial: read_trimmed(&dir.join("serial")),
        });
    }
    devices.sort_by(|a, b| a.sysfs_id.cmp(&b.sysfs_id));
    devices
}

/// Lists PCI devices and their IOMMU group / `vfio-pci` binding status.
pub fn discover_pci_devices() -> Vec<HostPciDevice> {
    discover_pci_devices_in(
        Path::new("/sys/bus/pci/devices"),
        Path::new("/sys/kernel/iommu_groups"),
    )
}

pub fn discover_pci_devices_in(pci_root: &Path, iommu_root: &Path) -> Vec<HostPciDevice> {
    let Ok(entries) = fs::read_dir(pci_root) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let bdf = entry.file_name().to_string_lossy().into_owned();
        let dir = entry.path();
        let Some(vendor_id) = read_trimmed(&dir.join("vendor")) else {
            continue;
        };
        let Some(device_id) = read_trimmed(&dir.join("device")) else {
            continue;
        };
        let class_hex = read_trimmed(&dir.join("class")).unwrap_or_default();

        let driver = fs::read_link(dir.join("driver"))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));

        let iommu_group = fs::read_link(dir.join("iommu_group"))
            .ok()
            .and_then(|p| {
                p.file_name()
                    .and_then(|n| n.to_string_lossy().parse::<u32>().ok())
            });

        let group_device_count = iommu_group
            .and_then(|g| fs::read_dir(iommu_root.join(g.to_string()).join("devices")).ok())
            .map(|iter| iter.count())
            .unwrap_or(0);

        let vfio_ready = driver.as_deref() == Some("vfio-pci");
        out.push(HostPciDevice {
            bdf,
            vendor_id,
            device_id,
            class_hex,
            driver,
            iommu_group,
            group_device_count,
            vfio_ready,
        });
    }
    out.sort_by(|a, b| a.bdf.cmp(&b.bdf));
    out
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}
