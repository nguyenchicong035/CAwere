use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::{
    CdromBus, DiskBus, DisplayBackend, NetworkMode, VmConfig,
};
use crate::error::Result;
use crate::stealth::{AcpiProfile, StealthLevel};

/// Generated QEMU launch command and any non-fatal configuration warnings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QemuLaunchSpec {
    pub program: String,
    pub args: Vec<String>,
    pub warnings: Vec<String>,
}

impl QemuLaunchSpec {
    /// Renders a shell-escaped preview of the full QEMU command line.
    pub fn to_shell_string(&self) -> String {
        let mut parts = Vec::with_capacity(1 + self.args.len());
        parts.push(shell_quote(&self.program));
        for arg in &self.args {
            parts.push(shell_quote(arg));
        }
        parts.join(" ")
    }
}

/// Translates a `VmConfig` + `StealthProfile` into `qemu-system-x86_64` CLI arguments.
pub struct QemuCommandBuilder;

impl QemuCommandBuilder {
    pub const DEFAULT_QEMU_BIN: &'static str = "qemu-system-x86_64";

    /// Builds a complete `QemuLaunchSpec` after validating the VM configuration.
    pub fn build(vm: &VmConfig) -> Result<QemuLaunchSpec> {
        vm.validate()?;

        let mut args: Vec<String> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();
        let stealth_active = vm.stealth.level != StealthLevel::Disabled;

        // 1. VM Process & Name (`process=` is POSIX/Linux-only in QEMU)
        let short_id = &vm.id.to_string()[..8];
        args.push("-name".into());
        if cfg!(target_os = "windows") {
            args.push(escape_qemu_opt(&vm.name));
        } else {
            args.push(format!(
                "{},process=cawere-{}",
                escape_qemu_opt(&vm.name),
                short_id
            ));
        }

        // 2. Machine type, host acceleration, HPET, and VMware backdoor port mitigation
        let mut machine_opts = vec!["type=q35".to_string()];
        if cfg!(target_os = "windows") {
            args.push("-accel".into());
            args.push("whpx".into());
            args.push("-accel".into());
            args.push("tcg".into());
            if stealth_active && vm.stealth.timing_firmware.disable_vmport {
                machine_opts.push("vmport=off".to_string());
            }
            if !vm.stealth.timing_firmware.hpet_enabled {
                machine_opts.push("hpet=off".to_string());
            }
        } else {
            machine_opts.push("accel=kvm".to_string());
            if stealth_active && vm.stealth.timing_firmware.disable_vmport {
                machine_opts.push("vmport=off".to_string());
            }
            if !vm.stealth.timing_firmware.hpet_enabled {
                machine_opts.push("hpet=off".to_string());
            }
            machine_opts.push("kernel_irqchip=on".to_string());
        }
        args.push("-machine".into());
        args.push(machine_opts.join(","));

        // 3. CPU topology & CPUID / Hyper-V masking
        let cpu_flag = build_cpu_flag(vm, stealth_active);
        args.push("-cpu".into());
        args.push(cpu_flag);

        args.push("-smp".into());
        args.push(format!(
            "cpus={},sockets={},cores={},threads={}",
            vm.cpu.total_vcpus(),
            vm.cpu.sockets,
            vm.cpu.cores,
            vm.cpu.threads
        ));

        // 4. Memory
        args.push("-m".into());
        args.push(format!("{}M", vm.memory.size_mb));
        if vm.memory.ballooning {
            args.push("-device".into());
            args.push("virtio-balloon-pci,id=balloon0".into());
            if stealth_active {
                warnings.push(
                    "Memory ballooning attaches virtio-balloon-pci, which can leak VirtIO device IDs."
                        .into(),
                );
            }
        }

        // 5. OVMF UEFI firmware (or SeaBIOS fallback)
        if vm.stealth.timing_firmware.uefi_ovmf {
            match (
                &vm.stealth.timing_firmware.ovmf_code_path,
                &vm.stealth.timing_firmware.ovmf_vars_path,
            ) {
                (Some(code), Some(vars)) => {
                    args.push("-drive".into());
                    args.push(format!(
                        "if=pflash,format=raw,readonly=on,file={}",
                        escape_qemu_opt(&code.to_string_lossy())
                    ));
                    args.push("-drive".into());
                    args.push(format!(
                        "if=pflash,format=raw,file={}",
                        escape_qemu_opt(&vars.to_string_lossy())
                    ));
                }
                _ => {
                    warnings.push(
                        "uefi_ovmf is enabled, but ovmf_code_path/ovmf_vars_path are unset; run `cawere env-check` to auto-discover OVMF paths."
                            .into(),
                    );
                }
            }
        }

        // 6. SMBIOS / DMI spoofing
        if stealth_active {
            push_smbios_args(&mut args, &vm.stealth);
        } else {
            args.push("-uuid".into());
            args.push(vm.id.to_string());
        }

        // 7. ACPI OEM table spoofing
        if stealth_active && vm.stealth.acpi.spoof_oem_ids {
            if vm.stealth.acpi.custom_acpi_tables.is_empty() {
                warnings.push(
                    "ACPI OEM ID spoofing is enabled without custom_acpi_tables; attach a generated SSDT/SLIC table in stealth.acpi.custom_acpi_tables to propagate OEM IDs in upstream QEMU."
                        .into(),
                );
            } else {
                for table_path in &vm.stealth.acpi.custom_acpi_tables {
                    args.push("-acpitable".into());
                    args.push(format!(
                        "oem_id={},oem_table_id={},file={}",
                        escape_qemu_opt(&pad_or_trim(&vm.stealth.acpi.oem_id, 6)),
                        escape_qemu_opt(&pad_or_trim(&vm.stealth.acpi.oem_table_id, 8)),
                        escape_qemu_opt(&table_path.to_string_lossy())
                    ));
                }
            }
        }

        // 8. RTC timing controls (HPET is configured via `-machine hpet=off` for QEMU 9+/10+)
        let rtc_base = if vm.os_type.is_windows() {
            "localtime"
        } else {
            "utc"
        };
        args.push("-rtc".into());
        args.push(format!("base={rtc_base},driftfix=slew"));

        // 9. Storage (Disks & CD-ROM)
        push_storage_args(&mut args, vm, stealth_active, &mut warnings);

        // 10. Networking
        push_network_args(&mut args, vm, stealth_active, &mut warnings);

        // 11. Display & Strict Sandbox clipboard/file-transfer controls
        push_display_args(&mut args, vm);

        // 12. USB & VFIO PCI Passthrough
        push_passthrough_args(&mut args, vm);

        // 13. TPM 2.0 (swtpm) if configured (useful for Windows 11)
        if let Some(tpm_sock) = &vm.tpm_socket_path {
            args.push("-chardev".into());
            args.push(format!(
                "socket,id=chrtpm,path={}",
                escape_qemu_opt(&tpm_sock.to_string_lossy())
            ));
            args.push("-tpmdev".into());
            args.push("emulator,id=tpm0,chardev=chrtpm".into());
            args.push("-device".into());
            args.push("tpm-tis,tpmdev=tpm0".into());
        }

        // 14. QMP control endpoint (Unix socket on Linux, TCP on Windows)
        args.push("-qmp".into());
        if let Some(tcp_addr) = vm.qmp_tcp_addr() {
            args.push(format!(
                "tcp:{},server=on,wait=off",
                escape_qemu_opt(&tcp_addr)
            ));
        } else {
            args.push(format!(
                "unix:{},server=on,wait=off",
                escape_qemu_opt(&vm.qmp_socket_path.to_string_lossy())
            ));
        }

        let program = crate::env::resolve_qemu_system_binary()
            .to_string_lossy()
            .into_owned();

        Ok(QemuLaunchSpec {
            program,
            args,
            warnings,
        })
    }
}

/// Builds a minimal 36-byte spec-compliant ACPI SSDT binary header with spoofed OEM IDs
/// and a valid 8-bit ACPI checksum, ready to pass via `-acpitable`.
pub fn build_spoofed_ssdt_table(acpi: &AcpiProfile) -> [u8; 36] {
    let mut table = [0u8; 36];
    table[0..4].copy_from_slice(b"SSDT");
    table[4..8].copy_from_slice(&36u32.to_le_bytes()); // Length
    table[8] = 2; // Revision
    table[9] = 0; // Checksum placeholder

    let oem_id = pad_or_trim(&acpi.oem_id, 6);
    table[10..16].copy_from_slice(oem_id.as_bytes());

    let oem_table_id = pad_or_trim(&acpi.oem_table_id, 8);
    table[16..24].copy_from_slice(oem_table_id.as_bytes());

    table[24..28].copy_from_slice(&1u32.to_le_bytes()); // OEM Revision
    table[28..32].copy_from_slice(b"INTL"); // ASL Compiler ID
    table[32..36].copy_from_slice(&0x20240101u32.to_le_bytes()); // ASL Compiler Revision

    let sum: u8 = table.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    table[9] = 0u8.wrapping_sub(sum);
    table
}

fn build_cpu_flag(vm: &VmConfig, stealth_active: bool) -> String {
    let mut opts: Vec<String> = Vec::new();
    let cpu = &vm.stealth.cpu;

    if cfg!(target_os = "windows") {
        // Use `max` on Windows so QEMU works cleanly under both WHPX and TCG fallback.
        opts.push("max".into());
    } else if stealth_active && cpu.host_passthrough {
        opts.push("host".into());
    } else {
        opts.push("max".into());
    }

    if !cfg!(target_os = "windows") {
        if stealth_active && cpu.hide_hypervisor_bit {
            opts.push("kvm=off".into());
        }
        if stealth_active && cpu.pmu_off {
            opts.push("pmu=off".into());
        }
        if stealth_active && cpu.expose_l3_cache {
            opts.push("l3-cache=on".into());
        }
        if stealth_active && vm.stealth.timing_firmware.stable_tsc {
            opts.push("+invtsc".into());
        }
    }

    if vm.os_type.is_windows() && (!stealth_active || cpu.hyperv_enlightenments) {
        opts.push("hv_relaxed".into());
        opts.push("hv_vapic".into());
        opts.push("hv_spinlocks=0x1fff".into());
        if !cfg!(target_os = "windows") && vm.stealth.timing_firmware.stable_tsc {
            opts.push("hv_time".into());
        }
        if stealth_active && !cpu.hv_vendor_id.is_empty() {
            opts.push(format!("hv_vendor_id={}", escape_qemu_opt(&cpu.hv_vendor_id)));
        }
    }

    opts.join(",")
}

fn push_smbios_args(args: &mut Vec<String>, stealth: &crate::stealth::StealthProfile) {
    let s = &stealth.smbios;

    args.push("-smbios".into());
    args.push(format!(
        "type=0,vendor={},version={},date={}",
        escape_qemu_opt(&s.bios_vendor),
        escape_qemu_opt(&s.bios_version),
        escape_qemu_opt(&s.bios_date),
    ));

    args.push("-smbios".into());
    args.push(format!(
        "type=1,manufacturer={},product={},version={},serial={},uuid={},sku={},family={}",
        escape_qemu_opt(&s.manufacturer),
        escape_qemu_opt(&s.product_name),
        escape_qemu_opt(&s.version),
        escape_qemu_opt(&s.serial_number),
        s.uuid,
        escape_qemu_opt(&s.sku),
        escape_qemu_opt(&s.family),
    ));

    args.push("-smbios".into());
    args.push(format!(
        "type=2,manufacturer={},product={},version={},serial={},asset={}",
        escape_qemu_opt(&s.board_manufacturer),
        escape_qemu_opt(&s.board_product),
        escape_qemu_opt(&s.board_version),
        escape_qemu_opt(&s.board_serial),
        escape_qemu_opt(&s.board_asset_tag),
    ));

    args.push("-smbios".into());
    args.push(format!(
        "type=3,manufacturer={},type={},serial={},asset={}",
        escape_qemu_opt(&s.chassis_manufacturer),
        s.chassis_type,
        escape_qemu_opt(&s.chassis_serial),
        escape_qemu_opt(&s.chassis_asset_tag),
    ));
}

fn push_storage_args(
    args: &mut Vec<String>,
    vm: &VmConfig,
    stealth_active: bool,
    warnings: &mut Vec<String>,
) {
    let needs_ahci = vm.disks.iter().any(|d| d.bus == DiskBus::Sata)
        || vm
            .cdrom
            .as_ref()
            .is_some_and(|c| c.bus == CdromBus::Sata);
    let needs_scsi = vm.disks.iter().any(|d| d.bus == DiskBus::Scsi);

    if needs_ahci {
        args.push("-device".into());
        args.push("ich9-ahci,id=ahci0".into());
    }
    if needs_scsi {
        args.push("-device".into());
        args.push("virtio-scsi-pci,id=scsi0".into());
    }

    let mut ahci_port = 0u32;

    for (idx, disk) in vm.disks.iter().enumerate() {
        let drive_id = format!("drive{idx}");
        let serial = disk
            .serial_override
            .as_deref()
            .unwrap_or(&vm.stealth.peripherals.disk_serial);
        let model = disk
            .model_override
            .as_deref()
            .unwrap_or(&vm.stealth.peripherals.disk_model);

        args.push("-drive".into());
        args.push(format!(
            "id={drive_id},if=none,format={},file={}",
            disk.format.as_str(),
            escape_qemu_opt(&disk.path.to_string_lossy())
        ));

        args.push("-device".into());
        match disk.bus {
            DiskBus::Nvme => {
                args.push(format!(
                    "nvme,drive={drive_id},serial={}",
                    escape_qemu_opt(serial)
                ));
            }
            DiskBus::Sata => {
                let mut dev = format!("ide-hd,bus=ahci0.{ahci_port},drive={drive_id}");
                if stealth_active {
                    dev.push_str(&format!(
                        ",model={},serial={}",
                        escape_qemu_opt(model),
                        escape_qemu_opt(serial)
                    ));
                }
                args.push(dev);
                ahci_port += 1;
            }
            DiskBus::Scsi => {
                let mut dev = format!("scsi-hd,bus=scsi0.0,drive={drive_id}");
                if stealth_active {
                    dev.push_str(&format!(
                        ",vendor={},product={},serial={}",
                        escape_qemu_opt(&vm.stealth.peripherals.disk_vendor),
                        escape_qemu_opt(model),
                        escape_qemu_opt(serial)
                    ));
                }
                args.push(dev);
            }
            DiskBus::Virtio => {
                if stealth_active {
                    warnings.push(format!(
                        "Disk '{}' uses VirtIO bus; switch to NVMe or SATA for better anti-fingerprinting.",
                        disk.id
                    ));
                }
                args.push(format!(
                    "virtio-blk-pci,drive={drive_id},serial={}",
                    escape_qemu_opt(serial)
                ));
            }
        }
    }

    if let Some(cdrom) = &vm.cdrom {
        let mut drive_arg = "id=cdrom0,if=none,media=cdrom,readonly=on".to_string();
        if let Some(iso) = &cdrom.iso_path {
            drive_arg.push_str(&format!(
                ",file={}",
                escape_qemu_opt(&iso.to_string_lossy())
            ));
        }
        args.push("-drive".into());
        args.push(drive_arg);

        args.push("-device".into());
        let mut dev = match cdrom.bus {
            CdromBus::Sata => {
                let port = ahci_port;
                format!("ide-cd,bus=ahci0.{port},id=cdrom_dev0,drive=cdrom0")
            }
            CdromBus::Ide => "ide-cd,id=cdrom_dev0,drive=cdrom0".to_string(),
        };
        if stealth_active {
            dev.push_str(&format!(
                ",model={},serial={}",
                escape_qemu_opt(&vm.stealth.peripherals.cdrom_model),
                escape_qemu_opt(&vm.stealth.peripherals.cdrom_serial)
            ));
        }
        args.push(dev);
    }
}

fn push_network_args(
    args: &mut Vec<String>,
    vm: &VmConfig,
    stealth_active: bool,
    warnings: &mut Vec<String>,
) {
    for (idx, net) in vm.networks.iter().enumerate() {
        let netdev_id = format!("net{idx}");
        match &net.mode {
            NetworkMode::Disabled => continue,
            NetworkMode::Nat => {
                if stealth_active
                    && vm.stealth.strict_sandbox.enabled
                    && vm.stealth.strict_sandbox.warn_on_external_network
                {
                    warnings.push(format!(
                        "Strict Sandbox warning: NIC '{}' is in NAT mode (has outbound internet via Host).",
                        net.id
                    ));
                }
                args.push("-netdev".into());
                args.push(format!("user,id={netdev_id}"));
            }
            NetworkMode::HostOnly => {
                let tap = net
                    .tap_ifname
                    .as_deref()
                    .unwrap_or("cawere-tap0");
                args.push("-netdev".into());
                if cfg!(target_os = "windows") {
                    warnings.push(format!(
                        "NIC '{}' uses HostOnly TAP ('{}'); on Windows this requires an OpenVPN TAP-Windows adapter, or switch to IsolatedLan / NAT.",
                        net.id, tap
                    ));
                    args.push(format!("tap,id={netdev_id},ifname={}", escape_qemu_opt(tap)));
                } else {
                    args.push(format!(
                        "tap,id={netdev_id},ifname={},script=no,downscript=no",
                        escape_qemu_opt(tap)
                    ));
                }
            }
            NetworkMode::IsolatedLan { segment_name } => {
                let port = deterministic_mcast_port(segment_name);
                args.push("-netdev".into());
                args.push(format!("socket,id={netdev_id},mcast=230.0.0.1:{port}"));
            }
            NetworkMode::Bridged { bridge_name } => {
                if stealth_active
                    && vm.stealth.strict_sandbox.enabled
                    && vm.stealth.strict_sandbox.warn_on_external_network
                {
                    warnings.push(format!(
                        "Strict Sandbox warning: NIC '{}' is Bridged to '{}'.",
                        net.id, bridge_name
                    ));
                }
                args.push("-netdev".into());
                args.push(format!(
                    "bridge,id={netdev_id},br={}",
                    escape_qemu_opt(bridge_name)
                ));
            }
        }

        args.push("-device".into());
        args.push(format!(
            "{},netdev={netdev_id},mac={}",
            net.model.qemu_device(),
            net.mac_address
        ));
    }
}

fn push_display_args(args: &mut Vec<String>, vm: &VmConfig) {
    let strict = &vm.stealth.strict_sandbox;
    let block_clipboard = strict.enabled && strict.disable_clipboard;
    let block_xfer = strict.enabled && strict.disable_file_transfer;

    args.push("-device".into());
    args.push(vm.display.vga.qemu_device().into());

    match vm.display.backend {
        DisplayBackend::Spice => {
            let mut spice_opts = if vm.display.endpoint.starts_with('/')
                || vm.display.endpoint.ends_with(".sock")
            {
                format!(
                    "unix=on,addr={},disable-ticketing=on",
                    escape_qemu_opt(&vm.display.endpoint)
                )
            } else {
                let (addr, port) = vm
                    .display
                    .endpoint
                    .rsplit_once(':')
                    .unwrap_or(("127.0.0.1", "5900"));
                format!("addr={addr},port={port},disable-ticketing=on")
            };

            if block_clipboard {
                spice_opts.push_str(",disable-copy-paste=on");
            }
            if block_xfer {
                spice_opts.push_str(",disable-agent-file-xfer=on");
            }
            if vm.display.gl_acceleration {
                spice_opts.push_str(",gl=on");
            }

            args.push("-spice".into());
            args.push(spice_opts);

            // Only attach vdagent channel when Strict Sandbox permits clipboard/file transfer.
            if !block_clipboard || !block_xfer {
                args.push("-device".into());
                args.push("virtio-serial-pci".into());
                args.push("-chardev".into());
                args.push("spicevmc,id=vdagent,name=vdagent".into());
                args.push("-device".into());
                args.push("virtserialport,chardev=vdagent,name=com.redhat.spice.0".into());
            }
        }
        DisplayBackend::Vnc => {
            args.push("-vnc".into());
            if vm.display.endpoint.starts_with('/') || vm.display.endpoint.ends_with(".sock") {
                args.push(format!("unix:{}", escape_qemu_opt(&vm.display.endpoint)));
            } else {
                args.push(vm.display.endpoint.clone());
            }
        }
        DisplayBackend::Gtk => {
            args.push("-display".into());
            args.push(if vm.display.gl_acceleration {
                "gtk,gl=on,grab-on-hover=on".into()
            } else {
                "gtk,grab-on-hover=on".into()
            });
        }
        DisplayBackend::None => {
            args.push("-display".into());
            args.push("none".into());
        }
    }
}

fn push_passthrough_args(args: &mut Vec<String>, vm: &VmConfig) {
    args.push("-device".into());
    args.push("qemu-xhci,id=xhci".into());
    args.push("-device".into());
    args.push("usb-tablet,bus=xhci.0".into());

    for usb in &vm.usb_devices {
        args.push("-device".into());
        args.push(format!(
            "usb-host,bus=xhci.0,vendorid=0x{},productid=0x{}",
            usb.vendor_id.trim_start_matches("0x"),
            usb.product_id.trim_start_matches("0x")
        ));
    }

    for pci in &vm.pci_passthrough {
        let mut opt = format!("vfio-pci,host={}", escape_qemu_opt(&pci.bdf));
        if pci.multifunction {
            opt.push_str(",multifunction=on");
        }
        if !pci.rombar {
            opt.push_str(",rombar=0");
        }
        args.push("-device".into());
        args.push(opt);
    }
}

/// Escapes commas for QEMU QemuOpts (`a,b` -> `a,,b`).
fn escape_qemu_opt(value: &str) -> String {
    value.replace(',', ",,")
}

/// Pads with spaces or truncates to exact ASCII byte length for ACPI headers.
fn pad_or_trim(input: &str, width: usize) -> String {
    let mut out: String = input.chars().take(width).collect();
    while out.len() < width {
        out.push(' ');
    }
    out
}

fn deterministic_mcast_port(segment_name: &str) -> u16 {
    let mut hasher = DefaultHasher::new();
    segment_name.hash(&mut hasher);
    20000 + (hasher.finish() % 20000) as u16
}

fn shell_quote(arg: &str) -> String {
    if arg
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_./:=,+".contains(c))
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\"'\"'"))
    }
}

/// Helper to write the generated spoofed SSDT ACPI table to disk (e.g., `<vm_dir>/acpi_oem.bin`).
pub fn write_spoofed_ssdt_file(acpi: &AcpiProfile, path: impl Into<PathBuf>) -> Result<PathBuf> {
    let path = path.into();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&path, build_spoofed_ssdt_table(acpi))?;
    Ok(path)
}
