use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use vm_core::{
    audit_ovmf_file, build_network_down_script, build_network_up_script, default_ovmf_replacements,
    discover_host_interfaces, discover_pci_devices, discover_usb_devices, patch_ovmf_copy,
    write_spoofed_ssdt_file, AuditStatus, DetonationConfig, DiskFormat, DisplayBackend, GuestOs,
    HardwarePreset, LinuxEnvChecker, NetworkMode, QemuCommandBuilder, QemuImgManager, StealthLevel,
    VgaModel, VirtualNetworkConfigSet, VmConfig,
};
use vm_qmp::{snapshots_toml_path, QmpClient, SnapshotTree, VmLifecycleManager};

#[derive(Parser)]
#[command(
    name = "cawere",
    version,
    about = "CAwere CLI — QEMU/KVM Lab, QMP Lifecycle & Anti-Fingerprinting Engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect Linux host KVM, QEMU, OVMF, and IOMMU/VFIO readiness
    EnvCheck {
        #[arg(long)]
        json: bool,
    },

    /// Create a new VM directory, vm.toml config, spoofed ACPI table, and optional qcow2 disk
    Init {
        /// Display name of the VM
        name: String,

        /// Target VM directory (defaults to ./vms/<name>)
        #[arg(long)]
        dir: Option<PathBuf>,

        /// Guest OS family
        #[arg(long, value_enum, default_value_t = OsArg::Win11)]
        os: OsArg,

        /// Hardware spoofing preset
        #[arg(long, value_enum, default_value_t = PresetArg::DellXps)]
        preset: PresetArg,

        /// Anti-fingerprinting level
        #[arg(long, value_enum, default_value_t = StealthArg::Paranoid)]
        stealth: StealthArg,

        /// RAM size in MB
        #[arg(long, default_value_t = 8192)]
        ram: u64,

        /// Number of vCPU cores
        #[arg(long, default_value_t = 4)]
        cores: u32,

        /// Primary disk size in GB
        #[arg(long, default_value_t = 64)]
        disk_gb: u64,

        /// Also invoke `qemu-img` to create the backing qcow2 disk immediately
        #[arg(long)]
        create_disk: bool,
    },

    /// Generate and print the full `qemu-system-x86_64` launch command from a vm.toml file
    Cmdline {
        config: PathBuf,
        #[arg(long)]
        json: bool,
    },

    /// Audit a VM configuration for virtualization fingerprint leaks
    Audit {
        config: PathBuf,
        #[arg(long)]
        json: bool,
    },

    /// Clone an existing VM (Linked Clone or Full Clone) with regenerated identifiers
    Clone {
        source_config: PathBuf,
        dest_dir: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long, conflicts_with = "full")]
        linked: bool,
        #[arg(long, conflicts_with = "linked")]
        full: bool,
    },

    /// Manage qcow2 disks and offline snapshots via `qemu-img`
    Disk {
        #[command(subcommand)]
        action: DiskCommands,
    },

    /// Launch a VM directly via QEMU/KVM and verify QMP Unix socket handshake
    Start {
        config: PathBuf,
        #[arg(long)]
        wait: bool,
    },

    /// Control power & execution state of a running VM over QMP
    Power {
        config: PathBuf,
        #[arg(value_enum)]
        action: PowerAction,
    },

    /// Hot-plug or eject an ISO image on a running VM via QMP
    Iso {
        config: PathBuf,
        #[command(subcommand)]
        action: IsoCommands,
    },

    /// Manage hierarchical live RAM+disk snapshots (Snapshot Tree) via QMP
    SnapshotTree {
        config: PathBuf,
        #[command(subcommand)]
        action: SnapshotTreeCommands,
    },

    /// Stream real-time QMP events from a running VM
    Events {
        config: PathBuf,
        #[arg(long, default_value_t = 10)]
        count: usize,
    },

    /// Discover host USB, PCI/IOMMU/VFIO, and network interfaces on Linux
    Devices {
        #[command(subcommand)]
        kind: DeviceListKind,
    },

    /// Inspect virtual networks or generate Linux bridge/TAP/nftables scripts
    Net {
        #[command(subcommand)]
        action: NetCommands,
    },

    /// Hot-plug or unplug a host USB device on a running VM via QMP
    UsbHotplug {
        config: PathBuf,
        #[command(subcommand)]
        action: UsbHotplugCommands,
    },

    /// Audit an OVMF UEFI firmware binary for QEMU/Bochs strings and optionally produce a stealth-patched copy
    OvmfAudit {
        ovmf_code: PathBuf,
        #[arg(long)]
        patch_to: Option<PathBuf>,
    },

    /// Capture a guest RAM core dump (`dump-guest-memory`) via QMP for Volatility3 / WinDbg
    Memdump {
        config: PathBuf,
        output: PathBuf,
        #[arg(long, default_value = "elf")]
        format: String,
        #[arg(long)]
        paging: bool,
    },

    /// Run automated malware detonation (clean revert -> PCAP -> monitor -> RAM dump -> bundle report)
    Detonate {
        config: PathBuf,
        #[arg(long, default_value = "sample-run")]
        label: String,
        #[arg(long, default_value_t = 30)]
        duration: u64,
        #[arg(long)]
        snapshot: Option<String>,
        #[arg(long)]
        pcap_iface: Option<String>,
        #[arg(long)]
        dump_ram: bool,
        #[arg(long)]
        auto_revert: bool,
    },
}

#[derive(Subcommand)]
enum DeviceListKind {
    Usb,
    Pci,
    Net,
}

#[derive(Subcommand)]
enum NetCommands {
    List {
        #[arg(long, default_value = "networks.toml")]
        file: PathBuf,
    },
    Script {
        name: String,
        #[arg(long, default_value = "networks.toml")]
        file: PathBuf,
        #[arg(long)]
        tap: Option<String>,
        #[arg(long)]
        down: bool,
    },
}

#[derive(Subcommand)]
enum UsbHotplugCommands {
    Attach {
        vendor_id: String,
        product_id: String,
        #[arg(long, default_value = "usbhot0")]
        id: String,
    },
    Detach {
        #[arg(long, default_value = "usbhot0")]
        id: String,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum PowerAction {
    Status,
    Shutdown,
    Poweroff,
    Stop,
    Cont,
    Reset,
}

#[derive(Subcommand)]
enum IsoCommands {
    Insert {
        iso_path: PathBuf,
        #[arg(long, default_value = "cdrom0")]
        device: String,
    },
    Eject {
        #[arg(long, default_value = "cdrom0")]
        device: String,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum SnapshotTreeCommands {
    List,
    Take {
        name: String,
        #[arg(long, default_value = "")]
        notes: String,
    },
    Revert {
        name_or_id: String,
    },
    Delete {
        name_or_id: String,
    },
}

#[derive(Subcommand)]
enum DiskCommands {
    Create {
        path: PathBuf,
        #[arg(long, default_value_t = 64)]
        size_gb: u64,
    },
    Info {
        image: PathBuf,
    },
    SnapshotCreate {
        image: PathBuf,
        name: String,
    },
    SnapshotApply {
        image: PathBuf,
        name: String,
    },
    SnapshotDelete {
        image: PathBuf,
        name: String,
    },
    SnapshotList {
        image: PathBuf,
    },
}

#[derive(Copy, Clone, ValueEnum)]
enum OsArg {
    Win11,
    Win10,
    Linux,
    Other,
}

impl From<OsArg> for GuestOs {
    fn from(v: OsArg) -> Self {
        match v {
            OsArg::Win11 => GuestOs::Windows11,
            OsArg::Win10 => GuestOs::Windows10,
            OsArg::Linux => GuestOs::Linux,
            OsArg::Other => GuestOs::Other,
        }
    }
}

#[derive(Copy, Clone, ValueEnum)]
enum PresetArg {
    DellXps,
    Thinkpad,
    AsusRog,
    MsiCreator,
    Custom,
}

impl From<PresetArg> for HardwarePreset {
    fn from(v: PresetArg) -> Self {
        match v {
            PresetArg::DellXps => HardwarePreset::DellXps15,
            PresetArg::Thinkpad => HardwarePreset::LenovoThinkPadX1,
            PresetArg::AsusRog => HardwarePreset::AsusRogStrix,
            PresetArg::MsiCreator => HardwarePreset::MsiCreatorZ16,
            PresetArg::Custom => HardwarePreset::Custom,
        }
    }
}

#[derive(Copy, Clone, ValueEnum)]
enum StealthArg {
    Disabled,
    Balanced,
    Paranoid,
}

impl From<StealthArg> for StealthLevel {
    fn from(v: StealthArg) -> Self {
        match v {
            StealthArg::Disabled => StealthLevel::Disabled,
            StealthArg::Balanced => StealthLevel::Balanced,
            StealthArg::Paranoid => StealthLevel::Paranoid,
        }
    }
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::EnvCheck { json } => {
            let report = LinuxEnvChecker::check();
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("Host OS       : {}", report.host_os);
                println!("KVM Ready     : {} ({})", report.kvm_available, report.kvm_detail);
                println!(
                    "QEMU Binary   : {}",
                    report
                        .qemu_system_x86_64
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "NOT FOUND".into())
                );
                if let Some(v) = &report.qemu_version {
                    println!("QEMU Version  : {v}");
                }
                println!(
                    "qemu-img      : {}",
                    report
                        .qemu_img
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "NOT FOUND".into())
                );
                println!("OVMF Pairs    : {}", report.ovmf_candidates.len());
                for pair in &report.ovmf_candidates {
                    println!(
                        "  - [{}] {} | {}",
                        pair.distro_hint,
                        pair.code_path.display(),
                        pair.vars_template_path.display()
                    );
                }
                println!(
                    "IOMMU / VFIO  : IOMMU={} | VFIO={}",
                    report.iommu_enabled, report.vfio_ready
                );
                if let Some(cpu) = &report.cpu_model {
                    println!("Host CPU      : {cpu}");
                }
                if let Some(ram) = report.total_ram_mb {
                    println!("Host RAM      : {ram} MB");
                }
                if !report.recommendations.is_empty() {
                    println!("\nRecommendations:");
                    for rec in &report.recommendations {
                        println!("  * {rec}");
                    }
                }
            }
        }

        Commands::Init {
            name,
            dir,
            os,
            preset,
            stealth,
            ram,
            cores,
            disk_gb,
            create_disk,
        } => {
            let vm_dir = dir.unwrap_or_else(|| PathBuf::from("vms").join(&name));
            std::fs::create_dir_all(&vm_dir)?;

            let mut vm = VmConfig::new(&name, &vm_dir, os.into(), preset.into(), stealth.into());
            vm.memory.size_mb = ram;
            vm.cpu.cores = cores;
            if let Some(disk) = vm.disks.first_mut() {
                disk.size_gb = disk_gb;
            }
            if cfg!(windows) {
                vm.qmp_socket_path = PathBuf::from(format!(
                    "tcp:127.0.0.1:{}",
                    VmConfig::default_qmp_port_for(vm.id)
                ));
                vm.display.backend = DisplayBackend::Vnc;
                vm.display.vga = VgaModel::Std;
                vm.display.endpoint = format!(
                    "127.0.0.1:{}",
                    VmConfig::default_vnc_display_for(vm.id)
                );
                if let Some(net) = vm.networks.first_mut() {
                    if matches!(net.mode, NetworkMode::HostOnly) {
                        net.mode = NetworkMode::IsolatedLan {
                            segment_name: "lab-isolated".into(),
                        };
                    }
                }
            }

            // Auto-attach spoofed ACPI SSDT header and OVMF paths if available on Linux
            if vm.stealth.acpi.spoof_oem_ids {
                let acpi_path = write_spoofed_ssdt_file(&vm.stealth.acpi, vm_dir.join("acpi_oem.bin"))?;
                vm.stealth.acpi.custom_acpi_tables.push(acpi_path);
            }
            let env_report = LinuxEnvChecker::check();
            if vm.stealth.timing_firmware.uefi_ovmf {
                if let Some(pair) = env_report.ovmf_candidates.first() {
                    let vars_copy = LinuxEnvChecker::provision_vm_ovmf_vars(pair, &vm_dir)?;
                    vm.stealth.timing_firmware.ovmf_code_path = Some(pair.code_path.clone());
                    vm.stealth.timing_firmware.ovmf_vars_path = Some(vars_copy);
                }
            }

            let config_path = vm_dir.join("vm.toml");
            vm.save_toml(&config_path)?;

            if create_disk {
                if let Some(disk) = vm.disks.first() {
                    QemuImgManager::default()
                        .create_disk(&disk.path, disk.size_gb, disk.format)
                        .await?;
                }
            }

            println!("Initialized VM '{}' at {}", vm.name, config_path.display());
            println!("  UUID   : {}", vm.id);
            println!("  Preset : {:?} ({:?})", vm.stealth.preset, vm.stealth.level);
        }

        Commands::Cmdline { config, json } => {
            let vm = VmConfig::load_toml(&config)?;
            let spec = QemuCommandBuilder::build(&vm)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&spec)?);
            } else {
                println!("{}", spec.to_shell_string());
                if !spec.warnings.is_empty() {
                    eprintln!("\nWarnings:");
                    for w in &spec.warnings {
                        eprintln!("  ! {w}");
                    }
                }
            }
        }

        Commands::Audit { config, json } => {
            let vm = VmConfig::load_toml(&config)?;
            let report = vm.stealth.audit(&vm);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Stealth Audit: {} (Preset={:?}, Level={:?}) — Score: {}/100",
                    report.vm_name, report.preset, report.stealth_level, report.score
                );
                for f in &report.findings {
                    let tag = match f.status {
                        AuditStatus::Pass => "PASS",
                        AuditStatus::Warn => "WARN",
                        AuditStatus::Fail => "FAIL",
                    };
                    println!("  [{tag}] {}: {}", f.category, f.message);
                }
            }
        }

        Commands::Clone {
            source_config,
            dest_dir,
            name,
            linked,
            full,
        } => {
            let is_full = full && !linked;
            let src_vm = VmConfig::load_toml(&source_config)?;
            let src_disk = src_vm
                .disks
                .first()
                .ok_or("Source VM has no primary disk configured")?;

            std::fs::create_dir_all(&dest_dir)?;
            let dst_disk = dest_dir.join("disk0.qcow2");
            let img = QemuImgManager::default();

            if is_full {
                img.create_full_clone(&src_disk.path, &dst_disk).await?;
            } else {
                img.create_linked_clone(&src_disk.path, &dst_disk).await?;
            }

            let cloned_vm = src_vm.clone_metadata(&name, &dest_dir, &dst_disk, is_full);
            let dst_cfg_path = dest_dir.join("vm.toml");
            cloned_vm.save_toml(&dst_cfg_path)?;

            println!(
                "Created {} clone '{}' at {}",
                if is_full { "Full" } else { "Linked" },
                cloned_vm.name,
                dst_cfg_path.display()
            );
        }

        Commands::Disk { action } => {
            let img = QemuImgManager::default();
            match action {
                DiskCommands::Create { path, size_gb } => {
                    img.create_disk(&path, size_gb, DiskFormat::Qcow2).await?;
                    println!("Created qcow2 disk ({size_gb}G) at {}", path.display());
                }
                DiskCommands::Info { image } => {
                    let info = img.info(&image).await?;
                    println!("{}", serde_json::to_string_pretty(&info)?);
                }
                DiskCommands::SnapshotCreate { image, name } => {
                    img.snapshot_create(&image, &name).await?;
                    println!("Created snapshot '{name}' in {}", image.display());
                }
                DiskCommands::SnapshotApply { image, name } => {
                    img.snapshot_apply(&image, &name).await?;
                    println!("Reverted {} to snapshot '{name}'", image.display());
                }
                DiskCommands::SnapshotDelete { image, name } => {
                    img.snapshot_delete(&image, &name).await?;
                    println!("Deleted snapshot '{name}' from {}", image.display());
                }
                DiskCommands::SnapshotList { image } => {
                    let snaps = img.snapshot_list(&image).await?;
                    if snaps.is_empty() {
                        println!("No snapshots found in {}", image.display());
                    } else {
                        for s in snaps {
                            println!("  [{}] {} (vm-state: {} bytes)", s.id, s.name, s.vm_state_size);
                        }
                    }
                }
            }
        }

        Commands::Start { config, wait } => {
            let vm = VmConfig::load_toml(&config)?;
            let mut running = VmLifecycleManager::launch(&vm, Duration::from_secs(10)).await?;
            let status = running.qmp.query_status().await?;
            println!(
                "Started VM '{}' (pid={:?}, status={}, qmp={})",
                vm.name,
                running.pid,
                status.status,
                vm.qmp_socket_path.display()
            );
            if wait {
                let exit = running.child.wait().await?;
                println!("VM '{}' exited with {exit}", vm.name);
            }
        }

        Commands::Power { config, action } => {
            let vm = VmConfig::load_toml(&config)?;
            let qmp = QmpClient::connect_endpoint(&vm.qmp_socket_path).await?;
            match action {
                PowerAction::Status => {
                    let st = qmp.query_status().await?;
                    println!("{}", serde_json::to_string_pretty(&st)?);
                }
                PowerAction::Shutdown => {
                    let closed = VmLifecycleManager::graceful_shutdown(&qmp, Duration::from_secs(15)).await?;
                    println!("ACPI shutdown sent (completed={closed})");
                }
                PowerAction::Poweroff => {
                    qmp.quit().await?;
                    println!("Hard poweroff (`quit`) sent");
                }
                PowerAction::Stop => {
                    qmp.stop().await?;
                    println!("VM execution paused (`stop`)");
                }
                PowerAction::Cont => {
                    qmp.cont().await?;
                    println!("VM execution resumed (`cont`)");
                }
                PowerAction::Reset => {
                    qmp.system_reset().await?;
                    println!("VM reset (`system_reset`) sent");
                }
            }
        }

        Commands::Iso { config, action } => {
            let vm = VmConfig::load_toml(&config)?;
            let qmp = QmpClient::connect_endpoint(&vm.qmp_socket_path).await?;
            match action {
                IsoCommands::Insert { iso_path, device } => {
                    qmp.insert_iso(&device, &iso_path).await?;
                    println!("Mounted ISO {} on device '{device}'", iso_path.display());
                }
                IsoCommands::Eject { device, force } => {
                    qmp.eject_cdrom(&device, force).await?;
                    println!("Ejected media from device '{device}'");
                }
            }
        }

        Commands::SnapshotTree { config, action } => {
            let vm = VmConfig::load_toml(&config)?;
            let vm_dir = vm_dir_from_config(&config);
            match action {
                SnapshotTreeCommands::List => {
                    let tree = SnapshotTree::load_or_default(snapshots_toml_path(&vm_dir))?;
                    if tree.nodes.is_empty() {
                        println!("No snapshots recorded for '{}'", vm.name);
                    } else {
                        for node in &tree.nodes {
                            let marker = if tree.current_snapshot_id == Some(node.id) {
                                "*"
                            } else {
                                " "
                            };
                            println!(
                                "{marker} [{}] {} (tag={}, parent={:?}, ram={})",
                                node.id, node.name, node.qcow2_tag, node.parent_id, node.includes_ram
                            );
                        }
                    }
                }
                SnapshotTreeCommands::Take { name, notes } => {
                    let qmp = QmpClient::connect_endpoint(&vm.qmp_socket_path).await?;
                    let node = VmLifecycleManager::take_live_snapshot(
                        &qmp,
                        &vm_dir,
                        name,
                        notes,
                        Duration::from_secs(120),
                    )
                    .await?;
                    println!("Captured live snapshot '{}' (id={}, tag={})", node.name, node.id, node.qcow2_tag);
                }
                SnapshotTreeCommands::Revert { name_or_id } => {
                    let qmp = QmpClient::connect_endpoint(&vm.qmp_socket_path).await?;
                    let node = VmLifecycleManager::revert_live_snapshot(
                        &qmp,
                        &vm_dir,
                        &name_or_id,
                        Duration::from_secs(120),
                    )
                    .await?;
                    println!("Reverted VM to snapshot '{}' (id={})", node.name, node.id);
                }
                SnapshotTreeCommands::Delete { name_or_id } => {
                    let qmp = QmpClient::connect_endpoint(&vm.qmp_socket_path).await?;
                    let node = VmLifecycleManager::delete_live_snapshot(
                        &qmp,
                        &vm_dir,
                        &name_or_id,
                        Duration::from_secs(120),
                    )
                    .await?;
                    println!("Deleted snapshot '{}' (id={})", node.name, node.id);
                }
            }
        }

        Commands::Events { config, count } => {
            let vm = VmConfig::load_toml(&config)?;
            let qmp = QmpClient::connect_endpoint(&vm.qmp_socket_path).await?;
            let mut rx = qmp.subscribe_events();
            println!("Listening for up to {count} QMP events on {}...", vm.qmp_socket_path.display());
            for _ in 0..count {
                match rx.recv().await {
                    Ok(ev) => println!("{}", serde_json::to_string(&ev)?),
                    Err(_) => break,
                }
            }
        }

        Commands::Devices { kind } => match kind {
            DeviceListKind::Usb => {
                println!("{}", serde_json::to_string_pretty(&discover_usb_devices())?);
            }
            DeviceListKind::Pci => {
                println!("{}", serde_json::to_string_pretty(&discover_pci_devices())?);
            }
            DeviceListKind::Net => {
                println!("{}", serde_json::to_string_pretty(&discover_host_interfaces())?);
            }
        },

        Commands::Net { action } => match action {
            NetCommands::List { file } => {
                let set = VirtualNetworkConfigSet::load_or_default(&file)?;
                println!("{}", serde_json::to_string_pretty(&set)?);
            }
            NetCommands::Script {
                name,
                file,
                tap,
                down,
            } => {
                let set = VirtualNetworkConfigSet::load_or_default(&file)?;
                let prof = set
                    .networks
                    .iter()
                    .find(|n| n.name == name)
                    .ok_or_else(|| format!("Virtual network '{name}' not found"))?;
                let script = if down {
                    build_network_down_script(prof, tap.as_deref())
                } else {
                    build_network_up_script(prof, tap.as_deref())
                };
                println!("{script}");
            }
        },

        Commands::UsbHotplug { config, action } => {
            let vm = VmConfig::load_toml(&config)?;
            let qmp = QmpClient::connect_endpoint(&vm.qmp_socket_path).await?;
            match action {
                UsbHotplugCommands::Attach {
                    vendor_id,
                    product_id,
                    id,
                } => {
                    let vid = u32::from_str_radix(vendor_id.trim_start_matches("0x"), 16)?;
                    let pid = u32::from_str_radix(product_id.trim_start_matches("0x"), 16)?;
                    let mut props = serde_json::Map::new();
                    props.insert("bus".into(), serde_json::Value::String("xhci.0".into()));
                    props.insert("vendorid".into(), serde_json::json!(vid));
                    props.insert("productid".into(), serde_json::json!(pid));
                    qmp.device_add("usb-host", &id, props).await?;
                    println!("Attached USB {vendor_id}:{product_id} as device '{id}'");
                }
                UsbHotplugCommands::Detach { id } => {
                    qmp.device_del(&id).await?;
                    println!("Detached USB device '{id}'");
                }
            }
        }

        Commands::OvmfAudit { ovmf_code, patch_to } => {
            let report = audit_ovmf_file(&ovmf_code)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if let Some(dst) = patch_to {
                let repls = default_ovmf_replacements();
                let count = patch_ovmf_copy(&ovmf_code, &dst, &repls)?;
                let post = audit_ovmf_file(&dst)?;
                println!(
                    "Patched {count} occurrences -> {} (clean={})",
                    dst.display(),
                    post.clean
                );
            }
        }

        Commands::Memdump {
            config,
            output,
            format,
            paging,
        } => {
            let vm = VmConfig::load_toml(&config)?;
            let qmp = QmpClient::connect_endpoint(&vm.qmp_socket_path).await?;
            qmp.dump_guest_memory(&output, &format, paging, false)
                .await?;
            println!("Saved guest RAM dump ({format}) to {}", output.display());
        }

        Commands::Detonate {
            config,
            label,
            duration,
            snapshot,
            pcap_iface,
            dump_ram,
            auto_revert,
        } => {
            let vm = VmConfig::load_toml(&config)?;
            let vm_dir = vm_dir_from_config(&config);
            let qmp = QmpClient::connect_endpoint(&vm.qmp_socket_path).await?;
            let det_cfg = DetonationConfig {
                sample_label: label,
                baseline_snapshot: snapshot,
                duration_secs: duration,
                capture_pcap: pcap_iface.is_some(),
                capture_interface: pcap_iface,
                dump_ram,
                auto_revert,
            };
            let report = VmLifecycleManager::execute_detonation(&qmp, &vm, &vm_dir, &det_cfg).await?;
            println!("{}", report.to_markdown());
        }
    }

    Ok(())
}

fn vm_dir_from_config(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}
