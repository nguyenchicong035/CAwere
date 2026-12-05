use std::path::PathBuf;

use vm_core::disk::{
    build_create_disk_args, build_full_clone_args, build_linked_clone_args,
    parse_qemu_img_info_json,
};
use vm_core::env::{parse_cpuinfo, parse_meminfo_total_mb};
use vm_core::{
    build_spoofed_ssdt_table, AuditStatus, DiskBus, DiskFormat, GuestOs, HardwarePreset,
    MacOuiVendor, NetworkMode, NicModel, QemuCommandBuilder, StealthLevel, VmConfig,
};

#[test]
fn vm_config_toml_roundtrip_preserves_fields() {
    let temp_dir = std::env::temp_dir().join("cawere_test_roundtrip");
    let toml_path = temp_dir.join("vm.toml");
    let mut cfg = VmConfig::new(
        "Win11-Lab",
        &temp_dir,
        GuestOs::Windows11,
        HardwarePreset::LenovoThinkPadX1,
        StealthLevel::Paranoid,
    );
    cfg.notes = "Isolated malware triage VM".into();

    cfg.save_toml(&toml_path).expect("save_toml should succeed");
    let loaded = VmConfig::load_toml(&toml_path).expect("load_toml should succeed");
    assert_eq!(cfg, loaded);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn mac_oui_generation_avoids_qemu_default_and_is_unicast() {
    for vendor in [
        MacOuiVendor::Intel,
        MacOuiVendor::Realtek,
        MacOuiVendor::Dell,
        MacOuiVendor::Lenovo,
        MacOuiVendor::Custom([0x53, 0xAA, 0xBB]), // odd first byte must be masked to even
    ] {
        let mac = vendor.generate_mac();
        assert!(
            !mac.to_ascii_lowercase().starts_with("52:54:00"),
            "must not emit QEMU default OUI: {mac}"
        );
        let first_byte = u8::from_str_radix(&mac[0..2], 16).unwrap();
        assert_eq!(first_byte & 1, 0, "MAC must be unicast: {mac}");
    }
}

#[test]
fn qemu_command_builder_applies_stealth_flags_and_escapes_commas() {
    let mut cfg = VmConfig::new(
        "Target, Lab01",
        "/var/lib/cawere/lab01",
        GuestOs::Windows11,
        HardwarePreset::MsiCreatorZ16,
        StealthLevel::Paranoid,
    );
    cfg.stealth.timing_firmware.ovmf_code_path = Some(PathBuf::from("/usr/share/OVMF/OVMF_CODE.fd"));
    cfg.stealth.timing_firmware.ovmf_vars_path = Some(PathBuf::from("/var/lib/cawere/lab01/OVMF_VARS.fd"));

    let spec = QemuCommandBuilder::build(&cfg).expect("build should succeed");
    let joined = spec.args.join(" ");

    assert!(joined.contains("vmport=off"));
    assert!(!joined.contains("-no-hpet"));
    assert!(!joined.contains("hpet=off"));
    assert!(joined.contains("hv_vendor_id=GenuineIntel"));
    #[cfg(not(target_os = "windows"))]
    {
        assert!(joined.contains("kvm=off"));
        assert!(joined.contains("+invtsc"));
        assert!(joined.contains("pmu=off"));
        assert!(joined.contains(",process=cawere-"));
        // QMP Unix socket is emitted on Linux
        assert!(joined.contains("-qmp unix:/var/lib/cawere/lab01/qmp.sock,server=on,wait=off"));
    }
    #[cfg(target_os = "windows")]
    {
        assert!(joined.contains("-accel whpx -accel tcg"));
        assert!(!joined.contains(",process=cawere-"));
        assert!(joined.contains("-qmp unix:"));
    }
    // MSI manufacturer contains a comma that must be escaped as `,,` for QEMU QemuOpts
    assert!(joined.contains("Micro-Star International Co.,, Ltd."));
    // Strict sandbox blocks SPICE clipboard and file transfer
    assert!(joined.contains("disable-copy-paste=on"));
    assert!(joined.contains("disable-agent-file-xfer=on"));
    assert!(!joined.contains("spicevmc"));

    // Disabling HPET emits `-machine ...,hpet=off` instead of removed `-no-hpet`
    cfg.stealth.timing_firmware.hpet_enabled = false;
    let spec_no_hpet = QemuCommandBuilder::build(&cfg).expect("build with hpet disabled should succeed");
    let joined_no_hpet = spec_no_hpet.args.join(" ");
    assert!(joined_no_hpet.contains("hpet=off"));
    assert!(!joined_no_hpet.contains("-no-hpet"));
}

#[test]
fn qemu_command_builder_supports_tcp_qmp_endpoint() {
    let mut cfg = VmConfig::new(
        "WinTcpQmp",
        "/tmp/win_tcp_qmp",
        GuestOs::Windows11,
        HardwarePreset::DellXps15,
        StealthLevel::Balanced,
    );
    cfg.qmp_socket_path = PathBuf::from("tcp:127.0.0.1:44444");
    let spec = QemuCommandBuilder::build(&cfg).expect("build should succeed");
    let joined = spec.args.join(" ");
    assert!(joined.contains("-qmp tcp:127.0.0.1:44444,server=on,wait=off"));
}

#[test]
fn spoofed_ssdt_table_has_valid_acpi_checksum() {
    let cfg = VmConfig::new(
        "AcpiTest",
        "/tmp/acpitest",
        GuestOs::Windows10,
        HardwarePreset::AsusRogStrix,
        StealthLevel::Balanced,
    );
    let table = build_spoofed_ssdt_table(&cfg.stealth.acpi);
    assert_eq!(&table[0..4], b"SSDT");
    assert_eq!(&table[10..16], b"_ASUS_");
    assert_eq!(&table[16..24], b"Notebook");
    let checksum: u8 = table.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    assert_eq!(checksum, 0, "ACPI table 8-bit sum must equal 0");
}

#[test]
fn audit_detects_leaks_when_stealth_is_disabled_and_scores_high_when_paranoid() {
    let mut paranoid = VmConfig::new(
        "CleanLab",
        "/tmp/clean",
        GuestOs::Windows11,
        HardwarePreset::DellXps15,
        StealthLevel::Paranoid,
    );
    paranoid.stealth.timing_firmware.ovmf_code_path = Some(PathBuf::from("/usr/share/OVMF/OVMF_CODE.fd"));
    let report = paranoid.stealth.audit(&paranoid);
    assert_eq!(report.score, 100);
    assert!(report.findings.iter().all(|f| f.status == AuditStatus::Pass));

    let mut leaky = paranoid.clone();
    leaky.stealth.level = StealthLevel::Disabled;
    leaky.stealth.cpu.hide_hypervisor_bit = false;
    leaky.networks[0].mac_address = "52:54:00:12:34:56".into();
    leaky.networks[0].mode = NetworkMode::Nat;
    leaky.networks[0].model = NicModel::VirtioNet;
    leaky.disks[0].bus = DiskBus::Virtio;
    let bad_report = leaky.stealth.audit(&leaky);
    assert!(bad_report.score < 50);
    assert!(bad_report.findings.iter().any(|f| f.status == AuditStatus::Fail));
}

#[test]
fn full_clone_regenerates_identifiers() {
    let src = VmConfig::new(
        "GoldenWin11",
        "/vms/golden",
        GuestOs::Windows11,
        HardwarePreset::DellXps15,
        StealthLevel::Paranoid,
    );
    let cloned = src.clone_metadata(
        "SampleRun01",
        "/vms/sample01",
        "/vms/sample01/disk0.qcow2",
        true,
    );
    assert_ne!(src.id, cloned.id);
    assert_ne!(src.stealth.smbios.uuid, cloned.stealth.smbios.uuid);
    assert_ne!(src.stealth.smbios.serial_number, cloned.stealth.smbios.serial_number);
    assert_ne!(src.stealth.peripherals.disk_serial, cloned.stealth.peripherals.disk_serial);
    assert_ne!(src.networks[0].mac_address, cloned.networks[0].mac_address);
}

#[test]
fn disk_arg_builders_and_json_parser_work() {
    let create_args = build_create_disk_args(
        std::path::Path::new("/vms/a/disk0.qcow2"),
        64,
        DiskFormat::Qcow2,
    );
    assert_eq!(
        create_args,
        vec!["create", "-f", "qcow2", "/vms/a/disk0.qcow2", "64G"]
    );

    let linked_args = build_linked_clone_args(
        std::path::Path::new("/vms/base/disk0.qcow2"),
        std::path::Path::new("/vms/clone/disk0.qcow2"),
    );
    assert_eq!(
        linked_args,
        vec![
            "create",
            "-f",
            "qcow2",
            "-F",
            "qcow2",
            "-b",
            "/vms/base/disk0.qcow2",
            "/vms/clone/disk0.qcow2"
        ]
    );

    let full_args = build_full_clone_args(
        std::path::Path::new("/vms/base/disk0.qcow2"),
        std::path::Path::new("/vms/full/disk0.qcow2"),
    );
    assert_eq!(
        full_args,
        vec![
            "convert",
            "-O",
            "qcow2",
            "/vms/base/disk0.qcow2",
            "/vms/full/disk0.qcow2"
        ]
    );

    let sample_json = r#"{
        "filename": "/vms/clone/disk0.qcow2",
        "format": "qcow2",
        "virtual-size": 68719476736,
        "actual-size": 200704,
        "backing-filename": "/vms/base/disk0.qcow2",
        "snapshots": [
            {
                "id": "1",
                "name": "clean-os",
                "vm-state-size": 0,
                "date-sec": 1764890000,
                "date-nsec": 0,
                "vm-clock-sec": 120,
                "vm-clock-nsec": 0
            }
        ]
    }"#;
    let info = parse_qemu_img_info_json(sample_json).expect("json parse should succeed");
    assert_eq!(info.format, "qcow2");
    assert_eq!(info.snapshots.len(), 1);
    assert_eq!(info.snapshots[0].name, "clean-os");
}

#[test]
fn linux_proc_parsers_extract_cpu_and_ram() {
    let cpuinfo = "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: 13th Gen Intel(R) Core(TM) i7-13700H\n";
    let (vendor, model) = parse_cpuinfo(cpuinfo);
    assert_eq!(vendor.as_deref(), Some("GenuineIntel"));
    assert_eq!(
        model.as_deref(),
        Some("13th Gen Intel(R) Core(TM) i7-13700H")
    );

    let meminfo = "MemTotal:       32768000 kB\nMemFree:        12000000 kB\n";
    assert_eq!(parse_meminfo_total_mb(meminfo), Some(32000));
}
