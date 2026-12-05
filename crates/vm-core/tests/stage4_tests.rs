use vm_core::{
    build_network_down_script, build_network_up_script, VirtualNetKind, VirtualNetworkConfigSet,
    VirtualNetworkProfile,
};
#[cfg(unix)]
use vm_core::{discover_pci_devices_in, discover_usb_devices_in};

#[test]
fn virtual_network_config_roundtrip_and_scripts() {
    let temp = std::env::temp_dir().join("cawere_net_test.toml");
    let mut set = VirtualNetworkConfigSet::default();
    set.upsert(VirtualNetworkProfile {
        name: "vmnet2".into(),
        kind: VirtualNetKind::Nat,
        bridge_name: "cawere-nat2".into(),
        subnet_cidr: Some("192.168.222.1/24".into()),
        dhcp_enabled: true,
        uplink_iface: Some("enp3s0".into()),
        description: "Custom NAT lab".into(),
    })
    .unwrap();

    set.save_toml(&temp).unwrap();
    let loaded = VirtualNetworkConfigSet::load_or_default(&temp).unwrap();
    let nat2 = loaded.networks.iter().find(|n| n.name == "vmnet2").unwrap();
    let up = build_network_up_script(nat2, Some("cawere-tap0"));
    let down = build_network_down_script(nat2, Some("cawere-tap0"));

    assert!(up.contains("ip link add name cawere-nat2 type bridge"));
    assert!(up.contains("ip tuntap add dev cawere-tap0 mode tap"));
    assert!(up.contains("oifname \"enp3s0\" masquerade"));
    assert!(down.contains("ip link del cawere-tap0"));
    assert!(down.contains("nft delete table ip cawere_nat"));

    let _ = std::fs::remove_file(&temp);
}

#[cfg(unix)]
#[test]
fn usb_and_pci_sysfs_discovery_parse_mock_trees() {
    let root = std::env::temp_dir().join("cawere_sysfs_mock");
    let _ = std::fs::remove_dir_all(&root);

    let usb_root = root.join("usb");
    std::fs::create_dir_all(usb_root.join("usb1")).unwrap();
    std::fs::create_dir_all(usb_root.join("1-2:1.0")).unwrap();
    let dev_dir = usb_root.join("1-2");
    std::fs::create_dir_all(&dev_dir).unwrap();
    std::fs::write(dev_dir.join("idVendor"), "0781\n").unwrap();
    std::fs::write(dev_dir.join("idProduct"), "5583\n").unwrap();
    std::fs::write(dev_dir.join("manufacturer"), "SanDisk\n").unwrap();
    std::fs::write(dev_dir.join("product"), "Ultra Fit\n").unwrap();

    let usbs = discover_usb_devices_in(&usb_root);
    assert_eq!(usbs.len(), 1);
    assert_eq!(usbs[0].vendor_id, "0781");
    assert_eq!(usbs[0].product_id, "5583");
    assert_eq!(usbs[0].manufacturer, "SanDisk");

    let pci_root = root.join("pci");
    let iommu_root = root.join("iommu");
    let bdf_dir = pci_root.join("0000:01:00.0");
    std::fs::create_dir_all(&bdf_dir).unwrap();
    std::fs::write(bdf_dir.join("vendor"), "0x10de\n").unwrap();
    std::fs::write(bdf_dir.join("device"), "0x2504\n").unwrap();
    std::fs::write(bdf_dir.join("class"), "0x030000\n").unwrap();

    let pcis = discover_pci_devices_in(&pci_root, &iommu_root);
    assert_eq!(pcis.len(), 1);
    assert_eq!(pcis[0].bdf, "0000:01:00.0");
    assert_eq!(pcis[0].vendor_id, "0x10de");
    assert!(!pcis[0].vfio_ready);

    let _ = std::fs::remove_dir_all(&root);
}
