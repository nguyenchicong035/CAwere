pub mod console_bridge;
pub mod state;
pub mod updater;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use uuid::Uuid;
use vm_core::{
    audit_ovmf_file, build_network_down_script, build_network_up_script, default_ovmf_replacements,
    discover_host_interfaces, discover_pci_devices, discover_usb_devices, networks_toml_path,
    patch_ovmf_copy, write_spoofed_ssdt_file, AuditStatus, DetonationConfig, DetonationReport,
    DisplayBackend, EnvReport, GuestOs, HardwarePreset, HostNetInterface, HostPciDevice,
    HostUsbDevice, LinuxEnvChecker, NetworkMode, OvmfAuditReport, QemuCommandBuilder,
    QemuImgManager, StealthAuditReport, StealthLevel, VgaModel, VirtualNetworkConfigSet,
    VirtualNetworkProfile, VmConfig,
};
use vm_qmp::{snapshots_toml_path, SnapshotNode, SnapshotTree, VmLifecycleManager};

use crate::console_bridge::{
    spawn_native_spice_viewer, start_vnc_ws_bridge, ConsoleBridgeInfo,
};
use crate::state::{scan_vm_library, AppState, VmLibraryEntry};
use crate::updater::{AuthorContactInfo, GitHubUpdater, UpdateCheckResult};

#[derive(Debug, Deserialize)]
pub struct CreateVmRequest {
    pub name: String,
    pub folder: Option<String>,
    pub os_type: GuestOs,
    pub preset: HardwarePreset,
    pub stealth_level: StealthLevel,
    pub ram_mb: u64,
    pub cores: u32,
    pub disk_gb: u64,
    pub iso_path: Option<String>,
    pub display_backend: DisplayBackend,
    pub create_disk: bool,
}

#[derive(Debug, Deserialize)]
pub struct CloneVmRequest {
    pub source_id: String,
    pub new_name: String,
    pub full_clone: bool,
}

#[derive(Debug, Serialize)]
pub struct LibraryResponse {
    pub library_root: PathBuf,
    pub vms: Vec<VmLibraryEntry>,
}

#[tauri::command]
async fn get_host_env() -> Result<EnvReport, String> {
    Ok(LinuxEnvChecker::check())
}

#[tauri::command]
async fn get_contact_info() -> Result<AuthorContactInfo, String> {
    Ok(AuthorContactInfo::default())
}

#[tauri::command]
async fn check_for_updates() -> Result<UpdateCheckResult, String> {
    GitHubUpdater::default().check().await
}

#[tauri::command]
async fn download_update(asset_url: String, filename: String) -> Result<PathBuf, String> {
    let download_dir = std::env::temp_dir().join("cawere-updates");
    GitHubUpdater::default()
        .download_asset(&asset_url, download_dir, &filename)
        .await
}

#[tauri::command]
async fn list_vms(
    state: State<'_, AppState>,
    library_root: Option<String>,
) -> Result<LibraryResponse, String> {
    let root = if let Some(custom) = library_root {
        let p = PathBuf::from(custom);
        *state.library_root.lock().await = p.clone();
        p
    } else {
        state.library_root.lock().await.clone()
    };

    let _ = std::fs::create_dir_all(&root);
    let discovered = scan_vm_library(&root);

    let mut config_map = state.vm_configs.lock().await;
    let running_map = state.running_vms.lock().await;
    config_map.clear();

    let mut entries = Vec::with_capacity(discovered.len());
    for (cfg_path, cfg) in discovered {
        config_map.insert(cfg.id, cfg_path.clone());
        let status = if let Some(running) = running_map.get(&cfg.id) {
            match running.qmp.query_status().await {
                Ok(st) if st.running => "running",
                Ok(_) => "paused",
                Err(_) => "powered_off",
            }
        } else {
            "powered_off"
        };
        entries.push(VmLibraryEntry::from_config(cfg, cfg_path, status));
    }

    Ok(LibraryResponse {
        library_root: root,
        vms: entries,
    })
}

#[tauri::command]
async fn create_vm(
    state: State<'_, AppState>,
    req: CreateVmRequest,
) -> Result<VmLibraryEntry, String> {
    let root = state.library_root.lock().await.clone();
    let safe_dir_name: String = req
        .name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    let vm_dir = root.join(safe_dir_name);
    std::fs::create_dir_all(&vm_dir).map_err(|e| e.to_string())?;

    let mut vm = VmConfig::new(&req.name, &vm_dir, req.os_type, req.preset, req.stealth_level);
    if let Some(folder) = req.folder.filter(|f| !f.trim().is_empty()) {
        vm.folder = folder;
    }
    vm.memory.size_mb = req.ram_mb;
    vm.cpu.cores = req.cores;
    if let Some(disk) = vm.disks.first_mut() {
        disk.size_gb = req.disk_gb;
    }
    if let Some(iso) = req.iso_path.filter(|s| !s.trim().is_empty()) {
        if let Some(cd) = vm.cdrom.as_mut() {
            cd.iso_path = Some(PathBuf::from(iso));
        }
    }

    vm.display.backend = req.display_backend;
    match req.display_backend {
        DisplayBackend::Vnc => {
            vm.display.vga = VgaModel::Std;
            vm.display.endpoint = if cfg!(windows) {
                format!("127.0.0.1:{}", VmConfig::default_vnc_display_for(vm.id))
            } else {
                vm_dir.join("vnc.sock").to_string_lossy().into_owned()
            };
        }
        DisplayBackend::Spice => {
            vm.display.vga = VgaModel::Qxl;
            vm.display.endpoint = if cfg!(windows) {
                format!("127.0.0.1:{}", 5930 + (vm.id.as_u128() % 80))
            } else {
                vm_dir.join("spice.sock").to_string_lossy().into_owned()
            };
        }
        DisplayBackend::Gtk | DisplayBackend::None => {}
    }

    if cfg!(windows) {
        vm.qmp_socket_path = PathBuf::from(format!(
            "tcp:127.0.0.1:{}",
            VmConfig::default_qmp_port_for(vm.id)
        ));
        if let Some(net) = vm.networks.first_mut() {
            if matches!(net.mode, NetworkMode::HostOnly) {
                net.mode = NetworkMode::IsolatedLan {
                    segment_name: "lab-isolated".into(),
                };
            }
        }
    }

    if vm.stealth.acpi.spoof_oem_ids {
        let acpi_path = write_spoofed_ssdt_file(&vm.stealth.acpi, vm_dir.join("acpi_oem.bin"))
            .map_err(|e| e.to_string())?;
        vm.stealth.acpi.custom_acpi_tables.push(acpi_path);
    }

    let env_report = LinuxEnvChecker::check();
    if vm.stealth.timing_firmware.uefi_ovmf {
        if let Some(pair) = env_report.ovmf_candidates.first() {
            let vars = LinuxEnvChecker::provision_vm_ovmf_vars(pair, &vm_dir)
                .map_err(|e| e.to_string())?;
            vm.stealth.timing_firmware.ovmf_code_path = Some(pair.code_path.clone());
            vm.stealth.timing_firmware.ovmf_vars_path = Some(vars);
        }
    }

    let cfg_path = vm_dir.join("vm.toml");
    vm.save_toml(&cfg_path).map_err(|e| e.to_string())?;

    if req.create_disk {
        if let Some(disk) = vm.disks.first() {
            QemuImgManager::default()
                .create_disk(&disk.path, disk.size_gb, disk.format)
                .await
                .map_err(|e| e.to_string())?;
        }
    }

    state.vm_configs.lock().await.insert(vm.id, cfg_path.clone());
    Ok(VmLibraryEntry::from_config(vm, cfg_path, "powered_off"))
}

#[tauri::command]
async fn clone_vm(
    state: State<'_, AppState>,
    req: CloneVmRequest,
) -> Result<VmLibraryEntry, String> {
    let src_id = Uuid::parse_str(&req.source_id).map_err(|e| e.to_string())?;
    let src_cfg_path = state
        .vm_configs
        .lock()
        .await
        .get(&src_id)
        .cloned()
        .ok_or_else(|| "Không tìm thấy VM nguồn".to_string())?;
    let src_vm = VmConfig::load_toml(&src_cfg_path).map_err(|e| e.to_string())?;
    let src_disk = src_vm
        .disks
        .first()
        .ok_or_else(|| "VM nguồn chưa có ổ đĩa chính".to_string())?;

    let root = state.library_root.lock().await.clone();
    let dst_dir = root.join(req.new_name.replace(' ', "_"));
    std::fs::create_dir_all(&dst_dir).map_err(|e| e.to_string())?;
    let dst_disk = dst_dir.join("disk0.qcow2");

    let img = QemuImgManager::default();
    if req.full_clone {
        img.create_full_clone(&src_disk.path, &dst_disk)
            .await
            .map_err(|e| e.to_string())?;
    } else {
        img.create_linked_clone(&src_disk.path, &dst_disk)
            .await
            .map_err(|e| e.to_string())?;
    }

    let cloned = src_vm.clone_metadata(&req.new_name, &dst_dir, &dst_disk, req.full_clone);
    let dst_cfg_path = dst_dir.join("vm.toml");
    cloned.save_toml(&dst_cfg_path).map_err(|e| e.to_string())?;

    state
        .vm_configs
        .lock()
        .await
        .insert(cloned.id, dst_cfg_path.clone());
    Ok(VmLibraryEntry::from_config(cloned, dst_cfg_path, "powered_off"))
}

#[tauri::command]
async fn save_vm_config(
    state: State<'_, AppState>,
    config_path: String,
    vm: VmConfig,
) -> Result<VmLibraryEntry, String> {
    let path = PathBuf::from(&config_path);
    vm.save_toml(&path).map_err(|e| e.to_string())?;
    state.vm_configs.lock().await.insert(vm.id, path.clone());
    let running = state.running_vms.lock().await.contains_key(&vm.id);
    Ok(VmLibraryEntry::from_config(
        vm,
        path,
        if running { "running" } else { "powered_off" },
    ))
}

#[tauri::command]
async fn audit_vm(vm: VmConfig) -> Result<StealthAuditReport, String> {
    Ok(vm.stealth.audit(&vm))
}

#[tauri::command]
async fn preview_qemu_cmdline(vm: VmConfig) -> Result<String, String> {
    let spec = QemuCommandBuilder::build(&vm).map_err(|e| e.to_string())?;
    Ok(spec.to_shell_string())
}

#[derive(Debug, Clone, Serialize)]
pub struct VmEventPayload {
    pub vm_id: String,
    pub event: String,
    pub detail: String,
}

#[tauri::command]
async fn power_action(
    app: AppHandle,
    state: State<'_, AppState>,
    vm_id: String,
    action: String,
) -> Result<VmLibraryEntry, String> {
    let id = Uuid::parse_str(&vm_id).map_err(|e| e.to_string())?;
    let cfg_path = state
        .vm_configs
        .lock()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| "Không tìm thấy cấu hình VM".to_string())?;
    let vm = VmConfig::load_toml(&cfg_path).map_err(|e| e.to_string())?;

    let status = match action.as_str() {
        "start" => {
            if !state.running_vms.lock().await.contains_key(&id) {
                let running = VmLifecycleManager::launch(&vm, Duration::from_secs(10))
                    .await
                    .map_err(|e| e.to_string())?;

                let mut rx = running.qmp.subscribe_events();
                let app_clone = app.clone();
                let id_str = id.to_string();
                let handle = tokio::spawn(async move {
                    loop {
                        match rx.recv().await {
                            Ok(ev) => {
                                let detail = format!("{:?}", ev.classify());
                                let _ = app_clone.emit(
                                    "vm-event",
                                    VmEventPayload {
                                        vm_id: id_str.clone(),
                                        event: ev.event,
                                        detail,
                                    },
                                );
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                });
                if let Some(old) = state.event_tasks.lock().await.insert(id, handle) {
                    old.abort();
                }
                state.running_vms.lock().await.insert(id, running);
            }
            "running"
        }
        "shutdown" => {
            let mut map = state.running_vms.lock().await;
            if let Some(running) = map.get_mut(&id) {
                let _ = VmLifecycleManager::graceful_shutdown(&running.qmp, Duration::from_secs(15))
                    .await;
                map.remove(&id);
            }
            state.bridges.lock().await.remove(&id);
            if let Some(h) = state.event_tasks.lock().await.remove(&id) {
                h.abort();
            }
            "powered_off"
        }
        "poweroff" => {
            let mut map = state.running_vms.lock().await;
            if let Some(mut running) = map.remove(&id) {
                let _ = running.qmp.quit().await;
                let _ = running.child.kill().await;
            }
            state.bridges.lock().await.remove(&id);
            if let Some(h) = state.event_tasks.lock().await.remove(&id) {
                h.abort();
            }
            "powered_off"
        }
        "stop" => {
            let map = state.running_vms.lock().await;
            let running = map.get(&id).ok_or_else(|| "VM chưa chạy".to_string())?;
            running.qmp.stop().await.map_err(|e| e.to_string())?;
            "paused"
        }
        "cont" => {
            let map = state.running_vms.lock().await;
            let running = map.get(&id).ok_or_else(|| "VM chưa chạy".to_string())?;
            running.qmp.cont().await.map_err(|e| e.to_string())?;
            "running"
        }
        "reset" => {
            let map = state.running_vms.lock().await;
            let running = map.get(&id).ok_or_else(|| "VM chưa chạy".to_string())?;
            running.qmp.system_reset().await.map_err(|e| e.to_string())?;
            "running"
        }
        other => return Err(format!("Lệnh nguồn không hợp lệ: {other}")),
    };

    Ok(VmLibraryEntry::from_config(vm, cfg_path, status))
}

#[tauri::command]
async fn hotplug_iso(
    state: State<'_, AppState>,
    vm_id: String,
    iso_path: String,
) -> Result<(), String> {
    let id = Uuid::parse_str(&vm_id).map_err(|e| e.to_string())?;
    let map = state.running_vms.lock().await;
    let running = map.get(&id).ok_or_else(|| "VM phải đang chạy để gắn ISO".to_string())?;
    running
        .qmp
        .insert_iso("cdrom0", PathBuf::from(iso_path))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn eject_iso(state: State<'_, AppState>, vm_id: String) -> Result<(), String> {
    let id = Uuid::parse_str(&vm_id).map_err(|e| e.to_string())?;
    let map = state.running_vms.lock().await;
    let running = map.get(&id).ok_or_else(|| "VM phải đang chạy để tháo ISO".to_string())?;
    running
        .qmp
        .eject_cdrom("cdrom0", true)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_snapshot_tree(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<SnapshotTree, String> {
    let id = Uuid::parse_str(&vm_id).map_err(|e| e.to_string())?;
    let vm_dir = resolve_vm_dir(&state, id).await?;
    SnapshotTree::load_or_default(snapshots_toml_path(&vm_dir)).map_err(|e| e.to_string())
}

#[tauri::command]
async fn take_snapshot(
    state: State<'_, AppState>,
    vm_id: String,
    name: String,
    notes: String,
) -> Result<SnapshotNode, String> {
    let id = Uuid::parse_str(&vm_id).map_err(|e| e.to_string())?;
    let vm_dir = resolve_vm_dir(&state, id).await?;
    let map = state.running_vms.lock().await;
    let running = map
        .get(&id)
        .ok_or_else(|| "VM phải đang chạy để chụp live snapshot (RAM + Disk)".to_string())?;

    VmLifecycleManager::take_live_snapshot(&running.qmp, &vm_dir, name, notes, Duration::from_secs(120))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn revert_snapshot(
    state: State<'_, AppState>,
    vm_id: String,
    snapshot_id: String,
) -> Result<SnapshotNode, String> {
    let id = Uuid::parse_str(&vm_id).map_err(|e| e.to_string())?;
    let vm_dir = resolve_vm_dir(&state, id).await?;
    let map = state.running_vms.lock().await;
    let running = map
        .get(&id)
        .ok_or_else(|| "VM phải đang chạy để khôi phục live snapshot".to_string())?;

    VmLifecycleManager::revert_live_snapshot(
        &running.qmp,
        &vm_dir,
        &snapshot_id,
        Duration::from_secs(120),
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn delete_snapshot(
    state: State<'_, AppState>,
    vm_id: String,
    snapshot_id: String,
) -> Result<SnapshotNode, String> {
    let id = Uuid::parse_str(&vm_id).map_err(|e| e.to_string())?;
    let vm_dir = resolve_vm_dir(&state, id).await?;
    let map = state.running_vms.lock().await;
    if let Some(running) = map.get(&id) {
        VmLifecycleManager::delete_live_snapshot(
            &running.qmp,
            &vm_dir,
            &snapshot_id,
            Duration::from_secs(120),
        )
        .await
        .map_err(|e| e.to_string())
    } else {
        let tree_path = snapshots_toml_path(&vm_dir);
        let mut tree = SnapshotTree::load_or_default(&tree_path).map_err(|e| e.to_string())?;
        let snap_uuid = Uuid::parse_str(&snapshot_id).map_err(|e| e.to_string())?;
        let removed = tree.remove(snap_uuid).map_err(|e| e.to_string())?;
        tree.save_toml(&tree_path).map_err(|e| e.to_string())?;
        Ok(removed)
    }
}

#[tauri::command]
async fn open_console_bridge(
    state: State<'_, AppState>,
    vm_id: String,
) -> Result<ConsoleBridgeInfo, String> {
    let id = Uuid::parse_str(&vm_id).map_err(|e| e.to_string())?;
    let cfg_path = state
        .vm_configs
        .lock()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| "Không tìm thấy VM".to_string())?;
    let vm = VmConfig::load_toml(&cfg_path).map_err(|e| e.to_string())?;

    match vm.display.backend {
        DisplayBackend::Vnc => {
            let mut bridges = state.bridges.lock().await;
            if let Some(existing) = bridges.get(&id) {
                return Ok(ConsoleBridgeInfo {
                    ws_url: existing.ws_url.clone(),
                    backend: "vnc".into(),
                    note: "Đã kết nối lại VNC WebSocket bridge".into(),
                });
            }
            let handle = start_vnc_ws_bridge(vm.display.endpoint.clone()).await?;
            let ws_url = handle.ws_url.clone();
            bridges.insert(id, handle);
            Ok(ConsoleBridgeInfo {
                ws_url,
                backend: "vnc".into(),
                note: "VNC Console nhúng sẵn sàng (Ctrl+Alt để nhả chuột)".into(),
            })
        }
        DisplayBackend::Spice => {
            let msg = spawn_native_spice_viewer(&vm.display.endpoint)?;
            Ok(ConsoleBridgeInfo {
                ws_url: String::new(),
                backend: "spice".into(),
                note: msg,
            })
        }
        DisplayBackend::Gtk => Ok(ConsoleBridgeInfo {
            ws_url: String::new(),
            backend: "gtk".into(),
            note: "VM đang dùng cửa sổ GTK native của QEMU".into(),
        }),
        DisplayBackend::None => Ok(ConsoleBridgeInfo {
            ws_url: String::new(),
            backend: "none".into(),
            note: "VM chạy ở chế độ headless (-display none)".into(),
        }),
    }
}

#[derive(Debug, Serialize)]
pub struct NetworkScriptsPreview {
    pub up_script: String,
    pub down_script: String,
}

#[tauri::command]
async fn list_host_usb_devices() -> Result<Vec<HostUsbDevice>, String> {
    Ok(discover_usb_devices())
}

#[tauri::command]
async fn list_host_pci_devices() -> Result<Vec<HostPciDevice>, String> {
    Ok(discover_pci_devices())
}

#[tauri::command]
async fn list_host_interfaces() -> Result<Vec<HostNetInterface>, String> {
    Ok(discover_host_interfaces())
}

#[tauri::command]
async fn list_virtual_networks(
    state: State<'_, AppState>,
) -> Result<VirtualNetworkConfigSet, String> {
    let root = state.library_root.lock().await.clone();
    VirtualNetworkConfigSet::load_or_default(networks_toml_path(&root)).map_err(|e| e.to_string())
}

#[tauri::command]
async fn save_virtual_network(
    state: State<'_, AppState>,
    profile: VirtualNetworkProfile,
) -> Result<VirtualNetworkConfigSet, String> {
    let root = state.library_root.lock().await.clone();
    let path = networks_toml_path(&root);
    let mut set = VirtualNetworkConfigSet::load_or_default(&path).map_err(|e| e.to_string())?;
    set.upsert(profile).map_err(|e| e.to_string())?;
    set.save_toml(&path).map_err(|e| e.to_string())?;
    Ok(set)
}

#[tauri::command]
async fn preview_network_scripts(
    profile: VirtualNetworkProfile,
    tap_ifname: Option<String>,
) -> Result<NetworkScriptsPreview, String> {
    Ok(NetworkScriptsPreview {
        up_script: build_network_up_script(&profile, tap_ifname.as_deref()),
        down_script: build_network_down_script(&profile, tap_ifname.as_deref()),
    })
}

#[tauri::command]
async fn hotplug_usb_device(
    state: State<'_, AppState>,
    vm_id: String,
    vendor_id: String,
    product_id: String,
    device_id: String,
) -> Result<(), String> {
    let id = Uuid::parse_str(&vm_id).map_err(|e| e.to_string())?;
    let vid = u32::from_str_radix(vendor_id.trim_start_matches("0x"), 16)
        .map_err(|_| format!("Invalid hex vendor_id: {vendor_id}"))?;
    let pid = u32::from_str_radix(product_id.trim_start_matches("0x"), 16)
        .map_err(|_| format!("Invalid hex product_id: {product_id}"))?;

    let mut props = serde_json::Map::new();
    props.insert("bus".into(), serde_json::Value::String("xhci.0".into()));
    props.insert("vendorid".into(), serde_json::json!(vid));
    props.insert("productid".into(), serde_json::json!(pid));

    let map = state.running_vms.lock().await;
    let running = map
        .get(&id)
        .ok_or_else(|| "VM phải đang chạy để hot-plug USB qua QMP".to_string())?;
    running
        .qmp
        .device_add("usb-host", &device_id, props)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn unplug_usb_device(
    state: State<'_, AppState>,
    vm_id: String,
    device_id: String,
) -> Result<(), String> {
    let id = Uuid::parse_str(&vm_id).map_err(|e| e.to_string())?;
    let map = state.running_vms.lock().await;
    let running = map
        .get(&id)
        .ok_or_else(|| "VM phải đang chạy để tháo USB qua QMP".to_string())?;
    running
        .qmp
        .device_del(&device_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn export_stealth_audit_markdown(vm: VmConfig) -> Result<String, String> {
    let report = vm.stealth.audit(&vm);
    let mut md = format!(
        "# CAwere Stealth Audit Report: {}\n\n- **Preset**: {:?}\n- **Stealth Level**: {:?}\n- **Score**: {}/100\n\n## Findings\n\n",
        report.vm_name, report.preset, report.stealth_level, report.score
    );
    for f in &report.findings {
        let tag = match f.status {
            AuditStatus::Pass => "PASS",
            AuditStatus::Warn => "WARN",
            AuditStatus::Fail => "FAIL",
        };
        md.push_str(&format!("- **[{tag}] {}**: {}\n", f.category, f.message));
    }
    Ok(md)
}

#[tauri::command]
async fn dump_vm_memory(
    state: State<'_, AppState>,
    vm_id: String,
    output_path: Option<String>,
    format: Option<String>,
    paging: bool,
) -> Result<PathBuf, String> {
    let id = Uuid::parse_str(&vm_id).map_err(|e| e.to_string())?;
    let vm_dir = resolve_vm_dir(&state, id).await?;
    let dump_path = output_path
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            vm_dir.join(format!(
                "memdump-{}.elf",
                chrono::Utc::now().format("%Y%m%d-%H%M%S")
            ))
        });

    let map = state.running_vms.lock().await;
    let running = map
        .get(&id)
        .ok_or_else(|| "VM phải đang chạy để dump RAM (dump-guest-memory)".to_string())?;
    let fmt = format.as_deref().unwrap_or("elf");
    running
        .qmp
        .dump_guest_memory(&dump_path, fmt, paging, false)
        .await
        .map_err(|e| e.to_string())?;
    Ok(dump_path)
}

#[derive(Debug, Serialize)]
pub struct OvmfPatchOutcome {
    pub report: OvmfAuditReport,
    pub patched_path: Option<PathBuf>,
    pub replacements_applied: usize,
}

#[tauri::command]
async fn audit_or_patch_ovmf(
    state: State<'_, AppState>,
    vm_id: String,
    apply_patch: bool,
) -> Result<OvmfPatchOutcome, String> {
    let id = Uuid::parse_str(&vm_id).map_err(|e| e.to_string())?;
    let cfg_path = state
        .vm_configs
        .lock()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| "Không tìm thấy VM".to_string())?;
    let mut vm = VmConfig::load_toml(&cfg_path).map_err(|e| e.to_string())?;
    let code_path = vm
        .stealth
        .timing_firmware
        .ovmf_code_path
        .clone()
        .ok_or_else(|| "VM chưa cấu hình ovmf_code_path".to_string())?;

    if !apply_patch {
        let report = audit_ovmf_file(&code_path).map_err(|e| e.to_string())?;
        return Ok(OvmfPatchOutcome {
            report,
            patched_path: None,
            replacements_applied: 0,
        });
    }

    let vm_dir = resolve_vm_dir(&state, id).await?;
    let patched_path = vm_dir.join("OVMF_CODE_STEALTH.fd");
    let repls = default_ovmf_replacements();
    let count = patch_ovmf_copy(&code_path, &patched_path, &repls).map_err(|e| e.to_string())?;

    vm.stealth.timing_firmware.ovmf_code_path = Some(patched_path.clone());
    vm.save_toml(&cfg_path).map_err(|e| e.to_string())?;

    let report = audit_ovmf_file(&patched_path).map_err(|e| e.to_string())?;
    Ok(OvmfPatchOutcome {
        report,
        patched_path: Some(patched_path),
        replacements_applied: count,
    })
}

#[derive(Debug, Serialize)]
pub struct DetonationOutcome {
    pub report: DetonationReport,
    pub markdown: String,
}

#[tauri::command]
async fn run_detonation_workflow(
    state: State<'_, AppState>,
    vm_id: String,
    config: DetonationConfig,
) -> Result<DetonationOutcome, String> {
    let id = Uuid::parse_str(&vm_id).map_err(|e| e.to_string())?;
    let cfg_path = state
        .vm_configs
        .lock()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| "Không tìm thấy cấu hình VM".to_string())?;
    let vm = VmConfig::load_toml(&cfg_path).map_err(|e| e.to_string())?;
    let vm_dir = resolve_vm_dir(&state, id).await?;

    let qmp = {
        let map = state.running_vms.lock().await;
        let running = map
            .get(&id)
            .ok_or_else(|| "VM phải đang chạy trước khi bắt đầu Detonation Lab".to_string())?;
        Arc::clone(&running.qmp)
    };

    let report = VmLifecycleManager::execute_detonation(&qmp, &vm, &vm_dir, &config)
        .await
        .map_err(|e| e.to_string())?;
    let markdown = report.to_markdown();
    Ok(DetonationOutcome { report, markdown })
}

async fn resolve_vm_dir(state: &State<'_, AppState>, id: Uuid) -> Result<PathBuf, String> {
    let cfg_path = state
        .vm_configs
        .lock()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| "Không tìm thấy cấu hình VM".to_string())?;
    Ok(cfg_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(".")))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            get_host_env,
            get_contact_info,
            check_for_updates,
            download_update,
            list_vms,
            create_vm,
            clone_vm,
            save_vm_config,
            audit_vm,
            preview_qemu_cmdline,
            power_action,
            hotplug_iso,
            eject_iso,
            get_snapshot_tree,
            take_snapshot,
            revert_snapshot,
            delete_snapshot,
            open_console_bridge,
            list_host_usb_devices,
            list_host_pci_devices,
            list_host_interfaces,
            list_virtual_networks,
            save_virtual_network,
            preview_network_scripts,
            hotplug_usb_device,
            unplug_usb_device,
            export_stealth_audit_markdown,
            dump_vm_memory,
            audit_or_patch_ovmf,
            run_detonation_workflow,
        ])
        .run(tauri::generate_context!())
        .expect("error while running CAwere GUI");
}
