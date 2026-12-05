use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use uuid::Uuid;
use vm_core::{DisplayBackend, GuestOs, HardwarePreset, StealthLevel, VmConfig};
use vm_qmp::RunningVm;

use crate::console_bridge::ConsoleBridgeHandle;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmLibraryEntry {
    pub id: Uuid,
    pub name: String,
    pub folder: String,
    pub os_type: GuestOs,
    pub status: String,
    pub stealth_level: StealthLevel,
    pub preset: HardwarePreset,
    pub audit_score: u8,
    pub display_backend: DisplayBackend,
    pub display_endpoint: String,
    pub config_path: PathBuf,
    pub vm_dir: PathBuf,
    pub config: VmConfig,
}

impl VmLibraryEntry {
    pub fn from_config(config: VmConfig, config_path: PathBuf, status: &str) -> Self {
        let vm_dir = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let audit = config.stealth.audit(&config);

        Self {
            id: config.id,
            name: config.name.clone(),
            folder: config.folder.clone(),
            os_type: config.os_type,
            status: status.to_string(),
            stealth_level: config.stealth.level,
            preset: config.stealth.preset,
            audit_score: audit.score,
            display_backend: config.display.backend,
            display_endpoint: config.display.endpoint.clone(),
            config_path,
            vm_dir,
            config,
        }
    }
}

/// Shared backend state for the CAwere Tauri GUI.
pub struct AppState {
    pub library_root: Mutex<PathBuf>,
    pub vm_configs: Mutex<HashMap<Uuid, PathBuf>>,
    pub running_vms: Mutex<HashMap<Uuid, RunningVm>>,
    pub bridges: Mutex<HashMap<Uuid, ConsoleBridgeHandle>>,
    pub event_tasks: Mutex<HashMap<Uuid, JoinHandle<()>>>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            library_root: Mutex::new(default_library_root()),
            vm_configs: Mutex::new(HashMap::new()),
            running_vms: Mutex::new(HashMap::new()),
            bridges: Mutex::new(HashMap::new()),
            event_tasks: Mutex::new(HashMap::new()),
        }
    }
}

pub fn default_library_root() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        PathBuf::from(home).join("CAwereVMs")
    } else {
        PathBuf::from("vms")
    }
}

/// Recursively discovers `vm.toml` files up to depth 3 inside `root`.
pub fn scan_vm_library(root: &Path) -> Vec<(PathBuf, VmConfig)> {
    let mut found = Vec::new();
    scan_dir_recursive(root, 0, 3, &mut found);
    found.sort_by(|a, b| a.1.folder.cmp(&b.1.folder).then(a.1.name.cmp(&b.1.name)));
    found
}

fn scan_dir_recursive(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<(PathBuf, VmConfig)>,
) {
    if depth > max_depth || !dir.is_dir() {
        return;
    }
    let cfg_path = dir.join("vm.toml");
    if cfg_path.is_file() {
        if let Ok(cfg) = VmConfig::load_toml(&cfg_path) {
            out.push((cfg_path, cfg));
        }
        return;
    }

    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_dir_recursive(&path, depth + 1, max_depth, out);
        }
    }
}
