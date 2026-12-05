use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use uuid::Uuid;
use vm_core::{
    build_tcpdump_args, DetonationConfig, DetonationReport, LabEventRecord, QemuCommandBuilder,
    VmConfig,
};

use crate::client::QmpClient;
use crate::error::{QmpError, Result};
use crate::snapshot_tree::{SnapshotNode, SnapshotTree};
use crate::types::TypedEvent;

/// Handle to a running QEMU/KVM VM spawned by `VmLifecycleManager`.
pub struct RunningVm {
    pub pid: Option<u32>,
    pub child: Child,
    pub qmp: Arc<QmpClient>,
}

/// High-level VM lifecycle orchestrator combining `QemuCommandBuilder`, `QmpClient`, and `SnapshotTree`.
pub struct VmLifecycleManager;

impl VmLifecycleManager {
    /// Spawns `qemu-system-x86_64` for `vm` and connects to its QMP endpoint (Unix socket on Linux, TCP on Windows).
    pub async fn launch(vm: &VmConfig, connect_timeout: Duration) -> Result<RunningVm> {
        if cfg!(not(unix)) && vm.qmp_tcp_addr().is_none() {
            return Err(QmpError::UnsupportedPlatform(format!(
                "Windows requires a TCP QMP endpoint (e.g. `tcp:127.0.0.1:44444`), got '{}'",
                vm.qmp_socket_path.display()
            )));
        }

        for disk in &vm.disks {
            if !disk.path.exists() {
                return Err(QmpError::InvalidState(format!(
                    "File ổ đĩa '{}' không tồn tại: {}. Hãy tạo lại VM có tích tạo disk0.qcow2.",
                    disk.id,
                    disk.path.display()
                )));
            }
        }

        let spec = QemuCommandBuilder::build(vm)?;

        if vm.qmp_tcp_addr().is_none() {
            if vm.qmp_socket_path.exists() {
                let _ = std::fs::remove_file(&vm.qmp_socket_path);
            }
            if let Some(parent) = vm.qmp_socket_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
        }

        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                QmpError::Core(vm_core::CoreError::ExternalToolMissing {
                    tool: spec.program.clone(),
                    hint: "Install qemu-system-x86_64 (Linux) or QEMU for Windows (C:\\Program Files\\qemu)".into(),
                })
            } else {
                QmpError::Io(err)
            }
        })?;

        let pid = child.id();
        let deadline = tokio::time::Instant::now() + connect_timeout;

        loop {
            if let Ok(Some(exit_status)) = child.try_wait() {
                let stderr_msg = drain_child_stderr(&mut child).await;
                let detail = if stderr_msg.is_empty() {
                    format!("QEMU exited early with {exit_status} before opening QMP")
                } else {
                    format!("QEMU exited early ({exit_status}): {stderr_msg}")
                };
                return Err(QmpError::InvalidState(detail));
            }

            match QmpClient::connect_endpoint(&vm.qmp_socket_path).await {
                Ok(qmp) => {
                    return Ok(RunningVm {
                        pid,
                        child,
                        qmp: Arc::new(qmp),
                    });
                }
                Err(_err) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                }
                Err(err) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    let stderr_msg = drain_child_stderr(&mut child).await;
                    if stderr_msg.is_empty() {
                        return Err(err);
                    }
                    return Err(QmpError::InvalidState(format!(
                        "{err} | QEMU stderr: {stderr_msg}"
                    )));
                }
            }
        }
    }

    /// Sends ACPI `system_powerdown` and waits up to `timeout` for a `SHUTDOWN` event.
    pub async fn graceful_shutdown(qmp: &QmpClient, timeout: Duration) -> Result<bool> {
        let mut events = qmp.subscribe_events();
        qmp.system_powerdown().await?;

        let deadline = tokio::time::Instant::now() + timeout;
        while let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) {
            match tokio::time::timeout(remaining, events.recv()).await {
                Ok(Ok(ev)) => {
                    if matches!(ev.classify(), TypedEvent::Shutdown { .. }) {
                        return Ok(true);
                    }
                }
                Ok(Err(_)) => return Ok(true),
                Err(_) => return Ok(false),
            }
        }
        Ok(false)
    }

    /// Captures a live snapshot (RAM + all writable qcow2 drives) and updates `snapshots.toml`.
    pub async fn take_live_snapshot(
        qmp: &QmpClient,
        vm_dir: impl AsRef<Path>,
        name: impl Into<String>,
        notes: impl Into<String>,
        timeout: Duration,
    ) -> Result<SnapshotNode> {
        let nodes = qmp.resolve_qcow2_nodes().await?;
        let vmstate = nodes.first().ok_or_else(|| {
            QmpError::InvalidState("No writable qcow2 block nodes found for live snapshot".into())
        })?;

        let tree_path = snapshots_toml_path(vm_dir.as_ref());
        let mut tree = SnapshotTree::load_or_default(&tree_path)?;
        let node = tree.record_snapshot(name, notes, true);
        let job_id = format!("snap-save-{}", &node.id.to_string()[..8]);

        qmp.snapshot_save(&job_id, &node.qcow2_tag, vmstate, &nodes, Some(timeout))
            .await?;
        tree.save_toml(&tree_path)?;
        Ok(node)
    }

    /// Reverts the running VM (RAM + disks) to a previously captured snapshot in `snapshots.toml`.
    pub async fn revert_live_snapshot(
        qmp: &QmpClient,
        vm_dir: impl AsRef<Path>,
        name_or_id: &str,
        timeout: Duration,
    ) -> Result<SnapshotNode> {
        let tree_path = snapshots_toml_path(vm_dir.as_ref());
        let mut tree = SnapshotTree::load_or_default(&tree_path)?;
        let node = tree
            .resolve(name_or_id)
            .cloned()
            .ok_or_else(|| QmpError::InvalidState(format!("Snapshot '{name_or_id}' not found")))?;

        let nodes = qmp.resolve_qcow2_nodes().await?;
        let vmstate = nodes.first().ok_or_else(|| {
            QmpError::InvalidState("No writable qcow2 block nodes found for snapshot load".into())
        })?;

        let job_id = format!("snap-load-{}", &Uuid::new_v4().to_string()[..8]);
        qmp.snapshot_load(&job_id, &node.qcow2_tag, vmstate, &nodes, Some(timeout))
            .await?;
        tree.set_current(node.id)?;
        tree.save_toml(&tree_path)?;
        Ok(node)
    }

    /// Deletes a live snapshot via QMP `snapshot-delete` and updates `snapshots.toml`.
    pub async fn delete_live_snapshot(
        qmp: &QmpClient,
        vm_dir: impl AsRef<Path>,
        name_or_id: &str,
        timeout: Duration,
    ) -> Result<SnapshotNode> {
        let tree_path = snapshots_toml_path(vm_dir.as_ref());
        let mut tree = SnapshotTree::load_or_default(&tree_path)?;
        let node = tree
            .resolve(name_or_id)
            .cloned()
            .ok_or_else(|| QmpError::InvalidState(format!("Snapshot '{name_or_id}' not found")))?;

        let nodes = qmp.resolve_qcow2_nodes().await?;
        if !nodes.is_empty() {
            let job_id = format!("snap-del-{}", &Uuid::new_v4().to_string()[..8]);
            qmp.snapshot_delete(&job_id, &node.qcow2_tag, &nodes, Some(timeout))
                .await?;
        }

        let removed = tree.remove(node.id)?;
        tree.save_toml(&tree_path)?;
        Ok(removed)
    }

    /// Runs an automated malware detonation & forensic capture workflow on a running VM.
    pub async fn execute_detonation(
        qmp: &QmpClient,
        vm: &VmConfig,
        vm_dir: impl AsRef<Path>,
        cfg: &DetonationConfig,
    ) -> Result<DetonationReport> {
        let vm_dir = vm_dir.as_ref();
        let run_id = Uuid::new_v4();
        let run_dir = vm_dir.join("runs").join(run_id.to_string());
        std::fs::create_dir_all(&run_dir)?;

        let started_at = Utc::now();
        let mut warnings = Vec::new();

        if let Some(snap) = cfg.baseline_snapshot.as_deref().filter(|s| !s.is_empty()) {
            Self::revert_live_snapshot(qmp, vm_dir, snap, Duration::from_secs(120)).await?;
        }

        let mut events_rx = qmp.subscribe_events();
        let mut pcap_child: Option<Child> = None;
        let mut pcap_path: Option<PathBuf> = None;

        if cfg.capture_pcap {
            let iface = cfg
                .capture_interface
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("cawere-ho0");
            let target_pcap = run_dir.join("capture.pcap");
            match spawn_tcpdump(iface, &target_pcap) {
                Ok(child) => {
                    pcap_child = Some(child);
                    pcap_path = Some(target_pcap);
                }
                Err(warn_msg) => warnings.push(warn_msg),
            }
        }

        let mut collected_events = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(cfg.duration_secs);
        while let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) {
            match tokio::time::timeout(remaining, events_rx.recv()).await {
                Ok(Ok(ev)) => {
                    collected_events.push(LabEventRecord {
                        timestamp: Utc::now(),
                        event: ev.event.clone(),
                        detail: format!("{:?}", ev.classify()),
                    });
                }
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped))) => {
                    warnings.push(format!("Dropped {skipped} QMP events due to channel lag"));
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }

        let mut memdump_path: Option<PathBuf> = None;
        if cfg.dump_ram {
            let dump_target = run_dir.join("memdump.elf");
            qmp.dump_guest_memory(&dump_target, "elf", false, false)
                .await?;
            memdump_path = Some(dump_target);
        }

        if let Some(mut child) = pcap_child {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }

        let mut reverted_clean = false;
        if cfg.auto_revert {
            if let Some(snap) = cfg.baseline_snapshot.as_deref().filter(|s| !s.is_empty()) {
                Self::revert_live_snapshot(qmp, vm_dir, snap, Duration::from_secs(120)).await?;
                reverted_clean = true;
            }
        }

        let audit = vm.stealth.audit(vm);
        let report = DetonationReport {
            run_id,
            vm_name: vm.name.clone(),
            sample_label: cfg.sample_label.clone(),
            started_at,
            finished_at: Utc::now(),
            duration_secs: cfg.duration_secs,
            stealth_score: audit.score,
            run_dir,
            pcap_path,
            memdump_path,
            reverted_clean,
            events: collected_events,
            warnings,
        };
        report.save_bundle()?;
        Ok(report)
    }
}

#[cfg(unix)]
fn spawn_tcpdump(iface: &str, output_pcap: &Path) -> std::result::Result<Child, String> {
    let args = build_tcpdump_args(iface, output_pcap, 0);
    Command::new("tcpdump")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("PCAP capture skipped (`tcpdump` on '{iface}' failed: {e})"))
}

#[cfg(not(unix))]
fn spawn_tcpdump(iface: &str, output_pcap: &Path) -> std::result::Result<Child, String> {
    let _ = build_tcpdump_args(iface, output_pcap, 0);
    Err(format!(
        "PCAP capture via tcpdump skipped on non-Linux host (interface '{iface}')"
    ))
}

async fn drain_child_stderr(child: &mut Child) -> String {
    let Some(mut stderr) = child.stderr.take() else {
        return String::new();
    };
    let mut buf = String::new();
    let _ = tokio::time::timeout(Duration::from_millis(400), stderr.read_to_string(&mut buf)).await;
    buf.trim().to_string()
}

pub fn snapshots_toml_path(vm_dir: &Path) -> PathBuf {
    vm_dir.join("snapshots.toml")
}
