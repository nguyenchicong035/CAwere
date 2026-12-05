use std::path::{Path, PathBuf};
use std::process::Stdio;

use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::config::DiskFormat;
use crate::error::{CoreError, Result};

/// Metadata returned by `qemu-img info --output=json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskImageInfo {
    pub filename: String,
    pub format: String,
    #[serde(rename = "virtual-size")]
    pub virtual_size: u64,
    #[serde(rename = "actual-size", default)]
    pub actual_size: Option<u64>,
    #[serde(rename = "backing-filename", default)]
    pub backing_filename: Option<String>,
    #[serde(default)]
    pub snapshots: Vec<DiskSnapshotInfo>,
}

/// Internal qcow2 snapshot record parsed from `qemu-img info --output=json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSnapshotInfo {
    pub id: String,
    pub name: String,
    #[serde(rename = "vm-state-size")]
    pub vm_state_size: u64,
    #[serde(rename = "date-sec")]
    pub date_sec: i64,
    #[serde(rename = "date-nsec")]
    pub date_nsec: i64,
    #[serde(rename = "vm-clock-sec")]
    pub vm_clock_sec: i64,
    #[serde(rename = "vm-clock-nsec")]
    pub vm_clock_nsec: i64,
}

/// Manages `qcow2` / `raw` disk images, Linked Clones, Full Clones, and offline Snapshots via `qemu-img`.
#[derive(Debug, Clone)]
pub struct QemuImgManager {
    binary: PathBuf,
}

impl Default for QemuImgManager {
    fn default() -> Self {
        Self::new(crate::env::resolve_qemu_img_binary())
    }
}

impl QemuImgManager {
    pub fn new(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
        }
    }

    /// Creates a new virtual disk image (`qemu-img create -f <format> <path> <size>G`).
    pub async fn create_disk(
        &self,
        path: impl AsRef<Path>,
        size_gb: u64,
        format: DiskFormat,
    ) -> Result<()> {
        let path = path.as_ref();
        ensure_parent_dir(path).await?;
        let args = build_create_disk_args(path, size_gb, format);
        self.run_qemu_img(&args).await?;
        Ok(())
    }

    /// Creates a **Linked Clone** backed by `base_image` using qcow2 copy-on-write backing files.
    pub async fn create_linked_clone(
        &self,
        base_image: impl AsRef<Path>,
        clone_image: impl AsRef<Path>,
    ) -> Result<()> {
        let base = std::fs::canonicalize(base_image.as_ref()).map_err(|_| {
            CoreError::InvalidConfig(format!(
                "Base image does not exist: {}",
                base_image.as_ref().display()
            ))
        })?;
        let clone = clone_image.as_ref();
        ensure_parent_dir(clone).await?;

        let args = build_linked_clone_args(&base, clone);
        self.run_qemu_img(&args).await?;
        Ok(())
    }

    /// Creates an independent **Full Clone** (`qemu-img convert -O qcow2`).
    pub async fn create_full_clone(
        &self,
        src_image: impl AsRef<Path>,
        dst_image: impl AsRef<Path>,
    ) -> Result<()> {
        let src = src_image.as_ref();
        if !src.exists() {
            return Err(CoreError::InvalidConfig(format!(
                "Source image does not exist: {}",
                src.display()
            )));
        }
        let dst = dst_image.as_ref();
        ensure_parent_dir(dst).await?;

        let args = build_full_clone_args(src, dst);
        self.run_qemu_img(&args).await?;
        Ok(())
    }

    /// Queries disk format, size, backing file, and snapshot list (`qemu-img info --output=json`).
    pub async fn info(&self, image: impl AsRef<Path>) -> Result<DiskImageInfo> {
        let args = vec![
            "info".to_string(),
            "--output=json".to_string(),
            image.as_ref().to_string_lossy().into_owned(),
        ];
        let stdout = self.run_qemu_img(&args).await?;
        parse_qemu_img_info_json(&stdout)
    }

    /// Creates an internal qcow2 snapshot (`qemu-img snapshot -c <name> <image>`).
    /// Note: For live RAM+disk snapshots on a running VM, use QMP `savevm` in Milestone 2.
    pub async fn snapshot_create(&self, image: impl AsRef<Path>, name: &str) -> Result<()> {
        self.run_snapshot_op("-c", Some(name), image.as_ref()).await
    }

    /// Reverts a qcow2 image to a named snapshot (`qemu-img snapshot -a <name> <image>`).
    pub async fn snapshot_apply(&self, image: impl AsRef<Path>, name: &str) -> Result<()> {
        self.run_snapshot_op("-a", Some(name), image.as_ref()).await
    }

    /// Deletes a named snapshot from a qcow2 image (`qemu-img snapshot -d <name> <image>`).
    pub async fn snapshot_delete(&self, image: impl AsRef<Path>, name: &str) -> Result<()> {
        self.run_snapshot_op("-d", Some(name), image.as_ref()).await
    }

    /// Lists all snapshots stored inside a qcow2 image.
    pub async fn snapshot_list(&self, image: impl AsRef<Path>) -> Result<Vec<DiskSnapshotInfo>> {
        Ok(self.info(image).await?.snapshots)
    }

    async fn run_snapshot_op(&self, flag: &str, name: Option<&str>, image: &Path) -> Result<()> {
        let mut args = vec!["snapshot".to_string(), flag.to_string()];
        if let Some(snap_name) = name {
            if snap_name.trim().is_empty() {
                return Err(CoreError::InvalidConfig(
                    "Snapshot name must not be empty".into(),
                ));
            }
            args.push(snap_name.to_string());
        }
        args.push(image.to_string_lossy().into_owned());
        self.run_qemu_img(&args).await?;
        Ok(())
    }

    async fn run_qemu_img(&self, args: &[String]) -> Result<String> {
        let output = Command::new(&self.binary)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    CoreError::ExternalToolMissing {
                        tool: self.binary.display().to_string(),
                        hint: "Install qemu-img (`qemu-utils` on Linux, or QEMU for Windows at C:\\Program Files\\qemu)".into(),
                    }
                } else {
                    CoreError::Io(err)
                }
            })?;

        if !output.status.success() {
            return Err(CoreError::CommandFailed {
                program: self.binary.display().to_string(),
                code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

pub fn build_create_disk_args(path: &Path, size_gb: u64, format: DiskFormat) -> Vec<String> {
    vec![
        "create".into(),
        "-f".into(),
        format.as_str().into(),
        path.to_string_lossy().into_owned(),
        format!("{size_gb}G"),
    ]
}

pub fn build_linked_clone_args(base_image: &Path, clone_image: &Path) -> Vec<String> {
    vec![
        "create".into(),
        "-f".into(),
        "qcow2".into(),
        "-F".into(),
        "qcow2".into(),
        "-b".into(),
        base_image.to_string_lossy().into_owned(),
        clone_image.to_string_lossy().into_owned(),
    ]
}

pub fn build_full_clone_args(src_image: &Path, dst_image: &Path) -> Vec<String> {
    vec![
        "convert".into(),
        "-O".into(),
        "qcow2".into(),
        src_image.to_string_lossy().into_owned(),
        dst_image.to_string_lossy().into_owned(),
    ]
}

pub fn parse_qemu_img_info_json(raw: &str) -> Result<DiskImageInfo> {
    Ok(serde_json::from_str(raw)?)
}

async fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }
    Ok(())
}
