use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{QmpError, Result};

/// A single node in the VMware-style hierarchical Snapshot Tree (`snapshots.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotNode {
    pub id: Uuid,
    /// Internal qcow2 snapshot tag passed to QEMU `snapshot-save`/`snapshot-load`.
    pub qcow2_tag: String,
    pub name: String,
    #[serde(default)]
    pub notes: String,
    pub parent_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub includes_ram: bool,
}

/// Persisted snapshot tree metadata for a VM (`<vm_dir>/snapshots.toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotTree {
    pub current_snapshot_id: Option<Uuid>,
    #[serde(default)]
    pub nodes: Vec<SnapshotNode>,
}

impl SnapshotTree {
    pub fn load_or_default(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        Ok(toml::from_str(&raw)?)
    }

    pub fn save_toml(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let body = toml::to_string_pretty(self)?;
        fs::write(path, body)?;
        Ok(())
    }

    /// Appends a new snapshot under `current_snapshot_id` and advances the current pointer.
    pub fn record_snapshot(
        &mut self,
        name: impl Into<String>,
        notes: impl Into<String>,
        includes_ram: bool,
    ) -> SnapshotNode {
        let id = Uuid::new_v4();
        let name = name.into();
        let slug: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .take(24)
            .collect();
        let short = &id.to_string()[..8];
        let qcow2_tag = format!("cw-{slug}-{short}");

        let node = SnapshotNode {
            id,
            qcow2_tag,
            name,
            notes: notes.into(),
            parent_id: self.current_snapshot_id,
            created_at: Utc::now(),
            includes_ram,
        };
        self.nodes.push(node.clone());
        self.current_snapshot_id = Some(id);
        node
    }

    /// Finds a snapshot by exact UUID string or display name (latest match wins).
    pub fn resolve(&self, name_or_id: &str) -> Option<&SnapshotNode> {
        if let Ok(uuid) = Uuid::parse_str(name_or_id) {
            if let Some(found) = self.nodes.iter().find(|n| n.id == uuid) {
                return Some(found);
            }
        }
        self.nodes
            .iter()
            .rev()
            .find(|n| n.name == name_or_id || n.qcow2_tag == name_or_id)
    }

    pub fn set_current(&mut self, id: Uuid) -> Result<()> {
        if !self.nodes.iter().any(|n| n.id == id) {
            return Err(QmpError::InvalidState(format!(
                "Snapshot ID '{id}' not found in snapshot tree"
            )));
        }
        self.current_snapshot_id = Some(id);
        Ok(())
    }

    /// Removes a snapshot node and re-parents any direct children to its parent.
    pub fn remove(&mut self, id: Uuid) -> Result<SnapshotNode> {
        let idx = self
            .nodes
            .iter()
            .position(|n| n.id == id)
            .ok_or_else(|| QmpError::InvalidState(format!("Snapshot ID '{id}' not found")))?;
        let removed = self.nodes.remove(idx);

        for child in &mut self.nodes {
            if child.parent_id == Some(id) {
                child.parent_id = removed.parent_id;
            }
        }
        if self.current_snapshot_id == Some(id) {
            self.current_snapshot_id = removed.parent_id;
        }
        Ok(removed)
    }

    /// Returns direct children of `parent_id` (`None` returns root snapshots).
    pub fn children_of(&self, parent_id: Option<Uuid>) -> Vec<&SnapshotNode> {
        self.nodes
            .iter()
            .filter(|n| n.parent_id == parent_id)
            .collect()
    }
}
