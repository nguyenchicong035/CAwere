use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::Result;

/// Configuration for an automated malware detonation & forensics collection run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetonationConfig {
    pub sample_label: String,
    pub baseline_snapshot: Option<String>,
    pub duration_secs: u64,
    pub capture_pcap: bool,
    pub capture_interface: Option<String>,
    pub dump_ram: bool,
    pub auto_revert: bool,
}

impl Default for DetonationConfig {
    fn default() -> Self {
        Self {
            sample_label: "sample-run".into(),
            baseline_snapshot: None,
            duration_secs: 60,
            capture_pcap: true,
            capture_interface: Some("cawere-ho0".into()),
            dump_ram: false,
            auto_revert: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabEventRecord {
    pub timestamp: DateTime<Utc>,
    pub event: String,
    pub detail: String,
}

/// Complete forensic bundle summary produced under `<vm_dir>/runs/<run_id>/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetonationReport {
    pub run_id: Uuid,
    pub vm_name: String,
    pub sample_label: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub duration_secs: u64,
    pub stealth_score: u8,
    pub run_dir: PathBuf,
    pub pcap_path: Option<PathBuf>,
    pub memdump_path: Option<PathBuf>,
    pub reverted_clean: bool,
    pub events: Vec<LabEventRecord>,
    pub warnings: Vec<String>,
}

impl DetonationReport {
    /// Renders a human-readable Markdown analysis summary for the run.
    pub fn to_markdown(&self) -> String {
        let mut md = format!(
            "# CAwere Detonation Report — {}\n\n\
             - **Run ID**: `{}`\n\
             - **VM**: `{}`\n\
             - **Started**: `{}`\n\
             - **Finished**: `{}` ({}s)\n\
             - **Stealth Audit Score**: `{}/100`\n\
             - **Reverted to Clean Snapshot**: `{}`\n",
            self.sample_label,
            self.run_id,
            self.vm_name,
            self.started_at.to_rfc3339(),
            self.finished_at.to_rfc3339(),
            self.duration_secs,
            self.stealth_score,
            self.reverted_clean
        );

        if let Some(pcap) = &self.pcap_path {
            md.push_str(&format!("- **PCAP Capture**: `{}`\n", pcap.display()));
        }
        if let Some(mem) = &self.memdump_path {
            md.push_str(&format!("- **RAM Dump**: `{}`\n", mem.display()));
        }

        if !self.warnings.is_empty() {
            md.push_str("\n## Warnings\n\n");
            for w in &self.warnings {
                md.push_str(&format!("- {w}\n"));
            }
        }

        md.push_str("\n## QMP Event Timeline\n\n");
        if self.events.is_empty() {
            md.push_str("_No QMP lifecycle events observed during detonation window._\n");
        } else {
            for ev in &self.events {
                md.push_str(&format!(
                    "- `{}` **{}** — {}\n",
                    ev.timestamp.to_rfc3339(),
                    ev.event,
                    ev.detail
                ));
            }
        }

        md
    }

    /// Persists `report.json` and `report.md` inside `self.run_dir`.
    pub fn save_bundle(&self) -> Result<()> {
        fs::create_dir_all(&self.run_dir)?;
        fs::write(
            self.run_dir.join("report.json"),
            serde_json::to_string_pretty(self)?,
        )?;
        fs::write(self.run_dir.join("report.md"), self.to_markdown())?;
        Ok(())
    }
}

/// Builds `tcpdump` CLI arguments for unbuffered packet capture on a Linux bridge or TAP interface.
pub fn build_tcpdump_args(interface: &str, output_pcap: &Path, snaplen: u32) -> Vec<String> {
    vec![
        "-i".into(),
        interface.into(),
        "-s".into(),
        snaplen.to_string(),
        "-U".into(),
        "-n".into(),
        "-w".into(),
        output_pcap.to_string_lossy().into_owned(),
    ]
}
