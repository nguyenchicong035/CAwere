use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Initial QMP greeting sent by QEMU immediately after socket connection.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct QmpGreeting {
    #[serde(rename = "QMP")]
    pub qmp: QmpBanner,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct QmpBanner {
    pub version: QmpVersionInfo,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct QmpVersionInfo {
    pub qemu: QmpSemver,
    #[serde(default)]
    pub package: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct QmpSemver {
    pub major: u32,
    pub minor: u32,
    pub micro: u32,
}

/// Asynchronous QMP event emitted by QEMU (`{"event": ..., "timestamp": ..., "data": ...}`).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct QmpEvent {
    pub event: String,
    #[serde(default)]
    pub timestamp: Option<QmpTimestamp>,
    #[serde(default)]
    pub data: Value,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub struct QmpTimestamp {
    pub seconds: i64,
    pub microseconds: i64,
}

/// Typed classification of common QEMU lifecycle & device events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypedEvent {
    Shutdown { guest: bool },
    Powerdown,
    Reset { guest: bool },
    Stop,
    Resume,
    JobStatusChange { id: String, status: String },
    TrayMoved { device: String, tray_open: bool },
    Other { name: String },
}

impl QmpEvent {
    pub fn classify(&self) -> TypedEvent {
        match self.event.as_str() {
            "SHUTDOWN" => TypedEvent::Shutdown {
                guest: self.data.get("guest").and_then(Value::as_bool).unwrap_or(false),
            },
            "POWERDOWN" => TypedEvent::Powerdown,
            "RESET" => TypedEvent::Reset {
                guest: self.data.get("guest").and_then(Value::as_bool).unwrap_or(false),
            },
            "STOP" => TypedEvent::Stop,
            "RESUME" => TypedEvent::Resume,
            "JOB_STATUS_CHANGE" => TypedEvent::JobStatusChange {
                id: self
                    .data
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                status: self
                    .data
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            },
            "DEVICE_TRAY_MOVED" => TypedEvent::TrayMoved {
                device: self
                    .data
                    .get("device")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                tray_open: self
                    .data
                    .get("tray-open")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            },
            other => TypedEvent::Other {
                name: other.to_string(),
            },
        }
    }
}

/// Result of `query-status`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct QmpStatus {
    pub running: bool,
    #[serde(default)]
    pub singlestep: bool,
    pub status: String,
}

/// Block device entry returned by `query-block`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct BlockDeviceInfo {
    pub device: String,
    #[serde(default)]
    pub qdev: Option<String>,
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub removable: bool,
    #[serde(default)]
    pub locked: bool,
    #[serde(default)]
    pub tray_open: Option<bool>,
    #[serde(default)]
    pub inserted: Option<BlockInsertedInfo>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct BlockInsertedInfo {
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub drv: String,
    #[serde(rename = "node-name", default)]
    pub node_name: Option<String>,
    #[serde(default)]
    pub ro: bool,
}

/// Background job entry returned by `query-jobs`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct QmpJobInfo {
    pub id: String,
    #[serde(rename = "type")]
    pub job_type: String,
    pub status: String,
    #[serde(rename = "current-progress", default)]
    pub current_progress: u64,
    #[serde(rename = "total-progress", default)]
    pub total_progress: u64,
    #[serde(default)]
    pub error: Option<String>,
}

/// Result of `query-dump` tracking asynchronous guest memory dump progress.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct DumpStatus {
    pub status: String,
    #[serde(default)]
    pub completed: u64,
    #[serde(default)]
    pub total: u64,
}
