use thiserror::Error;

/// Errors returned by the async QMP client and VM lifecycle manager.
#[derive(Debug, Error)]
pub enum QmpError {
    #[error("Core engine error: {0}")]
    Core(#[from] vm_core::CoreError),

    #[error("Socket I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization/parsing error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("TOML serialization error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("QMP protocol error ({class}): {desc}")]
    Remote { class: String, desc: String },

    #[error("Invalid QMP handshake greeting: {0}")]
    InvalidGreeting(String),

    #[error("QMP connection closed unexpectedly")]
    Disconnected,

    #[error("Operation timed out waiting for QMP response or socket")]
    Timeout,

    #[error("Background QMP job '{job_id}' failed: {error}")]
    JobFailed { job_id: String, error: String },

    #[error("Invalid state or configuration: {0}")]
    InvalidState(String),

    #[error("Unix Domain Sockets are only supported on Unix/Linux hosts: {0}")]
    UnsupportedPlatform(String),
}

pub type Result<T> = std::result::Result<T, QmpError>;
