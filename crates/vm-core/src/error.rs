use thiserror::Error;

/// Unified error type for `vm-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Failed to serialize TOML configuration: {0}")]
    TomlSerialize(#[from] toml::ser::Error),

    #[error("Failed to deserialize TOML configuration: {0}")]
    TomlDeserialize(#[from] toml::de::Error),

    #[error("Failed to parse JSON output: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Invalid VM or stealth configuration: {0}")]
    InvalidConfig(String),

    #[error("Required tool '{tool}' was not found ({hint})")]
    ExternalToolMissing { tool: String, hint: String },

    #[error("Command '{program}' exited with code {code:?}: {stderr}")]
    CommandFailed {
        program: String,
        code: Option<i32>,
        stderr: String,
    },

    #[error("Operation is only supported on Linux hosts: {0}")]
    UnsupportedPlatform(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;
