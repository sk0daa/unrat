//! Types shared between the backend modules and the interface.

use serde::Serialize;

/// An error with a stable code the interface can react to and a message a person can read.
#[derive(Debug, Clone, Serialize, thiserror::Error)]
#[error("{message}")]
pub struct Error {
    pub code: String,
    pub message: String,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        let message = match (e.kind(), e.raw_os_error()) {
            (_, Some(32 | 33)) => {
                "The file is in use by another program. Close Minecraft and its launcher, then try again.".into()
            }
            (std::io::ErrorKind::NotFound, _) => "The file no longer exists at that location.".into(),
            (std::io::ErrorKind::PermissionDenied, _) => "Windows denied access to the file.".into(),
            _ => format!("File operation failed: {e}"),
        };
        Self::new("io", message)
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::new("storage", format!("Local storage failed: {e}"))
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self::new("data", format!("Unexpected data: {e}"))
    }
}

pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}
