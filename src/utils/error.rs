use std::io;

/// Top-level application error.
#[derive(Debug, thiserror::Error)]
pub enum ArtemisError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("invalid target: {0}")]
    Target(String),

    #[error("network safety violation: {0}")]
    Safety(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("output error: {0}")]
    Output(String),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("the scan was interrupted")]
    Interrupted,

    #[error("internal error: {0}")]
    Internal(String),
}

pub type Result<T> = std::result::Result<T, ArtemisError>;
