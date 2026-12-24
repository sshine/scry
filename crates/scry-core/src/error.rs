//! Error type for `scry-core`.
//!
//! The CLI distinguishes "image/tag not found" errors from other failures so
//! that it can exit with code 2 (matching `skopeo`). Use [`Error::is_not_found`]
//! or [`Error::exit_code`] to classify an error.

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// All errors produced by the core library.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The referenced image, tag or manifest descriptor does not exist.
    ///
    /// The string is the complete user-facing message (for example
    /// `no descriptor found for reference "latest"`).
    #[error("{0}")]
    ImageNotFound(String),

    /// A blob or file that is part of an existing image is missing or corrupt.
    #[error("{0}")]
    BlobNotFound(String),

    /// A transport reference could not be parsed.
    #[error("invalid reference: {0}")]
    InvalidReference(String),

    /// A digest string was malformed, used an unsupported algorithm, or did not
    /// match the bytes it was supposed to identify.
    #[error("{0}")]
    Digest(String),

    /// A manifest was malformed or had an unexpected type.
    #[error("invalid manifest: {0}")]
    InvalidManifest(String),

    /// A manifest type is not supported for the requested operation.
    #[error("unsupported manifest type: {0}")]
    UnsupportedManifestType(String),

    /// An image config blob could not be parsed.
    #[error("invalid image config: {0}")]
    InvalidConfig(String),

    /// A transport or feature is not supported.
    #[error("unsupported: {0}")]
    Unsupported(String),

    /// A compression or decompression operation failed.
    #[error("compression error: {0}")]
    Compression(String),

    /// Underlying I/O failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Underlying JSON failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Any other error with a ready-made message.
    #[error("{0}")]
    Other(String),
}

impl Error {
    /// Returns `true` when the error means the requested image was not found.
    ///
    /// The `skopeo` CLI maps these errors to exit code 2.
    pub fn is_not_found(&self) -> bool {
        matches!(self, Error::ImageNotFound(_))
    }

    /// Process exit code recommended for this error.
    ///
    /// This mirrors `skopeo`: 2 for image-not-found errors, 1 otherwise.
    pub fn exit_code(&self) -> i32 {
        if self.is_not_found() { 2 } else { 1 }
    }

    /// Construct an [`Error::Other`] from anything displayable.
    pub fn other(message: impl Into<String>) -> Self {
        Error::Other(message.into())
    }

    /// Construct an [`Error::ImageNotFound`] from anything displayable.
    pub fn image_not_found(message: impl Into<String>) -> Self {
        Error::ImageNotFound(message.into())
    }

    /// Construct an [`Error::Unsupported`] from anything displayable.
    pub fn unsupported(message: impl Into<String>) -> Self {
        Error::Unsupported(message.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_found_exit_code_is_two() {
        let e = Error::image_not_found("no descriptor found for reference \"x\"");
        assert!(e.is_not_found());
        assert_eq!(e.exit_code(), 2);
        assert_eq!(
            e.to_string(),
            "no descriptor found for reference \"x\""
        );
    }

    #[test]
    fn other_errors_exit_one() {
        let e = Error::unsupported("nope");
        assert!(!e.is_not_found());
        assert_eq!(e.exit_code(), 1);
        assert_eq!(e.to_string(), "unsupported: nope");
    }
}
