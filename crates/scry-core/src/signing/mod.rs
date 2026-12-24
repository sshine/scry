//! Container image signing/verification: "simple signing" (OpenPGP via rPGP)
//! and Sigstore/cosign-compatible payloads, plus signature blob encoding and
//! local/registry signature storage helpers.

use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serializer};
use thiserror::Error;

pub mod gpg;
pub mod sigstore;
pub mod storage;

pub use gpg::{
    KeyRing, SignaturePayload, UntrustedSignatureInfo, VerifiedSignature, generate_gpg_keypair,
    manifest_digest, sign_manifest, sign_manifest_with_keyring, untrusted_signature_info,
    verify_manifest_signature, verify_manifest_signature_with_keyring,
    verify_signature_against_keyring,
};
pub use sigstore::{
    COSIGN_CERTIFICATE_ANNOTATION_KEY, COSIGN_CHAIN_ANNOTATION_KEY, COSIGN_SET_ANNOTATION_KEY,
    COSIGN_SIGNATURE_ANNOTATION_KEY, COSIGN_SIMPLE_SIGNING_MEDIA_TYPE, GeneratedSigstoreKeyPair,
    SigstorePayload, SigstoreSignature, SigstoreSigner, SigstoreVerifier, generate_key_pair,
    parse_sigstore_payload, sigstore_manifest_digest,
};

/// Errors from signing, verification, key handling and signature parsing.
#[derive(Debug, Error)]
pub enum SigningError {
    #[error("{0}")]
    InvalidSignature(String),
    #[error("{0}")]
    InvalidPolicyKey(String),
    #[error("{0}")]
    KeyNotFound(String),
    #[error("{0}")]
    SigningNotSupported(String),
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    Crypto(String),
    #[error("{0}")]
    Format(String),
}

impl From<std::io::Error> for SigningError {
    fn from(err: std::io::Error) -> Self {
        SigningError::Io(err.to_string())
    }
}

impl From<pgp::errors::Error> for SigningError {
    fn from(err: pgp::errors::Error) -> Self {
        SigningError::Crypto(err.to_string())
    }
}

pub(crate) mod base64_serde {
    use super::*;

    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        base64::engine::general_purpose::STANDARD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }

}

/// Format identifier for signature blobs (compatible with containers/image's
/// `internal/signature` blob envelope).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureFormat {
    SimpleSigning,
    Sigstore,
}

impl SignatureFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            SignatureFormat::SimpleSigning => "simple-signing",
            SignatureFormat::Sigstore => "sigstore-json",
        }
    }
}

/// A signature as stored in directory transports or registry lookaside blobs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageSignature {
    SimpleSigning(Vec<u8>),
    Sigstore(SigstoreSignature),
}

impl ImageSignature {
    pub fn format_id(&self) -> SignatureFormat {
        match self {
            ImageSignature::SimpleSigning(_) => SignatureFormat::SimpleSigning,
            ImageSignature::Sigstore(_) => SignatureFormat::Sigstore,
        }
    }

    /// Serialize to a long-term storage blob, matching containers/image
    /// `signature.Blob`: raw OpenPGP bytes for legacy simple signing, and
    /// `0x00 + format + "\n" + chunk` for newer formats.
    pub fn to_blob(&self) -> Result<Vec<u8>, SigningError> {
        match self {
            ImageSignature::SimpleSigning(bytes) => Ok(bytes.clone()),
            ImageSignature::Sigstore(sig) => {
                let mut out = Vec::with_capacity(64);
                out.push(0);
                out.extend_from_slice(b"sigstore-json\n");
                out.extend_from_slice(&sig.to_json_bytes()?);
                Ok(out)
            }
        }
    }

    /// Parse a long-term storage blob created by [`to_blob`].
    pub fn from_blob(blob: &[u8]) -> Result<Self, SigningError> {
        let first = *blob
            .first()
            .ok_or_else(|| SigningError::Format("empty signature blob".into()))?;
        match first {
            // OpenPGP compressed data / one-pass signature / signature packet.
            0xA0..=0xA3 | 0xC8 | 0x90..=0x92 | 0x3D | 0xC4 | 0x88..=0x8B | 0xC2 => {
                Ok(ImageSignature::SimpleSigning(blob.to_vec()))
            }
            0x00 => {
                let rest = &blob[1..];
                let Some(nl) = rest.iter().position(|b| *b == b'\n') else {
                    return Err(SigningError::Format(
                        "invalid signature format, missing newline".into(),
                    ));
                };
                let format = &rest[..nl];
                if !format.is_ascii() || format.iter().any(|b| *b < 32 || *b >= 0x7F) {
                    return Err(SigningError::Format(
                        "invalid signature format, non-ASCII byte".into(),
                    ));
                }
                let chunk = &rest[nl + 1..];
                match format {
                    b"simple-signing" => Ok(ImageSignature::SimpleSigning(chunk.to_vec())),
                    b"sigstore-json" => {
                        Ok(ImageSignature::Sigstore(SigstoreSignature::from_json_bytes(chunk)?))
                    }
                    other => Err(SigningError::Format(format!(
                        "unrecognized signature format {:?}",
                        String::from_utf8_lossy(other)
                    ))),
                }
            }
            _ => Err(SigningError::Format(format!(
                "unrecognized signature format, starting with binary {first:#x}"
            ))),
        }
    }

    /// Convenience helper: serialize simple signing bytes as a blob.
    pub fn simple_from_blob(blob: Vec<u8>) -> Self {
        ImageSignature::SimpleSigning(blob)
    }
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// Compute the canonical `sha256:<hex>` digest of a manifest/layer.
pub fn compute_digest(data: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(data))
}

/// Check whether `data` matches a Docker-style digest (`sha256:...` or `sha512:...`).
pub fn digest_matches(data: &[u8], digest: &str) -> bool {
    use sha2::{Digest, Sha256, Sha512};
    let Some((algorithm, encoded)) = digest.split_once(':') else {
        return false;
    };
    if encoded.len() % 2 != 0 || !encoded.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    match algorithm {
        "sha256" => hex::encode(Sha256::digest(data)).eq_ignore_ascii_case(encoded),
        "sha512" => hex::encode(Sha512::digest(data)).eq_ignore_ascii_case(encoded),
        _ => false,
    }
}

/// Validate syntactic shape of a digest (`algo:hex`, >= 32 hex chars).
pub fn is_valid_digest(digest: &str) -> bool {
    let Some((algorithm, encoded)) = digest.split_once(':') else {
        return false;
    };
    !algorithm.is_empty()
        && algorithm
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'_' | b'-'))
        && encoded.len() >= 32
        && encoded.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_helpers() {
        let d = compute_digest(b"hello");
        assert!(is_valid_digest(&d));
        assert!(digest_matches(b"hello", &d));
        assert!(!digest_matches(b"hello!", &d));
    }
}
