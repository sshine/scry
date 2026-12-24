//! Sigstore/cosign-compatible key generation, signing and verification.
//!
//! This implements the "simple signing" payload used by `cosign sign-blob` /
//! containers/image's sigstore signer: an ECDSA P-256 key, a JSON payload with
//! `type: "cosign container image signature"`, and a standard base64 signature
//! in the `dev.cosignproject.cosign/signature` annotation.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sigstore::crypto::signing_key::ecdsa::{ECDSAKeys, EllipticCurve};
use sigstore::crypto::signing_key::SigStoreKeyPair;
use sigstore::crypto::verification_key::CosignVerificationKey;
use sigstore::crypto::{Signature as SigstoreRawSignature, SigningScheme};

use super::gpg::{SignaturePayload, VerifiedSignature, parse_signature_payload};
use super::{SigningError, base64_serde, compute_digest, digest_matches};
use crate::policy::DockerReference;

pub const COSIGN_SIGNATURE_TYPE: &str = "cosign container image signature";
pub const COSIGN_SIMPLE_SIGNING_MEDIA_TYPE: &str =
    "application/vnd.dev.cosign.simplesigning.v1+json";
pub const COSIGN_SIGNATURE_ANNOTATION_KEY: &str = "dev.cosignproject.cosign/signature";
pub const COSIGN_SET_ANNOTATION_KEY: &str = "dev.sigstore.cosign/bundle";
pub const COSIGN_CERTIFICATE_ANNOTATION_KEY: &str = "dev.sigstore.cosign/certificate";
pub const COSIGN_CHAIN_ANNOTATION_KEY: &str = "dev.sigstore.cosign/chain";
pub const SIGSTORE_CREATOR: &str = "containers/image 5.42.1";

pub type SigstorePayload = SignaturePayload;

/// Result of `generate-sigstore-key`.
#[derive(Debug, Clone)]
pub struct GeneratedSigstoreKeyPair {
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Generate an ECDSA P-256 key pair in cosign's format: public key as SPKI PEM,
/// private key as PKCS#8 encrypted with cosign's scrypt + nacl/secretbox
/// envelope in a PEM block of type `ENCRYPTED COSIGN PRIVATE KEY`.
pub fn generate_key_pair(passphrase: &[u8]) -> Result<GeneratedSigstoreKeyPair, SigningError> {
    let keys = ECDSAKeys::new(EllipticCurve::P256)
        .map_err(|e| SigningError::Crypto(format!("generating P-256 key: {e}")))?;
    let inner = keys.as_inner();
    let public = inner
        .public_key_to_pem()
        .map_err(|e| SigningError::Crypto(format!("encoding public key: {e}")))?;
    let private = inner
        .private_key_to_encrypted_pem(passphrase)
        .map_err(|e| SigningError::Crypto(format!("encoding private key: {e}")))?;
    // sigstore-rs writes "ENCRYPTED SIGSTORE PRIVATE KEY"; cosign/skopeo write
    // "ENCRYPTED COSIGN PRIVATE KEY" for compatibility with older cosign.
    let private_str = private.replace(
        "ENCRYPTED SIGSTORE PRIVATE KEY",
        "ENCRYPTED COSIGN PRIVATE KEY",
    );
    Ok(GeneratedSigstoreKeyPair {
        public_key: public.into_bytes(),
        private_key: private_str.into_bytes(),
    })
}

/// A loaded Sigstore signer (from an encrypted private key).
pub struct SigstoreSigner {
    signer: sigstore::crypto::SigStoreSigner,
    public_key_pem: Vec<u8>,
}

impl SigstoreSigner {
    pub fn from_private_key_file(
        path: &Path,
        passphrase: &[u8],
    ) -> Result<Self, SigningError> {
        let pem = std::fs::read(path).map_err(|e| {
            SigningError::Io(format!("reading private key from {}: {e}", path.display()))
        })?;
        Self::from_private_key_bytes(&pem, passphrase)
    }

    pub fn from_private_key_bytes(
        pem: &[u8],
        passphrase: &[u8],
    ) -> Result<Self, SigningError> {
        let key_pair = SigStoreKeyPair::from_encrypted_pem(pem, passphrase)
            .or_else(|e| {
                if passphrase.is_empty() {
                    SigStoreKeyPair::from_pem(pem)
                } else {
                    Err(e)
                }
            })
            .map_err(|e| SigningError::Crypto(format!("decrypting private key: {e}")))?;
        let scheme = match &key_pair {
            SigStoreKeyPair::ECDSA(keys) => match keys {
                ECDSAKeys::P256(_) => SigningScheme::ECDSA_P256_SHA256_ASN1,
                ECDSAKeys::P384(_) => SigningScheme::ECDSA_P384_SHA384_ASN1,
                ECDSAKeys::P521(_) => SigningScheme::ECDSA_P521_SHA512_ASN1,
            },
            SigStoreKeyPair::ED25519(_) => SigningScheme::ED25519,
            SigStoreKeyPair::RSA(_) => SigningScheme::RSA_PKCS1_SHA256(2048),
        };
        let signer = key_pair
            .to_sigstore_signer(&scheme)
            .map_err(|e| SigningError::Crypto(format!("initializing signer: {e}")))?;
        let public_key_pem = key_pair
            .public_key_to_pem()
            .map_err(|e| SigningError::Crypto(format!("encoding public key: {e}")))?
            .into_bytes();
        Ok(Self {
            signer,
            public_key_pem,
        })
    }

    pub fn public_key_pem(&self) -> &[u8] {
        &self.public_key_pem
    }

    /// Sign arbitrary payload bytes, returning the raw signature bytes.
    pub fn sign_payload(&self, payload: &[u8]) -> Result<Vec<u8>, SigningError> {
        self.signer
            .sign(payload)
            .map_err(|e| SigningError::Crypto(format!("creating signature: {e}")))
    }

    /// Create a sigstore signature for a manifest/reference.
    pub fn sign_manifest(
        &self,
        manifest: &[u8],
        docker_reference: &str,
    ) -> Result<SigstoreSignature, SigningError> {
        if docker_reference.is_empty() {
            return Err(SigningError::Format(
                "Unexpected empty signature content".into(),
            ));
        }
        let payload = SignaturePayload {
            docker_manifest_digest: compute_digest(manifest),
            docker_reference: docker_reference.to_string(),
            creator: Some(SIGSTORE_CREATOR.to_string()),
            timestamp: Some(now_unix()),
        };
        let payload_bytes = payload_to_json(&payload)?;
        let sig = self.sign_payload(&payload_bytes)?;
        let mut annotations = BTreeMap::new();
        annotations.insert(
            COSIGN_SIGNATURE_ANNOTATION_KEY.to_string(),
            base64::engine::general_purpose::STANDARD.encode(sig),
        );
        Ok(SigstoreSignature {
            untrusted_mime_type: COSIGN_SIMPLE_SIGNING_MEDIA_TYPE.to_string(),
            untrusted_payload: payload_bytes,
            untrusted_annotations: annotations,
        })
    }
}

fn payload_to_json(payload: &SignaturePayload) -> Result<Vec<u8>, SigningError> {
    // Reuse the same strict JSON builder as simple signing, but with the
    // sigstore type string. gpg::SignaturePayload::to_json_bytes hardcodes the
    // atomic type, so construct the equivalent map here.
    use serde_json::{Map, Value, json};
    if payload.docker_manifest_digest.is_empty() || payload.docker_reference.is_empty() {
        return Err(SigningError::Format(
            "Unexpected empty signature content".into(),
        ));
    }
    let critical = json!({
        "identity": { "docker-reference": payload.docker_reference },
        "image": { "docker-manifest-digest": payload.docker_manifest_digest },
        "type": COSIGN_SIGNATURE_TYPE,
    });
    let mut optional = Map::new();
    if let Some(creator) = &payload.creator {
        optional.insert("creator".to_string(), Value::String(creator.clone()));
    }
    if let Some(timestamp) = payload.timestamp {
        optional.insert("timestamp".to_string(), Value::from(timestamp));
    }
    let root = json!({
        "critical": critical,
        "optional": Value::Object(optional),
    });
    serde_json::to_vec(&root).map_err(|e| SigningError::Format(e.to_string()))
}

/// A cosign/sigstore signature object: MIME type, payload bytes, annotations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigstoreSignature {
    pub untrusted_mime_type: String,
    pub untrusted_payload: Vec<u8>,
    pub untrusted_annotations: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct SigstoreJson {
    #[serde(rename = "mimeType")]
    mime_type: String,
    #[serde(rename = "payload", with = "base64_serde")]
    payload: Vec<u8>,
    #[serde(rename = "annotations")]
    annotations: BTreeMap<String, String>,
}

impl SigstoreSignature {
    pub fn new(payload: Vec<u8>, annotations: BTreeMap<String, String>) -> Self {
        Self {
            untrusted_mime_type: COSIGN_SIMPLE_SIGNING_MEDIA_TYPE.to_string(),
            untrusted_payload: payload,
            untrusted_annotations: annotations,
        }
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>, SigningError> {
        let repr = SigstoreJson {
            mime_type: self.untrusted_mime_type.clone(),
            payload: self.untrusted_payload.clone(),
            annotations: self.untrusted_annotations.clone(),
        };
        serde_json::to_vec(&repr).map_err(|e| SigningError::Format(e.to_string()))
    }

    pub fn from_json_bytes(data: &[u8]) -> Result<Self, SigningError> {
        let repr: SigstoreJson = serde_json::from_slice(data)
            .map_err(|e| SigningError::Format(format!("parsing sigstore signature: {e}")))?;
        Ok(Self {
            untrusted_mime_type: repr.mime_type,
            untrusted_payload: repr.payload,
            untrusted_annotations: repr.annotations,
        })
    }

    pub fn signature_base64(&self) -> Result<&str, SigningError> {
        self.untrusted_annotations
            .get(COSIGN_SIGNATURE_ANNOTATION_KEY)
            .map(String::as_str)
            .ok_or_else(|| {
                SigningError::InvalidSignature(format!(
                    "missing {COSIGN_SIGNATURE_ANNOTATION_KEY} annotation"
                ))
            })
    }

    pub fn payload(&self) -> &[u8] {
        &self.untrusted_payload
    }

    pub fn annotations(&self) -> &BTreeMap<String, String> {
        &self.untrusted_annotations
    }
}

/// Parse a cosign JSON payload.
pub fn parse_sigstore_payload(data: &[u8]) -> Result<SigstorePayload, SigningError> {
    parse_signature_payload(data, COSIGN_SIGNATURE_TYPE)
}

/// Compute sha256 digest of manifest bytes (sigstore helper).
pub fn sigstore_manifest_digest(manifest: &[u8]) -> String {
    compute_digest(manifest)
}

/// Verify sigstore signatures against one or more public keys.
pub struct SigstoreVerifier {
    keys: Vec<CosignVerificationKey>,
}

fn parse_public_key_blocks(pem: &[u8]) -> Result<Vec<CosignVerificationKey>, SigningError> {
    // Locate BEGIN/END markers on bytes to avoid borrowing temporary strings.
    let mut keys = Vec::new();
    let mut pos = 0usize;
    while let Some(rel_start) = find_bytes(&pem[pos..], b"-----BEGIN ") {
        let start = pos + rel_start;
        let Some(rel_end) = find_bytes(&pem[start..], b"-----END ") else {
            break;
        };
        let end_marker_start = start + rel_end;
        let Some(rel_line_end) = pem[end_marker_start..].iter().position(|b| *b == b'\n') else {
            break;
        };
        let end = end_marker_start + rel_line_end + 1;
        let block = &pem[start..end];
        let block = std::str::from_utf8(block)
            .map_err(|_| SigningError::InvalidPolicyKey("public key PEM is not UTF-8".into()))?;
        match CosignVerificationKey::try_from_pem(block.as_bytes()) {
            Ok(key) => keys.push(key),
            Err(err) => {
                // RSA keys may need an explicit scheme in some sigstore-rs versions.
                let mut parsed = false;
                for scheme in [
                    SigningScheme::RSA_PKCS1_SHA256(2048),
                    SigningScheme::RSA_PSS_SHA256(2048),
                    SigningScheme::ECDSA_P256_SHA256_ASN1,
                    SigningScheme::ECDSA_P384_SHA384_ASN1,
                    SigningScheme::ECDSA_P521_SHA512_ASN1,
                    SigningScheme::ED25519,
                ] {
                    if let Ok(key) = CosignVerificationKey::from_pem(block.as_bytes(), &scheme) {
                        keys.push(key);
                        parsed = true;
                        break;
                    }
                }
                if !parsed {
                    return Err(SigningError::InvalidPolicyKey(format!(
                        "parsing sigstore public key: {err}"
                    )));
                }
            }
        }
        pos = end;
    }
    if keys.is_empty() {
        return Err(SigningError::InvalidPolicyKey(
            "no public keys found in PEM data".into(),
        ));
    }
    Ok(keys)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

impl SigstoreVerifier {
    /// Construct from PEM-encoded public key(s). Multiple PEM blocks are
    /// accepted; the block types supported are those accepted by sigstore-rs
    /// (ECDSA P-256/P-384/P-521, RSA, Ed25519).
    pub fn from_public_key_pem(pem: &[u8]) -> Result<Self, SigningError> {
        Ok(Self {
            keys: parse_public_key_blocks(pem)?,
        })
    }

    /// Construct from multiple PEM blobs (e.g. policy `keyPaths`/`keyDatas`).
    pub fn from_public_key_pems(pems: &[Vec<u8>]) -> Result<Self, SigningError> {
        let mut keys = Vec::new();
        for pem in pems {
            keys.extend(parse_public_key_blocks(pem)?);
        }
        Self::from_keys(keys)
    }

    /// Construct from an already parsed Cosign verification key.
    pub fn from_keys(keys: Vec<CosignVerificationKey>) -> Result<Self, SigningError> {
        if keys.is_empty() {
            return Err(SigningError::InvalidPolicyKey(
                "no public keys provided".into(),
            ));
        }
        Ok(Self { keys })
    }

    pub fn verify_payload(
        &self,
        payload: &[u8],
        signature_base64: &str,
    ) -> Result<(), SigningError> {
        let mut errors = Vec::new();
        for key in &self.keys {
            let sig = SigstoreRawSignature::Base64Encoded(signature_base64.as_bytes());
            match key.verify_signature(sig, payload) {
                Ok(()) => return Ok(()),
                Err(err) => errors.push(err.to_string()),
            }
        }
        Err(SigningError::InvalidSignature(format!(
            "cryptographic signature verification failed: {}",
            errors.join(", ")
        )))
    }

    /// Verify a Sigstore signature object over payload and validate signed
    /// reference/digest.
    pub fn verify_signature(
        &self,
        sig: &SigstoreSignature,
        manifest: &[u8],
        expected_docker_reference: &str,
    ) -> Result<VerifiedSignature, SigningError> {
        if sig.untrusted_mime_type != COSIGN_SIMPLE_SIGNING_MEDIA_TYPE {
            return Err(SigningError::InvalidSignature(format!(
                "unexpected sigstore signature MIME type {:?}",
                sig.untrusted_mime_type
            )));
        }
        let signature_b64 = sig.signature_base64()?;
        self.verify_payload(&sig.untrusted_payload, signature_b64)?;
        let payload = parse_sigstore_payload(&sig.untrusted_payload)?;
        let expected = DockerReference::parse_normalized(expected_docker_reference)
            .map_err(|e| SigningError::InvalidSignature(e.to_string()))?;
        let signed = DockerReference::parse_normalized(&payload.docker_reference)
            .map_err(|_| {
                SigningError::InvalidSignature(format!(
                    "Invalid docker reference {:?} in signature",
                    payload.docker_reference
                ))
            })?;
        if signed.to_string() != expected.to_string() {
            return Err(SigningError::InvalidSignature(format!(
                "Docker reference {:?} does not match {:?}",
                payload.docker_reference, expected_docker_reference
            )));
        }
        if !digest_matches(manifest, &payload.docker_manifest_digest) {
            return Err(SigningError::InvalidSignature(format!(
                "Signature for digest {} does not match",
                payload.docker_manifest_digest
            )));
        }
        Ok(VerifiedSignature {
            docker_manifest_digest: payload.docker_manifest_digest,
            docker_reference: payload.docker_reference,
            key_fingerprint: String::new(),
            creator: payload.creator,
            timestamp: payload.timestamp,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_roundtrip() {
        let keys = generate_key_pair(b"passphrase").unwrap();
        let verifier = SigstoreVerifier::from_public_key_pem(&keys.public_key).unwrap();
        let signer =
            SigstoreSigner::from_private_key_bytes(&keys.private_key, b"passphrase").unwrap();
        let sig = signer.sign_manifest(b"manifest", "testing/manifest:latest").unwrap();
        verifier
            .verify_signature(&sig, b"manifest", "testing/manifest:latest")
            .unwrap();
        // signature checks: wrong passphrase should fail
        assert!(SigstoreSigner::from_private_key_bytes(&keys.private_key, b"wrong").is_err());
    }

}
