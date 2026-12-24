//! Sigstore/cosign-compatible key generation, signing and verification.
//!
//! This implements the "simple signing" payload used by `cosign sign-blob` /
//! containers/image's sigstore signer: an ECDSA P-256 key, a JSON payload with
//! `type: "cosign container image signature"`, and a standard base64 signature
//! in the `dev.cosignproject.cosign/signature` annotation.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use openssl::hash::MessageDigest;
use openssl::pkey::{Id, PKey, Public};
use openssl::sign::Verifier;
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::verify::X509VerifyParam;
use openssl::x509::{X509, X509ExtendedKeyUsage, X509Ref, X509StoreContext};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sigstore::crypto::signing_key::SigStoreKeyPair;
use sigstore::crypto::signing_key::ecdsa::{ECDSAKeys, EllipticCurve};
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
    pub fn from_private_key_file(path: &Path, passphrase: &[u8]) -> Result<Self, SigningError> {
        let pem = std::fs::read(path).map_err(|e| {
            SigningError::Io(format!("reading private key from {}: {e}", path.display()))
        })?;
        Self::from_private_key_bytes(&pem, passphrase)
    }

    pub fn from_private_key_bytes(pem: &[u8], passphrase: &[u8]) -> Result<Self, SigningError> {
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
    keys: Vec<VerifierKey>,
}

struct VerifierKey {
    key: CosignVerificationKey,
    /// DER-encoded SubjectPublicKeyInfo, used to match Rekor SET entries.
    der: Vec<u8>,
}

fn parse_public_key_blocks(pem: &[u8]) -> Result<Vec<VerifierKey>, SigningError> {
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
        let der = PKey::public_key_from_pem(block.as_bytes())
            .ok()
            .and_then(|key| key.public_key_to_der().ok())
            .unwrap_or_default();
        match CosignVerificationKey::try_from_pem(block.as_bytes()) {
            Ok(key) => keys.push(VerifierKey { key, der }),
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
                        keys.push(VerifierKey { key, der });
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

fn normalize_base64(input: &str) -> String {
    input.chars().filter(|c| !c.is_ascii_whitespace()).collect()
}

fn decode_base64_ignoring_whitespace(input: &str) -> Result<Vec<u8>, SigningError> {
    let compact = normalize_base64(input);
    base64::engine::general_purpose::STANDARD
        .decode(compact.as_bytes())
        .map_err(|e| SigningError::InvalidSignature(format!("base64 decoding: {e}")))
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
        if keys.is_empty() {
            return Err(SigningError::InvalidPolicyKey(
                "no public keys provided".into(),
            ));
        }
        Ok(Self { keys })
    }

    /// Construct from an already parsed Cosign verification key.
    pub fn from_keys(keys: Vec<CosignVerificationKey>) -> Result<Self, SigningError> {
        if keys.is_empty() {
            return Err(SigningError::InvalidPolicyKey(
                "no public keys provided".into(),
            ));
        }
        Ok(Self {
            keys: keys
                .into_iter()
                .map(|key| VerifierKey {
                    key,
                    der: Vec::new(),
                })
                .collect(),
        })
    }

    fn key_count(&self) -> usize {
        self.keys.len()
    }

    fn key_der(&self, index: usize) -> Option<&[u8]> {
        self.keys
            .get(index)
            .map(|entry| entry.der.as_slice())
            .filter(|der| !der.is_empty())
    }

    fn verify_payload_with_key(
        key: &CosignVerificationKey,
        payload: &[u8],
        signature_base64: &str,
    ) -> Result<(), SigningError> {
        let normalized = normalize_base64(signature_base64);
        let sig = SigstoreRawSignature::Base64Encoded(normalized.as_bytes());
        key.verify_signature(sig, payload)
            .map_err(|err| SigningError::InvalidSignature(err.to_string()))
    }

    pub fn verify_payload(
        &self,
        payload: &[u8],
        signature_base64: &str,
    ) -> Result<(), SigningError> {
        let normalized = normalize_base64(signature_base64);
        let mut errors = Vec::new();
        for entry in &self.keys {
            let sig = SigstoreRawSignature::Base64Encoded(normalized.as_bytes());
            match entry.key.verify_signature(sig, payload) {
                Ok(()) => return Ok(()),
                Err(err) => errors.push(err.to_string()),
            }
        }
        Err(SigningError::InvalidSignature(format!(
            "cryptographic signature verification failed: {}",
            errors.join(", ")
        )))
    }

    fn verify_payload_with_key_index(
        &self,
        index: usize,
        payload: &[u8],
        signature_base64: &str,
    ) -> Result<(), SigningError> {
        let entry = self.keys.get(index).ok_or_else(|| {
            SigningError::InvalidSignature("internal error: key index out of range".into())
        })?;
        Self::verify_payload_with_key(&entry.key, payload, signature_base64).map_err(|err| {
            SigningError::InvalidSignature(format!(
                "cryptographic signature verification failed: {err}"
            ))
        })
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
        let signed =
            DockerReference::parse_normalized(&payload.docker_reference).map_err(|_| {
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

/// A parsed ECDSA Rekor public key used to verify `dev.sigstore.cosign/bundle`
/// SET annotations.
pub struct RekorPublicKey {
    key: PKey<Public>,
}

/// Parse one or more PEM-encoded Rekor public keys. Rekor log keys must be
/// ECDSA, matching containers/image.
pub fn parse_rekor_public_keys(pems: &[Vec<u8>]) -> Result<Vec<RekorPublicKey>, SigningError> {
    let mut keys = Vec::new();
    for (index, pem) in pems.iter().enumerate() {
        let key = PKey::public_key_from_pem(pem).map_err(|err| {
            SigningError::InvalidPolicyKey(format!("parsing Rekor public key {}: {err}", index + 1))
        })?;
        if key.id() != Id::EC {
            return Err(SigningError::InvalidPolicyKey(format!(
                "Rekor public key {} is not using ECDSA",
                index + 1
            )));
        }
        keys.push(RekorPublicKey { key });
    }
    if keys.is_empty() {
        return Err(SigningError::InvalidPolicyKey(
            "\"rekorPublicKeyPath\", \"rekorPublicKeyPaths\", \"rekorPublicKeyData\" and \"rekorPublicKeyDatas\" produced no public keys"
                .into(),
        ));
    }
    Ok(keys)
}

/// Trust configuration for policy evaluation of a sigstore signature.
pub enum SigstorePolicyTrust<'a> {
    PublicKey {
        verifier: &'a SigstoreVerifier,
        rekor_keys: &'a [RekorPublicKey],
    },
    Pki {
        ca_roots_pem: &'a [u8],
        ca_intermediates_pem: Option<&'a [u8]>,
        subject_email: Option<&'a str>,
        subject_hostname: Option<&'a str>,
    },
    Fulcio {
        ca_pem: &'a [u8],
        oidc_issuer: &'a str,
        subject_email: &'a str,
        rekor_keys: &'a [RekorPublicKey],
    },
}

/// Verify the cryptographic signature of a sigstore signature object against
/// the configured trust root (public key(s), PKI certificate roots, or
/// Fulcio + Rekor).
pub fn verify_sigstore_policy_signature(
    trust: &SigstorePolicyTrust<'_>,
    sig: &SigstoreSignature,
) -> Result<(), SigningError> {
    let signature_b64 = sig.signature_base64()?;
    match trust {
        SigstorePolicyTrust::PublicKey {
            verifier,
            rekor_keys,
        } => {
            if rekor_keys.is_empty() {
                return verifier.verify_payload(&sig.untrusted_payload, signature_b64);
            }
            let bundle = sig
                .untrusted_annotations
                .get(COSIGN_SET_ANNOTATION_KEY)
                .ok_or_else(|| {
                    SigningError::InvalidSignature(format!(
                        "missing {COSIGN_SET_ANNOTATION_KEY} annotation"
                    ))
                })?;
            let mut failures = Vec::new();
            let mut matched = None;
            for index in 0..verifier.key_count() {
                let Some(der) = verifier.key_der(index) else {
                    continue;
                };
                match verify_rekor_set(
                    rekor_keys,
                    bundle,
                    der,
                    signature_b64,
                    &sig.untrusted_payload,
                ) {
                    Ok(_) => {
                        matched = Some(index);
                        break;
                    }
                    Err(err) => failures.push(err.to_string()),
                }
            }
            let Some(index) = matched else {
                if failures.is_empty() {
                    return Err(SigningError::InvalidSignature(
                        "Rekor SET did not match any public key but no failures were recorded"
                            .into(),
                    ));
                }
                return Err(SigningError::InvalidSignature(format!(
                    "No public key verified against the RekorSET: {}",
                    failures.join(", ")
                )));
            };
            verifier.verify_payload_with_key_index(index, &sig.untrusted_payload, signature_b64)
        }
        SigstorePolicyTrust::Pki {
            ca_roots_pem,
            ca_intermediates_pem,
            subject_email,
            subject_hostname,
        } => {
            let certificate_pem = sig
                .untrusted_annotations
                .get(COSIGN_CERTIFICATE_ANNOTATION_KEY)
                .ok_or_else(|| {
                    SigningError::InvalidSignature(format!(
                        "missing {COSIGN_CERTIFICATE_ANNOTATION_KEY} annotation"
                    ))
                })?;
            let chain_pem = sig
                .untrusted_annotations
                .get(COSIGN_CHAIN_ANNOTATION_KEY)
                .map(String::as_bytes);
            let public_key_pem = verify_pki_certificate(
                ca_roots_pem,
                *ca_intermediates_pem,
                certificate_pem.as_bytes(),
                chain_pem,
                *subject_email,
                *subject_hostname,
            )?;
            let verifier = SigstoreVerifier::from_public_key_pem(&public_key_pem)?;
            verifier.verify_payload(&sig.untrusted_payload, signature_b64)
        }
        SigstorePolicyTrust::Fulcio {
            ca_pem,
            oidc_issuer,
            subject_email,
            rekor_keys,
        } => {
            let bundle = sig
                .untrusted_annotations
                .get(COSIGN_SET_ANNOTATION_KEY)
                .ok_or_else(|| {
                    SigningError::InvalidSignature(format!(
                        "missing {COSIGN_SET_ANNOTATION_KEY} annotation"
                    ))
                })?;
            let certificate_pem = sig
                .untrusted_annotations
                .get(COSIGN_CERTIFICATE_ANNOTATION_KEY)
                .ok_or_else(|| {
                    SigningError::InvalidSignature(format!(
                        "missing {COSIGN_CERTIFICATE_ANNOTATION_KEY} annotation"
                    ))
                })?;
            if rekor_keys.is_empty() {
                return Err(SigningError::InvalidSignature(
                    "Internal inconsistency: Fulcio CA specified without a Rekor public key".into(),
                ));
            }
            let leaf = parse_leaf_certificate(certificate_pem.as_bytes())?;
            let cert_der = leaf
                .to_der()
                .map_err(|err| SigningError::Crypto(format!("encoding certificate: {err}")))?;
            let integrated_time = verify_rekor_set(
                rekor_keys,
                bundle,
                &cert_der,
                signature_b64,
                &sig.untrusted_payload,
            )?;
            let chain_pem = sig
                .untrusted_annotations
                .get(COSIGN_CHAIN_ANNOTATION_KEY)
                .map(String::as_bytes);
            let public_key_pem = verify_fulcio_certificate(
                ca_pem,
                &leaf,
                chain_pem,
                oidc_issuer,
                subject_email,
                integrated_time,
            )?;
            let verifier = SigstoreVerifier::from_public_key_pem(&public_key_pem)?;
            verifier.verify_payload(&sig.untrusted_payload, signature_b64)
        }
    }
}

fn parse_leaf_certificate(certificate_pem: &[u8]) -> Result<X509, SigningError> {
    let certificates = X509::stack_from_pem(certificate_pem).map_err(|err| {
        SigningError::InvalidSignature(format!("parsing leaf certificate: {err}"))
    })?;
    match certificates.len() {
        0 => Err(SigningError::InvalidSignature(
            "no certificate found in signature certificate data".into(),
        )),
        1 => certificates
            .into_iter()
            .next()
            .ok_or_else(|| SigningError::InvalidSignature("missing leaf certificate".into())),
        _ => Err(SigningError::InvalidSignature(
            "unexpected multiple certificates present in signature certificate data".into(),
        )),
    }
}

fn parse_pem_certificates(pem: &[u8], error_prefix: &str) -> Result<Vec<X509>, SigningError> {
    let certificates = X509::stack_from_pem(pem)
        .map_err(|err| SigningError::InvalidSignature(format!("{error_prefix}: {err}")))?;
    if certificates.is_empty() {
        return Err(SigningError::InvalidSignature(format!(
            "{error_prefix}: no certificates found"
        )));
    }
    Ok(certificates)
}

fn verify_leaf_certificate_chain(
    roots_pem: &[u8],
    roots_error: &str,
    trusted_intermediates_pem: Option<&[u8]>,
    leaf: &X509Ref,
    chain_pem: Option<&[u8]>,
    verify_time_unix: Option<i64>,
) -> Result<(), SigningError> {
    let roots = X509::stack_from_pem(roots_pem)
        .map_err(|err| SigningError::InvalidSignature(format!("{roots_error}: {err}")))?;
    if roots.is_empty() {
        return Err(SigningError::InvalidSignature(roots_error.into()));
    }

    let mut store_builder = X509StoreBuilder::new()
        .map_err(|err| SigningError::Crypto(format!("initializing certificate store: {err}")))?;
    if let Some(time) = verify_time_unix {
        let mut param = X509VerifyParam::new()
            .map_err(|err| SigningError::Crypto(format!("initializing verify params: {err}")))?;
        param.set_time(time as _);
        store_builder
            .set_param(&param)
            .map_err(|err| SigningError::Crypto(format!("setting verify params: {err}")))?;
    }
    for root in roots {
        store_builder
            .add_cert(root)
            .map_err(|err| SigningError::Crypto(format!("adding CA root: {err}")))?;
    }
    let store = store_builder.build();

    let mut chain = Stack::<X509>::new()
        .map_err(|err| SigningError::Crypto(format!("creating certificate chain: {err}")))?;
    if let Some(intermediates_pem) = trusted_intermediates_pem {
        let intermediates = parse_pem_certificates(
            intermediates_pem,
            "loading trusted intermediate certificates",
        )?;
        for intermediate in intermediates {
            chain
                .push(intermediate)
                .map_err(|err| SigningError::Crypto(format!("adding intermediate: {err}")))?;
        }
    }
    if let Some(chain_pem) = chain_pem.filter(|bytes| !bytes.is_empty()) {
        let untrusted = parse_pem_certificates(chain_pem, "loading certificate chain")?;
        // Match containers/image: the final certificate in the annotation is
        // treated as an untrusted root and is not added as an intermediate.
        if untrusted.len() > 1 {
            let last_index = untrusted.len() - 1;
            for (index, intermediate) in untrusted.into_iter().enumerate() {
                if index == last_index {
                    break;
                }
                chain.push(intermediate).map_err(|err| {
                    SigningError::Crypto(format!("adding chain intermediate: {err}"))
                })?;
            }
        }
    }

    let mut context = X509StoreContext::new()
        .map_err(|err| SigningError::Crypto(format!("initializing certificate context: {err}")))?;
    let mut verify_error: Option<String> = None;
    let mut eku_ok = true;
    let verified = context
        .init(&store, leaf, &chain, |ctx| {
            let verified = match ctx.verify_cert() {
                Ok(verified) => verified,
                Err(err) => return Err(err),
            };
            if !verified {
                verify_error = Some(ctx.error().to_string());
                return Ok(false);
            }
            // OpenSSL's CODE_SIGN purpose rejects certificates without an EKU
            // extension, while Go's x509 (used by containers/image) treats a
            // missing EKU as unrestricted. Verify the EKU constraint manually
            // to match Go.
            if let Some(chain) = ctx.chain() {
                for cert in chain.iter() {
                    if let Some(usage) = cert.extended_key_usage()
                        && !usage.contains(X509ExtendedKeyUsage::CODE_SIGN)
                        && !usage.contains(X509ExtendedKeyUsage::ANYEKU)
                    {
                        eku_ok = false;
                        break;
                    }
                }
            }
            Ok(true)
        })
        .map_err(|err| {
            SigningError::InvalidSignature(format!("verifying leaf certificate failed: {err}"))
        })?;
    if !verified {
        return Err(SigningError::InvalidSignature(format!(
            "verifying leaf certificate failed: {}",
            verify_error.unwrap_or_else(|| "certificate verification failed".into())
        )));
    }
    if !eku_ok {
        return Err(SigningError::InvalidSignature(
            "verifying leaf certificate failed: unsuitable certificate purpose".into(),
        ));
    }
    Ok(())
}

fn certificate_email_addresses(cert: &X509Ref) -> Vec<String> {
    cert.subject_alt_names()
        .map(|names| {
            names
                .iter()
                .filter_map(|name| name.email().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn dns_pattern_matches(pattern: &str, hostname: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let hostname = hostname.trim_end_matches('.').to_ascii_lowercase();
    if pattern == hostname {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if suffix.is_empty() {
            return false;
        }
        if let Some((label, rest)) = hostname.split_once('.') {
            return !label.is_empty() && !label.contains('.') && rest == suffix;
        }
    }
    false
}

fn hostname_matches_ip(bytes: &[u8], ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(addr) => bytes == addr.octets(),
        IpAddr::V6(addr) => bytes == addr.octets(),
    }
}

fn certificate_matches_hostname(cert: &X509Ref, hostname: &str) -> bool {
    let Some(names) = cert.subject_alt_names() else {
        return false;
    };
    let Some(ip) = hostname.parse::<IpAddr>().ok() else {
        for name in names.iter() {
            if let Some(pattern) = name.dnsname()
                && dns_pattern_matches(pattern, hostname)
            {
                return true;
            }
        }
        return false;
    };
    for name in names.iter() {
        if let Some(bytes) = name.ipaddress()
            && hostname_matches_ip(bytes, ip)
        {
            return true;
        }
    }
    false
}

fn verify_pki_certificate(
    ca_roots_pem: &[u8],
    ca_intermediates_pem: Option<&[u8]>,
    certificate_pem: &[u8],
    chain_pem: Option<&[u8]>,
    subject_email: Option<&str>,
    subject_hostname: Option<&str>,
) -> Result<Vec<u8>, SigningError> {
    let leaf = parse_leaf_certificate(certificate_pem)?;
    verify_leaf_certificate_chain(
        ca_roots_pem,
        "error loading PKI CA Roots certificates",
        ca_intermediates_pem,
        &leaf,
        chain_pem,
        None,
    )?;
    if let Some(expected) = subject_email {
        let got = certificate_email_addresses(&leaf);
        if !got.iter().any(|email| email == expected) {
            return Err(SigningError::InvalidSignature(format!(
                "Required email {expected:?} not found (got {got:?})"
            )));
        }
    }
    if let Some(expected) = subject_hostname
        && !certificate_matches_hostname(&leaf, expected)
    {
        return Err(SigningError::InvalidSignature(format!(
            "Unexpected subject hostname: certificate is not valid for {expected:?}"
        )));
    }
    leaf.public_key()
        .and_then(|key| key.public_key_to_pem())
        .map_err(|err| SigningError::Crypto(format!("encoding certificate public key: {err}")))
}

fn verify_fulcio_certificate(
    ca_pem: &[u8],
    leaf: &X509,
    chain_pem: Option<&[u8]>,
    oidc_issuer: &str,
    subject_email: &str,
    integrated_time: i64,
) -> Result<Vec<u8>, SigningError> {
    verify_leaf_certificate_chain(
        ca_pem,
        "error loading Fulcio CA certificates",
        None,
        leaf,
        chain_pem,
        Some(integrated_time),
    )?;
    let got_issuer = fulcio_issuer_in_certificate(leaf)?;
    if got_issuer != oidc_issuer {
        return Err(SigningError::InvalidSignature(format!(
            "Unexpected Fulcio OIDC issuer {got_issuer:?}"
        )));
    }
    let emails = certificate_email_addresses(leaf);
    if !emails.iter().any(|email| email == subject_email) {
        return Err(SigningError::InvalidSignature(format!(
            "Required email {subject_email:?} not found (got {emails:?})"
        )));
    }
    leaf.public_key()
        .and_then(|key| key.public_key_to_pem())
        .map_err(|err| SigningError::Crypto(format!("encoding certificate public key: {err}")))
}

fn fulcio_issuer_in_certificate(cert: &X509Ref) -> Result<String, SigningError> {
    const OID_ISSUER_V1: &str = "1.3.6.1.4.1.57264.1.1";
    const OID_ISSUER_V2: &str = "1.3.6.1.4.1.57264.1.8";
    let extensions = certificate_extensions(cert)?;
    let mut issuer_v1: Option<String> = None;
    let mut issuer_v2: Option<String> = None;
    for (oid, value) in extensions {
        if oid == OID_ISSUER_V1 {
            if issuer_v1.is_some() {
                return Err(SigningError::InvalidSignature(
                    "Fulcio certificate has a duplicate OIDC issuer v1 extension".into(),
                ));
            }
            let text = String::from_utf8(value).map_err(|_| {
                SigningError::InvalidSignature(
                    "Fulcio certificate has an invalid UTF-8 OIDC issuer v1 extension".into(),
                )
            })?;
            issuer_v1 = Some(text);
        } else if oid == OID_ISSUER_V2 {
            if issuer_v2.is_some() {
                return Err(SigningError::InvalidSignature(
                    "Fulcio certificate has a duplicate OIDC issuer v2 extension".into(),
                ));
            }
            issuer_v2 = Some(decode_der_utf8_string(&value)?);
        }
    }
    match (issuer_v1, issuer_v2) {
        (Some(v1), Some(v2)) => {
            if v1 != v2 {
                return Err(SigningError::InvalidSignature(format!(
                    "inconsistent OIDC issuer extension values: v1 {v1:?}, v2 {v2:?}"
                )));
            }
            Ok(v1)
        }
        (Some(v1), None) => Ok(v1),
        (None, Some(v2)) => Ok(v2),
        (None, None) => Err(SigningError::InvalidSignature(
            "Fulcio certificate is missing the issuer extension".into(),
        )),
    }
}

/// Extract all X.509v3 extensions from a certificate by decoding its DER form.
/// openssl's safe wrapper does not expose arbitrary extension OIDs, which
/// Fulcio needs for the OIDC issuer extension.
fn certificate_extensions(cert: &X509Ref) -> Result<Vec<(String, Vec<u8>)>, SigningError> {
    let der = cert
        .to_der()
        .map_err(|err| SigningError::Crypto(format!("encoding certificate: {err}")))?;
    let mut pos = 0usize;
    let (tag, cert_body) = der_read_tlv(&der, &mut pos).map_err(der_cert_error)?;
    if tag != 0x30 || pos != der.len() {
        return Err(SigningError::InvalidSignature(
            "parsing certificate DER: expected certificate SEQUENCE".into(),
        ));
    }
    let mut cert_pos = 0usize;
    let (tbs_tag, tbs) = der_read_tlv(cert_body, &mut cert_pos).map_err(der_cert_error)?;
    if tbs_tag != 0x30 {
        return Err(SigningError::InvalidSignature(
            "parsing certificate DER: expected tbsCertificate SEQUENCE".into(),
        ));
    }
    let mut tbs_pos = 0usize;
    let mut extensions_sequence: Option<&[u8]> = None;
    while tbs_pos < tbs.len() {
        let (field_tag, field_value) = der_read_tlv(tbs, &mut tbs_pos).map_err(der_cert_error)?;
        if field_tag == 0xA3 {
            let mut ext_pos = 0usize;
            let (seq_tag, seq) = der_read_tlv(field_value, &mut ext_pos).map_err(der_cert_error)?;
            if seq_tag != 0x30 || ext_pos != field_value.len() {
                return Err(SigningError::InvalidSignature(
                    "parsing certificate DER: expected extensions SEQUENCE".into(),
                ));
            }
            extensions_sequence = Some(seq);
            break;
        }
    }
    let Some(extensions_sequence) = extensions_sequence else {
        return Ok(Vec::new());
    };
    let mut ext_pos = 0usize;
    let mut out = Vec::new();
    while ext_pos < extensions_sequence.len() {
        let (ext_tag, ext_value) =
            der_read_tlv(extensions_sequence, &mut ext_pos).map_err(der_cert_error)?;
        if ext_tag != 0x30 {
            return Err(SigningError::InvalidSignature(
                "parsing certificate DER: expected Extension SEQUENCE".into(),
            ));
        }
        let mut item_pos = 0usize;
        let (oid_tag, oid_value) =
            der_read_tlv(ext_value, &mut item_pos).map_err(der_cert_error)?;
        if oid_tag != 0x06 {
            return Err(SigningError::InvalidSignature(
                "parsing certificate DER: expected extension OID".into(),
            ));
        }
        let oid = decode_der_oid(oid_value).map_err(der_cert_error)?;
        let (mut next_tag, mut next_value) =
            der_read_tlv(ext_value, &mut item_pos).map_err(der_cert_error)?;
        if next_tag == 0x01 {
            let (tag, value) = der_read_tlv(ext_value, &mut item_pos).map_err(der_cert_error)?;
            next_tag = tag;
            next_value = value;
        }
        if next_tag != 0x04 || item_pos != ext_value.len() {
            return Err(SigningError::InvalidSignature(
                "parsing certificate DER: expected extension value OCTET STRING".into(),
            ));
        }
        out.push((oid, next_value.to_vec()));
    }
    Ok(out)
}

fn der_cert_error(message: String) -> SigningError {
    SigningError::InvalidSignature(format!("parsing certificate DER: {message}"))
}

fn der_read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Result<(u8, &'a [u8]), String> {
    if *pos >= data.len() {
        return Err("unexpected end of input".into());
    }
    let tag = data[*pos];
    *pos += 1;
    if *pos >= data.len() {
        return Err("unexpected end of input".into());
    }
    let first_len = data[*pos];
    *pos += 1;
    let length = if first_len & 0x80 == 0 {
        first_len as usize
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > std::mem::size_of::<usize>() {
            return Err("invalid DER length".into());
        }
        if *pos + count > data.len() {
            return Err("unexpected end of input".into());
        }
        let mut length = 0usize;
        for byte in &data[*pos..*pos + count] {
            length = (length << 8) | (*byte as usize);
        }
        *pos += count;
        length
    };
    if *pos + length > data.len() {
        return Err("unexpected end of input".into());
    }
    let value = &data[*pos..*pos + length];
    *pos += length;
    Ok((tag, value))
}

fn decode_der_oid(bytes: &[u8]) -> Result<String, String> {
    if bytes.is_empty() {
        return Err("empty OBJECT IDENTIFIER".into());
    }
    let mut values = Vec::new();
    let mut current = 0u64;
    let mut in_component = false;
    for byte in bytes {
        current = (current << 7) | u64::from(byte & 0x7f);
        in_component = true;
        if byte & 0x80 == 0 {
            values.push(current);
            current = 0;
            in_component = false;
        }
    }
    if in_component {
        return Err("truncated OBJECT IDENTIFIER".into());
    }
    let Some(first) = values.first().copied() else {
        return Err("empty OBJECT IDENTIFIER".into());
    };
    let (a, b) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    let mut parts = vec![a.to_string(), b.to_string()];
    for value in values.into_iter().skip(1) {
        parts.push(value.to_string());
    }
    Ok(parts.join("."))
}

fn decode_der_utf8_string(bytes: &[u8]) -> Result<String, SigningError> {
    let mut pos = 0usize;
    let (tag, value) = der_read_tlv(bytes, &mut pos).map_err(|err| {
        SigningError::InvalidSignature(format!("invalid ASN.1 in OIDC issuer v2 extension: {err}"))
    })?;
    if tag != 0x0c {
        return Err(SigningError::InvalidSignature(
            "invalid ASN.1 in OIDC issuer v2 extension: expected UTF8String".into(),
        ));
    }
    if pos != bytes.len() {
        return Err(SigningError::InvalidSignature(
            "invalid ASN.1 in OIDC issuer v2 extension, trailing data".into(),
        ));
    }
    String::from_utf8(value.to_vec()).map_err(|err| {
        SigningError::InvalidSignature(format!("invalid ASN.1 in OIDC issuer v2 extension: {err}"))
    })
}

fn decode_rekor_json_bytes(value: &Value, what: &str) -> Result<Vec<u8>, SigningError> {
    let encoded = value
        .as_str()
        .ok_or_else(|| SigningError::InvalidSignature(format!("{what} must be a base64 string")))?;
    decode_base64_ignoring_whitespace(encoded)
}

fn expect_exact_rekor_object<'a>(
    value: &'a Value,
    fields: &[&str],
    what: &str,
) -> Result<&'a serde_json::Map<String, Value>, SigningError> {
    let obj = value
        .as_object()
        .ok_or_else(|| SigningError::InvalidSignature(format!("{what}: JSON object expected")))?;
    if obj.len() != fields.len() || !fields.iter().all(|field| obj.contains_key(*field)) {
        return Err(SigningError::InvalidSignature(format!(
            "{what}: unexpected fields"
        )));
    }
    Ok(obj)
}

fn jcs_quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Minimal RFC 8785 (JCS) canonicalization sufficient for Rekor SET payloads.
fn canonicalize_json(value: &Value) -> Result<String, SigningError> {
    match value {
        Value::Null => Ok("null".into()),
        Value::Bool(value) => Ok(if *value { "true" } else { "false" }.into()),
        Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                Ok(value.to_string())
            } else if let Some(value) = number.as_u64() {
                Ok(value.to_string())
            } else if let Some(value) = number.as_f64() {
                Ok(format!("{value}"))
            } else {
                Err(SigningError::InvalidSignature(
                    "unsupported JSON number in Rekor SET payload".into(),
                ))
            }
        }
        Value::String(value) => Ok(jcs_quote(value)),
        Value::Array(values) => {
            let mut parts = Vec::with_capacity(values.len());
            for item in values {
                parts.push(canonicalize_json(item)?);
            }
            Ok(format!("[{}]", parts.join(",")))
        }
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|(left, _), (right, _)| {
                let left: Vec<u16> = left.encode_utf16().collect();
                let right: Vec<u16> = right.encode_utf16().collect();
                left.cmp(&right)
            });
            let mut parts = Vec::with_capacity(entries.len());
            for (key, value) in entries {
                parts.push(format!("{}:{}", jcs_quote(key), canonicalize_json(value)?));
            }
            Ok(format!("{{{}}}", parts.join(",")))
        }
    }
}

fn pem_payload_bytes(pem: &[u8]) -> Result<Vec<u8>, SigningError> {
    let text = std::str::from_utf8(pem).map_err(|_| {
        SigningError::InvalidSignature("publicKey in Rekor SET is not in PEM format".into())
    })?;
    let mut began = false;
    let mut ended = false;
    let mut body = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !began {
            if !trimmed.is_empty() {
                if trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("-----") {
                    began = true;
                } else {
                    return Err(SigningError::InvalidSignature(
                        "publicKey in Rekor SET is not in PEM format".into(),
                    ));
                }
            }
        } else if ended {
            if !trimmed.is_empty() {
                return Err(SigningError::InvalidSignature(
                    "publicKey in Rekor SET has trailing data".into(),
                ));
            }
        } else if trimmed.starts_with("-----END ") && trimmed.ends_with("-----") {
            ended = true;
        } else {
            body.push_str(trimmed);
        }
    }
    if !began || !ended {
        return Err(SigningError::InvalidSignature(
            "publicKey in Rekor SET is not in PEM format".into(),
        ));
    }
    base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|_| {
            SigningError::InvalidSignature("publicKey in Rekor SET is not in PEM format".into())
        })
}

/// Verify a `dev.sigstore.cosign/bundle` annotation and check that it binds the
/// given certificate/public-key DER, signature and payload. Returns the Rekor
/// integrated time (unix seconds).
fn verify_rekor_set(
    rekor_keys: &[RekorPublicKey],
    bundle_annotation: &str,
    expected_key_or_cert_der: &[u8],
    signature_base64: &str,
    payload: &[u8],
) -> Result<i64, SigningError> {
    let set_value: Value = serde_json::from_str(bundle_annotation)
        .map_err(|err| SigningError::InvalidSignature(format!("parsing Rekor SET: {err}")))?;
    let set_obj = expect_exact_rekor_object(
        &set_value,
        &["SignedEntryTimestamp", "Payload"],
        "parsing Rekor SET",
    )?;
    let set_signature =
        decode_rekor_json_bytes(&set_obj["SignedEntryTimestamp"], "SignedEntryTimestamp")?;
    let set_payload_value = &set_obj["Payload"];
    let canonical_payload = canonicalize_json(set_payload_value)?;

    let mut signature_matched = false;
    for rekor_key in rekor_keys {
        let mut verifier = Verifier::new(MessageDigest::sha256(), &rekor_key.key)
            .map_err(|err| SigningError::Crypto(format!("initializing Rekor verifier: {err}")))?;
        verifier
            .update(canonical_payload.as_bytes())
            .map_err(|err| SigningError::Crypto(format!("verifying Rekor SET: {err}")))?;
        if verifier.verify(&set_signature).unwrap_or(false) {
            signature_matched = true;
            break;
        }
    }
    if !signature_matched {
        return Err(SigningError::InvalidSignature(
            "cryptographic signature verification of Rekor SET failed".into(),
        ));
    }

    let payload_value: Value = serde_json::from_str(&canonical_payload).map_err(|err| {
        SigningError::InvalidSignature(format!("parsing Rekor SET payload: {err}"))
    })?;
    let payload_obj = expect_exact_rekor_object(
        &payload_value,
        &["body", "integratedTime", "logIndex", "logID"],
        "parsing Rekor SET payload",
    )?;
    let body_bytes = decode_rekor_json_bytes(&payload_obj["body"], "Rekor SET body")?;
    let integrated_time = payload_obj["integratedTime"].as_i64().ok_or_else(|| {
        SigningError::InvalidSignature(
            "parsing Rekor SET payload: integratedTime must be an integer".into(),
        )
    })?;
    if payload_obj["logIndex"].as_i64().is_none() {
        return Err(SigningError::InvalidSignature(
            "parsing Rekor SET payload: logIndex must be an integer".into(),
        ));
    }
    if payload_obj["logID"].as_str().is_none() {
        return Err(SigningError::InvalidSignature(
            "parsing Rekor SET payload: logID must be a string".into(),
        ));
    }

    let body_value: Value = serde_json::from_slice(&body_bytes).map_err(|err| {
        SigningError::InvalidSignature(format!("decoding the body of a Rekor SET payload: {err}"))
    })?;
    let body_obj = body_value.as_object().ok_or_else(|| {
        SigningError::InvalidSignature(
            "decoding the body of a Rekor SET payload: not an object".into(),
        )
    })?;
    if body_obj.get("kind").and_then(Value::as_str) != Some("hashedrekord") {
        return Err(SigningError::InvalidSignature(
            "decoding the body of a Rekor SET payload: invalid kind".into(),
        ));
    }
    let api_version = body_obj
        .get("apiVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            SigningError::InvalidSignature("missing Rekor SET Payload API version".into())
        })?;
    if api_version != "0.0.1" {
        return Err(SigningError::InvalidSignature(format!(
            "unsupported Rekor SET Payload hashedrekord version {api_version:?}"
        )));
    }
    let spec = body_obj
        .get("spec")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            SigningError::InvalidSignature("decoding hashedrekord spec: not an object".into())
        })?;
    let hash = spec
        .get("data")
        .and_then(Value::as_object)
        .and_then(|data| data.get("hash"))
        .and_then(Value::as_object)
        .ok_or_else(|| {
            SigningError::InvalidSignature("Missing \"data.hash\" field in hashedrekord".into())
        })?;
    let algorithm = hash
        .get("algorithm")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            SigningError::InvalidSignature(
                "Missing \"data.hash.algorithm\" field in hashedrekord".into(),
            )
        })?;
    if algorithm != "sha256" {
        return Err(SigningError::InvalidSignature(format!(
            "Unexpected \"data.hash.algorithm\" value {algorithm:?}"
        )));
    }
    let value_hex = hash.get("value").and_then(Value::as_str).ok_or_else(|| {
        SigningError::InvalidSignature("Missing \"data.hash.value\" field in hashedrekord".into())
    })?;
    let expected_hash = hex::decode(value_hex).map_err(|err| {
        SigningError::InvalidSignature(format!(
            "Invalid \"data.hash.value\" field in hashedrekord: {err}"
        ))
    })?;
    let payload_hash = Sha256::digest(payload);
    if expected_hash.as_slice() != payload_hash.as_slice() {
        return Err(SigningError::InvalidSignature(
            "payload in Rekor SET does not match".into(),
        ));
    }

    let signature = spec
        .get("signature")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            SigningError::InvalidSignature("Missing \"signature\" field in hashedrekord".into())
        })?;
    let content = signature
        .get("content")
        .ok_or_else(|| {
            SigningError::InvalidSignature(
                "Missing \"signature.content\" field in hashedrekord".into(),
            )
        })
        .and_then(|value| decode_rekor_json_bytes(value, "signature.content"))?;
    let decoded_signature = decode_base64_ignoring_whitespace(signature_base64)?;
    if content != decoded_signature {
        return Err(SigningError::InvalidSignature(
            "signature in Rekor SET does not match".into(),
        ));
    }
    let public_key_content = signature
        .get("publicKey")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            SigningError::InvalidSignature(
                "Missing \"signature.publicKey\" field in hashedrekord".into(),
            )
        })?
        .get("content")
        .ok_or_else(|| {
            SigningError::InvalidSignature(
                "Missing \"signature.publicKey.content\" field in hashedrekord".into(),
            )
        })
        .and_then(|value| decode_rekor_json_bytes(value, "signature.publicKey.content"))?;
    let rekor_key_der = pem_payload_bytes(&public_key_content)?;
    if rekor_key_der.as_slice() != expected_key_or_cert_der {
        return Err(SigningError::InvalidSignature(
            "publicKey in Rekor SET does not match".into(),
        ));
    }
    Ok(integrated_time)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn keygen_roundtrip() {
        let keys = generate_key_pair(b"passphrase").unwrap();
        let verifier = SigstoreVerifier::from_public_key_pem(&keys.public_key).unwrap();
        let signer =
            SigstoreSigner::from_private_key_bytes(&keys.private_key, b"passphrase").unwrap();
        let sig = signer
            .sign_manifest(b"manifest", "testing/manifest:latest")
            .unwrap();
        verifier
            .verify_signature(&sig, b"manifest", "testing/manifest:latest")
            .unwrap();
        // signature checks: wrong passphrase should fail
        assert!(SigstoreSigner::from_private_key_bytes(&keys.private_key, b"wrong").is_err());
    }
}
