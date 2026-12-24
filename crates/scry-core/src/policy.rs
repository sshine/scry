//! containers/image `policy.json` parsing and evaluation.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use base64::Engine as _;
use serde_json::Value;
use thiserror::Error;

use crate::signing::sigstore::{
    RekorPublicKey, SigstorePolicyTrust, parse_rekor_public_keys, verify_sigstore_policy_signature,
};
use crate::signing::{
    ImageSignature, KeyRing, SigningError, SigstoreSignature, SigstoreVerifier, digest_matches,
    parse_sigstore_payload, verify_signature_against_keyring,
};

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("{0}")]
    InvalidPolicyFormatError(String),
    #[error("{0}")]
    PolicyRequirementError(String),
    #[error("{0}")]
    InvalidSignatureError(String),
    #[error("{0}")]
    Other(String),
}

impl From<std::io::Error> for PolicyError {
    fn from(err: std::io::Error) -> Self {
        PolicyError::Other(err.to_string())
    }
}

impl From<SigningError> for PolicyError {
    fn from(err: SigningError) -> Self {
        match err {
            SigningError::InvalidSignature(msg) => PolicyError::InvalidSignatureError(msg),
            other => PolicyError::Other(other.to_string()),
        }
    }
}

/// A parsed and normalized Docker reference (name[:tag][@digest]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerReference {
    pub domain: String,
    pub path: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

impl std::fmt::Display for DockerReference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.domain, self.path)?;
        if let Some(tag) = &self.tag {
            write!(f, ":{tag}")?;
        }
        if let Some(digest) = &self.digest {
            write!(f, "@{digest}")?;
        }
        Ok(())
    }
}

fn valid_component(part: &str) -> bool {
    if part.is_empty() {
        return false;
    }
    let bytes = part.as_bytes();
    if !(bytes[0].is_ascii_alphanumeric() && bytes[bytes.len() - 1].is_ascii_alphanumeric()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 255 {
        return false;
    }
    let host = if let Some((h, port)) = domain.rsplit_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        domain
    };
    if host.is_empty() {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && label.as_bytes()[0] != b'-'
            && label.as_bytes()[label.len() - 1] != b'-'
    })
}

impl DockerReference {
    /// Parse a Docker reference like `reference.ParseNormalizedNamed` (no
    /// implicit `:latest` tag is added).
    pub fn parse_normalized(input: &str) -> Result<Self, PolicyError> {
        let input = input.trim();
        if input.is_empty() {
            return Err(PolicyError::InvalidPolicyFormatError(
                "repository name must have at least one component".into(),
            ));
        }
        // 64-byte hex identifiers are ambiguous in Docker's parser; reject them
        // as references to avoid treating them as names.
        if input.len() == 64 && input.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PolicyError::InvalidPolicyFormatError(format!(
                "invalid repository name ({input}), cannot specify 64-byte hexadecimal strings"
            )));
        }

        let (without_digest, digest) = match input.split_once('@') {
            Some((name, digest)) => {
                if digest.is_empty()
                    || !digest.contains(':')
                    || !crate::signing::is_valid_digest(digest)
                {
                    return Err(PolicyError::InvalidPolicyFormatError(format!(
                        "invalid reference format: invalid digest {digest:?}"
                    )));
                }
                (name, Some(digest.to_string()))
            }
            None => (input, None),
        };

        // A tag colon can only appear after the last slash; colons before that
        // are host:port separators.
        let last_slash = without_digest.rfind('/');
        let tag_colon = without_digest
            .rfind(':')
            .filter(|colon| last_slash.map(|s| *colon > s).unwrap_or(true));
        let (name_part, tag) = match tag_colon {
            Some(colon) => {
                let tag = &without_digest[colon + 1..];
                if tag.is_empty()
                    || tag.len() > 128
                    || !tag
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                    || !(tag.as_bytes()[0].is_ascii_alphanumeric() || tag.as_bytes()[0] == b'_')
                {
                    return Err(PolicyError::InvalidPolicyFormatError(format!(
                        "invalid reference format: invalid tag {tag:?}"
                    )));
                }
                (&without_digest[..colon], Some(tag.to_string()))
            }
            None => (without_digest, None),
        };

        if name_part.is_empty() {
            return Err(PolicyError::InvalidPolicyFormatError(
                "invalid reference format: repository name must have at least one component".into(),
            ));
        }

        let (mut domain, mut path) = match name_part.split_once('/') {
            Some((first, rest))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                (first.to_string(), rest.to_string())
            }
            _ => ("docker.io".to_string(), name_part.to_string()),
        };
        if domain == "index.docker.io" {
            domain = "docker.io".to_string();
        }
        if domain == "docker.io" && !path.contains('/') {
            path = format!("library/{path}");
        }
        if path.to_ascii_lowercase() != path {
            return Err(PolicyError::InvalidPolicyFormatError(
                "invalid reference format: repository name must be lowercase".into(),
            ));
        }
        if domain.len() + 1 + path.len() > 255 {
            return Err(PolicyError::InvalidPolicyFormatError(
                "repository name must not be more than 255 characters".into(),
            ));
        }
        if !valid_domain(&domain) {
            return Err(PolicyError::InvalidPolicyFormatError(format!(
                "invalid reference format: invalid domain {domain:?}"
            )));
        }
        if !path.split('/').all(valid_component) {
            return Err(PolicyError::InvalidPolicyFormatError(format!(
                "invalid reference format: invalid repository name {path:?}"
            )));
        }

        Ok(Self {
            domain,
            path,
            tag,
            digest,
        })
    }

    /// Parse and add the default `:latest` tag if the reference is name-only.
    pub fn parse_with_default_tag(input: &str) -> Result<Self, PolicyError> {
        let mut reference = Self::parse_normalized(input)?;
        if reference.is_name_only() {
            reference.tag = Some("latest".to_string());
        }
        Ok(reference)
    }

    pub fn name(&self) -> String {
        format!("{}/{}", self.domain, self.path)
    }

    pub fn is_name_only(&self) -> bool {
        self.tag.is_none() && self.digest.is_none()
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// Value used as PolicyConfigurationIdentity for the docker transport.
    pub fn policy_identity(&self) -> Result<String, PolicyError> {
        match (&self.tag, &self.digest) {
            (Some(_), Some(_)) => Err(PolicyError::InvalidPolicyFormatError(format!(
                "Unexpected Docker reference {self} with both a name and a digest"
            ))),
            (None, None) => Err(PolicyError::InvalidPolicyFormatError(format!(
                "Internal inconsistency: Docker reference {self} with neither a tag nor a digest"
            ))),
            (Some(tag), None) => Ok(format!("{}:{tag}", self.name())),
            (None, Some(digest)) => Ok(format!("{}@{digest}", self.name())),
        }
    }

    /// PolicyConfigurationNamespaces, including wildcarded parent domains.
    pub fn namespaces(&self) -> Vec<String> {
        let mut res = Vec::new();
        let mut name = self.name();
        loop {
            res.push(name.clone());
            match name.rfind('/') {
                Some(pos) => name.truncate(pos),
                None => break,
            }
        }
        // Strip port from the remaining host name.
        if let Some(colon) = name.find(':') {
            name.truncate(colon);
        }
        while let Some(dot) = name.find('.') {
            name = name[dot + 1..].to_string();
            res.push(format!("*.{name}"));
        }
        res
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub default: Vec<PolicyRequirement>,
    pub transports: BTreeMap<String, BTreeMap<String, Vec<PolicyRequirement>>>,
}

// PolicyRequirement values are stored once per policy entry; boxing the large
// SigstoreSigned variant would change the public enum shape for little gain.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyRequirement {
    InsecureAcceptAnything,
    Reject,
    SignedBy(SignedBy),
    SignedBaseLayer(SignedBaseLayer),
    SigstoreSigned(SigstoreSigned),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBy {
    pub key_type: String,
    pub key_path: Option<String>,
    pub key_paths: Option<Vec<String>>,
    pub key_data: Option<Vec<u8>>,
    pub signed_identity: ReferenceMatch,
}

impl SignedBy {
    pub fn gpg_key_path(key_path: impl Into<String>, signed_identity: ReferenceMatch) -> Self {
        Self {
            key_type: "GPGKeys".to_string(),
            key_path: Some(key_path.into()),
            key_paths: None,
            key_data: None,
            signed_identity,
        }
    }

    pub fn gpg_key_data(key_data: Vec<u8>, signed_identity: ReferenceMatch) -> Self {
        Self {
            key_type: "GPGKeys".to_string(),
            key_path: None,
            key_paths: None,
            key_data: Some(key_data),
            signed_identity,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBaseLayer {
    pub base_layer_identity: ReferenceMatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigstoreFulcio {
    pub ca_path: Option<String>,
    pub ca_data: Option<Vec<u8>>,
    pub oidc_issuer: Option<String>,
    pub subject_email: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigstorePki {
    pub ca_roots_path: Option<String>,
    pub ca_roots_data: Option<Vec<u8>>,
    pub ca_intermediates_path: Option<String>,
    pub ca_intermediates_data: Option<Vec<u8>>,
    pub subject_email: Option<String>,
    pub subject_hostname: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigstoreSigned {
    pub key_path: Option<String>,
    pub key_paths: Option<Vec<String>>,
    pub key_data: Option<Vec<u8>>,
    pub key_datas: Option<Vec<Vec<u8>>>,
    pub fulcio: Option<SigstoreFulcio>,
    pub rekor_public_key_path: Option<String>,
    pub rekor_public_key_paths: Option<Vec<String>>,
    pub rekor_public_key_data: Option<Vec<u8>>,
    pub rekor_public_key_datas: Option<Vec<Vec<u8>>>,
    pub pki: Option<SigstorePki>,
    pub signed_identity: ReferenceMatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReferenceMatch {
    MatchExact,
    MatchRepoDigestOrExact,
    MatchRepository,
    ExactReference {
        docker_reference: String,
    },
    ExactRepository {
        docker_repository: String,
    },
    RemapIdentity {
        prefix: String,
        signed_prefix: String,
    },
}

fn obj<'a>(
    value: &'a Value,
    context: &str,
) -> Result<&'a serde_json::Map<String, Value>, PolicyError> {
    value.as_object().ok_or_else(|| {
        PolicyError::InvalidPolicyFormatError(format!("{context}: JSON object expected"))
    })
}

fn check_keys(
    obj: &serde_json::Map<String, Value>,
    allowed: &[&str],
    required: &[&str],
) -> Result<(), PolicyError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(PolicyError::InvalidPolicyFormatError(format!(
                "Unknown key {key:?}"
            )));
        }
    }
    for key in required {
        if !obj.contains_key(*key) {
            return Err(PolicyError::InvalidPolicyFormatError(format!(
                "Key {key:?} missing in a JSON object"
            )));
        }
    }
    Ok(())
}

fn decode_b64(value: &Value, what: &str) -> Result<Vec<u8>, PolicyError> {
    let s = value.as_str().ok_or_else(|| {
        PolicyError::InvalidPolicyFormatError(format!("{what} must be a base64 string"))
    })?;
    base64::engine::general_purpose::STANDARD
        .decode(s.as_bytes())
        .map_err(|e| PolicyError::InvalidPolicyFormatError(format!("{what}: invalid base64: {e}")))
}

fn decode_b64_list(value: &Value, what: &str) -> Result<Vec<Vec<u8>>, PolicyError> {
    let arr = value
        .as_array()
        .ok_or_else(|| PolicyError::InvalidPolicyFormatError(format!("{what} must be an array")))?;
    arr.iter()
        .enumerate()
        .map(|(i, v)| decode_b64(v, &format!("{what}[{i}]")))
        .collect()
}

fn parse_string_list(value: &Value, what: &str) -> Result<Vec<String>, PolicyError> {
    let arr = value
        .as_array()
        .ok_or_else(|| PolicyError::InvalidPolicyFormatError(format!("{what} must be an array")))?;
    arr.iter()
        .map(|v| {
            v.as_str().map(str::to_string).ok_or_else(|| {
                PolicyError::InvalidPolicyFormatError(format!("{what} must contain strings"))
            })
        })
        .collect()
}

fn parse_reference_match(value: &Value) -> Result<ReferenceMatch, PolicyError> {
    let obj = obj(value, "signedIdentity")?;
    let typ = obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| PolicyError::InvalidPolicyFormatError("type must be a string".into()))?;
    match typ {
        "matchExact" => {
            check_keys(obj, &["type"], &["type"])?;
            Ok(ReferenceMatch::MatchExact)
        }
        "matchRepoDigestOrExact" => {
            check_keys(obj, &["type"], &["type"])?;
            Ok(ReferenceMatch::MatchRepoDigestOrExact)
        }
        "matchRepository" => {
            check_keys(obj, &["type"], &["type"])?;
            Ok(ReferenceMatch::MatchRepository)
        }
        "exactReference" => {
            check_keys(
                obj,
                &["type", "dockerReference"],
                &["type", "dockerReference"],
            )?;
            let val = obj
                .get("dockerReference")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    PolicyError::InvalidPolicyFormatError("dockerReference must be a string".into())
                })?;
            let parsed = DockerReference::parse_normalized(val).map_err(|_| {
                PolicyError::InvalidPolicyFormatError(format!(
                    "Invalid format of dockerReference {val:?}"
                ))
            })?;
            if parsed.is_name_only() {
                return Err(PolicyError::InvalidPolicyFormatError(format!(
                    "dockerReference {val:?} contains neither a tag nor digest"
                )));
            }
            Ok(ReferenceMatch::ExactReference {
                docker_reference: val.to_string(),
            })
        }
        "exactRepository" => {
            check_keys(
                obj,
                &["type", "dockerRepository"],
                &["type", "dockerRepository"],
            )?;
            let val = obj
                .get("dockerRepository")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    PolicyError::InvalidPolicyFormatError(
                        "dockerRepository must be a string".into(),
                    )
                })?;
            DockerReference::parse_normalized(val).map_err(|_| {
                PolicyError::InvalidPolicyFormatError(format!(
                    "Invalid format of dockerRepository {val:?}"
                ))
            })?;
            Ok(ReferenceMatch::ExactRepository {
                docker_repository: val.to_string(),
            })
        }
        "remapIdentity" => {
            check_keys(
                obj,
                &["type", "prefix", "signedPrefix"],
                &["type", "prefix", "signedPrefix"],
            )?;
            let prefix = obj.get("prefix").and_then(Value::as_str).ok_or_else(|| {
                PolicyError::InvalidPolicyFormatError("prefix must be a string".into())
            })?;
            let signed_prefix =
                obj.get("signedPrefix")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        PolicyError::InvalidPolicyFormatError(
                            "signedPrefix must be a string".into(),
                        )
                    })?;
            if prefix.is_empty() || signed_prefix.is_empty() {
                return Err(PolicyError::InvalidPolicyFormatError(
                    "prefix and signedPrefix must not be empty".into(),
                ));
            }
            Ok(ReferenceMatch::RemapIdentity {
                prefix: prefix.to_string(),
                signed_prefix: signed_prefix.to_string(),
            })
        }
        other => Err(PolicyError::InvalidPolicyFormatError(format!(
            "Unknown policy reference match type {other:?}"
        ))),
    }
}

fn parse_fulcio(value: &Value) -> Result<SigstoreFulcio, PolicyError> {
    let obj = obj(value, "fulcio")?;
    check_keys(
        obj,
        &["caPath", "caData", "oidcIssuer", "subjectEmail"],
        &[],
    )?;
    let ca_path = obj
        .get("caPath")
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty());
    let ca_data = match obj.get("caData") {
        Some(v) if !v.is_null() => Some(decode_b64(v, "fulcio.caData")?),
        _ => None,
    };
    if ca_path.is_some() && ca_data.is_some() {
        return Err(PolicyError::InvalidPolicyFormatError(
            "caPath and caData cannot be used simultaneously".into(),
        ));
    }
    if ca_path.is_none() && ca_data.is_none() {
        return Err(PolicyError::InvalidPolicyFormatError(
            "At least one of caPath and caData must be specified".into(),
        ));
    }
    let oidc_issuer = obj
        .get("oidcIssuer")
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty());
    if oidc_issuer.is_none() {
        return Err(PolicyError::InvalidPolicyFormatError(
            "oidcIssuer not specified".into(),
        ));
    }
    let subject_email = obj
        .get("subjectEmail")
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty());
    if subject_email.is_none() {
        return Err(PolicyError::InvalidPolicyFormatError(
            "subjectEmail not specified".into(),
        ));
    }
    Ok(SigstoreFulcio {
        ca_path,
        ca_data,
        oidc_issuer,
        subject_email,
    })
}

fn parse_pki(value: &Value) -> Result<SigstorePki, PolicyError> {
    let obj = obj(value, "pki")?;
    check_keys(
        obj,
        &[
            "caRootsPath",
            "caRootsData",
            "caIntermediatesPath",
            "caIntermediatesData",
            "subjectEmail",
            "subjectHostname",
        ],
        &[],
    )?;
    let ca_roots_path = obj
        .get("caRootsPath")
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty());
    let ca_roots_data = match obj.get("caRootsData") {
        Some(v) if !v.is_null() => Some(decode_b64(v, "pki.caRootsData")?),
        _ => None,
    };
    if ca_roots_path.is_some() && ca_roots_data.is_some() {
        return Err(PolicyError::InvalidPolicyFormatError(
            "caRootsPath and caRootsData cannot be used simultaneously".into(),
        ));
    }
    if ca_roots_path.is_none() && ca_roots_data.is_none() {
        return Err(PolicyError::InvalidPolicyFormatError(
            "At least one of caRootsPath and caRootsData must be specified".into(),
        ));
    }
    let ca_intermediates_path = obj
        .get("caIntermediatesPath")
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty());
    let ca_intermediates_data = match obj.get("caIntermediatesData") {
        Some(v) if !v.is_null() => Some(decode_b64(v, "pki.caIntermediatesData")?),
        _ => None,
    };
    if ca_intermediates_path.is_some() && ca_intermediates_data.is_some() {
        return Err(PolicyError::InvalidPolicyFormatError(
            "caIntermediatesPath and caIntermediatesData cannot be used simultaneously".into(),
        ));
    }
    let subject_email = obj
        .get("subjectEmail")
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty());
    let subject_hostname = obj
        .get("subjectHostname")
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty());
    if subject_email.is_none() && subject_hostname.is_none() {
        return Err(PolicyError::InvalidPolicyFormatError(
            "At least one of subjectEmail, subjectHostname must be specified".into(),
        ));
    }
    Ok(SigstorePki {
        ca_roots_path,
        ca_roots_data,
        ca_intermediates_path,
        ca_intermediates_data,
        subject_email,
        subject_hostname,
    })
}

fn parse_requirement(value: &Value) -> Result<PolicyRequirement, PolicyError> {
    let obj = obj(value, "policy requirement")?;
    let typ = obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| PolicyError::InvalidPolicyFormatError("type must be a string".into()))?;
    match typ {
        "insecureAcceptAnything" => {
            check_keys(obj, &["type"], &["type"])?;
            Ok(PolicyRequirement::InsecureAcceptAnything)
        }
        "reject" => {
            check_keys(obj, &["type"], &["type"])?;
            Ok(PolicyRequirement::Reject)
        }
        "signedBy" => {
            check_keys(
                obj,
                &[
                    "type",
                    "keyType",
                    "keyPath",
                    "keyPaths",
                    "keyData",
                    "signedIdentity",
                ],
                &["type", "keyType"],
            )?;
            let key_type = obj
                .get("keyType")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    PolicyError::InvalidPolicyFormatError("keyType must be a string".into())
                })?
                .to_string();
            match key_type.as_str() {
                "GPGKeys" | "signedByGPGKeys" | "X509Certificates" | "signedByX509CAs" => {}
                other => {
                    return Err(PolicyError::InvalidPolicyFormatError(format!(
                        "Unrecognized keyType value {other:?}"
                    )));
                }
            }
            let got_path = obj.contains_key("keyPath");
            let got_paths = obj.contains_key("keyPaths");
            let got_data = obj.contains_key("keyData");
            let source_count = got_path as u8 + got_paths as u8 + got_data as u8;
            if source_count == 0 {
                return Err(PolicyError::InvalidPolicyFormatError(
                    "Exactly one of keyPath, keyPaths and keyData must be specified, none of them present"
                        .into(),
                ));
            }
            if source_count > 1 {
                return Err(PolicyError::InvalidPolicyFormatError(
                    "Exactly one of keyPath, keyPaths and keyData must be specified, more than one present"
                        .into(),
                ));
            }
            let key_path = match obj.get("keyPath") {
                Some(v) => Some(
                    v.as_str()
                        .ok_or_else(|| {
                            PolicyError::InvalidPolicyFormatError("keyPath must be a string".into())
                        })?
                        .to_string(),
                ),
                None => None,
            };
            if key_path.as_deref() == Some("") {
                return Err(PolicyError::InvalidPolicyFormatError(
                    "Exactly one of keyPath, keyPaths and keyData must be specified, none of them present"
                        .into(),
                ));
            }
            let key_paths = match obj.get("keyPaths") {
                Some(v) => Some(parse_string_list(v, "keyPaths")?),
                None => None,
            };
            let key_data = match obj.get("keyData") {
                Some(v) => Some(decode_b64(v, "keyData")?),
                None => None,
            };
            let signed_identity = match obj.get("signedIdentity") {
                Some(v) => parse_reference_match(v)?,
                None => ReferenceMatch::MatchRepoDigestOrExact,
            };
            Ok(PolicyRequirement::SignedBy(SignedBy {
                key_type,
                key_path,
                key_paths,
                key_data,
                signed_identity,
            }))
        }
        "signedBaseLayer" => {
            check_keys(
                obj,
                &["type", "baseLayerIdentity"],
                &["type", "baseLayerIdentity"],
            )?;
            let identity = parse_reference_match(obj.get("baseLayerIdentity").expect("checked"))?;
            Ok(PolicyRequirement::SignedBaseLayer(SignedBaseLayer {
                base_layer_identity: identity,
            }))
        }
        "sigstoreSigned" => {
            check_keys(
                obj,
                &[
                    "type",
                    "keyPath",
                    "keyPaths",
                    "keyData",
                    "keyDatas",
                    "fulcio",
                    "rekorPublicKeyPath",
                    "rekorPublicKeyPaths",
                    "rekorPublicKeyData",
                    "rekorPublicKeyDatas",
                    "pki",
                    "signedIdentity",
                ],
                &["type"],
            )?;
            let key_path = obj
                .get("keyPath")
                .map(|v| {
                    v.as_str().map(str::to_string).ok_or_else(|| {
                        PolicyError::InvalidPolicyFormatError("keyPath must be a string".into())
                    })
                })
                .transpose()?;
            let key_paths = obj
                .get("keyPaths")
                .map(|v| parse_string_list(v, "keyPaths"))
                .transpose()?;
            if key_paths.as_ref().is_some_and(Vec::is_empty) {
                return Err(PolicyError::InvalidPolicyFormatError(
                    "\"keyPaths\" contains no entries".into(),
                ));
            }
            let key_data = obj
                .get("keyData")
                .map(|v| decode_b64(v, "keyData"))
                .transpose()?;
            let key_datas = obj
                .get("keyDatas")
                .map(|v| decode_b64_list(v, "keyDatas"))
                .transpose()?;
            if key_datas.as_ref().is_some_and(Vec::is_empty) {
                return Err(PolicyError::InvalidPolicyFormatError(
                    "\"keyDatas\" contains no entries".into(),
                ));
            }
            let fulcio = obj.get("fulcio").map(parse_fulcio).transpose()?;
            let pki = obj.get("pki").map(parse_pki).transpose()?;
            let rekor_public_key_path = obj
                .get("rekorPublicKeyPath")
                .map(|v| {
                    v.as_str().map(str::to_string).ok_or_else(|| {
                        PolicyError::InvalidPolicyFormatError(
                            "rekorPublicKeyPath must be a string".into(),
                        )
                    })
                })
                .transpose()?;
            let rekor_public_key_paths = obj
                .get("rekorPublicKeyPaths")
                .map(|v| parse_string_list(v, "rekorPublicKeyPaths"))
                .transpose()?;
            let rekor_public_key_data = obj
                .get("rekorPublicKeyData")
                .map(|v| decode_b64(v, "rekorPublicKeyData"))
                .transpose()?;
            let rekor_public_key_datas = obj
                .get("rekorPublicKeyDatas")
                .map(|v| decode_b64_list(v, "rekorPublicKeyDatas"))
                .transpose()?;
            let key_sources = [
                key_path.as_ref().map(|s| !s.is_empty()).unwrap_or(false),
                key_paths.is_some(),
                key_data.is_some(),
                key_datas.is_some(),
                fulcio.is_some(),
                pki.is_some(),
            ]
            .iter()
            .filter(|b| **b)
            .count();
            if key_sources != 1 {
                return Err(PolicyError::InvalidPolicyFormatError(
                    "exactly one of keyPath, keyPaths, keyData, keyDatas, fulcio, and pki must be specified"
                        .into(),
                ));
            }
            let rekor_sources = [
                rekor_public_key_path
                    .as_ref()
                    .map(|s| !s.is_empty())
                    .unwrap_or(false),
                rekor_public_key_paths.is_some(),
                rekor_public_key_data.is_some(),
                rekor_public_key_datas.is_some(),
            ]
            .iter()
            .filter(|b| **b)
            .count();
            if rekor_sources > 1 {
                return Err(PolicyError::InvalidPolicyFormatError(
                    "at most one of rekorPublickeyPath, rekorPublicKeyPaths, rekorPublickeyData and rekorPublicKeyDatas can be used simultaneously"
                        .into(),
                ));
            }
            if fulcio.is_some() && rekor_sources == 0 {
                return Err(PolicyError::InvalidPolicyFormatError(
                    "At least one of rekorPublickeyPath, rekorPublicKeyPaths, rekorPublickeyData and rekorPublicKeyDatas must be specified if fulcio is used"
                        .into(),
                ));
            }
            if pki.is_some() && rekor_sources > 0 {
                return Err(PolicyError::InvalidPolicyFormatError(
                    "rekorPublickeyPath, rekorPublicKeyPaths, rekorPublickeyData and rekorPublicKeyDatas are not supported for pki"
                        .into(),
                ));
            }
            let signed_identity = match obj.get("signedIdentity") {
                Some(v) => parse_reference_match(v)?,
                None => ReferenceMatch::MatchRepoDigestOrExact,
            };
            Ok(PolicyRequirement::SigstoreSigned(SigstoreSigned {
                key_path,
                key_paths,
                key_data,
                key_datas,
                fulcio,
                rekor_public_key_path,
                rekor_public_key_paths,
                rekor_public_key_data,
                rekor_public_key_datas,
                pki,
                signed_identity,
            }))
        }
        other => Err(PolicyError::InvalidPolicyFormatError(format!(
            "Unknown policy requirement type {other:?}"
        ))),
    }
}

fn parse_requirements(value: &Value) -> Result<Vec<PolicyRequirement>, PolicyError> {
    let arr = value.as_array().ok_or_else(|| {
        PolicyError::InvalidPolicyFormatError("policy requirements must be a list".into())
    })?;
    if arr.is_empty() {
        return Err(PolicyError::InvalidPolicyFormatError(
            "List of verification policy requirements must not be empty".into(),
        ));
    }
    arr.iter().map(parse_requirement).collect()
}

impl Policy {
    /// Construct the permissive policy used by `--insecure-policy`.
    pub fn insecure() -> Self {
        Self {
            default: vec![PolicyRequirement::InsecureAcceptAnything],
            transports: BTreeMap::new(),
        }
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, PolicyError> {
        let value: Value = serde_json::from_slice(data)
            .map_err(|e| PolicyError::InvalidPolicyFormatError(e.to_string()))?;
        let root = obj(&value, "policy")?;
        check_keys(root, &["default", "transports"], &["default"])?;
        let default = parse_requirements(root.get("default").ok_or_else(|| {
            PolicyError::InvalidPolicyFormatError("Default policy is missing".into())
        })?)?;
        let mut transports = BTreeMap::new();
        if let Some(tv) = root.get("transports") {
            let tobj = obj(tv, "transports")?;
            for (transport, scopes_val) in tobj {
                let sobj = obj(scopes_val, "transport scopes")?;
                let mut scopes = BTreeMap::new();
                for (scope, reqs_val) in sobj {
                    scopes.insert(scope.clone(), parse_requirements(reqs_val)?);
                }
                transports.insert(transport.clone(), scopes);
            }
        }
        Ok(Self {
            default,
            transports,
        })
    }

    pub fn from_file(path: &Path) -> Result<Self, PolicyError> {
        let data = std::fs::read(path)
            .map_err(|e| PolicyError::Other(format!("reading {}: {e}", path.display())))?;
        Self::from_bytes(&data).map_err(|e| {
            PolicyError::InvalidPolicyFormatError(format!(
                "invalid policy in {:?}: {e}",
                path.display().to_string()
            ))
        })
    }

    pub fn from_file_path(path: &str) -> Result<Self, PolicyError> {
        Self::from_file(Path::new(path))
    }

    /// Load policy from `CONTAINERS_POLICY_JSON` or the system default paths.
    pub fn load_default(policy_path: Option<&str>) -> Result<Self, PolicyError> {
        if let Some(path) = policy_path {
            return Self::from_file(Path::new(path));
        }
        if let Some(env_path) = std::env::var_os("CONTAINERS_POLICY_JSON")
            && !env_path.is_empty()
        {
            return Self::from_file(Path::new(&env_path));
        }
        for path in [
            PathBuf::from("/etc/containers/policy.json"),
            PathBuf::from("/usr/share/containers/policy.json"),
        ] {
            if path.is_file() {
                return Self::from_file(&path);
            }
        }
        Err(PolicyError::Other(
            "no policy.json found (see /etc/containers/policy.json)".into(),
        ))
    }

    pub fn evaluate(
        &self,
        image: &ImageInfo,
        require_signed: bool,
    ) -> Result<PolicyEvaluation, PolicyError> {
        let ctx = PolicyContext {
            policy: self.clone(),
            require_signed,
        };
        ctx.verify_image(image)
    }

    pub fn verify_image(&self, image: &ImageInfo) -> Result<PolicyEvaluation, PolicyError> {
        self.evaluate(image, false)
    }
}

/// Information about an image needed for policy evaluation.
#[derive(Debug, Clone)]
pub struct ImageInfo {
    pub transport: String,
    /// PolicyConfigurationIdentity (e.g. `host/repo:tag` or absolute dir path).
    pub identity: String,
    /// PolicyConfigurationNamespaces in lookup order.
    pub namespaces: Vec<String>,
    /// Docker reference identity, if the transport has one.
    pub docker_reference: Option<String>,
    pub manifest: Vec<u8>,
    pub manifest_digest: String,
    pub signatures: Vec<ImageSignature>,
    /// Name used in error messages (`transports.ImageName`).
    pub display_name: String,
}

impl ImageInfo {
    pub fn new(
        transport: impl Into<String>,
        identity: impl Into<String>,
        namespaces: Vec<String>,
        docker_reference: Option<String>,
        manifest: Vec<u8>,
    ) -> Self {
        let transport = transport.into();
        let identity = identity.into();
        let manifest_digest = crate::signing::compute_digest(&manifest);
        let display_name = match (&transport, &docker_reference) {
            (t, Some(dr)) if t == "docker" => format!("docker://{dr}"),
            _ => format!("{transport}:{identity}"),
        };
        Self {
            transport,
            identity,
            namespaces,
            docker_reference,
            manifest,
            manifest_digest,
            signatures: Vec::new(),
            display_name,
        }
    }

    pub fn docker(reference: &str, manifest: Vec<u8>) -> Result<Self, PolicyError> {
        let reference = reference.strip_prefix("docker://").unwrap_or(reference);
        let parsed = DockerReference::parse_with_default_tag(reference)?;
        let identity = parsed.policy_identity()?;
        let namespaces = parsed.namespaces();
        let docker_reference = parsed.to_string();
        let manifest_digest = crate::signing::compute_digest(&manifest);
        Ok(Self {
            transport: "docker".to_string(),
            identity,
            namespaces,
            docker_reference: Some(docker_reference.clone()),
            manifest,
            manifest_digest,
            signatures: Vec::new(),
            display_name: format!("docker://{docker_reference}"),
        })
    }

    pub fn dir(path: &str, manifest: Vec<u8>) -> Result<Self, PolicyError> {
        Self::local("dir", path, manifest)
    }

    pub fn oci(path: &str, manifest: Vec<u8>) -> Result<Self, PolicyError> {
        Self::local("oci", path, manifest)
    }

    fn local(transport: &str, path: &str, manifest: Vec<u8>) -> Result<Self, PolicyError> {
        let path = path.strip_prefix(&format!("{transport}:")).unwrap_or(path);
        let resolved = resolve_local_path(path)?;
        let identity = resolved.to_string_lossy().to_string();
        let mut namespaces = Vec::new();
        let mut current = resolved.as_path();
        while let Some(parent) = current.parent() {
            let parent_str = parent.to_string_lossy().to_string();
            if parent_str.is_empty() || parent_str == "/" {
                break;
            }
            namespaces.push(parent_str);
            current = parent;
        }
        let manifest_digest = crate::signing::compute_digest(&manifest);
        Ok(Self {
            transport: transport.to_string(),
            identity: identity.clone(),
            namespaces,
            docker_reference: None,
            manifest,
            manifest_digest,
            signatures: Vec::new(),
            display_name: format!("{transport}:{identity}"),
        })
    }

    pub fn with_signatures(mut self, signatures: Vec<ImageSignature>) -> Self {
        self.signatures = signatures;
        self
    }

    pub fn with_display_name(mut self, name: impl Into<String>) -> Self {
        self.display_name = name.into();
        self
    }
}

fn resolve_local_path(path: &str) -> Result<PathBuf, PolicyError> {
    let input = Path::new(path);
    let absolute = if input.is_absolute() {
        input.to_path_buf()
    } else {
        std::env::current_dir()?.join(input)
    };
    let canonical = match std::fs::canonicalize(&absolute) {
        Ok(p) => p,
        Err(_) => normalize_path(&absolute),
    };
    Ok(canonical)
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct PolicyContext {
    pub policy: Policy,
    require_signed: bool,
}

impl PolicyContext {
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            require_signed: false,
        }
    }

    /// `--require-signed` semantics: at least one requirement must verify
    /// signatures.
    pub fn require_signature_verification(&mut self, val: bool) {
        self.require_signed = val;
    }

    pub fn requirements_for_image<'a>(&'a self, image: &ImageInfo) -> &'a [PolicyRequirement] {
        if let Some(scopes) = self.policy.transports.get(&image.transport) {
            if let Some(reqs) = scopes.get(&image.identity) {
                return reqs;
            }
            for ns in &image.namespaces {
                if let Some(reqs) = scopes.get(ns) {
                    return reqs;
                }
            }
            if let Some(reqs) = scopes.get("") {
                return reqs;
            }
        }
        &self.policy.default
    }

    /// Equivalent to `IsRunningImageAllowed`.
    pub fn verify_image(&self, image: &ImageInfo) -> Result<PolicyEvaluation, PolicyError> {
        let requirements = self.requirements_for_image(image);
        if requirements.is_empty() {
            return Err(PolicyError::PolicyRequirementError(
                "List of verification policy requirements must not be empty".into(),
            ));
        }
        let mut was_signature_verified = false;
        let mut accepted = Vec::new();
        for req in requirements {
            let req_accepted = evaluate_requirement_for_image(req, image)?;
            accepted.extend(req_accepted);
            if requirement_verifies_signatures(req) {
                was_signature_verified = true;
            }
        }
        if self.require_signed && !was_signature_verified {
            return Err(PolicyError::PolicyRequirementError(format!(
                "No signature verification policy found for image {}:{}",
                image.transport, image.identity
            )));
        }
        Ok(PolicyEvaluation {
            signature_verified: was_signature_verified,
            accepted_signatures: accepted,
        })
    }

    pub fn is_running_image_allowed(&self, image: &ImageInfo) -> Result<(), PolicyError> {
        self.verify_image(image).map(|_| ())
    }

    /// Equivalent to `GetSignaturesWithAcceptedAuthor`.
    pub fn get_signatures_with_accepted_author(
        &self,
        image: &ImageInfo,
    ) -> Result<Vec<AcceptedSignature>, PolicyError> {
        let requirements = self.requirements_for_image(image);
        let mut out = Vec::new();
        for sig in &image.signatures {
            let mut rejected = false;
            let mut accepted_sig: Option<AcceptedSignature> = None;
            for req in requirements {
                let mut single = image.clone();
                single.signatures = vec![sig.clone()];
                match req {
                    PolicyRequirement::InsecureAcceptAnything => {}
                    PolicyRequirement::Reject => {
                        rejected = true;
                        break;
                    }
                    PolicyRequirement::SignedBaseLayer(_) => {}
                    _ => match evaluate_requirement_for_image(req, &single) {
                        Ok(sigs) => {
                            if let Some(first) = sigs.into_iter().next() {
                                accepted_sig = Some(first);
                            }
                        }
                        Err(_) => {
                            rejected = true;
                            break;
                        }
                    },
                }
            }
            if !rejected && let Some(sig) = accepted_sig {
                out.push(sig);
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone)]
pub struct PolicyEvaluation {
    pub signature_verified: bool,
    pub accepted_signatures: Vec<AcceptedSignature>,
}

#[derive(Debug, Clone)]
pub struct AcceptedSignature {
    pub signature: ImageSignature,
    pub payload: crate::signing::SignaturePayload,
    pub key_fingerprint: Option<String>,
}

fn requirement_verifies_signatures(req: &PolicyRequirement) -> bool {
    matches!(
        req,
        PolicyRequirement::SignedBy(_) | PolicyRequirement::SigstoreSigned(_)
    )
}

fn evaluate_requirement_for_image(
    req: &PolicyRequirement,
    image: &ImageInfo,
) -> Result<Vec<AcceptedSignature>, PolicyError> {
    match req {
        PolicyRequirement::InsecureAcceptAnything => Ok(Vec::new()),
        PolicyRequirement::Reject => Err(PolicyError::PolicyRequirementError(format!(
            "Running image {} is rejected by policy.",
            image.display_name
        ))),
        PolicyRequirement::SignedBaseLayer(_) => Err(PolicyError::PolicyRequirementError(
            "signedBaseLayer not implemented yet!".into(),
        )),
        PolicyRequirement::SignedBy(signed_by) => evaluate_signed_by(signed_by, image),
        PolicyRequirement::SigstoreSigned(sigstore) => evaluate_sigstore_signed(sigstore, image),
    }
}

fn load_config_bytes(
    inconsistency_message: &str,
    path: Option<&str>,
    paths: Option<&Vec<String>>,
    data: Option<&Vec<u8>>,
) -> Result<Vec<Vec<u8>>, PolicyError> {
    let mut sources = 0;
    let mut out = Vec::new();
    if let Some(p) = path
        && !p.is_empty()
    {
        sources += 1;
        let bytes =
            std::fs::read(p).map_err(|e| PolicyError::Other(format!("reading {p}: {e}")))?;
        out.push(bytes);
    }
    if let Some(ps) = paths {
        sources += 1;
        out.clear();
        for p in ps {
            let bytes =
                std::fs::read(p).map_err(|e| PolicyError::Other(format!("reading {p}: {e}")))?;
            out.push(bytes);
        }
    }
    if let Some(d) = data {
        sources += 1;
        out = vec![d.clone()];
    }
    if sources > 1 {
        return Err(PolicyError::Other(inconsistency_message.to_string()));
    }
    Ok(out)
}

fn load_config_bytes_multi(
    inconsistency_message: &str,
    path: Option<&str>,
    paths: Option<&Vec<String>>,
    data: Option<&Vec<u8>>,
    datas: Option<&Vec<Vec<u8>>>,
) -> Result<Vec<Vec<u8>>, PolicyError> {
    let mut sources = 0;
    let mut out = Vec::new();
    if let Some(p) = path
        && !p.is_empty()
    {
        sources += 1;
        let bytes =
            std::fs::read(p).map_err(|e| PolicyError::Other(format!("reading {p}: {e}")))?;
        out.push(bytes);
    }
    if let Some(ps) = paths {
        sources += 1;
        out.clear();
        for p in ps {
            let bytes =
                std::fs::read(p).map_err(|e| PolicyError::Other(format!("reading {p}: {e}")))?;
            out.push(bytes);
        }
    }
    if let Some(d) = data {
        sources += 1;
        out = vec![d.clone()];
    }
    if let Some(ds) = datas {
        sources += 1;
        out = ds.clone();
    }
    if sources > 1 {
        return Err(PolicyError::Other(inconsistency_message.to_string()));
    }
    Ok(out)
}

fn evaluate_signed_by(
    signed_by: &SignedBy,
    image: &ImageInfo,
) -> Result<Vec<AcceptedSignature>, PolicyError> {
    match signed_by.key_type.as_str() {
        "GPGKeys" => {}
        "signedByGPGKeys" | "X509Certificates" | "signedByX509CAs" => {
            return Err(PolicyError::Other(format!(
                "Unimplemented \"keyType\" value {:?}",
                signed_by.key_type
            )));
        }
        other => {
            return Err(PolicyError::Other(format!(
                "Unknown \"keyType\" value {other:?}"
            )));
        }
    }
    let not_one = "Internal inconsistency: not exactly one of \"keyPath\", \"keyPaths\" and \"keyData\" specified";
    let blobs = load_config_bytes(
        not_one,
        signed_by.key_path.as_deref(),
        signed_by.key_paths.as_ref(),
        signed_by.key_data.as_ref(),
    )?;
    if blobs.is_empty() {
        return Err(PolicyError::PolicyRequirementError(
            "No public keys imported".into(),
        ));
    }
    let mut ring = KeyRing::empty();
    for blob in &blobs {
        let part = KeyRing::from_bytes(blob).map_err(PolicyError::from)?;
        ring.merge(part);
    }
    let trusted = ring.public_fingerprints();
    if trusted.is_empty() {
        return Err(PolicyError::PolicyRequirementError(
            "No public keys imported".into(),
        ));
    }

    let mut rejections: Vec<String> = Vec::new();
    let mut accepted = Vec::new();
    let mut signature_count = 0usize;
    for sig in &image.signatures {
        let ImageSignature::SimpleSigning(blob) = sig else {
            continue;
        };
        signature_count += 1;
        let verify_result = verify_signature_against_keyring(blob, &ring, &trusted);
        let (payload, fingerprint) = match verify_result {
            Ok(v) => v,
            Err(err) => {
                rejections.push(err.to_string());
                continue;
            }
        };
        if !signed_by
            .signed_identity
            .matches_docker_reference(image, &payload.docker_reference)
        {
            rejections.push(format!(
                "Signature for identity {:?} is not accepted",
                payload.docker_reference
            ));
            continue;
        }
        if !digest_matches(&image.manifest, &payload.docker_manifest_digest) {
            rejections.push(format!(
                "Signature for digest {} does not match",
                payload.docker_manifest_digest
            ));
            continue;
        }
        accepted.push(AcceptedSignature {
            signature: sig.clone(),
            payload,
            key_fingerprint: Some(fingerprint),
        });
    }
    if !accepted.is_empty() {
        return Ok(accepted);
    }
    if rejections.is_empty() || signature_count == 0 {
        return Err(PolicyError::PolicyRequirementError(
            "A signature was required, but no signature exists".into(),
        ));
    }
    if rejections.len() == 1 {
        return Err(PolicyError::PolicyRequirementError(rejections.remove(0)));
    }
    Err(PolicyError::PolicyRequirementError(format!(
        "None of the signatures were accepted, reasons: {}",
        rejections.join("; ")
    )))
}

enum PreparedSigstoreTrust {
    PublicKey {
        verifier: SigstoreVerifier,
        rekor_keys: Vec<RekorPublicKey>,
    },
    Pki {
        ca_roots_pem: Vec<u8>,
        ca_intermediates_pem: Option<Vec<u8>>,
        subject_email: Option<String>,
        subject_hostname: Option<String>,
    },
    Fulcio {
        ca_pem: Vec<u8>,
        oidc_issuer: String,
        subject_email: String,
        rekor_keys: Vec<RekorPublicKey>,
    },
}

impl PreparedSigstoreTrust {
    fn as_trust(&self) -> SigstorePolicyTrust<'_> {
        match self {
            PreparedSigstoreTrust::PublicKey {
                verifier,
                rekor_keys,
            } => SigstorePolicyTrust::PublicKey {
                verifier,
                rekor_keys,
            },
            PreparedSigstoreTrust::Pki {
                ca_roots_pem,
                ca_intermediates_pem,
                subject_email,
                subject_hostname,
            } => SigstorePolicyTrust::Pki {
                ca_roots_pem,
                ca_intermediates_pem: ca_intermediates_pem.as_deref(),
                subject_email: subject_email.as_deref(),
                subject_hostname: subject_hostname.as_deref(),
            },
            PreparedSigstoreTrust::Fulcio {
                ca_pem,
                oidc_issuer,
                subject_email,
                rekor_keys,
            } => SigstorePolicyTrust::Fulcio {
                ca_pem,
                oidc_issuer,
                subject_email,
                rekor_keys,
            },
        }
    }
}

fn load_rekor_public_keys(sigstore: &SigstoreSigned) -> Result<Vec<RekorPublicKey>, PolicyError> {
    let pems = load_config_bytes_multi(
        "Internal inconsistency: more than one of \"rekorPublicKeyPath\", \"rekorPublicKeyPaths\", \"rekorPublicKeyData\", \"rekorPublicKeyDatas\" specified",
        sigstore.rekor_public_key_path.as_deref(),
        sigstore.rekor_public_key_paths.as_ref(),
        sigstore.rekor_public_key_data.as_ref(),
        sigstore.rekor_public_key_datas.as_ref(),
    )?;
    if pems.is_empty() {
        return Ok(Vec::new());
    }
    parse_rekor_public_keys(&pems).map_err(PolicyError::from)
}

fn load_single_certificate_blob(
    path: Option<&str>,
    data: Option<&Vec<u8>>,
    both_error: &str,
    missing_error: &str,
) -> Result<Vec<u8>, PolicyError> {
    let mut blobs = load_config_bytes(both_error, path, None, data)?;
    if blobs.len() != 1 {
        return Err(PolicyError::Other(missing_error.to_string()));
    }
    Ok(blobs.remove(0))
}

fn prepare_sigstore_trust(sigstore: &SigstoreSigned) -> Result<PreparedSigstoreTrust, PolicyError> {
    let key_sources = [
        sigstore
            .key_path
            .as_ref()
            .is_some_and(|path| !path.is_empty()),
        sigstore.key_paths.is_some(),
        sigstore.key_data.is_some(),
        sigstore.key_datas.is_some(),
        sigstore.fulcio.is_some(),
        sigstore.pki.is_some(),
    ]
    .into_iter()
    .filter(|present| *present)
    .count();
    if key_sources > 1 {
        return Err(PolicyError::Other(
            "Internal inconsistency: More than one of public key, Fulcio, or PKI specified".into(),
        ));
    }
    if key_sources == 0 {
        return Err(PolicyError::Other(
            "Internal inconsistency: A public key, Fulcio, or PKI must be specified.".into(),
        ));
    }

    if let Some(fulcio) = &sigstore.fulcio {
        let ca_pem = load_single_certificate_blob(
            fulcio.ca_path.as_deref(),
            fulcio.ca_data.as_ref(),
            "Internal inconsistency: both \"caPath\" and \"caData\" specified",
            "Internal inconsistency: Fulcio specified with not exactly one of \"caPath\" nor \"caData\"",
        )?;
        let oidc_issuer = fulcio.oidc_issuer.clone().ok_or_else(|| {
            PolicyError::Other(
                "Internal inconsistency: Fulcio use set up without OIDC issuer".into(),
            )
        })?;
        let subject_email = fulcio.subject_email.clone().ok_or_else(|| {
            PolicyError::Other(
                "Internal inconsistency: Fulcio use set up without subject email".into(),
            )
        })?;
        let rekor_keys = load_rekor_public_keys(sigstore)?;
        if rekor_keys.is_empty() {
            return Err(PolicyError::Other(
                "At least one of rekorPublickeyPath, rekorPublicKeyPaths, rekorPublickeyData and rekorPublicKeyDatas must be specified if fulcio is used"
                    .into(),
            ));
        }
        return Ok(PreparedSigstoreTrust::Fulcio {
            ca_pem,
            oidc_issuer,
            subject_email,
            rekor_keys,
        });
    }

    if let Some(pki) = &sigstore.pki {
        let has_rekor = sigstore
            .rekor_public_key_path
            .as_ref()
            .is_some_and(|path| !path.is_empty())
            || sigstore.rekor_public_key_paths.is_some()
            || sigstore.rekor_public_key_data.is_some()
            || sigstore.rekor_public_key_datas.is_some();
        if has_rekor {
            return Err(PolicyError::Other(
                "rekorPublickeyPath, rekorPublicKeyPaths, rekorPublickeyData and rekorPublicKeyDatas are not supported for pki"
                    .into(),
            ));
        }
        let ca_roots_pem = load_single_certificate_blob(
            pki.ca_roots_path.as_deref(),
            pki.ca_roots_data.as_ref(),
            "Internal inconsistency: both \"caRootsPath\" and \"caRootsData\" specified",
            "Internal inconsistency: PKI specified with not exactly one of \"caRootsPath\" nor \"caRootsData\"",
        )?;
        let mut intermediate_blobs = load_config_bytes(
            "Internal inconsistency: both \"caIntermediatesPath\" and \"caIntermediatesData\" specified",
            pki.ca_intermediates_path.as_deref(),
            None,
            pki.ca_intermediates_data.as_ref(),
        )?;
        let ca_intermediates_pem = if intermediate_blobs.is_empty() {
            None
        } else if intermediate_blobs.len() == 1 {
            Some(intermediate_blobs.remove(0))
        } else {
            return Err(PolicyError::Other(
                "Internal inconsistency: PKI specified with invalid value from \"caIntermediatesPath\" or \"caIntermediatesData\""
                    .into(),
            ));
        };
        if pki.subject_email.is_none() && pki.subject_hostname.is_none() {
            return Err(PolicyError::Other(
                "Internal inconsistency: PKI use set up without subject email or subject hostname"
                    .into(),
            ));
        }
        return Ok(PreparedSigstoreTrust::Pki {
            ca_roots_pem,
            ca_intermediates_pem,
            subject_email: pki.subject_email.clone(),
            subject_hostname: pki.subject_hostname.clone(),
        });
    }

    let pems = load_config_bytes_multi(
        "Internal inconsistency: more than one of \"keyPath\", \"keyPaths\", \"keyData\", \"keyDatas\" specified",
        sigstore.key_path.as_deref(),
        sigstore.key_paths.as_ref(),
        sigstore.key_data.as_ref(),
        sigstore.key_datas.as_ref(),
    )?;
    if pems.is_empty() {
        return Err(PolicyError::Other(
            "Internal inconsistency: A public key, Fulcio, or PKI must be specified.".into(),
        ));
    }
    let verifier = SigstoreVerifier::from_public_key_pems(&pems)?;
    let rekor_keys = load_rekor_public_keys(sigstore)?;
    Ok(PreparedSigstoreTrust::PublicKey {
        verifier,
        rekor_keys,
    })
}

fn evaluate_sigstore_signed(
    sigstore: &SigstoreSigned,
    image: &ImageInfo,
) -> Result<Vec<AcceptedSignature>, PolicyError> {
    let prepared = prepare_sigstore_trust(sigstore)?;

    let mut rejections: Vec<String> = Vec::new();
    let mut found_non_sigstore = 0usize;
    let mut found_non_attachment = 0usize;
    let mut accepted = Vec::new();
    for sig in &image.signatures {
        let ImageSignature::Sigstore(sigstore_sig) = sig else {
            found_non_sigstore += 1;
            continue;
        };
        if sigstore_sig.untrusted_mime_type != crate::signing::COSIGN_SIMPLE_SIGNING_MEDIA_TYPE {
            found_non_attachment += 1;
            continue;
        }
        let trust = prepared.as_trust();
        match verify_sigstore_signature_for_policy(&trust, sigstore_sig, sigstore, image) {
            Ok(accepted_sig) => {
                accepted.push(accepted_sig);
                return Ok(accepted);
            }
            Err(err) => rejections.push(err.to_string()),
        }
    }
    if rejections.is_empty() {
        let msg = if found_non_sigstore == 0 && found_non_attachment == 0 {
            "A signature was required, but no signature exists".to_string()
        } else {
            format!(
                "A signature was required, but no signature exists ({found_non_sigstore} non-sigstore signatures, {found_non_attachment} sigstore non-signature attachments)"
            )
        };
        return Err(PolicyError::PolicyRequirementError(msg));
    }
    if rejections.len() == 1 {
        return Err(PolicyError::PolicyRequirementError(rejections.remove(0)));
    }
    Err(PolicyError::PolicyRequirementError(format!(
        "None of the signatures were accepted, reasons: {}",
        rejections.join("; ")
    )))
}

fn verify_sigstore_signature_for_policy(
    trust: &SigstorePolicyTrust<'_>,
    sig: &SigstoreSignature,
    policy: &SigstoreSigned,
    image: &ImageInfo,
) -> Result<AcceptedSignature, PolicyError> {
    verify_sigstore_policy_signature(trust, sig).map_err(PolicyError::from)?;
    let payload = parse_sigstore_payload(&sig.untrusted_payload)?;
    if !policy
        .signed_identity
        .matches_docker_reference(image, &payload.docker_reference)
    {
        return Err(PolicyError::PolicyRequirementError(format!(
            "Signature for identity {:?} is not accepted",
            payload.docker_reference
        )));
    }
    if !digest_matches(&image.manifest, &payload.docker_manifest_digest) {
        return Err(PolicyError::PolicyRequirementError(format!(
            "Signature for digest {} does not match",
            payload.docker_manifest_digest
        )));
    }
    Ok(AcceptedSignature {
        signature: ImageSignature::Sigstore(sig.clone()),
        payload,
        key_fingerprint: None,
    })
}

impl ReferenceMatch {
    pub fn matches_docker_reference(&self, image: &ImageInfo, signed_reference: &str) -> bool {
        let Ok(signature) = DockerReference::parse_normalized(signed_reference) else {
            return false;
        };
        match self {
            // These variants only inspect the signed payload reference; the
            // image itself does not need to carry a Docker reference (for
            // example `dir:` sources).
            ReferenceMatch::ExactReference { docker_reference } => {
                let Ok(expected) = DockerReference::parse_normalized(docker_reference) else {
                    return false;
                };
                if expected.is_name_only() || signature.is_name_only() {
                    return false;
                }
                signature.to_string() == expected.to_string()
            }
            ReferenceMatch::ExactRepository { docker_repository } => {
                let Ok(expected) = DockerReference::parse_normalized(docker_repository) else {
                    return false;
                };
                signature.name() == expected.name()
            }
            _ => {
                let Some(intended_str) = &image.docker_reference else {
                    return false;
                };
                let Ok(intended) = DockerReference::parse_normalized(intended_str) else {
                    return false;
                };
                match self {
                    ReferenceMatch::MatchExact => {
                        if intended.is_name_only() || signature.is_name_only() {
                            return false;
                        }
                        signature.to_string() == intended.to_string()
                    }
                    ReferenceMatch::MatchRepoDigestOrExact => {
                        match_repo_digest_or_exact(&intended, &signature)
                    }
                    ReferenceMatch::MatchRepository => signature.name() == intended.name(),
                    ReferenceMatch::RemapIdentity {
                        prefix,
                        signed_prefix,
                    } => {
                        let remapped = remap_reference_prefix(&intended, prefix, signed_prefix);
                        let Ok(remapped) = remapped else {
                            return false;
                        };
                        match_repo_digest_or_exact(&remapped, &signature)
                    }
                    ReferenceMatch::ExactReference { .. }
                    | ReferenceMatch::ExactRepository { .. } => unreachable!(),
                }
            }
        }
    }
}

fn match_repo_digest_or_exact(intended: &DockerReference, signature: &DockerReference) -> bool {
    if signature.is_name_only() {
        return false;
    }
    if intended.tag.is_some() {
        return signature.to_string() == intended.to_string();
    }
    if intended.digest.is_some() {
        return signature.name() == intended.name();
    }
    false
}

fn remap_reference_prefix(
    reference: &DockerReference,
    prefix: &str,
    signed_prefix: &str,
) -> Result<DockerReference, PolicyError> {
    let name = reference.name();
    let matches_prefix = name == prefix
        || (name.len() > prefix.len()
            && name.starts_with(prefix)
            && name.as_bytes()[prefix.len()] == b'/');
    if !matches_prefix {
        return Ok(reference.clone());
    }
    let ref_string = reference.to_string();
    let new_ref = ref_string.replacen(prefix, signed_prefix, 1);
    DockerReference::parse_normalized(&new_ref)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn normalize_docker_refs() {
        let r = DockerReference::parse_normalized("testing/manifest").unwrap();
        assert_eq!(r.to_string(), "docker.io/testing/manifest");
        let r = DockerReference::parse_normalized("alpine").unwrap();
        assert_eq!(r.to_string(), "docker.io/library/alpine");
        let r = DockerReference::parse_normalized("localhost:5000/foo/bar:tag").unwrap();
        assert_eq!(r.name(), "localhost:5000/foo/bar");
        assert_eq!(r.tag.as_deref(), Some("tag"));
        let r = DockerReference::parse_with_default_tag("localhost/foo").unwrap();
        assert_eq!(r.to_string(), "localhost/foo:latest");
    }

    #[test]
    fn namespaces_match_go() {
        let r = DockerReference::parse_normalized("docker.io/library/foo:tag").unwrap();
        let ns = r.namespaces();
        assert!(ns.contains(&"docker.io/library/foo".to_string()));
        assert!(ns.contains(&"docker.io/library".to_string()));
        assert!(ns.contains(&"docker.io".to_string()));
    }

    #[test]
    fn parse_insecure_policy() {
        let p = Policy::from_bytes(
            br#"{"default":[{"type":"insecureAcceptAnything"}],"transports":{"dir":{"":[{"type":"reject"}]}}}"#,
        )
        .unwrap();
        assert_eq!(p.default, vec![PolicyRequirement::InsecureAcceptAnything]);
        let img = ImageInfo::dir("/tmp", b"manifest".to_vec()).unwrap();
        let ctx = PolicyContext::new(p);
        assert!(ctx.verify_image(&img).is_err());
        let docker_img =
            ImageInfo::docker("testing/manifest:latest", b"manifest".to_vec()).unwrap();
        assert!(ctx.verify_image(&docker_img).is_ok());
    }
}
