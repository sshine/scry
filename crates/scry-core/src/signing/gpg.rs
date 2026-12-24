//! OpenPGP "simple signing" support using rPGP.
//!
//! The wire format matches containers/image: the signed payload is a JSON
//! document inside an OpenPGP signed message (one-pass signature, literal data
//! packet, signature packet), not a detached signature. Signatures are verified
//! in-process with rPGP, with no external `gpg` invocation.

use std::io::{Cursor, Read};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use pgp::composed::{
    EncryptionCaps, KeyType, Message, MessageBuilder, PublicOrSecret, SecretKeyParamsBuilder,
    SignedPublicKey, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::hash::HashAlgorithm;
use pgp::ser::Serialize as _;
use pgp::types::{KeyDetails, Password, VerifyingKey};
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::{
    SigningError, compute_digest, digest_matches, is_valid_digest,
};
use crate::policy::DockerReference;

pub const ATOMIC_SIGNATURE_TYPE: &str = "atomic container signature";
/// Creator string emitted by the reference skopeo/containers-image version.
pub const ATOMIC_CREATOR: &str = "atomic 5.42.1";

/// Parsed, verified (or unverified) simple-signing payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignaturePayload {
    pub docker_manifest_digest: String,
    pub docker_reference: String,
    pub creator: Option<String>,
    pub timestamp: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignature {
    pub docker_manifest_digest: String,
    pub docker_reference: String,
    pub key_fingerprint: String,
    pub creator: Option<String>,
    pub timestamp: Option<i64>,
}

/// Untrusted signature information, matching skopeo's
/// `untrusted-signature-dump-without-verification` JSON output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedSignatureInfo {
    pub untrusted_docker_manifest_digest: String,
    pub untrusted_docker_reference: String,
    pub untrusted_creator_id: Option<String>,
    pub untrusted_timestamp: Option<i64>,
    pub untrusted_short_key_identifier: String,
}

impl UntrustedSignatureInfo {
    pub fn to_json_value(&self) -> Value {
        json!({
            "UntrustedDockerManifestDigest": self.untrusted_docker_manifest_digest,
            "UntrustedDockerReference": self.untrusted_docker_reference,
            "UntrustedCreatorID": self.untrusted_creator_id,
            "UntrustedTimestamp": self.untrusted_timestamp.map(format_unix_rfc3339),
            "UntrustedShortKeyIdentifier": self.untrusted_short_key_identifier,
        })
    }

    pub fn to_json_string_pretty(&self) -> Result<String, SigningError> {
        #[derive(Serialize)]
        struct UntrustedInfoOut<'a> {
            #[serde(rename = "UntrustedDockerManifestDigest")]
            digest: &'a str,
            #[serde(rename = "UntrustedDockerReference")]
            reference: &'a str,
            #[serde(rename = "UntrustedCreatorID")]
            creator: Option<&'a str>,
            #[serde(rename = "UntrustedTimestamp")]
            timestamp: Option<String>,
            #[serde(rename = "UntrustedShortKeyIdentifier")]
            short_key_identifier: &'a str,
        }
        let out = UntrustedInfoOut {
            digest: &self.untrusted_docker_manifest_digest,
            reference: &self.untrusted_docker_reference,
            creator: self.untrusted_creator_id.as_deref(),
            timestamp: self.untrusted_timestamp.map(format_unix_rfc3339),
            short_key_identifier: &self.untrusted_short_key_identifier,
        };
        serde_json::to_string_pretty(&out)
            .map_err(|e| SigningError::Format(e.to_string()))
    }
}

/// Format unix seconds as RFC3339 UTC, e.g. `2016-03-17T18:35:13+00:00`.
pub fn format_unix_rfc3339(secs: i64) -> String {
    // Howard Hinnant's civil_from_days algorithm.
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (h, m, s) = (sod / 3600, (sod % 3600) / 60, sod % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}+00:00")
}

impl SignaturePayload {
    pub fn new(docker_manifest_digest: impl Into<String>, docker_reference: impl Into<String>) -> Self {
        Self {
            docker_manifest_digest: docker_manifest_digest.into(),
            docker_reference: docker_reference.into(),
            creator: Some(ATOMIC_CREATOR.to_string()),
            timestamp: Some(now_unix()),
        }
    }

    /// Serialize the payload using the same field order and canonical JSON
    /// shape as containers/image's `UntrustedSignature.MarshalJSON`.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, SigningError> {
        if self.docker_manifest_digest.is_empty() || self.docker_reference.is_empty() {
            return Err(SigningError::Format(
                "Unexpected empty signature content".into(),
            ));
        }
        let critical = json!({
            "identity": { "docker-reference": self.docker_reference },
            "image": { "docker-manifest-digest": self.docker_manifest_digest },
            "type": ATOMIC_SIGNATURE_TYPE,
        });
        let mut optional = Map::new();
        if let Some(creator) = &self.creator {
            optional.insert("creator".to_string(), Value::String(creator.clone()));
        }
        if let Some(timestamp) = self.timestamp {
            optional.insert("timestamp".to_string(), Value::from(timestamp));
        }
        let root = json!({
            "critical": critical,
            "optional": Value::Object(optional),
        });
        serde_json::to_vec(&root).map_err(|e| SigningError::Format(e.to_string()))
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Compute the canonical digest string of a manifest (`sha256:<hex>`).
pub fn manifest_digest(manifest: &[u8]) -> String {
    compute_digest(manifest)
}

fn expect_object<'a>(
    value: &'a Value,
    what: &str,
    exact_keys: Option<&[&str]>,
) -> Result<&'a Map<String, Value>, SigningError> {
    let obj = value
        .as_object()
        .ok_or_else(|| SigningError::InvalidSignature(format!("{what}: JSON object expected")))?;
    if let Some(keys) = exact_keys {
        for key in obj.keys() {
            if !keys.contains(&key.as_str()) {
                return Err(SigningError::InvalidSignature(format!(
                    "Unknown key {key:?}"
                )));
            }
        }
        for key in keys {
            if !obj.contains_key(*key) {
                return Err(SigningError::InvalidSignature(format!(
                    "Key {key:?} missing in a JSON object"
                )));
            }
        }
    }
    Ok(obj)
}

/// Parse an untrusted signature payload JSON blob, requiring `expected_type`.
pub fn parse_signature_payload(
    data: &[u8],
    expected_type: &str,
) -> Result<SignaturePayload, SigningError> {
    let value: Value = serde_json::from_slice(data)
        .map_err(|e| SigningError::InvalidSignature(e.to_string()))?;
    let root = expect_object(&value, "signature", Some(&["critical", "optional"]))?;

    let critical = expect_object(
        root.get("critical").expect("checked"),
        "critical",
        Some(&["type", "image", "identity"]),
    )?;
    let typ = critical
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| SigningError::InvalidSignature("critical.type must be a string".into()))?;
    if typ != expected_type {
        return Err(SigningError::InvalidSignature(format!(
            "Unrecognized signature type {typ}"
        )));
    }
    let image = expect_object(
        critical.get("image").expect("checked"),
        "critical.image",
        Some(&["docker-manifest-digest"]),
    )?;
    let digest = image
        .get("docker-manifest-digest")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            SigningError::InvalidSignature("docker-manifest-digest must be a string".into())
        })?
        .to_string();
    if !is_valid_digest(&digest) {
        return Err(SigningError::InvalidSignature(format!(
            "invalid docker-manifest-digest value {digest:?}"
        )));
    }
    let identity = expect_object(
        critical.get("identity").expect("checked"),
        "critical.identity",
        Some(&["docker-reference"]),
    )?;
    let reference = identity
        .get("docker-reference")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            SigningError::InvalidSignature("docker-reference must be a string".into())
        })?
        .to_string();

    let mut creator = None;
    let mut timestamp = None;
    let optional_val = root.get("optional").expect("checked");
    if !optional_val.is_null() {
        let optional = expect_object(optional_val, "optional", None)?;
        if let Some(c) = optional.get("creator") {
            creator = Some(
                c.as_str()
                    .ok_or_else(|| {
                        SigningError::InvalidSignature("optional.creator must be a string".into())
                    })?
                    .to_string(),
            );
        }
        if let Some(t) = optional.get("timestamp") {
            let Some(ts) = t.as_i64() else {
                return Err(SigningError::InvalidSignature(
                    "Field optional.timestamp is not an integer".into(),
                ));
            };
            timestamp = Some(ts);
        }
    }
    Ok(SignaturePayload {
        docker_manifest_digest: digest,
        docker_reference: reference,
        creator,
        timestamp,
    })
}

#[derive(Debug, Clone, Default)]
pub struct KeyRing {
    public_keys: Vec<SignedPublicKey>,
    secret_keys: Vec<SignedSecretKey>,
}

impl KeyRing {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Merge another keyring into this one, deduplicating by primary fingerprint.
    pub fn merge(&mut self, other: KeyRing) {
        for key in other.public_keys {
            self.add_public_key(key);
        }
        for key in other.secret_keys {
            self.add_secret_key(key);
        }
    }

    /// Parse one or more OpenPGP public and/or secret keys from armored or
    /// binary OpenPGP data. Multiple keys (keyrings) are supported.
    pub fn from_bytes(data: &[u8]) -> Result<Self, SigningError> {
        if data.is_empty() {
            return Ok(Self::empty());
        }
        let (iter, _headers) = PublicOrSecret::from_reader_many(Cursor::new(data))
            .map_err(|e| SigningError::InvalidPolicyKey(format!("parsing OpenPGP keys: {e}")))?;
        let mut ring = Self::empty();
        for item in iter {
            let item = item.map_err(|e| {
                SigningError::InvalidPolicyKey(format!("parsing OpenPGP keys: {e}"))
            })?;
            match item {
                PublicOrSecret::Public(pk) => ring.add_public_key(pk),
                PublicOrSecret::Secret(sk) => ring.add_secret_key(sk),
            }
        }
        Ok(ring)
    }

    pub fn from_file(path: &Path) -> Result<Self, SigningError> {
        let data = std::fs::read(path).map_err(|e| {
            SigningError::Io(format!("reading OpenPGP keys from {}: {e}", path.display()))
        })?;
        Self::from_bytes(&data)
    }

    fn add_public_key(&mut self, key: SignedPublicKey) {
        let fp = fingerprint_hex(&key);
        if !self.public_keys.iter().any(|k| fingerprint_hex(k) == fp) {
            self.public_keys.push(key);
        }
    }

    fn add_secret_key(&mut self, key: SignedSecretKey) {
        let fp = fingerprint_hex(&key.primary_key);
        if !self
            .secret_keys
            .iter()
            .any(|k| fingerprint_hex(&k.primary_key) == fp)
        {
            let public = key.to_public_key();
            self.secret_keys.push(key);
            self.add_public_key(public);
        }
    }

    /// Load keys from the user's GnuPG home (`$GNUPGHOME` or `~/.gnupg`).
    ///
    /// Supports `pubring.gpg`, `secring.gpg`, and public keys extracted from
    /// `pubring.kbx` (keybox). GnuPG 2.1+ private keys stored in
    /// `private-keys-v1.d` are not parseable by rPGP; export them to a
    /// `secring.gpg`/armored secret key file to sign with them.
    pub fn from_gnupg_home() -> Result<Self, SigningError> {
        let home = gnupg_home_dir();
        Self::from_gnupg_home_dir(&home)
    }

    pub fn from_gnupg_home_dir(home: &Path) -> Result<Self, SigningError> {
        let mut ring = Self::empty();
        let pub_gpg = home.join("pubring.gpg");
        let pub_kbx = home.join("pubring.kbx");
        let mut loaded_pub = false;
        if pub_gpg.is_file() {
            let data = std::fs::read(&pub_gpg).map_err(|e| {
                SigningError::Io(format!("reading {}: {e}", pub_gpg.display()))
            })?;
            match Self::from_bytes(&data) {
                Ok(r) => {
                    for key in r.public_keys {
                        ring.add_public_key(key);
                    }
                    for key in r.secret_keys {
                        ring.add_secret_key(key);
                    }
                    loaded_pub = true;
                }
                Err(e) if pub_gpg.is_file() => {
                    // A damaged/old keyring should not be silently ignored.
                    return Err(e);
                }
                _ => {}
            }
        }
        if pub_kbx.is_file() {
            let data = std::fs::read(&pub_kbx).map_err(|e| {
                SigningError::Io(format!("reading {}: {e}", pub_kbx.display()))
            })?;
            if data.get(8..12) == Some(b"KBXf") {
                let blocks = extract_keybox_keyblocks(&data)?;
                for block in blocks {
                    if let Ok(r) = Self::from_bytes(&block) {
                        for key in r.public_keys {
                            ring.add_public_key(key);
                        }
                        for key in r.secret_keys {
                            ring.add_secret_key(key);
                        }
                        loaded_pub = true;
                    }
                }
            }
        }
        // Legacy secret keyring.
        for name in ["secring.gpg", "secring.kbx"] {
            let path = home.join(name);
            if !path.is_file() {
                continue;
            }
            let data = std::fs::read(&path)
                .map_err(|e| SigningError::Io(format!("reading {}: {e}", path.display())))?;
            if name.ends_with(".kbx") {
                if data.get(8..12) == Some(b"KBXf") {
                    for block in extract_keybox_keyblocks(&data)? {
                        if let Ok(r) = Self::from_bytes(&block) {
                            for key in r.secret_keys {
                                ring.add_secret_key(key);
                            }
                            for key in r.public_keys {
                                ring.add_public_key(key);
                            }
                        }
                    }
                }
            } else {
                let parsed = Self::from_bytes(&data)?;
                for key in parsed.secret_keys {
                    ring.add_secret_key(key);
                }
                for key in parsed.public_keys {
                    ring.add_public_key(key);
                }
            }
        }
        // If the legacy files are absent and only GnuPG 2's private-keys-v1.d
        // exists, we can still verify but not sign. Return an empty/partial ring
        // rather than failing to initialize when there are no keys at all.
        let _ = loaded_pub;
        Ok(ring)
    }

    pub fn public_fingerprints(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for key in &self.public_keys {
            let fp = fingerprint_hex(key);
            if !out.contains(&fp) {
                out.push(fp);
            }
        }
        out
    }

    pub fn public_keys(&self) -> &[SignedPublicKey] {
        &self.public_keys
    }

    pub fn secret_keys(&self) -> &[SignedSecretKey] {
        &self.secret_keys
    }

    /// Select public keys whose user ID matches an ocicrypt `pgp:` recipient.
    pub fn public_keys_for_recipient(&self, recipient: &str) -> Vec<SignedPublicKey> {
        let mut out = Vec::new();
        for key in &self.public_keys {
            let matched = key.details.users.iter().any(|u| {
                let Some(uid) = u.id.as_str() else {
                    return false;
                };
                uid_recipient_matches(uid, recipient)
            });
            if matched {
                out.push(key.clone());
            }
        }
        out
    }

    fn find_secret_key<'a>(
        &'a self,
        identity: &str,
    ) -> Option<(&'a SignedSecretKey, Option<&'a pgp::packet::SecretSubkey>)> {
        let query = normalize_hex_query(identity);
        let raw = identity.trim();
        for key in &self.secret_keys {
            let primary_fp = fingerprint_hex(&key.primary_key);
            let primary_kid = key_id_hex(&key.primary_key);
            let primary_match = matches_key_id(&primary_fp, &primary_kid, &query, raw);
            let uid_match = key.details.users.iter().any(|u| {
                u.id.as_str().map(|s| uid_matches(s, raw)).unwrap_or(false)
            });

            let mut chosen_sub: Option<&pgp::packet::SecretSubkey> = None;
            let mut sub_specific_match = false;
            for sub in &key.secret_subkeys {
                let sub_fp = fingerprint_hex(&sub.key);
                let sub_kid = key_id_hex(&sub.key);
                if matches_key_id(&sub_fp, &sub_kid, &query, raw)
                    && sub.key.algorithm().can_sign()
                {
                    chosen_sub = Some(&sub.key);
                    sub_specific_match = true;
                    break;
                }
            }
            if !(primary_match || uid_match || sub_specific_match) {
                continue;
            }
            if chosen_sub.is_none() {
                // Prefer a signing-capable subkey if the primary is not marked for signing
                // or if one is explicitly available; otherwise use the primary key.
                for sub in &key.secret_subkeys {
                    if !sub.key.algorithm().can_sign() {
                        continue;
                    }
                    let flagged = sub
                        .signatures
                        .iter()
                        .any(|sig| sig.key_flags().sign());
                    if flagged {
                        chosen_sub = Some(&sub.key);
                        break;
                    }
                }
            }
            if chosen_sub.is_none() && !key.primary_key.algorithm().can_sign() {
                continue;
            }
            return Some((key, chosen_sub));
        }
        None
    }
}

fn gnupg_home_dir() -> std::path::PathBuf {
    if let Some(dir) = std::env::var_os("GNUPGHOME") {
        if !dir.is_empty() {
            return std::path::PathBuf::from(dir);
        }
    }
    let home = std::env::var_os("HOME").unwrap_or_default();
    std::path::PathBuf::from(home).join(".gnupg")
}

/// Extract embedded OpenPGP keyblock byte ranges from a GnuPG keybox (`KBXf`).
fn extract_keybox_keyblocks(data: &[u8]) -> Result<Vec<Vec<u8>>, SigningError> {
    if data.len() < 32 || data.get(8..12) != Some(b"KBXf") {
        return Err(SigningError::InvalidPolicyKey(
            "not a GnuPG keybox file".into(),
        ));
    }
    let header_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let mut pos = header_len.max(32);
    let mut out = Vec::new();
    while pos + 5 <= data.len() {
        let blob_len = u32::from_be_bytes([
            data[pos],
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
        ]) as usize;
        if blob_len < 16 || pos + blob_len > data.len() {
            break;
        }
        // Blob body: version(1), flags(2), keyblock offset(4), keyblock length(4).
        if pos + 16 <= data.len() {
            let keyblock_offset = u32::from_be_bytes([
                data[pos + 8],
                data[pos + 9],
                data[pos + 10],
                data[pos + 11],
            ]) as usize;
            let keyblock_len = u32::from_be_bytes([
                data[pos + 12],
                data[pos + 13],
                data[pos + 14],
                data[pos + 15],
            ]) as usize;
            let start = pos.saturating_add(keyblock_offset);
            if keyblock_offset >= 5
                && keyblock_len > 0
                && start + keyblock_len <= pos + blob_len
                && start + keyblock_len <= data.len()
            {
                let block = &data[start..start + keyblock_len];
                // OpenPGP key packets have bit 7 set.
                if block.first().map(|b| b & 0x80 != 0).unwrap_or(false) {
                    out.push(strip_gnupg_trust_packets(block));
                }
            }
        }
        pos += blob_len;
    }
    Ok(out)
}

/// Keybox keyblocks contain GnuPG "trust packets" (old-format tag 12)
/// interleaved with the OpenPGP packets; rPGP stops parsing at them. Strip
/// those packets while preserving all other packets byte-for-byte.
fn strip_gnupg_trust_packets(block: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(block.len());
    let mut pos = 0usize;
    while pos < block.len() {
        let start = pos;
        let ctb = block[pos];
        if ctb & 0x80 == 0 {
            // Not a valid packet; return original to let the parser report it.
            return block.to_vec();
        }
        pos += 1;
        let (tag, body_len);
        if ctb & 0x40 != 0 {
            // New format.
            tag = ctb & 0x3f;
            let Some(&first) = block.get(pos) else {
                return block.to_vec();
            };
            pos += 1;
            let len = if first < 192 {
                first as usize
            } else if first < 224 {
                let Some(&second) = block.get(pos) else {
                    return block.to_vec();
                };
                pos += 1;
                (((first as usize) - 192) << 8) + second as usize + 192
            } else if first == 255 {
                if pos + 4 > block.len() {
                    return block.to_vec();
                }
                let len = u32::from_be_bytes([
                    block[pos],
                    block[pos + 1],
                    block[pos + 2],
                    block[pos + 3],
                ]) as usize;
                pos += 4;
                len
            } else {
                // Partial body length (not expected for key packets).
                return block.to_vec();
            };
            body_len = len;
        } else {
            // Old format.
            tag = (ctb >> 2) & 0x0f;
            let len_type = ctb & 0x03;
            body_len = match len_type {
                0 => {
                    let Some(&b) = block.get(pos) else {
                        return block.to_vec();
                    };
                    pos += 1;
                    b as usize
                }
                1 => {
                    if pos + 2 > block.len() {
                        return block.to_vec();
                    }
                    let len =
                        u16::from_be_bytes([block[pos], block[pos + 1]]) as usize;
                    pos += 2;
                    len
                }
                2 => {
                    if pos + 4 > block.len() {
                        return block.to_vec();
                    }
                    let len = u32::from_be_bytes([
                        block[pos],
                        block[pos + 1],
                        block[pos + 2],
                        block[pos + 3],
                    ]) as usize;
                    pos += 4;
                    len
                }
                _ => return block.to_vec(),
            };
        }
        let Some(end) = pos.checked_add(body_len) else {
            return block.to_vec();
        };
        if end > block.len() {
            return block.to_vec();
        }
        if tag != 12 {
            out.extend_from_slice(&block[start..end]);
        }
        pos = end;
    }
    out
}

fn fingerprint_hex<T: KeyDetails>(key: &T) -> String {
    hex::encode_upper(key.fingerprint().as_bytes())
}

fn key_id_hex<T: KeyDetails>(key: &T) -> String {
    hex::encode_upper(key.legacy_key_id().as_ref())
}

fn normalize_hex_query(q: &str) -> String {
    let mut s = q.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("0x") {
        s = rest.to_string();
    }
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

fn matches_key_id(fp_upper: &str, kid_upper: &str, query_hex: &str, raw: &str) -> bool {
    let fp_lower = fp_upper.to_ascii_lowercase();
    let kid_lower = kid_upper.to_ascii_lowercase();
    if !query_hex.is_empty()
        && query_hex.bytes().all(|b| b.is_ascii_hexdigit())
        && (8..=64).contains(&query_hex.len())
    {
        if query_hex == fp_lower || query_hex == kid_lower {
            return true;
        }
        if query_hex.len() >= 8 && fp_lower.ends_with(query_hex) {
            return true;
        }
    }
    // Fallback for non-hex forms like "0x..." already normalized.
    let _ = raw;
    false
}

fn split_uid(uid: &str) -> (Option<&str>, &str) {
    if let Some(start) = uid.rfind('<') {
        if let Some(end) = uid[start + 1..].find('>') {
            let email = &uid[start + 1..start + 1 + end];
            let name = uid[..start].trim();
            return (if name.is_empty() { None } else { Some(name) }, email);
        }
    }
    (None, uid.trim())
}

fn uid_matches(uid: &str, query: &str) -> bool {
    let q = query.trim();
    if q.is_empty() {
        return false;
    }
    if uid.eq_ignore_ascii_case(q) {
        return true;
    }
    let (name, email) = split_uid(uid);
    if email.eq_ignore_ascii_case(q) {
        return true;
    }
    if let Some(name) = name {
        if name.eq_ignore_ascii_case(q) {
            return true;
        }
    }
    // GPG's key lookup treats a bare string as a substring pattern as well.
    uid.to_ascii_lowercase().contains(&q.to_ascii_lowercase())
}

fn uid_recipient_matches(uid: &str, recipient: &str) -> bool {
    let (name, email) = split_uid(uid);
    let r = recipient.trim();
    if email == r {
        return true;
    }
    if let Some(name) = name {
        if name == r {
            return true;
        }
    }
    // Be permissive for keys without RFC-5322 style UIDs (e.g. "skopeo testing key").
    if uid.trim() == r {
        return true;
    }
    false
}

/// Parse an OpenPGP signed message (armored or binary), decompress it, and read
/// the payload. Returns the parsed message (fully read) and its payload bytes.
fn read_signed_message(
    signature: &[u8],
) -> Result<(Message<'static>, Vec<u8>), SigningError> {
    // The message borrows from a reader; keep the input alive via owned Cursor.
    // pgp::Message<'a> can borrow the reader type; we leak nothing: the Cursor is
    // stored inside the Message's reader as Box<dyn DebugBufRead>, which owns it.
    let mut msg = if signature.starts_with(b"-----BEGIN") {
        let reader = std::io::BufReader::new(Cursor::new(signature.to_vec()));
        let (m, _headers) = Message::from_reader(reader)
            .map_err(|e| SigningError::InvalidSignature(format!("parsing signature: {e}")))?;
        m
    } else {
        let buf = Cursor::new(signature.to_vec());
        Message::from_bytes(buf)
            .map_err(|e| SigningError::InvalidSignature(format!("parsing signature: {e}")))?
    };
    while msg.is_compressed() {
        msg = msg
            .decompress()
            .map_err(|e| SigningError::InvalidSignature(format!("decompressing signature: {e}")))?;
    }
    if !msg.is_signed() {
        return Err(SigningError::InvalidSignature(
            "The input is not a signature".into(),
        ));
    }
    let mut content = Vec::new();
    // Read the body; for Signed messages this also updates the signature hashes.
    msg.read_to_end(&mut content)
        .map_err(|e| SigningError::InvalidSignature(format!("reading signed message: {e}")))?;
    Ok((msg, content))
}

struct SigMeta {
    issuer_fpr: Option<String>,
    issuer_key_id: Option<String>,
}

fn signature_meta(sig: &pgp::packet::Signature) -> SigMeta {
    let issuer_fpr = sig
        .issuer_fingerprint()
        .first()
        .map(|fp| hex::encode_upper(fp.as_bytes()));
    let issuer_key_id = sig
        .issuer_key_id()
        .first()
        .map(|id| hex::encode_upper(id.as_ref()));
    SigMeta {
        issuer_fpr,
        issuer_key_id,
    }
}

fn signed_message_meta(msg: &Message<'_>) -> Result<(usize, Option<SigMeta>), SigningError> {
    match msg {
        Message::Signed { reader, .. } => {
            let count = reader
                .num_signatures()
                .map_err(|e| SigningError::InvalidSignature(e.to_string()))?;
            let meta = reader
                .signature(0)
                .map_err(|e| SigningError::InvalidSignature(e.to_string()))?
                .map(signature_meta);
            Ok((count, meta))
        }
        _ => Ok((0, None)),
    }
}

fn verify_message_with_key(msg: &Message<'_>, key: &dyn VerifyingKey) -> bool {
    msg.verify(key).is_ok()
}

fn key_matches_issuer(fp_hex: &str, kid_hex: &str, meta: &SigMeta) -> bool {
    if let Some(issuer_fpr) = &meta.issuer_fpr {
        if issuer_fpr.eq_ignore_ascii_case(fp_hex) {
            return true;
        }
    }
    if let Some(issuer_kid) = &meta.issuer_key_id {
        if issuer_kid.eq_ignore_ascii_case(kid_hex) {
            return true;
        }
    }
    meta.issuer_fpr.is_none() && meta.issuer_key_id.is_none()
}

fn try_verify_with_ring(
    ring: &KeyRing,
    msg: &Message<'_>,
    meta: &SigMeta,
) -> Option<String> {
    for key in &ring.public_keys {
        let primary_fp = fingerprint_hex(key);
        let primary_kid = key_id_hex(key);
        if key_matches_issuer(&primary_fp, &primary_kid, meta)
            && verify_message_with_key(msg, key as &dyn VerifyingKey)
        {
            return Some(primary_fp);
        }
        for sub in &key.public_subkeys {
            let sub_fp = fingerprint_hex(sub);
            let sub_kid = key_id_hex(sub);
            if key_matches_issuer(&sub_fp, &sub_kid, meta)
                && verify_message_with_key(msg, sub as &dyn VerifyingKey)
            {
                return Some(primary_fp.clone());
            }
        }
    }
    None
}

/// Verify a simple-signing OpenPGP signature blob against a keyring and check
/// that the signing key is in `accepted_fingerprints` (`"any"` accepts any key
/// present in the keyring). Returns the signed payload and primary key
/// fingerprint.
pub fn verify_signature_against_keyring(
    signature: &[u8],
    keyring: &KeyRing,
    accepted_fingerprints: &[String],
) -> Result<(SignaturePayload, String), SigningError> {
    let (msg, content) = read_signed_message(signature)?;
    let (count, meta) = signed_message_meta(&msg)?;
    if count != 1 {
        return Err(SigningError::InvalidSignature(format!(
            "Unexpected GPG signature count {count}"
        )));
    }
    let meta = meta.ok_or_else(|| {
        SigningError::InvalidSignature("Invalid GPG signature: no signature packet".into())
    })?;
    let Some(primary_fp) = try_verify_with_ring(keyring, &msg, &meta) else {
        return Err(SigningError::InvalidSignature(
            "Invalid GPG signature: no matching public key or cryptographic verification failed"
                .into(),
        ));
    };
    let accepted = accepted_fingerprints.iter().any(|a| {
        a.eq_ignore_ascii_case("any")
            || a.eq_ignore_ascii_case(&primary_fp)
            || normalize_hex_query(a) == primary_fp.to_ascii_lowercase()
    });
    if !accepted {
        return Err(SigningError::InvalidSignature(format!(
            "signature by key {primary_fp} is not accepted"
        )));
    }
    let payload = parse_signature_payload(&content, ATOMIC_SIGNATURE_TYPE)?;
    Ok((payload, primary_fp))
}

fn sign_payload_with_secret(
    secret: &SignedSecretKey,
    chosen_sub: Option<&pgp::packet::SecretSubkey>,
    payload: &[u8],
    passphrase: &str,
) -> Result<Vec<u8>, SigningError> {
    let mut rng = rand::rng();
    let mut builder = MessageBuilder::from_bytes("", payload.to_vec());
    builder.sign_binary();
    match chosen_sub {
        Some(sub) => {
            builder.sign(sub, Password::from(passphrase), HashAlgorithm::Sha256);
        }
        None => {
            builder.sign(
                &secret.primary_key,
                Password::from(passphrase),
                HashAlgorithm::Sha256,
            );
        }
    }
    builder
        .to_vec(&mut rng)
        .map_err(|e| SigningError::Crypto(format!("creating OpenPGP signature: {e}")))
}

/// Sign a manifest with a specific key from a keyring.
pub fn sign_manifest_with_keyring(
    keyring: &KeyRing,
    manifest: &[u8],
    docker_reference: &str,
    key_identity: &str,
    passphrase: Option<&str>,
) -> Result<Vec<u8>, SigningError> {
    if docker_reference.is_empty() {
        return Err(SigningError::Format(
            "Unexpected empty signature content".into(),
        ));
    }
    let pass = passphrase.unwrap_or("");
    if pass.contains('\n') {
        return Err(SigningError::Format(
            "invalid passphrase: must not contain a line break".into(),
        ));
    }
    let (secret, chosen_sub) = keyring
        .find_secret_key(key_identity)
        .ok_or_else(|| {
            SigningError::KeyNotFound(format!("key {key_identity:?} not found"))
        })?;
    let payload = SignaturePayload::new(manifest_digest(manifest), docker_reference);
    let payload_bytes = payload.to_json_bytes()?;
    sign_payload_with_secret(secret, chosen_sub, &payload_bytes, pass)
}

/// Sign a manifest using keys from the user's GnuPG home.
pub fn sign_manifest(
    manifest: &[u8],
    docker_reference: &str,
    key_identity: &str,
    passphrase: Option<&str>,
) -> Result<Vec<u8>, SigningError> {
    let ring = KeyRing::from_gnupg_home()?;
    sign_manifest_with_keyring(&ring, manifest, docker_reference, key_identity, passphrase)
}

/// Verify a signature against a keyring, checking manifest digest and Docker
/// reference exactly (as `standalone-verify` / `VerifyDockerManifestSignature`
/// do).
pub fn verify_manifest_signature_with_keyring(
    signature: &[u8],
    manifest: &[u8],
    expected_docker_reference: &str,
    keyring: &KeyRing,
    accepted_fingerprints: &[String],
) -> Result<(VerifiedSignature, String), SigningError> {
    let (payload, fingerprint) =
        verify_signature_against_keyring(signature, keyring, accepted_fingerprints)?;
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
            "Signature for docker digest {:?} does not match",
            payload.docker_manifest_digest
        )));
    }
    let verified = VerifiedSignature {
        docker_manifest_digest: payload.docker_manifest_digest.clone(),
        docker_reference: payload.docker_reference.clone(),
        key_fingerprint: fingerprint.clone(),
        creator: payload.creator,
        timestamp: payload.timestamp,
    };
    Ok((verified, fingerprint))
}

/// Verify using keys from the user's GnuPG home.
pub fn verify_manifest_signature(
    signature: &[u8],
    manifest: &[u8],
    expected_docker_reference: &str,
    accepted_fingerprints: &[String],
) -> Result<(VerifiedSignature, String), SigningError> {
    let ring = KeyRing::from_gnupg_home()?;
    verify_manifest_signature_with_keyring(
        signature,
        manifest,
        expected_docker_reference,
        &ring,
        accepted_fingerprints,
    )
}

/// Extract untrusted signature info without any cryptographic verification.
pub fn untrusted_signature_info(signature: &[u8]) -> Result<UntrustedSignatureInfo, SigningError> {
    let (msg, content) = read_signed_message(signature)?;
    let (count, meta) = signed_message_meta(&msg)?;
    if count == 0 {
        return Err(SigningError::InvalidSignature(
            "The input is not a signature".into(),
        ));
    }
    let meta = meta.ok_or_else(|| {
        SigningError::InvalidSignature("The input is not a signature".into())
    })?;
    let short = meta
        .issuer_key_id
        .or_else(|| {
            meta.issuer_fpr.and_then(|fp| {
                if fp.len() >= 16 {
                    Some(fp[fp.len() - 16..].to_string())
                } else {
                    Some(fp)
                }
            })
        })
        .unwrap_or_default()
        .to_ascii_uppercase();
    let payload = parse_signature_payload(&content, ATOMIC_SIGNATURE_TYPE)?;
    Ok(UntrustedSignatureInfo {
        untrusted_docker_manifest_digest: payload.docker_manifest_digest,
        untrusted_docker_reference: payload.docker_reference,
        untrusted_creator_id: payload.creator,
        untrusted_timestamp: payload.timestamp,
        untrusted_short_key_identifier: short,
    })
}

/// Generate a small modern OpenPGP keypair (Ed25519 signing primary +
/// Curve25519 encryption subkey), serialized as binary OpenPGP transferable
/// secret/public keys. Useful for tests and ephemeral signing keys.
pub fn generate_gpg_keypair(
    uid: &str,
    passphrase: Option<&str>,
) -> Result<(Vec<u8>, Vec<u8>), SigningError> {
    let mut enc_sub = SubkeyParamsBuilder::default();
    enc_sub
        .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
        .can_sign(false)
        .can_encrypt(EncryptionCaps::All)
        .can_authenticate(false);
    let enc_sub = enc_sub
        .build()
        .map_err(|e| SigningError::Crypto(e.to_string()))?;

    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id(uid.to_string())
        .subkeys(vec![enc_sub]);
    if let Some(p) = passphrase {
        params.passphrase(Some(p.to_string()));
    }
    let params = params
        .build()
        .map_err(|e| SigningError::Crypto(e.to_string()))?;
    let mut rng = rand::rng();
    let secret = params
        .generate(&mut rng)
        .map_err(|e| SigningError::Crypto(format!("generating OpenPGP key: {e}")))?;
    let public = secret.to_public_key();
    let secret_bytes = secret
        .to_bytes()
        .map_err(|e| SigningError::Crypto(e.to_string()))?;
    let public_bytes = public
        .to_bytes()
        .map_err(|e| SigningError::Crypto(e.to_string()))?;
    Ok((secret_bytes, public_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_format() {
        assert_eq!(format_unix_rfc3339(0), "1970-01-01T00:00:00+00:00");
        assert_eq!(
            format_unix_rfc3339(1458239713),
            "2016-03-17T18:35:13+00:00"
        );
    }

    #[test]
    fn payload_roundtrip() {
        let p = SignaturePayload {
            docker_manifest_digest: "sha256:".to_string() + &"a".repeat(64),
            docker_reference: "testing/manifest".to_string(),
            creator: Some("atomic x".to_string()),
            timestamp: Some(123),
        };
        let bytes = p.to_json_bytes().unwrap();
        let parsed = parse_signature_payload(&bytes, ATOMIC_SIGNATURE_TYPE).unwrap();
        assert_eq!(parsed, p);
    }

    #[test]
    fn base64_roundtrip_unused() {
        use base64::Engine as _;
        assert_eq!(
            base64::engine::general_purpose::STANDARD.encode(b"a"),
            "YQ=="
        );
    }
}
