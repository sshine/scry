//! OCI image layer encryption/decryption compatible with `containers/ocicrypt`
//! (AES-256-CTR + HMAC-SHA256, with JWE, OpenPGP, and PKCS#7 key wrappers).

use std::collections::BTreeMap;
use std::io::Read;

use base64::Engine as _;
use josekit::jwe::{
    ECDH_ES_A128KW, ECDH_ES_A192KW, ECDH_ES_A256KW, JweContext, JweDecrypter, JweEncrypter,
    JweHeaderSet, RSA_OAEP, RSA_OAEP_256, RSA_OAEP_384, RSA_OAEP_512,
};
use openssl::hash::MessageDigest;
use openssl::pkey::{Id, PKey, Private, Public};
use openssl::rsa::Padding;
use openssl::sign::Signer;
use openssl::symm::{Cipher, decrypt, decrypt_aead, encrypt, encrypt_aead};
use openssl::x509::X509;
use pgp::composed::{Message, MessageBuilder};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{KeyDetails, Password};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::signing::gpg::KeyRing;
use crate::signing::compute_digest;

pub const ANNOTATION_KEYS_JWE: &str = "org.opencontainers.image.enc.keys.jwe";
pub const ANNOTATION_KEYS_PGP: &str = "org.opencontainers.image.enc.keys.pgp";
pub const ANNOTATION_KEYS_PKCS7: &str = "org.opencontainers.image.enc.keys.pkcs7";
pub const ANNOTATION_PUBOPTS: &str = "org.opencontainers.image.enc.pubopts";
pub const ENCRYPTION_ANNOTATION_PREFIX: &str = "org.opencontainers.image.enc.";

pub const MEDIA_TYPE_LAYER_ENC: &str = "application/vnd.oci.image.layer.v1.tar+encrypted";
pub const MEDIA_TYPE_LAYER_GZIP_ENC: &str =
    "application/vnd.oci.image.layer.v1.tar+gzip+encrypted";
pub const MEDIA_TYPE_LAYER_ZSTD_ENC: &str =
    "application/vnd.oci.image.layer.v1.tar+zstd+encrypted";

pub const AES256CTR_HMAC: &str = "AES_256_CTR_HMAC_SHA256";

#[derive(Debug, Error)]
pub enum EncryptionError {
    #[error("{0}")]
    InvalidConfig(String),
    #[error("{0}")]
    Crypto(String),
    #[error("{0}")]
    Format(String),
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    MissingPrivateKey(String),
    #[error("{0}")]
    DecryptionFailed(String),
}

impl From<std::io::Error> for EncryptionError {
    fn from(err: std::io::Error) -> Self {
        EncryptionError::Io(err.to_string())
    }
}

impl From<openssl::error::ErrorStack> for EncryptionError {
    fn from(err: openssl::error::ErrorStack) -> Self {
        EncryptionError::Crypto(err.to_string())
    }
}

impl From<josekit::JoseError> for EncryptionError {
    fn from(err: josekit::JoseError) -> Self {
        EncryptionError::Crypto(format!("JWE error: {err}"))
    }
}

impl From<pgp::errors::Error> for EncryptionError {
    fn from(err: pgp::errors::Error) -> Self {
        EncryptionError::Crypto(format!("OpenPGP error: {err}"))
    }
}

mod b64_fields {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }

}

mod b64_map {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<String, Vec<u8>>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        let encoded: BTreeMap<&String, String> = map
            .iter()
            .map(|(k, v)| (k, base64::engine::general_purpose::STANDARD.encode(v)))
            .collect();
        encoded.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<BTreeMap<String, Vec<u8>>, D::Error> {
        let raw = BTreeMap::<String, String>::deserialize(d)?;
        raw.into_iter()
            .map(|(k, v)| {
                base64::engine::general_purpose::STANDARD
                    .decode(v.as_bytes())
                    .map(|bytes| (k, bytes))
                    .map_err(serde::de::Error::custom)
            })
            .collect()
    }
}

/// Private options (sensitive; wrapped by the key wrappers).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateLayerBlockCipherOptions {
    #[serde(with = "b64_fields")]
    pub symkey: Vec<u8>,
    #[serde(default)]
    pub digest: String,
    #[serde(default, with = "b64_map", rename = "cipheroptions")]
    pub cipher_options: BTreeMap<String, Vec<u8>>,
}

/// Public options (plaintext annotation on the layer descriptor).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicLayerBlockCipherOptions {
    #[serde(default)]
    pub cipher: String,
    #[serde(default, with = "b64_fields")]
    pub hmac: Vec<u8>,
    #[serde(default, with = "b64_map", rename = "cipheroptions")]
    pub cipher_options: BTreeMap<String, Vec<u8>>,
}

/// Minimal layer descriptor needed for encryption helpers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LayerDescriptor {
    #[serde(default, rename = "mediaType")]
    pub media_type: String,
    #[serde(default)]
    pub digest: String,
    #[serde(default)]
    pub size: i64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

impl LayerDescriptor {
    pub fn new(media_type: impl Into<String>, digest: impl Into<String>, size: i64) -> Self {
        Self {
            media_type: media_type.into(),
            digest: digest.into(),
            size,
            annotations: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct EncryptedLayer {
    pub data: Vec<u8>,
    pub annotations: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct DecryptedLayer {
    pub data: Vec<u8>,
    pub digest: Option<String>,
}

/// Encryption configuration, built from `--encryption-key` specs or directly.
#[derive(Debug, Clone, Default)]
pub struct EncryptConfig {
    pub jwe_public_keys: Vec<Vec<u8>>,
    pub pkcs7_certificates: Vec<Vec<u8>>,
    pub pgp_recipients: Vec<String>,
    pub pgp_keyring: Option<KeyRing>,
}

/// Decryption configuration, built from `--decryption-key` specs or directly.
#[derive(Debug, Clone, Default)]
pub struct DecryptConfig {
    privkeys: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    x509s: Vec<Vec<u8>>,
    gpg_private_keys: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

impl EncryptConfig {
    pub fn add_jwe_public_key_pem(&mut self, pem: &[u8]) -> Result<(), EncryptionError> {
        parse_public_pkey(pem)?;
        self.jwe_public_keys.push(pem.to_vec());
        Ok(())
    }

    pub fn add_pkcs7_certificate_pem(&mut self, pem: &[u8]) -> Result<(), EncryptionError> {
        parse_certificate(pem)?;
        self.pkcs7_certificates.push(pem.to_vec());
        Ok(())
    }

    pub fn add_pgp_recipient(&mut self, recipient: impl Into<String>) {
        self.pgp_recipients.push(recipient.into());
    }

    pub fn set_pgp_keyring(&mut self, keyring: KeyRing) {
        self.pgp_keyring = Some(keyring);
    }

    /// Parse CLI `--encryption-key` specs (`jwe:PATH`, `pkcs7:PATH`, `pgp:RECIPIENT`).
    pub fn from_key_specs(specs: &[String]) -> Result<Self, EncryptionError> {
        let mut config = EncryptConfig::default();
        let mut gpg_keyring: Option<KeyRing> = None;
        for spec in specs {
            let Some((protocol, value)) = spec.split_once(':') else {
                return Err(EncryptionError::InvalidConfig(
                    "Invalid recipient format".into(),
                ));
            };
            match protocol {
                "pgp" => {
                    if gpg_keyring.is_none() {
                        gpg_keyring = Some(KeyRing::from_gnupg_home().map_err(|e| {
                            EncryptionError::InvalidConfig(format!(
                                "reading OpenPGP public keyring: {e}"
                            ))
                        })?);
                    }
                    config.pgp_recipients.push(value.to_string());
                }
                "jwe" => {
                    let data = std::fs::read(value).map_err(|e| {
                        EncryptionError::Io(format!("Unable to read file: {e}"))
                    })?;
                    if parse_public_pkey(&data).is_err() {
                        return Err(EncryptionError::InvalidConfig(
                            "File provided is not a public key".into(),
                        ));
                    }
                    config.jwe_public_keys.push(data);
                }
                "pkcs7" => {
                    let data = std::fs::read(value).map_err(|e| {
                        EncryptionError::Io(format!("Unable to read file: {e}"))
                    })?;
                    if parse_certificate(&data).is_err() {
                        return Err(EncryptionError::InvalidConfig(
                            "File provided is not an x509 cert".into(),
                        ));
                    }
                    config.pkcs7_certificates.push(data);
                }
                "pkcs11" | "provider" => {
                    return Err(EncryptionError::InvalidConfig(format!(
                        "Unsupported encryption protocol {protocol:?}"
                    )));
                }
                _ => {
                    return Err(EncryptionError::InvalidConfig(
                        "Provided protocol not recognized".into(),
                    ));
                }
            }
        }
        if !config.pgp_recipients.is_empty() {
            config.pgp_keyring =
                gpg_keyring.or_else(|| KeyRing::from_gnupg_home().ok());
        }
        Ok(config)
    }
}

impl DecryptConfig {
    pub fn add_private_key_pem(
        &mut self,
        data: Vec<u8>,
        password: Option<Vec<u8>>,
    ) -> Result<(), EncryptionError> {
        match load_private_key_pkey(&data, password.as_deref()) {
            PrivateKeyLoad::Ok(_) => {
                self.privkeys.push((data, password));
                Ok(())
            }
            PrivateKeyLoad::MissingPassword => Err(EncryptionError::InvalidConfig(
                "Missing password for encrypted private key".into(),
            )),
            PrivateKeyLoad::WrongPassword => Err(EncryptionError::InvalidConfig(
                "Wrong password: could not decrypt private key".into(),
            )),
            PrivateKeyLoad::NotPrivateKey => Err(EncryptionError::InvalidConfig(
                "Could not parse private key".into(),
            )),
        }
    }

    pub fn add_pkcs7_certificate_pem(
        &mut self,
        data: Vec<u8>,
    ) -> Result<(), EncryptionError> {
        parse_certificate(&data)?;
        self.x509s.push(data);
        Ok(())
    }

    pub fn add_gpg_private_key(
        &mut self,
        data: Vec<u8>,
        password: Option<Vec<u8>>,
    ) -> Result<(), EncryptionError> {
        let ring = KeyRing::from_bytes(&data)
            .map_err(|e| EncryptionError::InvalidConfig(e.to_string()))?;
        if ring.secret_keys().is_empty() {
            return Err(EncryptionError::InvalidConfig(
                "Could not parse GPG private keyring".into(),
            ));
        }
        self.gpg_private_keys.push((data, password));
        Ok(())
    }

    /// Parse CLI `--decryption-key` specs
    /// (`FILE[:pass=...|file=...|fd=...|<password>]`).
    pub fn from_key_specs(keys: &[String]) -> Result<Self, EncryptionError> {
        let mut config = DecryptConfig::default();
        for keyfile_and_pwd in keys {
            if keyfile_and_pwd.starts_with("provider:") {
                return Err(EncryptionError::InvalidConfig(
                    "keyprovider decryption is not supported".into(),
                ));
            }
            let parts: Vec<&str> = keyfile_and_pwd.split(':').collect();
            let (keyfile, password) = if parts.len() == 2 {
                (parts[0], Some(parse_pwd_string(parts[1])?))
            } else {
                (parts[0], None)
            };
            let data = match std::fs::read(keyfile) {
                Ok(d) => d,
                Err(e) => {
                    return Err(EncryptionError::Io(format!(
                        "unable to read {keyfile}: {e}"
                    )));
                }
            };

            match load_private_key_pkey(&data, password.as_deref()) {
                PrivateKeyLoad::Ok(_) => {
                    config.privkeys.push((data.clone(), password.clone()));
                }
                PrivateKeyLoad::MissingPassword => {
                    return Err(EncryptionError::InvalidConfig(
                        "Missing password for encrypted private key".into(),
                    ));
                }
                PrivateKeyLoad::WrongPassword => {
                    return Err(EncryptionError::InvalidConfig(
                        "Wrong password: could not decrypt private key".into(),
                    ));
                }
                PrivateKeyLoad::NotPrivateKey => {}
            }

            if parse_certificate(&data).is_ok() {
                config.x509s.push(data.clone());
            }

            if let Ok(ring) = KeyRing::from_bytes(&data) {
                if !ring.secret_keys().is_empty() {
                    config.gpg_private_keys.push((data.clone(), password));
                }
            }
            // Like ocicrypt, unrecognized files are ignored.
        }
        Ok(config)
    }

    pub fn private_keys(&self) -> &[(Vec<u8>, Option<Vec<u8>>)] {
        &self.privkeys
    }

    pub fn gpg_private_keys(&self) -> &[(Vec<u8>, Option<Vec<u8>>)] {
        &self.gpg_private_keys
    }
}

fn parse_pwd_string(s: &str) -> Result<Vec<u8>, EncryptionError> {
    if let Some(path) = s.strip_prefix("file=") {
        std::fs::read(path)
            .map_err(|e| EncryptionError::Io(format!("unable to read password file {path}: {e}")))
    } else if let Some(pass) = s.strip_prefix("pass=") {
        Ok(pass.as_bytes().to_vec())
    } else if let Some(fd_str) = s.strip_prefix("fd=") {
        let fd: i32 = fd_str
            .parse()
            .map_err(|e| EncryptionError::InvalidConfig(format!("could not parse fd: {e}")))?;
        let path = format!("/dev/fd/{fd}");
        let mut file = std::fs::File::open(&path)
            .map_err(|e| EncryptionError::Io(format!("could not read fd {fd}: {e}")))?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)?;
        if buf.len() > 64 {
            buf.truncate(64);
        }
        Ok(buf)
    } else {
        Ok(s.as_bytes().to_vec())
    }
}

enum PrivateKeyLoad {
    Ok(PKey<Private>),
    MissingPassword,
    WrongPassword,
    NotPrivateKey,
}

fn pem_looks_encrypted(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data);
    text.contains("ENCRYPTED PRIVATE KEY")
        || text.contains("Proc-Type: 4,ENCRYPTED")
        || text.contains("DEK-Info:")
}

fn load_private_key_pkey(
    data: &[u8],
    password: Option<&[u8]>,
) -> PrivateKeyLoad {
    if data.windows(10).any(|w| w == b"-----BEGIN") {
        let has_private_marker = data
            .windows(15)
            .any(|w| w == b"PRIVATE KEY-----")
            || data.windows(12).any(|w| w == b"PRIVATE KEY-");
        if !has_private_marker {
            return PrivateKeyLoad::NotPrivateKey;
        }
        if pem_looks_encrypted(data) {
            let Some(password) = password else {
                return PrivateKeyLoad::MissingPassword;
            };
            return match PKey::private_key_from_pem_passphrase(data, password) {
                Ok(key) => PrivateKeyLoad::Ok(key),
                Err(_) => match PKey::private_key_from_pkcs8_passphrase(data, password) {
                    Ok(key) => PrivateKeyLoad::Ok(key),
                    Err(_) => PrivateKeyLoad::WrongPassword,
                },
            };
        }
        // Unencrypted PEM private key works regardless of a supplied password,
        // matching Go's x509.ParsePKCS8PrivateKey/PEM fallback behavior.
        match PKey::private_key_from_pem(data) {
            Ok(key) => PrivateKeyLoad::Ok(key),
            Err(_) => {
                // Some encrypted keys lack the usual markers; try passphrase
                // if one was supplied.
                match password {
                    Some(password) => match PKey::private_key_from_pem_passphrase(data, password)
                    {
                        Ok(key) => PrivateKeyLoad::Ok(key),
                        Err(_) => PrivateKeyLoad::WrongPassword,
                    },
                    None => PrivateKeyLoad::NotPrivateKey,
                }
            }
        }
    } else {
        if let Ok(key) = PKey::private_key_from_der(data) {
            return PrivateKeyLoad::Ok(key);
        }
        if let Ok(key) = PKey::private_key_from_pkcs8(data) {
            return PrivateKeyLoad::Ok(key);
        }
        if let Some(password) = password {
            if let Ok(key) = PKey::private_key_from_pkcs8_passphrase(data, password) {
                return PrivateKeyLoad::Ok(key);
            }
        }
        PrivateKeyLoad::NotPrivateKey
    }
}

fn parse_public_pkey(data: &[u8]) -> Result<PKey<Public>, EncryptionError> {
    PKey::public_key_from_pem(data)
        .or_else(|_| PKey::public_key_from_der(data))
        .map_err(|e| EncryptionError::InvalidConfig(format!("Could not parse public key: {e}")))
}

fn parse_certificate(data: &[u8]) -> Result<X509, EncryptionError> {
    X509::from_pem(data)
        .or_else(|_| X509::from_der(data))
        .map_err(|e| EncryptionError::InvalidConfig(format!("Could not parse x509 certificate: {e}")))
}

fn pkey_is_rsa(pkey: &PKey<Private>) -> bool {
    pkey.id() == Id::RSA
}

fn pkey_is_ec(pkey: &PKey<Private>) -> bool {
    pkey.id() == Id::EC
}

fn pkey_pub_is_rsa(pkey: &PKey<Public>) -> bool {
    pkey.id() == Id::RSA
}

fn pkey_pub_is_ec(pkey: &PKey<Public>) -> bool {
    pkey.id() == Id::EC
}

/// Encrypt a layer payload with `config`, returning ciphertext and the
/// `org.opencontainers.image.enc.*` annotations to attach to the descriptor.
pub fn encrypt_layer(
    config: &EncryptConfig,
    plaintext: &[u8],
    descriptor: &LayerDescriptor,
) -> Result<EncryptedLayer, EncryptionError> {
    if descriptor
        .annotations
        .keys()
        .any(|k| k.starts_with(ENCRYPTION_ANNOTATION_PREFIX))
    {
        return Err(EncryptionError::InvalidConfig(
            "layer is already encrypted".into(),
        ));
    }
    let mut symkey = vec![0u8; 32];
    openssl::rand::rand_bytes(&mut symkey)?;
    let mut nonce = vec![0u8; 16];
    openssl::rand::rand_bytes(&mut nonce)?;

    let ciphertext = encrypt(Cipher::aes_256_ctr(), &symkey, Some(&nonce), plaintext)?;
    let hmac = hmac_sha256(&symkey, &ciphertext)?;

    let digest = if descriptor.digest.is_empty() {
        compute_digest(plaintext)
    } else {
        descriptor.digest.clone()
    };
    let mut private_cipher_options = BTreeMap::new();
    private_cipher_options.insert("nonce".to_string(), nonce);
    let private_opts = PrivateLayerBlockCipherOptions {
        symkey,
        digest,
        cipher_options: private_cipher_options,
    };
    let public_opts = PublicLayerBlockCipherOptions {
        cipher: AES256CTR_HMAC.to_string(),
        hmac,
        cipher_options: BTreeMap::new(),
    };
    let private_json = serde_json::to_vec(&private_opts)
        .map_err(|e| EncryptionError::Format(e.to_string()))?;
    let public_json = serde_json::to_vec(&public_opts)
        .map_err(|e| EncryptionError::Format(e.to_string()))?;

    let mut annotations = BTreeMap::new();
    let mut keys_wrapped = false;

    if !config.jwe_public_keys.is_empty() {
        let jwe = jwe_wrap_keys(&private_json, &config.jwe_public_keys)?;
        annotations.insert(
            ANNOTATION_KEYS_JWE.to_string(),
            base64::engine::general_purpose::STANDARD.encode(jwe.as_bytes()),
        );
        keys_wrapped = true;
    }
    if !config.pkcs7_certificates.is_empty() {
        let der = pkcs7_wrap_keys(&private_json, &config.pkcs7_certificates)?;
        annotations.insert(
            ANNOTATION_KEYS_PKCS7.to_string(),
            base64::engine::general_purpose::STANDARD.encode(der),
        );
        keys_wrapped = true;
    }
    if !config.pgp_recipients.is_empty() {
        let pgp = pgp_wrap_keys(config, &private_json)?;
        annotations.insert(
            ANNOTATION_KEYS_PGP.to_string(),
            base64::engine::general_purpose::STANDARD.encode(pgp),
        );
        keys_wrapped = true;
    }
    if !keys_wrapped {
        return Err(EncryptionError::InvalidConfig(
            "no wrapped keys produced by encryption".into(),
        ));
    }
    annotations.insert(
        ANNOTATION_PUBOPTS.to_string(),
        base64::engine::general_purpose::STANDARD.encode(public_json),
    );
    Ok(EncryptedLayer {
        data: ciphertext,
        annotations,
    })
}

/// Decrypt an encrypted layer blob using annotations from its descriptor.
pub fn decrypt_layer(
    config: &DecryptConfig,
    ciphertext: &[u8],
    annotations: &BTreeMap<String, String>,
) -> Result<DecryptedLayer, EncryptionError> {
    let mut errors: Vec<String> = Vec::new();
    let mut private_opts_data: Option<Vec<u8>> = None;

    if let Some(annotation) = annotations.get(ANNOTATION_KEYS_JWE) {
        if !config.privkeys.is_empty() {
            match jwe_unwrap_keys(annotation, &config.privkeys) {
                Ok(data) => private_opts_data = Some(data),
                Err(err) => errors.push(err.to_string()),
            }
        }
    }
    if private_opts_data.is_none() {
        if let Some(annotation) = annotations.get(ANNOTATION_KEYS_PKCS7) {
            if !config.privkeys.is_empty() {
                let certs: Vec<Vec<u8>> = config.x509s.clone();
                match pkcs7_unwrap_keys(annotation, &config.privkeys, &certs) {
                    Ok(data) => private_opts_data = Some(data),
                    Err(err) => errors.push(err.to_string()),
                }
            }
        }
    }
    if private_opts_data.is_none() {
        if let Some(annotation) = annotations.get(ANNOTATION_KEYS_PGP) {
            if !config.gpg_private_keys.is_empty() {
                match pgp_unwrap_keys(annotation, &config.gpg_private_keys) {
                    Ok(data) => private_opts_data = Some(data),
                    Err(err) => errors.push(err.to_string()),
                }
            }
        }
    }

    let private_opts_data = match private_opts_data {
        Some(d) => d,
        None => {
            let has_any_key = !config.privkeys.is_empty()
                || !config.gpg_private_keys.is_empty()
                || !config.x509s.is_empty();
            let detail = errors.join("\n");
            if !has_any_key {
                return Err(EncryptionError::MissingPrivateKey(format!(
                    "missing private key needed for decryption:\n{detail}"
                )));
            }
            return Err(EncryptionError::DecryptionFailed(format!(
                "no suitable key unwrapper found or none of the private keys could be used for decryption:\n{detail}"
            )));
        }
    };

    let private_opts: PrivateLayerBlockCipherOptions =
        serde_json::from_slice(&private_opts_data)
            .map_err(|e| EncryptionError::Format(format!("could not JSON unmarshal privOptsData: {e}")))?;
    let public_opts: PublicLayerBlockCipherOptions = match annotations.get(ANNOTATION_PUBOPTS) {
        Some(b64) => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .map_err(|e| EncryptionError::Format(format!("pubopts base64: {e}")))?;
            serde_json::from_slice(&bytes).map_err(|e| {
                EncryptionError::Format(format!("could not JSON unmarshal pubOptsData: {e}"))
            })?
        }
        None => PublicLayerBlockCipherOptions {
            cipher: String::new(),
            hmac: Vec::new(),
            cipher_options: BTreeMap::new(),
        },
    };
    if public_opts.cipher != AES256CTR_HMAC {
        return Err(EncryptionError::Format(format!(
            "unsupported cipher type: {}",
            public_opts.cipher
        )));
    }
    let nonce = public_opts
        .cipher_options
        .get("nonce")
        .or_else(|| private_opts.cipher_options.get("nonce"))
        .ok_or_else(|| EncryptionError::Format("missing nonce cipher option".into()))?;
    if nonce.len() != 16 {
        return Err(EncryptionError::Format(format!(
            "invalid nonce length {}; need 16 bytes",
            nonce.len()
        )));
    }
    if private_opts.symkey.len() != 32 {
        return Err(EncryptionError::Format(format!(
            "invalid key length of {} bytes; need 32 bytes",
            private_opts.symkey.len()
        )));
    }
    // Verify HMAC over ciphertext before decrypting.
    let actual = hmac_sha256(&private_opts.symkey, ciphertext)?;
    if !openssl::memcmp::eq(&actual, &public_opts.hmac) {
        return Err(EncryptionError::DecryptionFailed(format!(
            "could not properly decrypt byte stream; exp hmac: '{}', actual hmac: '{}'",
            hex::encode(&public_opts.hmac),
            hex::encode(&actual)
        )));
    }
    let plaintext = decrypt(
        Cipher::aes_256_ctr(),
        &private_opts.symkey,
        Some(nonce),
        ciphertext,
    )?;
    Ok(DecryptedLayer {
        data: plaintext,
        digest: if private_opts.digest.is_empty() {
            None
        } else {
            Some(private_opts.digest)
        },
    })
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    let pkey = PKey::hmac(key)?;
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey)?;
    signer.update(data)?;
    Ok(signer.sign_to_vec()?)
}

// ---------------------------------------------------------------------------
// JWE key wrapping
// ---------------------------------------------------------------------------

fn jwe_wrap_keys(plaintext: &[u8], pubkeys: &[Vec<u8>]) -> Result<String, EncryptionError> {
    let mut encrypters: Vec<Box<dyn JweEncrypter>> = Vec::new();
    for pubkey in pubkeys {
        let pkey = parse_public_pkey(pubkey)?;
        let spki_der = pkey.public_key_to_der()?;
        let encrypter: Box<dyn JweEncrypter> = if pkey_pub_is_rsa(&pkey) {
            Box::new(RSA_OAEP.encrypter_from_der(&spki_der)?)
        } else if pkey_pub_is_ec(&pkey) {
            Box::new(ECDH_ES_A256KW.encrypter_from_der(&spki_der)?)
        } else {
            return Err(EncryptionError::InvalidConfig(
                "unsupported public key type for JWE".into(),
            ));
        };
        encrypters.push(encrypter);
    }
    if encrypters.is_empty() {
        return Ok(String::new());
    }
    let context = JweContext::new();
    let mut header = JweHeaderSet::new();
    header.set_content_encryption("A256GCM", true);
    if encrypters.len() == 1 {
        Ok(context.serialize_flattened_json(
            plaintext,
            Some(&header),
            None,
            None,
            encrypters[0].as_ref(),
        )?)
    } else {
        let recipients: Vec<(Option<&josekit::jwe::JweHeader>, &dyn JweEncrypter)> = encrypters
            .iter()
            .map(|e| (None, e.as_ref()))
            .collect();
        Ok(context.serialize_general_json(plaintext, Some(&header), &recipients, None)?)
    }
}

fn jwe_decrypt_with_decrypter(
    input: &str,
    context: &JweContext,
    decrypter: &dyn JweDecrypter,
) -> Result<Vec<u8>, EncryptionError> {
    let result = if input.trim_start().starts_with('{') {
        context.deserialize_json(input, decrypter)
    } else {
        context.deserialize_compact(input, decrypter)
    };
    match result {
        Ok((plain, _header)) => Ok(plain),
        Err(err) => Err(EncryptionError::Crypto(format!("JWE decrypt: {err}"))),
    }
}

fn jwe_unwrap_keys(
    annotation_b64: &str,
    privkeys: &[(Vec<u8>, Option<Vec<u8>>)],
) -> Result<Vec<u8>, EncryptionError> {
    let context = JweContext::new();
    let mut last_err: Option<EncryptionError> = None;
    for (b64_item, _) in split_wrapped_annotations(annotation_b64)? {
        let jwe_bytes = base64::engine::general_purpose::STANDARD
            .decode(&b64_item)
            .map_err(|e| EncryptionError::Format(format!("base64 decoding annotation: {e}")))?;
        let jwe_str = std::str::from_utf8(&jwe_bytes)
            .map_err(|e| EncryptionError::Format(format!("JWE is not UTF-8: {e}")))?;
        for jwe_variant in expand_jwe_recipients(jwe_str)? {
            for (raw_key, password) in privkeys {
                let pkey = match load_private_key_pkey(raw_key, password.as_deref()) {
                    PrivateKeyLoad::Ok(k) => k,
                    _ => continue,
                };
                let pkcs8_der = pkey.private_key_to_pkcs8()?;
                if pkey_is_rsa(&pkey) {
                    for alg in [RSA_OAEP, RSA_OAEP_256, RSA_OAEP_384, RSA_OAEP_512] {
                        let decrypter = match alg.decrypter_from_der(&pkcs8_der) {
                            Ok(d) => d,
                            Err(e) => {
                                last_err = Some(EncryptionError::Crypto(e.to_string()));
                                continue;
                            }
                        };
                        match jwe_decrypt_with_decrypter(&jwe_variant, &context, &decrypter) {
                            Ok(plain) => return Ok(plain),
                            Err(e) => last_err = Some(e),
                        }
                    }
                } else if pkey_is_ec(&pkey) {
                    for alg in [ECDH_ES_A256KW, ECDH_ES_A128KW, ECDH_ES_A192KW] {
                        let decrypter = match alg.decrypter_from_der(&pkcs8_der) {
                            Ok(d) => d,
                            Err(e) => {
                                last_err = Some(EncryptionError::Crypto(e.to_string()));
                                continue;
                            }
                        };
                        match jwe_decrypt_with_decrypter(&jwe_variant, &context, &decrypter) {
                            Ok(plain) => return Ok(plain),
                            Err(e) => last_err = Some(e),
                        }
                    }
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        EncryptionError::DecryptionFailed("JWE: No suitable private key found for decryption".into())
    }))
}

/// Split a general-JSON JWE with multiple recipients into one JWE JSON per
/// recipient, so decryption tries every recipient even when several use the
/// same key algorithm (josekit stops at the first selected recipient).
fn expand_jwe_recipients(input: &str) -> Result<Vec<String>, EncryptionError> {
    if !input.trim_start().starts_with('{') {
        return Ok(vec![input.to_string()]);
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(input) else {
        return Ok(vec![input.to_string()]);
    };
    let Some(obj) = value.as_object() else {
        return Ok(vec![input.to_string()]);
    };
    let Some(recipients) = obj.get("recipients").and_then(serde_json::Value::as_array) else {
        return Ok(vec![input.to_string()]);
    };
    if recipients.len() <= 1 {
        return Ok(vec![input.to_string()]);
    }
    let mut out = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        let mut one = obj.clone();
        one.insert(
            "recipients".to_string(),
            serde_json::Value::Array(vec![recipient.clone()]),
        );
        out.push(
            serde_json::to_string(&serde_json::Value::Object(one))
                .map_err(|e| EncryptionError::Format(e.to_string()))?,
        );
    }
    Ok(out)
}

fn split_wrapped_annotations(b64_annotation: &str) -> Result<Vec<(String, ())>, EncryptionError> {
    if b64_annotation.is_empty() {
        return Ok(Vec::new());
    }
    Ok(b64_annotation
        .split(',')
        .map(|s| (s.to_string(), ()))
        .collect())
}

// ---------------------------------------------------------------------------
// OpenPGP key wrapping (ocicrypt `pgp:` protocol)
// ---------------------------------------------------------------------------

fn pgp_wrap_keys(config: &EncryptConfig, plaintext: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    let keyring = config.pgp_keyring.as_ref().ok_or_else(|| {
        EncryptionError::InvalidConfig("GPG: Missing public keyring file".into())
    })?;
    let mut selected: Vec<pgp::composed::SignedPublicKey> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    for recipient in &config.pgp_recipients {
        let keys = keyring.public_keys_for_recipient(recipient);
        if keys.is_empty() {
            missing.push(recipient.clone());
        } else {
            for key in keys {
                let fp = hex::encode_upper(key.fingerprint().as_bytes());
                let already = selected.iter().any(|k| {
                    hex::encode_upper(k.fingerprint().as_bytes()) == fp
                });
                if !already {
                    selected.push(key);
                }
            }
        }
    }
    if !missing.is_empty() {
        return Err(EncryptionError::InvalidConfig(format!(
            "PGP: No key found for the following recipients: {}",
            missing.join(", ")
        )));
    }
    if selected.is_empty() {
        return Ok(Vec::new());
    }
    let mut rng = rand::rng();
    let mut builder = MessageBuilder::from_bytes("", plaintext.to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);
    for key in &selected {
        // Prefer an encryption-capable subkey, otherwise use the primary key.
        let enc_sub = key
            .public_subkeys
            .iter()
            .find(|sub| sub.key.algorithm().can_encrypt());
        if let Some(sub) = enc_sub {
            builder.encrypt_to_key(&mut rng, sub)?;
        } else {
            builder.encrypt_to_key(&mut rng, key)?;
        }
    }
    let bytes = builder.to_vec(&mut rng)?;
    Ok(bytes)
}

fn pgp_unwrap_keys(
    annotation_b64: &str,
    gpg_keys: &[(Vec<u8>, Option<Vec<u8>>)],
) -> Result<Vec<u8>, EncryptionError> {
    let mut last_err: Option<EncryptionError> = None;
    for (b64_item, _) in split_wrapped_annotations(annotation_b64)? {
        let packet = base64::engine::general_purpose::STANDARD
            .decode(b64_item.as_bytes())
            .map_err(|e| EncryptionError::Format(format!("base64 decoding annotation: {e}")))?;
        for (key_bytes, password) in gpg_keys {
            let ring = match KeyRing::from_bytes(key_bytes) {
                Ok(r) => r,
                Err(e) => {
                    last_err = Some(EncryptionError::Crypto(e.to_string()));
                    continue;
                }
            };
            let pass = password.clone().unwrap_or_default();
            for secret in ring.secret_keys() {
                let msg = match Message::from_bytes(&packet[..]) {
                    Ok(m) => m,
                    Err(e) => {
                        last_err = Some(EncryptionError::Crypto(e.to_string()));
                        continue;
                    }
                };
                let mut decrypted = match msg.decrypt(&Password::from(pass.as_slice()), secret) {
                    Ok(m) => m,
                    Err(e) => {
                        last_err = Some(EncryptionError::Crypto(e.to_string()));
                        continue;
                    }
                };
                if decrypted.is_compressed() {
                    decrypted = match decrypted.decompress() {
                        Ok(m) => m,
                        Err(e) => {
                            last_err = Some(EncryptionError::Crypto(e.to_string()));
                            continue;
                        }
                    };
                }
                if let Ok(data) = decrypted.as_data_vec() {
                    return Ok(data);
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        EncryptionError::DecryptionFailed(
            "PGP: No suitable key found to unwrap key".into(),
        )
    }))
}

// ---------------------------------------------------------------------------
// PKCS#7 EnvelopedData (AES-128-GCM) key wrapping, compatible with smallstep/pkcs7
// ---------------------------------------------------------------------------

const OID_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 1];
const OID_ENVELOPED_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 3];
const OID_RSA_ENCRYPTION: &[u32] = &[1, 2, 840, 113549, 1, 1, 1];
const OID_RSAES_OAEP: &[u32] = &[1, 2, 840, 113549, 1, 1, 7];
const OID_AES128_GCM: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 1, 6];
const OID_AES256_GCM: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 1, 46];
const OID_AES128_CBC: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 1, 2];
const OID_AES256_CBC: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 1, 42];

fn der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else {
        let mut bytes = Vec::new();
        let mut n = len;
        while n > 0 {
            bytes.push((n & 0xff) as u8);
            n >>= 8;
        }
        bytes.reverse();
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend(bytes);
        out
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + content.len());
    out.push(tag);
    out.extend(der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn concat_parts(parts: Vec<Vec<u8>>) -> Vec<u8> {
    let total: usize = parts.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total);
    for p in parts {
        out.extend(p);
    }
    out
}

fn der_seq(parts: Vec<Vec<u8>>) -> Vec<u8> {
    der_tlv(0x30, &concat_parts(parts))
}

fn der_set(mut parts: Vec<Vec<u8>>) -> Vec<u8> {
    // DER SET OF requires ordering elements by their encoding.
    parts.sort();
    der_tlv(0x31, &concat_parts(parts))
}

fn der_oid_value(oid: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    if oid.len() >= 2 {
        out.push((oid[0] * 40 + oid[1]) as u8);
        for &arc in &oid[2..] {
            let mut stack = Vec::new();
            let mut n = arc;
            stack.push((n & 0x7f) as u8);
            n >>= 7;
            while n > 0 {
                stack.push(((n & 0x7f) as u8) | 0x80);
                n >>= 7;
            }
            stack.reverse();
            out.extend(stack);
        }
    }
    out
}

fn der_oid(oid: &[u32]) -> Vec<u8> {
    der_tlv(0x06, &der_oid_value(oid))
}

fn der_octet(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_integer_unsigned(bytes: &[u8]) -> Vec<u8> {
    let mut v = bytes.to_vec();
    while v.len() > 1 && v[0] == 0 {
        v.remove(0);
    }
    if v.is_empty() {
        v.push(0);
    }
    if v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    der_tlv(0x02, &v)
}

fn parse_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), EncryptionError> {
    if input.len() < 2 {
        return Err(EncryptionError::Format("truncated DER".into()));
    }
    let tag = input[0];
    let first_len = input[1];
    let (len, header_len) = if first_len & 0x80 == 0 {
        (first_len as usize, 2usize)
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(EncryptionError::Format("unsupported DER length".into()));
        }
        let mut len = 0usize;
        for b in &input[2..2 + count] {
            len = (len << 8) | *b as usize;
        }
        (len, 2 + count)
    };
    let end = header_len
        .checked_add(len)
        .ok_or_else(|| EncryptionError::Format("DER length overflow".into()))?;
    if end > input.len() {
        return Err(EncryptionError::Format("truncated DER value".into()));
    }
    Ok((tag, &input[header_len..end], &input[end..]))
}

fn parse_children(mut content: &[u8]) -> Result<Vec<(u8, &[u8])>, EncryptionError> {
    let mut out = Vec::new();
    while !content.is_empty() {
        let (tag, value, rest) = parse_tlv(content)?;
        out.push((tag, value));
        content = rest;
    }
    Ok(out)
}

fn oid_matches(tag: u8, value: &[u8], oid: &[u32]) -> bool {
    tag == 0x06 && value == der_oid_value(oid).as_slice()
}

fn pkcs7_wrap_keys(
    plaintext: &[u8],
    certificates: &[Vec<u8>],
) -> Result<Vec<u8>, EncryptionError> {
    let mut content_key = vec![0u8; 16];
    openssl::rand::rand_bytes(&mut content_key)?;
    let mut nonce = vec![0u8; 12];
    openssl::rand::rand_bytes(&mut nonce)?;
    let mut tag = [0u8; 16];
    let ciphertext = encrypt_aead(
        Cipher::aes_128_gcm(),
        &content_key,
        Some(&nonce),
        &[],
        plaintext,
        &mut tag,
    )?;
    let mut encrypted_content = ciphertext;
    encrypted_content.extend_from_slice(&tag);

    // Match smallstep/pkcs7's encoding: AlgorithmIdentifier.Parameters is a
    // RawValue with universal tag 16 (primitive "SEQUENCE" tag byte 0x10)
    // whose contents are the full DER of the GCMParameters SEQUENCE.
    let inner_gcm_params = der_seq(vec![der_tlv(0x84, &nonce), der_integer_unsigned(&[16])]);
    let gcm_params = der_tlv(0x10, &inner_gcm_params);
    let alg_id = der_seq(vec![der_oid(OID_AES128_GCM), gcm_params]);
    let eci = der_seq(vec![
        der_oid(OID_DATA),
        alg_id,
        der_tlv(0x80, &encrypted_content),
    ]);

    let mut recipients = Vec::new();
    for cert_bytes in certificates {
        let cert = parse_certificate(cert_bytes)?;
        let pubkey = cert.public_key()?;
        if pubkey.id() != Id::RSA {
            return Err(EncryptionError::InvalidConfig(
                "pkcs7: only RSA keys are supported".into(),
            ));
        }
        let rsa = pubkey.rsa()?;
        let mut encrypted_key = vec![0u8; rsa.size() as usize];
        let len = rsa.public_encrypt(&content_key, &mut encrypted_key, Padding::PKCS1)?;
        encrypted_key.truncate(len);

        let issuer_der = cert.issuer_name().to_der()?;
        let serial_bn = cert.serial_number().to_bn()?;
        let serial_bytes = serial_bn.to_vec();
        let serial_der = der_integer_unsigned(&serial_bytes);
        let issuer_and_serial = der_seq(vec![issuer_der, serial_der]);
        let key_alg = der_seq(vec![der_oid(OID_RSA_ENCRYPTION)]);
        let recipient_info = der_seq(vec![
            der_integer_unsigned(&[0]),
            issuer_and_serial,
            key_alg,
            der_octet(&encrypted_key),
        ]);
        recipients.push(recipient_info);
    }
    if recipients.is_empty() {
        return Ok(Vec::new());
    }
    let enveloped = der_seq(vec![
        der_integer_unsigned(&[0]),
        der_set(recipients),
        eci,
    ]);
    let outer = der_seq(vec![
        der_oid(OID_ENVELOPED_DATA),
        der_tlv(0xA0, &enveloped),
    ]);
    // Avoid unused constant warning for OAEP; supported during decrypt only.
    let _ = OID_RSAES_OAEP;
    Ok(outer)
}

fn pkcs7_unwrap_keys(
    annotation_b64: &str,
    privkeys: &[(Vec<u8>, Option<Vec<u8>>)],
    _certificates: &[Vec<u8>],
) -> Result<Vec<u8>, EncryptionError> {
    let mut last_err: Option<EncryptionError> = None;
    for (b64_item, _) in split_wrapped_annotations(annotation_b64)? {
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64_item.as_bytes())
            .map_err(|e| EncryptionError::Format(format!("base64 decoding annotation: {e}")))?;
        match pkcs7_unwrap_one(&der, privkeys) {
            Ok(data) => return Ok(data),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        EncryptionError::DecryptionFailed(
            "PKCS7: No suitable private key found for decryption".into(),
        )
    }))
}

fn pkcs7_unwrap_one(
    der: &[u8],
    privkeys: &[(Vec<u8>, Option<Vec<u8>>)],
) -> Result<Vec<u8>, EncryptionError> {
    let (tag, content, rest) = parse_tlv(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err(EncryptionError::Format(
            "PKCS7: invalid ContentInfo".into(),
        ));
    }
    let outer = parse_children(content)?;
    if outer.len() < 2 || !oid_matches(outer[0].0, outer[0].1, OID_ENVELOPED_DATA) {
        return Err(EncryptionError::Format(
            "PKCS7: not envelopedData".into(),
        ));
    }
    if outer[1].0 != 0xA0 {
        return Err(EncryptionError::Format(
            "PKCS7: expected [0] EXPLICIT EnvelopedData".into(),
        ));
    }
    // outer[1].1 is the DER-encoded EnvelopedData SEQUENCE.
    let (etag, evalue, erest) = parse_tlv(outer[1].1)?;
    if etag != 0x30 || !erest.is_empty() {
        return Err(EncryptionError::Format(
            "PKCS7: invalid EnvelopedData".into(),
        ));
    }
    let env_children = parse_children(evalue)?;
    if env_children.len() < 3 {
        return Err(EncryptionError::Format(
            "PKCS7: malformed EnvelopedData".into(),
        ));
    }
    // env_children: version, recipientInfos SET, encryptedContentInfo
    let recipients_children = parse_children(env_children[1].1)?;
    let eci_children = parse_children(env_children[2].1)?;
    if eci_children.len() < 3 {
        return Err(EncryptionError::Format(
            "PKCS7: malformed EncryptedContentInfo".into(),
        ));
    }
    let content_alg_children = parse_children(eci_children[1].1)?;
    if content_alg_children.is_empty() {
        return Err(EncryptionError::Format(
            "PKCS7: missing content encryption algorithm".into(),
        ));
    }
    let content_alg_tag = content_alg_children[0].0;
    let content_alg_val = content_alg_children[0].1;
    let params: Option<(u8, &[u8])> = content_alg_children.get(1).copied();
    let ciphertext: Vec<u8> = match eci_children[2].0 {
        0x80 => eci_children[2].1.to_vec(),
        0xA0 => {
            let mut out = Vec::new();
            for (t, v) in parse_children(eci_children[2].1)? {
                if t == 0x04 {
                    out.extend_from_slice(v);
                }
            }
            out
        }
        other => {
            return Err(EncryptionError::Format(format!(
                "PKCS7: unexpected encrypted content tag {other:#x}"
            )));
        }
    };

    // Collect encrypted keys from recipient infos.
    let mut encrypted_keys: Vec<(bool, Vec<u8>)> = Vec::new();
    for (rtag, rval) in &recipients_children {
        if *rtag != 0x30 {
            continue;
        }
        let rchildren = parse_children(rval)?;
        let mut is_oaep = false;
        let mut enc_key = None;
        for (t, v) in rchildren {
            if t == 0x30 {
                // Could be KeyEncryptionAlgorithm; inspect OID if present.
                if let Ok(alg_children) = parse_children(v) {
                    if let Some((ot, ov)) = alg_children.first() {
                        if oid_matches(*ot, ov, OID_RSAES_OAEP) {
                            is_oaep = true;
                        }
                    }
                }
            } else if t == 0x04 {
                enc_key = Some(v.to_vec());
            }
        }
        if let Some(k) = enc_key {
            encrypted_keys.push((is_oaep, k));
        }
    }
    if encrypted_keys.is_empty() {
        return Err(EncryptionError::Format(
            "PKCS7: no recipient encrypted key".into(),
        ));
    }

    let mut last_err: Option<EncryptionError> = None;
    for (raw_key, password) in privkeys {
        let pkey = match load_private_key_pkey(raw_key, password.as_deref()) {
            PrivateKeyLoad::Ok(k) => k,
            _ => continue,
        };
        if !pkey_is_rsa(&pkey) {
            continue;
        }
        let rsa = pkey.rsa()?;
        for (is_oaep, encrypted_key) in &encrypted_keys {
            let padding = if *is_oaep {
                Padding::PKCS1_OAEP
            } else {
                Padding::PKCS1
            };
            let mut content_key = vec![0u8; rsa.size() as usize];
            let len = match rsa.private_decrypt(encrypted_key, &mut content_key, padding) {
                Ok(l) => l,
                Err(e) => {
                    last_err = Some(EncryptionError::Crypto(e.to_string()));
                    continue;
                }
            };
            content_key.truncate(len);
            match pkcs7_decrypt_content(
                &content_key,
                content_alg_tag,
                content_alg_val,
                params,
                &ciphertext,
            ) {
                Ok(plain) => return Ok(plain),
                Err(e) => last_err = Some(e),
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        EncryptionError::DecryptionFailed("PKCS7: decryption failed".into())
    }))
}

fn pkcs7_decrypt_content(
    content_key: &[u8],
    alg_tag: u8,
    alg_val: &[u8],
    params: Option<(u8, &[u8])>,
    ciphertext: &[u8],
) -> Result<Vec<u8>, EncryptionError> {
    let is_gcm128 = oid_matches(alg_tag, alg_val, OID_AES128_GCM);
    let is_gcm256 = oid_matches(alg_tag, alg_val, OID_AES256_GCM);
    let is_cbc128 = oid_matches(alg_tag, alg_val, OID_AES128_CBC);
    let is_cbc256 = oid_matches(alg_tag, alg_val, OID_AES256_CBC);
    if is_gcm128 || is_gcm256 {
        let (ptag, pval) = params.ok_or_else(|| {
            EncryptionError::Format("PKCS7: missing AES-GCM parameters".into())
        })?;
        let pchildren;
        let pval = if ptag == 0x30 {
            pchildren = parse_children(pval)?;
            &pchildren[..]
        } else if ptag == 0x10 {
            // Smallstep's RawValue tag: content is the full GCMParameters SEQUENCE.
            let (inner_tag, inner_val, _rest) = parse_tlv(pval)?;
            if inner_tag != 0x30 {
                return Err(EncryptionError::Format(
                    "PKCS7: invalid AES-GCM parameters".into(),
                ));
            }
            pchildren = parse_children(inner_val)?;
            &pchildren[..]
        } else {
            return Err(EncryptionError::Format(
                "PKCS7: invalid AES-GCM parameters".into(),
            ));
        };
        let pchildren = pval;
        let nonce = pchildren
            .iter()
            .find(|(t, _)| *t == 0x04 || *t == 0x84 || *t == 0x80)
            .map(|(_, v)| *v)
            .ok_or_else(|| EncryptionError::Format("PKCS7: missing GCM nonce".into()))?;
        let tag_len = pchildren
            .iter()
            .find(|(t, _)| *t == 0x02)
            .map(|(_, v)| {
                let mut n = 0usize;
                for b in *v {
                    n = (n << 8) | *b as usize;
                }
                n
            })
            .unwrap_or(16);
        if ciphertext.len() < tag_len {
            return Err(EncryptionError::Format(
                "PKCS7: ciphertext shorter than GCM tag".into(),
            ));
        }
        let (enc, tag) = ciphertext.split_at(ciphertext.len() - tag_len);
        let cipher = if is_gcm128 {
            Cipher::aes_128_gcm()
        } else {
            Cipher::aes_256_gcm()
        };
        let plain = decrypt_aead(cipher, content_key, Some(nonce), &[], enc, tag)?;
        Ok(plain)
    } else if is_cbc128 || is_cbc256 {
        let (ptag, pval) = params.ok_or_else(|| {
            EncryptionError::Format("PKCS7: missing AES-CBC parameters".into())
        })?;
        let iv = if ptag == 0x04 {
            pval
        } else {
            return Err(EncryptionError::Format(
                "PKCS7: invalid AES-CBC IV".into(),
            ));
        };
        let cipher = if is_cbc128 {
            Cipher::aes_128_cbc()
        } else {
            Cipher::aes_256_cbc()
        };
        let plain = decrypt(cipher, content_key, Some(iv), ciphertext)?;
        Ok(plain)
    } else {
        Err(EncryptionError::Format(
            "PKCS7: unsupported content encryption algorithm".into(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Media type / manifest helpers
// ---------------------------------------------------------------------------

pub fn is_encrypted_media_type(media_type: &str) -> bool {
    media_type.ends_with("+encrypted")
}

pub fn encrypt_media_type(media_type: &str) -> Result<String, EncryptionError> {
    if is_encrypted_media_type(media_type) {
        return Err(EncryptionError::Format(format!(
            "unsupported mediaType: {media_type:?} already encrypted"
        )));
    }
    let unsuffixed = media_type.split('+').next().unwrap_or(media_type);
    match unsuffixed {
        "application/vnd.docker.image.rootfs.diff.tar.gzip"
        | "application/vnd.oci.image.layer.v1.tar"
        | "application/vnd.oci.image.layer.nondistributable.v1.tar" => {
            Ok(format!("{media_type}+encrypted"))
        }
        _ => Err(EncryptionError::Format(format!(
            "unsupported mediaType to encrypt: {media_type:?}"
        ))),
    }
}

pub fn decrypt_media_type(media_type: &str) -> Result<String, EncryptionError> {
    media_type
        .strip_suffix("+encrypted")
        .map(str::to_string)
        .ok_or_else(|| {
            EncryptionError::Format(format!(
                "unsupported mediaType to decrypt: {media_type:?}"
            ))
        })
}

/// Remove all `org.opencontainers.image.enc.*` annotations from a map.
pub fn filter_encryption_annotations(
    annotations: &mut BTreeMap<String, String>,
) {
    annotations.retain(|k, _| !k.starts_with(ENCRYPTION_ANNOTATION_PREFIX));
}

/// Build the encrypted descriptor after encrypting a layer's data.
pub fn encrypted_descriptor(
    plain: &LayerDescriptor,
    encrypted: &EncryptedLayer,
) -> Result<LayerDescriptor, EncryptionError> {
    let mut annotations = plain.annotations.clone();
    filter_encryption_annotations(&mut annotations);
    annotations.extend(encrypted.annotations.clone());
    Ok(LayerDescriptor {
        media_type: encrypt_media_type(&plain.media_type)?,
        digest: compute_digest(&encrypted.data),
        size: encrypted.data.len() as i64,
        annotations,
    })
}

/// Build the decrypted descriptor after decrypting a layer's data.
pub fn decrypted_descriptor(
    encrypted: &LayerDescriptor,
    plaintext: &[u8],
) -> Result<LayerDescriptor, EncryptionError> {
    let mut annotations = encrypted.annotations.clone();
    filter_encryption_annotations(&mut annotations);
    Ok(LayerDescriptor {
        media_type: decrypt_media_type(&encrypted.media_type)?,
        digest: compute_digest(plaintext),
        size: plaintext.len() as i64,
        annotations,
    })
}

/// Update a JSON manifest's layer descriptor at `index` with `descriptor`.
pub fn set_manifest_layer_descriptor(
    manifest: &mut serde_json::Value,
    index: usize,
    descriptor: &LayerDescriptor,
) -> Result<(), EncryptionError> {
    let layers = manifest
        .get_mut("layers")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(|| EncryptionError::Format("manifest has no layers array".into()))?;
    let layer = layers.get_mut(index).ok_or_else(|| {
        EncryptionError::Format(format!("manifest layer index {index} out of range"))
    })?;
    let obj = layer
        .as_object_mut()
        .ok_or_else(|| EncryptionError::Format("manifest layer is not an object".into()))?;
    obj.insert(
        "mediaType".to_string(),
        serde_json::Value::String(descriptor.media_type.clone()),
    );
    obj.insert(
        "digest".to_string(),
        serde_json::Value::String(descriptor.digest.clone()),
    );
    obj.insert(
        "size".to_string(),
        serde_json::Value::Number(descriptor.size.into()),
    );
    if descriptor.annotations.is_empty() {
        obj.remove("annotations");
    } else {
        obj.insert(
            "annotations".to_string(),
            serde_json::to_value(&descriptor.annotations)
                .map_err(|e| EncryptionError::Format(e.to_string()))?,
        );
    }
    Ok(())
}

/// Read a layer descriptor at `index` from a JSON manifest.
pub fn manifest_layer_descriptor(
    manifest: &serde_json::Value,
    index: usize,
) -> Result<LayerDescriptor, EncryptionError> {
    let layer = manifest
        .get("layers")
        .and_then(serde_json::Value::as_array)
        .and_then(|layers| layers.get(index))
        .ok_or_else(|| {
            EncryptionError::Format(format!("manifest layer index {index} out of range"))
        })?;
    serde_json::from_value(layer.clone())
        .map_err(|e| EncryptionError::Format(format!("parsing manifest layer: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_roundtrip() {
        let seq = der_seq(vec![
            der_oid(OID_AES128_GCM),
            der_seq(vec![der_octet(b"123456789012"), der_integer_unsigned(&[16])]),
        ]);
        let (tag, content, rest) = parse_tlv(&seq).unwrap();
        assert_eq!(tag, 0x30);
        assert!(rest.is_empty());
        let children = parse_children(content).unwrap();
        assert_eq!(children.len(), 2);
        assert!(oid_matches(children[0].0, children[0].1, OID_AES128_GCM));
    }

    #[test]
    fn media_types() {
        assert_eq!(
            encrypt_media_type("application/vnd.oci.image.layer.v1.tar+gzip").unwrap(),
            "application/vnd.oci.image.layer.v1.tar+gzip+encrypted"
        );
        assert_eq!(
            decrypt_media_type("application/vnd.oci.image.layer.v1.tar+gzip+encrypted").unwrap(),
            "application/vnd.oci.image.layer.v1.tar+gzip"
        );
    }
}
