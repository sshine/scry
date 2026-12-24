//! Content digests (`sha256:<hex>`, `sha512:<hex>`).

use std::fmt;
use std::str::FromStr;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as ShaDigest, Sha256, Sha512};

use crate::error::{Error, Result};

/// Supported digest algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    Sha256,
    Sha512,
}

impl Algorithm {
    /// Canonical lower-case algorithm name as used in digest strings.
    pub const fn as_str(self) -> &'static str {
        match self {
            Algorithm::Sha256 => "sha256",
            Algorithm::Sha512 => "sha512",
        }
    }

    /// Number of hex characters in the encoded digest.
    pub const fn hex_len(self) -> usize {
        match self {
            Algorithm::Sha256 => 64,
            Algorithm::Sha512 => 128,
        }
    }

    /// Parse an algorithm name.
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "sha256" => Ok(Algorithm::Sha256),
            "sha512" => Ok(Algorithm::Sha512),
            other => Err(Error::Digest(format!(
                "unsupported digest algorithm {other:?} (supported: sha256, sha512)"
            ))),
        }
    }

    /// Hash bytes with this algorithm and return the raw digest bytes.
    pub fn hash(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Algorithm::Sha256 => Sha256::digest(bytes).to_vec(),
            Algorithm::Sha512 => Sha512::digest(bytes).to_vec(),
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A validated content digest consisting of an algorithm and lower-case hex.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Digest {
    algorithm: Algorithm,
    hex: String,
}

impl Digest {
    /// Compute a sha256 digest of `bytes`.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self::compute(Algorithm::Sha256, bytes)
    }

    /// Compute a digest of `bytes` using `algorithm`.
    pub fn compute(algorithm: Algorithm, bytes: &[u8]) -> Self {
        let raw = algorithm.hash(bytes);
        let hex = hex::encode(raw);
        Self {
            algorithm,
            hex,
        }
    }

    /// Parse a digest string such as `sha256:abcdef...`.
    pub fn parse(input: &str) -> Result<Self> {
        let (algo, hex) = input
            .split_once(':')
            .ok_or_else(|| Error::Digest(format!("invalid digest {input:?}: missing algorithm prefix")))?;
        if algo.is_empty() {
            return Err(Error::Digest(format!(
                "invalid digest {input:?}: empty algorithm"
            )));
        }
        if hex.is_empty() {
            return Err(Error::Digest(format!(
                "invalid digest {input:?}: empty encoded value"
            )));
        }
        let algorithm = match algo {
            "sha256" => Algorithm::Sha256,
            "sha512" => Algorithm::Sha512,
            other => {
                return Err(Error::Digest(format!(
                    "invalid digest {input:?}: unsupported algorithm {other:?} (supported: sha256, sha512)"
                )));
            }
        };
        if hex.len() != algorithm.hex_len() {
            return Err(Error::Digest(format!(
                "invalid digest {input:?}: expected {} hex characters for {}, got {}",
                algorithm.hex_len(),
                algorithm.as_str(),
                hex.len()
            )));
        }
        if !hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Error::Digest(format!(
                "invalid digest {input:?}: encoded value must be lower-case hexadecimal"
            )));
        }
        Ok(Self {
            algorithm,
            hex: hex.to_string(),
        })
    }

    /// Algorithm used by this digest.
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Lower-case hex portion without the algorithm prefix.
    pub fn hex(&self) -> &str {
        &self.hex
    }

    /// Verify that `bytes` match this digest.
    pub fn verify(&self, bytes: &[u8]) -> Result<()> {
        let actual = Digest::compute(self.algorithm, bytes);
        if &actual == self {
            Ok(())
        } else {
            Err(Error::Digest(format!(
                "digest mismatch: expected {self}, got {actual}"
            )))
        }
    }

    /// Returns true if `bytes` match this digest.
    pub fn matches(&self, bytes: &[u8]) -> bool {
        Digest::compute(self.algorithm, bytes) == *self
    }

    /// Re-encode this digest's hex using another algorithm (computing from bytes).
    pub fn recompute(&self, bytes: &[u8], algorithm: Algorithm) -> Self {
        Digest::compute(algorithm, bytes)
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.algorithm.as_str(), self.hex)
    }
}

impl FromStr for Digest {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl TryFrom<String> for Digest {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(&value)
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct DigestVisitor;

        impl Visitor<'_> for DigestVisitor {
            type Value = Digest;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a digest string like sha256:<hex>")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Digest, E> {
                Digest::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(DigestVisitor)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn computes_and_verifies_sha256() {
        let d = Digest::from_bytes(b"hello");
        assert_eq!(
            d.to_string(),
            "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert_eq!(d.algorithm(), Algorithm::Sha256);
        assert_eq!(d.hex().len(), 64);
        d.verify(b"hello").unwrap();
        assert!(d.verify(b"world").is_err());
        assert!(d.matches(b"hello"));
        assert!(!d.matches(b"world"));
    }

    #[test]
    fn computes_sha512() {
        let d = Digest::compute(Algorithm::Sha512, b"hello");
        assert_eq!(d.algorithm(), Algorithm::Sha512);
        assert_eq!(d.hex().len(), 128);
        let parsed = Digest::parse(&d.to_string()).unwrap();
        assert_eq!(parsed, d);
        parsed.verify(b"hello").unwrap();
    }

    #[test]
    fn parses_and_roundtrips() {
        let s = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let d = Digest::parse(s).unwrap();
        assert_eq!(d.to_string(), s);
        let json = serde_json::to_string(&d).unwrap();
        assert_eq!(json, format!("\"{s}\""));
        let back: Digest = serde_json::from_str(&json).unwrap();
        assert_eq!(back, d);
    }

    #[test]
    fn rejects_malformed_digests() {
        for bad in [
            "",
            "sha256",
            "sha256:",
            "sha256:abc",
            "sha256:2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824",
            "md5:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b982z",
        ] {
            assert!(Digest::parse(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn mismatch_error_mentions_both() {
        let d = Digest::from_bytes(b"hello");
        let err = d.verify(b"other").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("digest mismatch"));
        assert!(msg.contains(&d.to_string()));
    }
}
