//! Local (dir transport / file lookaside) and HTTP lookaside signature storage.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::{ImageSignature, SigningError};
use crate::policy::DockerReference;

fn split_digest(digest: &str) -> Result<(&str, &str), SigningError> {
    let Some((algo, hex)) = digest.split_once(':') else {
        return Err(SigningError::Format(format!(
            "invalid digest {digest:?}: missing algorithm"
        )));
    };
    if algo.is_empty() || hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SigningError::Format(format!(
            "invalid digest {digest:?}"
        )));
    }
    Ok((algo, hex))
}

/// Path of a signature within a `dir:` transport directory, matching
/// containers/image's conventions.
pub fn dir_signature_path(
    dir: &Path,
    index: usize,
    instance_digest: Option<&str>,
) -> Result<PathBuf, SigningError> {
    match instance_digest {
        Some(digest) => {
            let (algo, hex) = split_digest(digest)?;
            let prefix = if algo == "sha256" {
                hex.to_string()
            } else {
                format!("{algo}-{hex}")
            };
            Ok(dir.join(format!("{prefix}.signature-{}", index + 1)))
        }
        None => Ok(dir.join(format!("signature-{}", index + 1))),
    }
}

/// Read all `signature-1`, `signature-2`, ... files from a `dir:` transport
/// image directory.
pub fn read_dir_signatures(
    dir: &Path,
    instance_digest: Option<&str>,
) -> Result<Vec<ImageSignature>, SigningError> {
    let mut out = Vec::new();
    for index in 0.. {
        let path = dir_signature_path(dir, index, instance_digest)?;
        match std::fs::read(&path) {
            Ok(blob) => {
                let sig = ImageSignature::from_blob(&blob).map_err(|e| {
                    SigningError::Format(format!("parsing signature {}: {e}", path.display()))
                })?;
                out.push(sig);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(SigningError::Io(format!(
                    "reading signature {}: {err}",
                    path.display()
                )));
            }
        }
    }
    Ok(out)
}

/// Write signatures to a `dir:` transport image directory as `signature-N`
/// files.
pub fn write_dir_signatures(
    dir: &Path,
    instance_digest: Option<&str>,
    signatures: &[ImageSignature],
) -> Result<(), SigningError> {
    for (index, sig) in signatures.iter().enumerate() {
        let path = dir_signature_path(dir, index, instance_digest)?;
        let blob = sig.to_blob()?;
        std::fs::write(&path, blob).map_err(|e| {
            SigningError::Io(format!("writing signature {}: {e}", path.display()))
        })?;
    }
    Ok(())
}

/// Compute the file path of lookaside signature `index` for `digest` under
/// `base_dir`.
///
/// The layout matches containers/image's signature protocol:
/// `<base>/<repo>@<algo>=<hex>/signature-<N>` (the `@...` suffix belongs to
/// the repository directory name).
pub fn lookaside_signature_path(
    base_dir: &Path,
    repo: &str,
    manifest_digest: &str,
    index: usize,
) -> Result<PathBuf, SigningError> {
    let (algo, hex) = split_digest(manifest_digest)?;
    Ok(base_dir
        .join(format!("{repo}@{algo}={hex}"))
        .join(format!("signature-{}", index + 1)))
}

/// Read lookaside signatures from a file-based lookaside root.
pub fn read_lookaside_file_signatures(
    base_dir: &Path,
    repo: &str,
    manifest_digest: &str,
) -> Result<Vec<ImageSignature>, SigningError> {
    let mut out = Vec::new();
    for index in 0..1024 {
        let path = lookaside_signature_path(base_dir, repo, manifest_digest, index)?;
        match std::fs::read(&path) {
            Ok(blob) => {
                let sig = ImageSignature::from_blob(&blob).map_err(|e| {
                    SigningError::Format(format!("parsing signature {}: {e}", path.display()))
                })?;
                out.push(sig);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(SigningError::Io(format!(
                    "reading signature {}: {err}",
                    path.display()
                )));
            }
        }
    }
    Ok(out)
}

/// Write lookaside signatures to a file-based lookaside root, removing stale
/// trailing signatures like containers/image does.
pub fn write_lookaside_file_signatures(
    base_dir: &Path,
    repo: &str,
    manifest_digest: &str,
    signatures: &[ImageSignature],
) -> Result<(), SigningError> {
    for (index, sig) in signatures.iter().enumerate() {
        let path = lookaside_signature_path(base_dir, repo, manifest_digest, index)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                SigningError::Io(format!("creating {}: {e}", parent.display()))
            })?;
        }
        let blob = sig.to_blob()?;
        std::fs::write(&path, blob).map_err(|e| {
            SigningError::Io(format!("writing signature {}: {e}", path.display()))
        })?;
    }
    let mut index = signatures.len();
    loop {
        let path = lookaside_signature_path(base_dir, repo, manifest_digest, index)?;
        match std::fs::remove_file(&path) {
            Ok(()) => index += 1,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(SigningError::Io(format!(
                    "removing stale signature {}: {err}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

/// Build the URL for lookaside signature `index` under an HTTP(S) base URL.
pub fn lookaside_signature_url(
    base_url: &str,
    repo: &str,
    manifest_digest: &str,
    index: usize,
) -> Result<String, SigningError> {
    let (algo, hex) = split_digest(manifest_digest)?;
    let base = base_url.trim_end_matches('/');
    let repo = repo.trim_start_matches('/');
    Ok(format!(
        "{base}/{repo}@{algo}={hex}/signature-{}",
        index + 1
    ))
}

/// Fetch lookaside signatures over HTTP(S), stopping at the first 404.
pub async fn fetch_lookaside_http_signatures(
    client: &reqwest::Client,
    base_url: &str,
    repo: &str,
    manifest_digest: &str,
    headers: &reqwest::header::HeaderMap,
) -> Result<Vec<ImageSignature>, SigningError> {
    let mut out = Vec::new();
    for index in 0..1024 {
        let url = lookaside_signature_url(base_url, repo, manifest_digest, index)?;
        let res = client
            .get(&url)
            .headers(headers.clone())
            .send()
            .await
            .map_err(|e| SigningError::Io(format!("GET {url}: {e}")))?;
        if res.status() == reqwest::StatusCode::NOT_FOUND {
            break;
        }
        if !res.status().is_success() {
            return Err(SigningError::Io(format!(
                "reading signature from {url}: HTTP {}",
                res.status()
            )));
        }
        let blob = res
            .bytes()
            .await
            .map_err(|e| SigningError::Io(format!("reading signature {url}: {e}")))?;
        let sig = ImageSignature::from_blob(&blob).map_err(|e| {
            SigningError::Format(format!("parsing signature {url}: {e}"))
        })?;
        out.push(sig);
    }
    Ok(out)
}

/// Sigstore attachment tag for a manifest digest (cosign convention).
pub fn sigstore_attachment_tag(manifest_digest: &str) -> Result<String, SigningError> {
    let _ = split_digest(manifest_digest)?;
    Ok(format!(
        "{}.sig",
        manifest_digest.replacen(':', "-", 1)
    ))
}

/// `registries.d` configuration for signature lookaside storage.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RegistriesConfig {
    #[serde(rename = "default-docker", default)]
    pub default_docker: Option<RegistryNamespace>,
    #[serde(default)]
    pub docker: BTreeMap<String, RegistryNamespace>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RegistryNamespace {
    #[serde(default)]
    pub lookaside: Option<String>,
    #[serde(rename = "lookaside-staging", default)]
    pub lookaside_staging: Option<String>,
    #[serde(default)]
    pub sigstore: Option<String>,
    #[serde(rename = "sigstore-staging", default)]
    pub sigstore_staging: Option<String>,
    #[serde(rename = "use-sigstore-attachments", default)]
    pub use_sigstore_attachments: Option<bool>,
}

impl RegistryNamespace {
    fn top_level(&self, write: bool) -> Option<&str> {
        if write {
            if let Some(v) = &self.lookaside_staging {
                return Some(v);
            }
            if let Some(v) = &self.sigstore_staging {
                return Some(v);
            }
        }
        self.lookaside
            .as_deref()
            .or(self.sigstore.as_deref())
    }
}

impl RegistriesConfig {
    /// Load and merge `*.yaml` files from a `registries.d` directory.
    pub fn from_directory(dir: &Path) -> Result<Self, SigningError> {
        let mut merged = Self::default();
        let mut entries: Vec<PathBuf> = match std::fs::read_dir(dir) {
            Ok(rd) => rd
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| {
                    p.extension()
                        .map(|e| e == "yaml" || e == "yml")
                        .unwrap_or(false)
                })
                .collect(),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(merged),
            Err(err) => {
                return Err(SigningError::Io(format!(
                    "reading registries.d directory {}: {err}",
                    dir.display()
                )));
            }
        };
        entries.sort();
        for path in entries {
            let text = std::fs::read_to_string(&path).map_err(|e| {
                SigningError::Io(format!("reading {}: {e}", path.display()))
            })?;
            let cfg: RegistriesConfig = serde_yaml::from_str(&text).map_err(|e| {
                SigningError::Format(format!("parsing {}: {e}", path.display()))
            })?;
            if let Some(def) = cfg.default_docker {
                if merged.default_docker.is_some() {
                    return Err(SigningError::Format(
                        "Error parsing signature storage configuration: default-docker defined more than once"
                            .into(),
                    ));
                }
                merged.default_docker = Some(def);
            }
            for (ns, val) in cfg.docker {
                if let Some(prev) = merged.docker.insert(ns.clone(), val) {
                    let _ = prev;
                    // Go errors on duplicate namespaces across files.
                    return Err(SigningError::Format(format!(
                        "Error parsing signature storage configuration: docker namespace {ns:?} defined more than once"
                    )));
                }
            }
        }
        Ok(merged)
    }

    /// Load registries.d from the standard user/system directories.
    pub fn load_default() -> Result<Self, SigningError> {
        let mut merged = Self::default();
        let mut dirs = Vec::new();
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            dirs.push(PathBuf::from(xdg).join("containers/registries.d"));
        } else if let Some(home) = std::env::var_os("HOME") {
            dirs.push(PathBuf::from(home).join(".config/containers/registries.d"));
        }
        dirs.push(PathBuf::from("/etc/containers/registries.d"));
        for dir in dirs {
            let cfg = Self::from_directory(&dir)?;
            if cfg.default_docker.is_some() {
                if merged.default_docker.is_some() {
                    return Err(SigningError::Format(
                        "Error parsing signature storage configuration: default-docker defined more than once"
                            .into(),
                    ));
                }
                merged.default_docker = cfg.default_docker;
            }
            for (ns, val) in cfg.docker {
                if merged.docker.contains_key(&ns) {
                    return Err(SigningError::Format(format!(
                        "Error parsing signature storage configuration: docker namespace {ns:?} defined more than once"
                    )));
                }
                merged.docker.insert(ns, val);
            }
        }
        Ok(merged)
    }

    fn namespace_for(&self, reference: &DockerReference) -> Option<&RegistryNamespace> {
        if let Ok(identity) = reference.policy_identity() {
            if let Some(ns) = self.docker.get(&identity) {
                return Some(ns);
            }
        }
        for name in reference.namespaces() {
            if let Some(ns) = self.docker.get(&name) {
                return Some(ns);
            }
        }
        self.default_docker.as_ref()
    }

    pub fn use_sigstore_attachments(&self, reference: &DockerReference) -> bool {
        self.namespace_for(reference)
            .and_then(|ns| ns.use_sigstore_attachments)
            .unwrap_or(false)
    }

    /// Resolve the signature lookaside storage base URL for a Docker reference,
    /// including the repository path, like `SignatureStorageBaseURL`.
    pub fn signature_storage_base_url(
        &self,
        reference: &DockerReference,
        write: bool,
    ) -> Option<String> {
        let top = self
            .namespace_for(reference)
            .and_then(|ns| ns.top_level(write))
            .map(|s| s.to_string());
        let base = match top {
            Some(v) => v,
            None => {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
                format!("file://{home}/.local/share/containers/sigstore")
            }
        };
        let repo = reference.path();
        Some(format!("{}/{}", base.trim_end_matches('/'), repo))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigstore_tag() {
        let d = format!("sha256:{}", "a".repeat(64));
        let tag = sigstore_attachment_tag(&d).unwrap();
        assert_eq!(tag, format!("sha256-{}.sig", "a".repeat(64)));
    }

    #[test]
    fn lookaside_paths_use_at_sign() {
        let digest = format!("sha256:{}", "b".repeat(64));
        let path = lookaside_signature_path(Path::new("/base"), "org/repo", &digest, 0).unwrap();
        assert_eq!(
            path,
            PathBuf::from(format!("/base/org/repo@sha256={}/signature-1", "b".repeat(64)))
        );
        assert_eq!(
            lookaside_signature_url("https://example.test/sigs", "org/repo", &digest, 1).unwrap(),
            format!(
                "https://example.test/sigs/org/repo@sha256={}/signature-2",
                "b".repeat(64)
            )
        );
    }
}
