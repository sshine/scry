//! Async Docker Registry HTTP API v2 client.
//!
//! The client implements the subset of the registry protocol needed by
//! inspect, copy, sync, list-tags, delete and login/logout: manifest and blob
//! download/upload, tag listing, authentication (Basic and Bearer token
//! challenges), TLS configuration and simple transient-error retries.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use reqwest::header::{
    ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, LOCATION, WWW_AUTHENTICATE,
};
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use tokio::sync::{Mutex, OnceCell};

use crate::auth::Credentials;
use crate::config::TlsDetails;

/// OCI image manifest media type.
pub const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
/// OCI image index media type.
pub const OCI_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
/// Docker schema 2 manifest media type.
pub const DOCKER_MANIFEST_V2_MEDIA_TYPE: &str =
    "application/vnd.docker.distribution.manifest.v2+json";
/// Docker manifest list media type.
pub const DOCKER_MANIFEST_LIST_MEDIA_TYPE: &str =
    "application/vnd.docker.distribution.manifest.list.v2+json";
/// Docker schema 1 signed manifest media type.
pub const DOCKER_MANIFEST_V1_SIGNED_MEDIA_TYPE: &str =
    "application/vnd.docker.distribution.manifest.v1+prettyjws";
/// Docker schema 1 manifest media type.
pub const DOCKER_MANIFEST_V1_MEDIA_TYPE: &str =
    "application/vnd.docker.distribution.manifest.v1+json";

/// Returns the default manifest Accept list matching skopeo's requested types.
pub fn default_manifest_accepts() -> Vec<String> {
    vec![
        OCI_MANIFEST_MEDIA_TYPE.to_string(),
        DOCKER_MANIFEST_V2_MEDIA_TYPE.to_string(),
        DOCKER_MANIFEST_V1_SIGNED_MEDIA_TYPE.to_string(),
        DOCKER_MANIFEST_V1_MEDIA_TYPE.to_string(),
        DOCKER_MANIFEST_LIST_MEDIA_TYPE.to_string(),
        OCI_INDEX_MEDIA_TYPE.to_string(),
    ]
}

/// Builds an Accept list with caller-supplied extra media types appended.
pub fn manifest_accepts(extra: &[String]) -> Vec<String> {
    let mut accepts = default_manifest_accepts();
    for media_type in extra {
        if !media_type.is_empty() && !accepts.contains(media_type) {
            accepts.push(media_type.clone());
        }
    }
    accepts
}

/// Joins media types into an HTTP Accept header value.
pub fn manifest_accept_header(extra: &[String]) -> String {
    manifest_accepts(extra).join(", ")
}

/// A parsed image reference (registry, repository and tag/digest).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImageReference {
    /// Canonical registry identifier (`docker.io` for Docker Hub aliases).
    pub registry: String,
    /// Repository path inside the registry.
    pub repository: String,
    /// Tag, if any (defaults to `latest` when no digest is present).
    pub tag: Option<String>,
    /// Digest, if the reference is pinned by digest.
    pub digest: Option<String>,
}

impl ImageReference {
    /// Parses a Docker-style reference with an optional `docker://` transport
    /// prefix.
    pub fn parse(input: &str) -> Result<Self, RegistryError> {
        let input = input.strip_prefix("docker://").unwrap_or(input).trim();
        if input.is_empty() {
            return Err(RegistryError::InvalidReference(
                "empty image reference".to_string(),
            ));
        }
        if input.starts_with("http://") || input.starts_with("https://") {
            return Err(RegistryError::InvalidReference(format!(
                "reference {input:?} has an unsupported URI scheme"
            )));
        }
        if input.chars().any(|ch| ch.is_whitespace()) {
            return Err(RegistryError::InvalidReference(format!(
                "reference {input:?} contains whitespace"
            )));
        }

        let (name_and_tag, digest) = match input.split_once('@') {
            Some((name, digest)) => {
                if digest.is_empty() || digest.contains('@') || !digest.contains(':') {
                    return Err(RegistryError::InvalidReference(format!(
                        "invalid digest in reference {input:?}"
                    )));
                }
                (name, Some(digest.to_string()))
            }
            None => (input, None),
        };

        let (registry, remainder) = split_registry(name_and_tag);
        let last_slash = remainder.rfind('/');
        let tag_index = remainder
            .rfind(':')
            .filter(|index| last_slash.is_none_or(|slash| *index > slash));
        let (repository_part, tag) = match tag_index {
            Some(index) => {
                let tag = &remainder[index + 1..];
                if tag.is_empty() {
                    return Err(RegistryError::InvalidReference(format!(
                        "empty tag in reference {input:?}"
                    )));
                }
                (&remainder[..index], Some(tag.to_string()))
            }
            None => (remainder, None),
        };
        if repository_part.is_empty()
            || repository_part.starts_with('/')
            || repository_part.ends_with('/')
            || repository_part.contains("//")
        {
            return Err(RegistryError::InvalidReference(format!(
                "invalid repository in reference {input:?}"
            )));
        }
        if repository_part.contains(':') || repository_part.contains('@') {
            return Err(RegistryError::InvalidReference(format!(
                "invalid repository in reference {input:?}"
            )));
        }

        let canonical_registry = canonical_registry(registry);
        let repository = if canonical_registry == "docker.io" && !repository_part.contains('/') {
            format!("library/{repository_part}")
        } else {
            repository_part.to_string()
        };

        let tag = if digest.is_none() {
            Some(tag.unwrap_or_else(|| "latest".to_string()))
        } else {
            tag
        };

        Ok(Self {
            registry: canonical_registry,
            repository,
            tag,
            digest,
        })
    }

    /// Builds a reference from explicit parts.
    pub fn from_parts(
        registry: &str,
        repository: &str,
        tag: Option<String>,
        digest: Option<String>,
    ) -> Result<Self, RegistryError> {
        if repository.is_empty() {
            return Err(RegistryError::InvalidReference(
                "repository must not be empty".to_string(),
            ));
        }
        let canonical = canonical_registry(registry);
        let repository = if canonical == "docker.io" && !repository.contains('/') {
            format!("library/{repository}")
        } else {
            repository.to_string()
        };
        let tag = if digest.is_none() {
            Some(tag.unwrap_or_else(|| "latest".to_string()))
        } else {
            tag
        };
        Ok(Self {
            registry: canonical,
            repository,
            tag,
            digest,
        })
    }

    /// Returns the tag or digest string used in manifest URLs.
    pub fn reference(&self) -> String {
        if let Some(digest) = &self.digest {
            return digest.clone();
        }
        self.tag.clone().unwrap_or_else(|| "latest".to_string())
    }

    /// Returns `registry/repository` (without tag or digest).
    pub fn repository_name(&self) -> String {
        format!("{}/{}", self.registry, self.repository)
    }

    /// Returns the host used to contact the registry API. Docker Hub aliases
    /// resolve to `registry-1.docker.io`.
    pub fn api_host(&self) -> &str {
        api_host(&self.registry)
    }

    /// Returns the key used for credential lookup (registry + repository).
    pub fn credentials_key(&self) -> String {
        self.repository_name()
    }
}

fn canonical_registry(registry: &str) -> String {
    let trimmed = registry
        .trim()
        .trim_end_matches('/')
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    match trimmed {
        "" | "docker.io" | "index.docker.io" | "registry-1.docker.io" => "docker.io".to_string(),
        other => other.to_string(),
    }
}

fn api_host(canonical_registry: &str) -> &str {
    match canonical_registry {
        "docker.io" => "registry-1.docker.io",
        other => other,
    }
}

fn split_registry(input: &str) -> (&str, &str) {
    if let Some((first, rest)) = input.split_once('/')
        && (first.contains('.') || first.contains(':') || first.eq_ignore_ascii_case("localhost")) {
            return (first, rest);
        }
    ("docker.io", input)
}

/// A single error entry in a registry API error response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryApiErrorDetail {
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

/// Structured error parsed from a registry HTTP error response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryApiError {
    pub status: u16,
    pub errors: Vec<RegistryApiErrorDetail>,
    pub raw_body: String,
}

impl RegistryApiError {
    /// Returns the primary error code, if the registry sent an `errors` array.
    pub fn primary_code(&self) -> Option<&str> {
        self.errors
            .first()
            .map(|error| error.code.as_str())
            .filter(|code| !code.is_empty())
    }

    /// Classifies image-not-found responses: HTTP 404, `MANIFEST_UNKNOWN` and
    /// `NAME_UNKNOWN`.
    pub fn is_not_found(&self) -> bool {
        if self.status == 404 {
            return true;
        }
        self.errors.iter().any(|error| {
            error.code.eq_ignore_ascii_case("MANIFEST_UNKNOWN")
                || error.code.eq_ignore_ascii_case("NAME_UNKNOWN")
        })
    }

    /// Returns true for authorization failures.
    pub fn is_unauthorized(&self) -> bool {
        if self.status == 401 {
            return true;
        }
        self.errors.iter().any(|error| {
            error.code.eq_ignore_ascii_case("UNAUTHORIZED")
                || error.code.eq_ignore_ascii_case("DENIED")
                || error.code.eq_ignore_ascii_case("ACCESS_DENIED")
        })
    }

    /// Returns a human-readable message preserving the registry's error text.
    pub fn message(&self) -> String {
        if self.errors.is_empty() {
            if self.raw_body.is_empty() {
                let reason = StatusCode::from_u16(self.status)
                    .ok()
                    .and_then(|status| status.canonical_reason())
                    .unwrap_or("unknown status");
                return format!("unexpected HTTP status: {} {reason}", self.status);
            }
            return format!("unexpected HTTP status: {}: {}", self.status, self.raw_body);
        }
        self.errors
            .iter()
            .map(|error| {
                match (error.code.is_empty(), error.message.is_empty()) {
                    (false, false) => format!("{}: {}", error.code, error.message),
                    (false, true) => error.code.clone(),
                    (true, false) => error.message.clone(),
                    (true, true) => format!("HTTP status {}", self.status),
                }
            })
            .collect::<Vec<_>>()
            .join("; ")
    }
}

impl std::fmt::Display for RegistryApiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message())
    }
}

/// Errors returned by the registry client.
#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    /// A structured non-401 error response from the registry.
    #[error("{0}")]
    Api(RegistryApiError),
    /// Authentication failed or credentials were rejected.
    #[error("{0}")]
    Unauthorized(String),
    /// The image reference could not be parsed.
    #[error("invalid reference: {0}")]
    InvalidReference(String),
    /// The registry returned an unexpected or malformed response.
    #[error("invalid registry response: {0}")]
    InvalidResponse(String),
    /// TLS setup failed.
    #[error("TLS configuration: {0}")]
    Tls(String),
    /// Transport-level HTTP error.
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    /// File-system error (certificates, etc.).
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Miscellaneous error message.
    #[error("{0}")]
    Message(String),
}

impl RegistryError {
    /// Classifies image-not-found errors so CLI callers can map them to exit
    /// code 2.
    pub fn is_not_found(&self) -> bool {
        match self {
            Self::Api(error) => error.is_not_found(),
            _ => false,
        }
    }

    /// Returns true for authentication/authorization failures.
    pub fn is_unauthorized(&self) -> bool {
        match self {
            Self::Unauthorized(_) => true,
            Self::Api(error) => error.is_unauthorized(),
            _ => false,
        }
    }

    /// Returns the HTTP status code for API errors.
    pub fn status_code(&self) -> Option<u16> {
        match self {
            Self::Api(error) => Some(error.status),
            _ => None,
        }
    }
}

/// Options for constructing a [`RegistryClient`].
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Credentials for the registry (username/password or identity token).
    pub auth: Option<Credentials>,
    /// Explicit `--registry-token` used directly as a Bearer token.
    pub registry_token: Option<String>,
    /// Whether to verify TLS certificates. When false, HTTPS is tried first
    /// (accepting invalid certificates) and plain HTTP is used as fallback.
    pub tls_verify: bool,
    /// Optional directory containing `*.crt`, `*.cert` and `*.key` files.
    pub cert_dir: Option<std::path::PathBuf>,
    /// Optional path to `containers-tls-details.yaml`.
    pub tls_details: Option<std::path::PathBuf>,
    /// Per-request timeout.
    pub timeout: Option<Duration>,
    /// Number of retries for transient failures.
    pub retry_times: u32,
    /// Fixed retry delay. When `None` or zero, exponential backoff is used.
    pub retry_delay: Option<Duration>,
    /// Optional user-agent prefix (`<prefix> scry/<version>`).
    pub user_agent_prefix: Option<String>,
    /// Extra Accept media types appended to the defaults for manifest pulls.
    pub extra_accept: Vec<String>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            auth: None,
            registry_token: None,
            tls_verify: true,
            cert_dir: None,
            tls_details: None,
            timeout: None,
            retry_times: 0,
            retry_delay: None,
            user_agent_prefix: None,
            extra_accept: Vec::new(),
        }
    }
}

impl ClientConfig {
    /// Creates an anonymous client configuration with default TLS settings.
    pub fn anonymous() -> Self {
        Self::default()
    }

    /// Creates a client configuration using username/password credentials.
    pub fn with_credentials(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            auth: Some(Credentials::new(username, password)),
            ..Self::default()
        }
    }
}

/// Response for a manifest fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestResponse {
    pub bytes: Vec<u8>,
    pub content_type: Option<String>,
    pub digest: Option<String>,
}

/// Response for a manifest HEAD request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestHead {
    pub content_type: Option<String>,
    pub digest: Option<String>,
    pub content_length: Option<u64>,
}

#[derive(Debug, Clone, Default)]
struct Challenge {
    scheme: String,
    params: HashMap<String, String>,
}

#[derive(Debug, Clone)]
struct CachedToken {
    token: String,
    expires_at: Instant,
}

struct Inner {
    registry: String,
    api_host: String,
    config: ClientConfig,
    http: Client,
    user_agent: String,
    base_url: OnceCell<String>,
    challenge: Mutex<Option<Challenge>>,
    tokens: Mutex<HashMap<String, CachedToken>>,
}

/// Async Docker Registry HTTP API v2 client.
#[derive(Clone)]
pub struct RegistryClient {
    inner: Arc<Inner>,
}

impl RegistryClient {
    /// Creates a new client for a registry host (e.g. `quay.io` or
    /// `localhost:5000`).
    pub fn new(registry: &str, config: ClientConfig) -> Result<Self, RegistryError> {
        let trimmed = registry
            .trim()
            .trim_end_matches('/')
            .trim_start_matches("https://")
            .trim_start_matches("http://");
        if trimmed.is_empty() {
            return Err(RegistryError::Message(
                "registry host must not be empty".to_string(),
            ));
        }
        let normalized = canonical_registry(trimmed);
        let host = api_host(&normalized).to_string();

        let version = env!("CARGO_PKG_VERSION");
        let user_agent = match config.user_agent_prefix.as_deref() {
            Some(prefix) if !prefix.trim().is_empty() => format!("{} scry/{version}", prefix.trim()),
            _ => format!("scry/{version}"),
        };

        let mut builder = Client::builder()
            .user_agent(&user_agent)
            .danger_accept_invalid_certs(!config.tls_verify);

        if let Some(timeout) = config.timeout
            && !timeout.is_zero() {
                builder = builder.timeout(timeout).connect_timeout(timeout);
            }

        let tls_details = match config.tls_details.as_deref() {
            Some(path) => Some(
                TlsDetails::load(path).map_err(|error| RegistryError::Tls(error.to_string()))?,
            ),
            None => None,
        };
        if let Some(details) = tls_details
            && let Some(min_version) = details.min_version.as_deref() {
                match min_version {
                    "1.2" => builder = builder.min_tls_version(reqwest::tls::Version::TLS_1_2),
                    "1.3" => builder = builder.min_tls_version(reqwest::tls::Version::TLS_1_3),
                    // Older versions are unsupported by rustls; ignore them
                    // gracefully as required for tls-details.
                    _ => {}
                }
            }
            // cipherSuites and namedGroups are accepted and ignored by the
            // reqwest/rustls backend for now.

        if let Some(cert_dir) = &config.cert_dir {
            builder = apply_cert_dir(builder, cert_dir)?;
        }

        let http = builder.build().map_err(RegistryError::Http)?;

        Ok(Self {
            inner: Arc::new(Inner {
                registry: normalized,
                api_host: host,
                config,
                http,
                user_agent,
                base_url: OnceCell::new(),
                challenge: Mutex::new(None),
                tokens: Mutex::new(HashMap::new()),
            }),
        })
    }

    /// Creates a client for a parsed image reference's registry.
    pub fn for_reference(
        reference: &ImageReference,
        config: ClientConfig,
    ) -> Result<Self, RegistryError> {
        Self::new(&reference.registry, config)
    }

    /// Returns the canonical registry identifier.
    pub fn registry(&self) -> &str {
        &self.inner.registry
    }

    /// Returns the API host (Docker Hub resolves to `registry-1.docker.io`).
    pub fn api_host(&self) -> &str {
        &self.inner.api_host
    }

    /// Returns the user-agent string used by this client.
    pub fn user_agent(&self) -> &str {
        &self.inner.user_agent
    }

    async fn resolve_base_url(&self) -> Result<String, RegistryError> {
        self.inner
            .base_url
            .get_or_try_init(|| async {
                let https = format!("https://{}", self.inner.api_host);
                match self.probe_scheme(&https).await {
                    Ok(()) => Ok(https),
                    Err(https_error) => {
                        if !self.inner.config.tls_verify {
                            let http = format!("http://{}", self.inner.api_host);
                            match self.probe_scheme(&http).await {
                                Ok(()) => Ok(http),
                                Err(http_error) => Err(RegistryError::Message(format!(
                                    "pinging container registry {}: {https_error}; HTTP fallback: {http_error}",
                                    self.inner.registry
                                ))),
                            }
                        } else {
                            Err(RegistryError::Message(format!(
                                "pinging container registry {}: {https_error}",
                                self.inner.registry
                            )))
                        }
                    }
                }
            })
            .await
            .cloned()
    }

    async fn probe_scheme(&self, base: &str) -> Result<(), RegistryError> {
        let url = format!("{base}/v2/");
        let response = self.inner.http.get(&url).send().await?;
        let status = response.status();
        if status == StatusCode::OK || status == StatusCode::UNAUTHORIZED {
            if status == StatusCode::UNAUTHORIZED {
                let challenges = parse_www_authenticate_headers(response.headers());
                if let Some(challenge) = select_challenge(&challenges, self.has_credentials()) {
                    *self.inner.challenge.lock().await = Some(challenge);
                }
            }
            return Ok(());
        }
        Err(RegistryError::Message(format!(
            "received unexpected HTTP status: {status}"
        )))
    }

    fn has_credentials(&self) -> bool {
        self.inner.config.auth.as_ref().is_some_and(|credentials| {
            !(credentials.username.is_empty() && credentials.password.is_empty())
                || credentials
                    .identity_token
                    .as_deref()
                    .is_some_and(|token| !token.is_empty())
        })
    }

    /// Builds a full API URL once the scheme has been resolved.
    pub async fn api_url(&self, path: &str) -> Result<String, RegistryError> {
        let base = self.resolve_base_url().await?;
        if path.starts_with('/') {
            Ok(format!("{base}{path}"))
        } else {
            Ok(format!("{base}/{path}"))
        }
    }

    /// Validates credentials against `/v2/` and returns success on HTTP 200.
    pub async fn check_auth(&self) -> Result<(), RegistryError> {
        let url = self.api_url("/v2/").await?;
        let response = self
            .send_request(Method::GET, &url, None, Vec::new(), None)
            .await?;
        if response.status() == StatusCode::OK {
            Ok(())
        } else {
            Err(self.response_error(response).await)
        }
    }

    /// Alias for [`RegistryClient::check_auth`].
    pub async fn ping(&self) -> Result<(), RegistryError> {
        self.check_auth().await
    }

    /// Fetches a manifest by tag or digest.
    pub async fn get_manifest(
        &self,
        repository: &str,
        reference: &str,
        accepts: &[String],
    ) -> Result<ManifestResponse, RegistryError> {
        let path = format!("/v2/{repository}/manifests/{reference}");
        let url = self.api_url(&path).await?;
        let accept_header = if accepts.is_empty() {
            default_manifest_accepts().join(", ")
        } else {
            accepts.join(", ")
        };
        let headers = vec![(ACCEPT.as_str().to_string(), accept_header)];
        let response = self
            .send_request(
                Method::GET,
                &url,
                Some((repository, "pull")),
                headers,
                None,
            )
            .await?;
        if response.status() != StatusCode::OK {
            return Err(self.response_error(response).await);
        }
        let content_type = header_string(response.headers(), CONTENT_TYPE.as_str());
        let digest = header_string(response.headers(), "docker-content-digest");
        let bytes = response.bytes().await?.to_vec();
        Ok(ManifestResponse {
            bytes,
            content_type,
            digest,
        })
    }

    /// Fetches a manifest for a parsed image reference, using the default
    /// Accept list plus extra caller-provided media types.
    pub async fn pull_manifest(
        &self,
        reference: &ImageReference,
        extra_accept: &[String],
    ) -> Result<ManifestResponse, RegistryError> {
        let accepts = manifest_accepts(extra_accept);
        self.get_manifest(&reference.repository, &reference.reference(), &accepts)
            .await
    }

    /// Sends a HEAD request for a manifest.
    pub async fn head_manifest(
        &self,
        repository: &str,
        reference: &str,
        accepts: &[String],
    ) -> Result<Option<ManifestHead>, RegistryError> {
        let path = format!("/v2/{repository}/manifests/{reference}");
        let url = self.api_url(&path).await?;
        let accept_header = if accepts.is_empty() {
            default_manifest_accepts().join(", ")
        } else {
            accepts.join(", ")
        };
        let headers = vec![(ACCEPT.as_str().to_string(), accept_header)];
        let response = self
            .send_request(
                Method::HEAD,
                &url,
                Some((repository, "pull")),
                headers,
                None,
            )
            .await?;
        match response.status().as_u16() {
            200 => {
                let content_type = header_string(response.headers(), CONTENT_TYPE.as_str());
                let digest = header_string(response.headers(), "docker-content-digest");
                let content_length = header_string(response.headers(), "content-length")
                    .and_then(|value| value.parse::<u64>().ok());
                Ok(Some(ManifestHead {
                    content_type,
                    digest,
                    content_length,
                }))
            }
            404 => Ok(None),
            _ => Err(self.response_error(response).await),
        }
    }

    /// Downloads a blob as raw bytes.
    pub async fn get_blob(
        &self,
        repository: &str,
        digest: &str,
    ) -> Result<Vec<u8>, RegistryError> {
        self.get_blob_inner(repository, digest, false).await
    }

    /// Downloads a blob and verifies its content against the digest.
    pub async fn get_blob_verified(
        &self,
        repository: &str,
        digest: &str,
    ) -> Result<Vec<u8>, RegistryError> {
        self.get_blob_inner(repository, digest, true).await
    }

    /// Downloads a blob for a parsed image reference.
    pub async fn pull_blob(
        &self,
        reference: &ImageReference,
        digest: &str,
    ) -> Result<Vec<u8>, RegistryError> {
        self.get_blob(&reference.repository, digest).await
    }

    async fn get_blob_inner(
        &self,
        repository: &str,
        digest: &str,
        verify: bool,
    ) -> Result<Vec<u8>, RegistryError> {
        let path = format!("/v2/{repository}/blobs/{digest}");
        let url = self.api_url(&path).await?;
        let response = self
            .send_request(
                Method::GET,
                &url,
                Some((repository, "pull")),
                Vec::new(),
                None,
            )
            .await?;
        if response.status() != StatusCode::OK {
            return Err(self.response_error(response).await);
        }
        let bytes = response.bytes().await?.to_vec();
        if verify {
            verify_digest(digest, &bytes)?;
        }
        Ok(bytes)
    }

    /// Checks whether a blob exists using HEAD.
    pub async fn head_blob(
        &self,
        repository: &str,
        digest: &str,
    ) -> Result<bool, RegistryError> {
        let path = format!("/v2/{repository}/blobs/{digest}");
        let url = self.api_url(&path).await?;
        let response = self
            .send_request(
                Method::HEAD,
                &url,
                Some((repository, "pull")),
                Vec::new(),
                None,
            )
            .await?;
        match response.status().as_u16() {
            200 => Ok(true),
            404 => Ok(false),
            _ => Err(self.response_error(response).await),
        }
    }

    /// Alias for [`RegistryClient::head_blob`] returning whether the blob
    /// already exists in the repository.
    pub async fn blob_exists(
        &self,
        repository: &str,
        digest: &str,
    ) -> Result<bool, RegistryError> {
        self.head_blob(repository, digest).await
    }

    /// Lists all tags in a repository, following `Link: <...>; rel="next"`
    /// pagination headers.
    pub async fn list_tags(&self, repository: &str) -> Result<Vec<String>, RegistryError> {
        let mut next_url = self
            .api_url(&format!("/v2/{repository}/tags/list"))
            .await?;
        let mut all_tags = Vec::new();
        let mut pages = 0usize;
        loop {
            pages += 1;
            if pages > 10_000 {
                return Err(RegistryError::InvalidResponse(
                    "too many tag list pagination pages".to_string(),
                ));
            }
            let response = self
                .send_request(
                    Method::GET,
                    &next_url,
                    Some((repository, "pull")),
                    Vec::new(),
                    None,
                )
                .await?;
            if response.status() != StatusCode::OK {
                return Err(self.response_error(response).await);
            }
            let next_link = header_link_next(response.headers());
            let bytes = response.bytes().await?.to_vec();
            let page: TagsResponse = serde_json::from_slice(&bytes).map_err(|error| {
                RegistryError::InvalidResponse(format!("decoding tags list: {error}"))
            })?;
            if let Some(tags) = page.tags {
                all_tags.extend(tags);
            }
            match next_link {
                Some(link) => {
                    next_url = resolve_next_url(&next_url, &link)?;
                }
                None => break,
            }
        }
        Ok(all_tags)
    }

    /// Deletes a manifest by tag or digest. When given a tag, the manifest is
    /// fetched first to compute its digest (matching skopeo's delete flow).
    pub async fn delete_manifest(
        &self,
        repository: &str,
        reference: &str,
    ) -> Result<(), RegistryError> {
        let digest = if reference.contains(':') {
            reference.to_string()
        } else {
            let manifest = self
                .get_manifest(repository, reference, &default_manifest_accepts())
                .await?;
            sha256_prefixed(&manifest.bytes)
        };
        let path = format!("/v2/{repository}/manifests/{digest}");
        let url = self.api_url(&path).await?;
        let headers = vec![(
            ACCEPT.as_str().to_string(),
            DOCKER_MANIFEST_V2_MEDIA_TYPE.to_string(),
        )];
        let response = self
            .send_request(
                Method::DELETE,
                &url,
                Some((repository, "*")),
                headers,
                None,
            )
            .await?;
        match response.status().as_u16() {
            200 | 202 | 204 => Ok(()),
            _ => Err(self.response_error(response).await),
        }
    }

    /// Deletes a manifest for a parsed image reference.
    pub async fn delete_image(&self, reference: &ImageReference) -> Result<(), RegistryError> {
        self.delete_manifest(&reference.repository, &reference.reference())
            .await
    }

    /// Uploads a blob if it does not already exist. Checks with HEAD first
    /// (the `--dest-precompute-digests` semantics are compatible: an already
    /// present blob is reused without uploading). Returns `Ok(true)` when an
    /// upload was performed and `Ok(false)` when the blob was already present.
    pub async fn push_blob(
        &self,
        repository: &str,
        digest: &str,
        data: &[u8],
    ) -> Result<bool, RegistryError> {
        if self.head_blob(repository, digest).await? {
            return Ok(false);
        }
        let upload_path = format!("/v2/{repository}/blobs/uploads/");
        let upload_url = self.api_url(&upload_path).await?;
        let response = self
            .send_request(
                Method::POST,
                &upload_url,
                Some((repository, "pull,push")),
                Vec::new(),
                None,
            )
            .await?;
        if response.status() != StatusCode::ACCEPTED {
            return Err(self.response_error(response).await);
        }
        let location = header_string(response.headers(), LOCATION.as_str()).ok_or_else(|| {
            RegistryError::InvalidResponse("blob upload response missing Location header".to_string())
        })?;
        let mut upload_location = resolve_location(&upload_url, &location)?;

        // PATCH the full blob body, then finalize with PUT ?digest=...
        // (the same sequence used by containers/image).
        let patch_headers = vec![(
            CONTENT_TYPE.as_str().to_string(),
            "application/octet-stream".to_string(),
        )];
        let patch_response = self
            .send_request(
                Method::PATCH,
                upload_location.as_str(),
                Some((repository, "pull,push")),
                patch_headers.clone(),
                Some(data.to_vec()),
            )
            .await?;
        let patch_status = patch_response.status().as_u16();
        if patch_status == 405 {
            // Some minimal registries only implement monolithic PUT.
            return self
                .finish_monolithic_upload(upload_location.as_str(), repository, digest, data)
                .await
                .map(|()| true);
        }
        if patch_status != 202 && !(200..300).contains(&patch_status) {
            return Err(self.response_error(patch_response).await);
        }
        if let Some(next_location) = header_string(patch_response.headers(), LOCATION.as_str()) {
            upload_location = resolve_location(upload_location.as_str(), &next_location)?;
        }

        let put_url = with_digest_query(&upload_location, digest)?;
        let put_headers = vec![(
            CONTENT_TYPE.as_str().to_string(),
            "application/octet-stream".to_string(),
        )];
        let put_response = self
            .send_request(
                Method::PUT,
                &put_url,
                Some((repository, "pull,push")),
                put_headers,
                None,
            )
            .await?;
        if put_response.status() != StatusCode::CREATED {
            return Err(self.response_error(put_response).await);
        }
        Ok(true)
    }

    async fn finish_monolithic_upload(
        &self,
        upload_location: &str,
        repository: &str,
        digest: &str,
        data: &[u8],
    ) -> Result<(), RegistryError> {
        let upload_url = reqwest::Url::parse(upload_location).map_err(|error| {
            RegistryError::InvalidResponse(format!(
                "invalid upload location {upload_location:?}: {error}"
            ))
        })?;
        let put_url = with_digest_query(&upload_url, digest)?;
        let headers = vec![(
            CONTENT_TYPE.as_str().to_string(),
            "application/octet-stream".to_string(),
        )];
        let response = self
            .send_request(
                Method::PUT,
                &put_url,
                Some((repository, "pull,push")),
                headers,
                Some(data.to_vec()),
            )
            .await?;
        if response.status() != StatusCode::CREATED {
            return Err(self.response_error(response).await);
        }
        Ok(())
    }

    /// Uploads a manifest (single image or multi-arch index) as raw bytes
    /// with the supplied Content-Type.
    pub async fn push_manifest(
        &self,
        repository: &str,
        reference: &str,
        media_type: &str,
        data: &[u8],
    ) -> Result<(), RegistryError> {
        if media_type.is_empty() {
            return Err(RegistryError::Message(
                "manifest media type must not be empty".to_string(),
            ));
        }
        let path = format!("/v2/{repository}/manifests/{reference}");
        let url = self.api_url(&path).await?;
        let headers = vec![(
            CONTENT_TYPE.as_str().to_string(),
            media_type.to_string(),
        )];
        let response = self
            .send_request(
                Method::PUT,
                &url,
                Some((repository, "pull,push")),
                headers,
                Some(data.to_vec()),
            )
            .await?;
        match response.status().as_u16() {
            200 | 201 => Ok(()),
            _ => Err(self.response_error(response).await),
        }
    }

    // ------------------------------------------------------------------
    // Authentication and HTTP plumbing
    // ------------------------------------------------------------------

    async fn preemptive_authorization(&self, scope: Option<&str>) -> Option<String> {
        if let Some(token) = &self.inner.config.registry_token {
            return Some(format!("Bearer {token}"));
        }
        let challenge = self.inner.challenge.lock().await.clone()?;
        match challenge.scheme.as_str() {
            "basic" => {
                let credentials = self.inner.config.auth.as_ref()?;
                if credentials.username.is_empty() && credentials.password.is_empty() {
                    return None;
                }
                let encoded =
                    BASE64.encode(format!("{}:{}", credentials.username, credentials.password));
                Some(format!("Basic {encoded}"))
            }
            "bearer" => {
                let cached = self.cached_token(&challenge, scope).await?;
                Some(format!("Bearer {cached}"))
            }
            _ => None,
        }
    }

    fn token_cache_key(challenge: &Challenge, scopes: &[String]) -> String {
        let realm = challenge.params.get("realm").map(String::as_str).unwrap_or("");
        let service = challenge.params.get("service").map(String::as_str).unwrap_or("");
        format!("{realm}|{service}|{}", scopes.join(" "))
    }

    fn combined_scopes(challenge: &Challenge, scope: Option<&str>) -> Vec<String> {
        let mut scopes = Vec::new();
        if let Some(scope) = scope
            && !scope.is_empty() {
                scopes.push(scope.to_string());
            }
        if let Some(header_scope) = challenge.params.get("scope")
            && !header_scope.is_empty() && !scopes.iter().any(|item| item == header_scope) {
                scopes.push(header_scope.clone());
            }
        scopes
    }

    async fn cached_token(&self, challenge: &Challenge, scope: Option<&str>) -> Option<String> {
        let scopes = Self::combined_scopes(challenge, scope);
        let key = Self::token_cache_key(challenge, &scopes);
        let mut tokens = self.inner.tokens.lock().await;
        if let Some(cached) = tokens.get(&key) {
            if Instant::now() < cached.expires_at {
                return Some(cached.token.clone());
            }
            tokens.remove(&key);
        }
        None
    }

    async fn send_request(
        &self,
        method: Method,
        url: &str,
        scope: Option<(&str, &str)>,
        mut headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Result<reqwest::Response, RegistryError> {
        let scope_string = scope.map(|(repo, actions)| format!("repository:{repo}:{actions}"));
        let mut used_preemptive = false;
        if let Some(authorization) = self.preemptive_authorization(scope_string.as_deref()).await {
            headers.push((AUTHORIZATION.as_str().to_string(), authorization));
            used_preemptive = true;
        }

        let response = self
            .send_with_retries(&method, url, &headers, &body)
            .await?;
        if response.status() != StatusCode::UNAUTHORIZED {
            return Ok(response);
        }

        // An explicit registry token is final: do not try to fetch another.
        if self.inner.config.registry_token.is_some() {
            return Err(self.response_error(response).await);
        }

        let mut challenges = parse_www_authenticate_headers(response.headers());
        if challenges.is_empty()
            && let Some(cached) = self.inner.challenge.lock().await.clone() {
                challenges.push(cached);
            }
        let challenge = select_challenge(&challenges, self.has_credentials());
        let Some(challenge) = challenge else {
            return Err(self.response_error(response).await);
        };
        *self.inner.challenge.lock().await = Some(challenge.clone());

        let authorization = match challenge.scheme.as_str() {
            "basic" => {
                let Some(credentials) = self.inner.config.auth.as_ref() else {
                    return Err(self.response_error(response).await);
                };
                if credentials.username.is_empty() && credentials.password.is_empty() {
                    return Err(self.response_error(response).await);
                }
                let encoded =
                    BASE64.encode(format!("{}:{}", credentials.username, credentials.password));
                format!("Basic {encoded}")
            }
            "bearer" => {
                // If a cached token was rejected, force a fresh token.
                let force_refresh = used_preemptive;
                let token = self
                    .obtain_bearer_token(
                        &challenge,
                        scope_string.as_deref(),
                        force_refresh,
                    )
                    .await
                    .map_err(|error| match error {
                        RegistryError::Api(api_error) if api_error.status == 401 => {
                            RegistryError::Unauthorized(api_error.message())
                        }
                        other => other,
                    })?;
                format!("Bearer {token}")
            }
            _ => return Err(self.response_error(response).await),
        };

        let mut retry_headers = headers;
        retry_headers.retain(|(name, _)| !name.eq_ignore_ascii_case(AUTHORIZATION.as_str()));
        retry_headers.push((AUTHORIZATION.as_str().to_string(), authorization));
        let retry_response = self
            .send_with_retries(&method, url, &retry_headers, &body)
            .await?;
        if retry_response.status() == StatusCode::UNAUTHORIZED {
            return Err(self.response_error(retry_response).await);
        }
        Ok(retry_response)
    }

    async fn send_with_retries(
        &self,
        method: &Method,
        url: &str,
        headers: &[(String, String)],
        body: &Option<Vec<u8>>,
    ) -> Result<reqwest::Response, RegistryError> {
        let mut attempt: u32 = 0;
        loop {
            let mut request = self.inner.http.request(method.clone(), url);
            for (name, value) in headers {
                request = request.header(name.as_str(), value.as_str());
            }
            if let Some(body) = body {
                request = request.body(body.clone());
            }
            let result = request.send().await;
            match result {
                Ok(response) => {
                    if is_retryable_status(response.status())
                        && attempt < self.inner.config.retry_times
                    {
                        drop(response);
                        wait_before_retry(attempt, self.inner.config.retry_delay).await;
                        attempt += 1;
                        continue;
                    }
                    return Ok(response);
                }
                Err(error) => {
                    if is_retryable_transport_error(&error)
                        && attempt < self.inner.config.retry_times
                    {
                        wait_before_retry(attempt, self.inner.config.retry_delay).await;
                        attempt += 1;
                        continue;
                    }
                    return Err(RegistryError::Http(error));
                }
            }
        }
    }

    async fn obtain_bearer_token(
        &self,
        challenge: &Challenge,
        scope: Option<&str>,
        force_refresh: bool,
    ) -> Result<String, RegistryError> {
        if let Some(token) = &self.inner.config.registry_token {
            return Ok(token.clone());
        }
        let realm = challenge
            .params
            .get("realm")
            .filter(|realm| !realm.is_empty())
            .ok_or_else(|| {
                RegistryError::InvalidResponse("missing realm in bearer auth challenge".to_string())
            })?;
        let service = challenge
            .params
            .get("service")
            .map(String::as_str)
            .unwrap_or("");
        let scopes = Self::combined_scopes(challenge, scope);
        let cache_key = Self::token_cache_key(challenge, &scopes);

        if !force_refresh
            && let Some(cached) = self.cached_token(challenge, scope).await {
                return Ok(cached);
            }

        let credentials = self.inner.config.auth.as_ref();
        let identity_token = credentials
            .and_then(|credentials| credentials.identity_token.as_deref())
            .filter(|token| !token.is_empty());

        let (method, url, request_headers, request_body) = if let Some(identity_token) =
            identity_token
        {
            let mut pairs = vec![
                ("grant_type", "refresh_token".to_string()),
                ("refresh_token", identity_token.to_string()),
                ("client_id", "containers/image".to_string()),
            ];
            if !service.is_empty() {
                pairs.push(("service", service.to_string()));
            }
            for scope in &scopes {
                pairs.push(("scope", scope.clone()));
            }
            let body = form_urlencode(&pairs);
            (
                Method::POST,
                realm.to_string(),
                vec![(
                    CONTENT_TYPE.as_str().to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                )],
                Some(body.into_bytes()),
            )
        } else {
            let mut url = reqwest::Url::parse(realm)
                .map_err(|error| RegistryError::InvalidResponse(format!("invalid token realm {realm:?}: {error}")))?;
            {
                let mut query = url.query_pairs_mut();
                if let Some(credentials) = credentials
                    && !credentials.username.is_empty() {
                        query.append_pair("account", &credentials.username);
                    }
                if !service.is_empty() {
                    query.append_pair("service", service);
                }
                for scope in &scopes {
                    query.append_pair("scope", scope);
                }
            }
            let mut headers = Vec::new();
            if let Some(credentials) = credentials
                && !credentials.username.is_empty() && !credentials.password.is_empty() {
                    let encoded = BASE64.encode(format!(
                        "{}:{}",
                        credentials.username, credentials.password
                    ));
                    headers.push((
                        AUTHORIZATION.as_str().to_string(),
                        format!("Basic {encoded}"),
                    ));
                }
            (Method::GET, url.to_string(), headers, None)
        };

        let response = self
            .send_with_retries(&method, &url, &request_headers, &request_body)
            .await?;
        let status = response.status();
        let body = response.bytes().await?.to_vec();
        if status != StatusCode::OK {
            let api_error = parse_registry_error(status.as_u16(), &body);
            if status == StatusCode::UNAUTHORIZED {
                return Err(RegistryError::Unauthorized(format!(
                    "unable to retrieve auth token: invalid username/password: {}",
                    api_error.message()
                )));
            }
            return Err(RegistryError::Api(api_error));
        }

        let token_response: TokenResponse = serde_json::from_slice(&body)
            .map_err(|error| RegistryError::InvalidResponse(format!("decoding bearer token: {error}")))?;
        let token = token_response
            .token
            .filter(|token| !token.is_empty())
            .or_else(|| {
                token_response
                    .access_token
                    .filter(|token| !token.is_empty())
            })
            .ok_or_else(|| {
                RegistryError::InvalidResponse("bearer token response missing token".to_string())
            })?;
        let lifetime = token_response.expires_in.unwrap_or(60).max(60) as u64;
        let expires_at = Instant::now() + Duration::from_secs(lifetime);
        self.inner.tokens.lock().await.insert(
            cache_key,
            CachedToken {
                token: token.clone(),
                expires_at,
            },
        );
        Ok(token)
    }

    async fn response_error(&self, response: reqwest::Response) -> RegistryError {
        let status = response.status();
        let body = response
            .bytes()
            .await
            .map(|bytes| bytes.to_vec())
            .unwrap_or_default();
        let api_error = parse_registry_error(status.as_u16(), &body);
        if status == StatusCode::UNAUTHORIZED {
            return RegistryError::Unauthorized(api_error.message());
        }
        RegistryError::Api(api_error)
    }
}

fn apply_cert_dir(
    mut builder: reqwest::ClientBuilder,
    cert_dir: &Path,
) -> Result<reqwest::ClientBuilder, RegistryError> {
    if !cert_dir.is_dir() {
        return Err(RegistryError::Tls(format!(
            "certificate directory {} does not exist or is not a directory",
            cert_dir.display()
        )));
    }
    let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(cert_dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for path in entries {
        if !path.is_file() {
            continue;
        }
        let extension = path
            .extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or("");
        match extension {
            "crt" => {
                let data = std::fs::read(&path)?;
                let certificate = reqwest::Certificate::from_pem(&data)
                    .or_else(|_| reqwest::Certificate::from_der(&data))
                    .map_err(|error| {
                        RegistryError::Tls(format!(
                            "loading CA certificate {}: {error}",
                            path.display()
                        ))
                    })?;
                builder = builder.add_root_certificate(certificate);
            }
            "cert" => {
                let key_path = path.with_extension("key");
                if !key_path.is_file() {
                    continue;
                }
                let mut pem = std::fs::read(&path)?;
                pem.push(b'\n');
                pem.extend_from_slice(&std::fs::read(&key_path)?);
                let identity = reqwest::Identity::from_pem(&pem).map_err(|error| {
                    RegistryError::Tls(format!(
                        "loading client certificate {}: {error}",
                        path.display()
                    ))
                })?;
                builder = builder.identity(identity);
            }
            _ => {}
        }
    }
    Ok(builder)
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    expires_in: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct TagsResponse {
    #[serde(default)]
    tags: Option<Vec<String>>,
}

/// Parses a Docker registry JSON error response body.
pub fn parse_registry_error(status: u16, body: &[u8]) -> RegistryApiError {
    let raw_body = String::from_utf8_lossy(body).trim().to_string();
    let mut errors = Vec::new();
    if let Ok(value) = serde_json::from_slice::<Value>(body) {
        if let Some(error_array) = value.get("errors").and_then(Value::as_array) {
            for entry in error_array {
                let code = entry
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let message = entry
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let detail = entry.get("detail").cloned();
                errors.push(RegistryApiErrorDetail {
                    code,
                    message,
                    detail,
                });
            }
        } else if let Some(details) = value.get("detail").and_then(Value::as_str) {
            errors.push(RegistryApiErrorDetail {
                code: String::new(),
                message: details.to_string(),
                detail: None,
            });
        } else if let Some(message) = value.get("message").and_then(Value::as_str) {
            errors.push(RegistryApiErrorDetail {
                code: String::new(),
                message: message.to_string(),
                detail: None,
            });
        }
    }
    RegistryApiError {
        status,
        errors,
        raw_body,
    }
}

fn select_challenge(challenges: &[Challenge], has_credentials: bool) -> Option<Challenge> {
    // Prefer Bearer when no credentials are available and the server offers
    // both Basic and Bearer (Basic cannot succeed anonymously).
    for challenge in challenges {
        if challenge.scheme == "bearer" {
            return Some(challenge.clone());
        }
    }
    for challenge in challenges {
        if challenge.scheme == "basic"
            && (has_credentials || challenges.len() == 1) {
                return Some(challenge.clone());
            }
    }
    challenges
        .iter()
        .find(|challenge| matches!(challenge.scheme.as_str(), "basic" | "bearer"))
        .cloned()
}

fn parse_www_authenticate_headers(headers: &HeaderMap) -> Vec<Challenge> {
    let mut challenges = Vec::new();
    for value in headers.get_all(WWW_AUTHENTICATE).iter() {
        if let Ok(text) = value.to_str() {
            challenges.extend(parse_www_authenticate(text));
        }
    }
    challenges
}

fn parse_www_authenticate(header: &str) -> Vec<Challenge> {
    let bytes = header.as_bytes();
    let mut index = 0usize;
    let mut challenges = Vec::new();

    let skip_spaces = |index: &mut usize| {
        while *index < bytes.len() && bytes[*index].is_ascii_whitespace() {
            *index += 1;
        }
    };
    let is_token = |byte: u8| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    };

    while index < bytes.len() {
        while index < bytes.len() && (bytes[index].is_ascii_whitespace() || bytes[index] == b',') {
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }
        let scheme_start = index;
        while index < bytes.len() && is_token(bytes[index]) {
            index += 1;
        }
        if scheme_start == index {
            index += 1;
            continue;
        }
        let scheme = header[scheme_start..index].to_ascii_lowercase();
        let mut params = HashMap::new();
        loop {
            skip_spaces(&mut index);
            if index >= bytes.len() {
                break;
            }
            if bytes[index] == b',' {
                index += 1;
                skip_spaces(&mut index);
                if index >= bytes.len() {
                    break;
                }
                // Determine whether the next item is another auth-param of
                // this challenge or a new challenge scheme.
                let lookahead_start = index;
                let mut lookahead = index;
                while lookahead < bytes.len() && is_token(bytes[lookahead]) {
                    lookahead += 1;
                }
                let mut after = lookahead;
                while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                    after += 1;
                }
                if lookahead > lookahead_start && after < bytes.len() && bytes[after] == b'=' {
                    index = lookahead_start;
                } else {
                    break;
                }
            }
            let key_start = index;
            while index < bytes.len() && is_token(bytes[index]) {
                index += 1;
            }
            if key_start == index {
                break;
            }
            let key = header[key_start..index].to_ascii_lowercase();
            skip_spaces(&mut index);
            if index >= bytes.len() || bytes[index] != b'=' {
                break;
            }
            index += 1;
            skip_spaces(&mut index);
            if index >= bytes.len() {
                break;
            }
            let value = if bytes[index] == b'"' {
                index += 1;
                let mut value = String::new();
                while index < bytes.len() {
                    let byte = bytes[index];
                    index += 1;
                    if byte == b'"' {
                        break;
                    }
                    if byte == b'\\' && index < bytes.len() {
                        let escaped = bytes[index];
                        index += 1;
                        value.push(escaped as char);
                    } else {
                        value.push(byte as char);
                    }
                }
                value
            } else {
                let value_start = index;
                while index < bytes.len()
                    && !bytes[index].is_ascii_whitespace()
                    && bytes[index] != b','
                {
                    index += 1;
                }
                header[value_start..index].to_string()
            };
            params.insert(key, value);
        }
        challenges.push(Challenge { scheme, params });
    }
    challenges
}

fn header_string(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

fn header_link_next(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(reqwest::header::LINK).iter() {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for part in text.split(',') {
            let mut segments = part.split(';');
            let Some(target) = segments.next() else {
                continue;
            };
            let target = target.trim();
            if !(target.starts_with('<') && target.ends_with('>')) {
                continue;
            }
            let is_next = segments.any(|segment| {
                let segment = segment.trim();
                let Some((key, value)) = segment.split_once('=') else {
                    return false;
                };
                key.trim().eq_ignore_ascii_case("rel")
                    && value
                        .trim()
                        .trim_matches('"')
                        .split_whitespace()
                        .any(|rel| rel.eq_ignore_ascii_case("next"))
            });
            if is_next {
                return Some(target[1..target.len() - 1].to_string());
            }
        }
    }
    None
}

fn resolve_next_url(current: &str, link: &str) -> Result<String, RegistryError> {
    let parsed = reqwest::Url::parse(current).map_err(|error| {
        RegistryError::InvalidResponse(format!("invalid current pagination URL: {error}"))
    })?;
    parsed
        .join(link)
        .map(|url| url.to_string())
        .map_err(|error| {
            RegistryError::InvalidResponse(format!("invalid pagination link {link:?}: {error}"))
        })
}

fn resolve_location(current: &str, location: &str) -> Result<reqwest::Url, RegistryError> {
    if let Ok(url) = reqwest::Url::parse(location) {
        return Ok(url);
    }
    let base = reqwest::Url::parse(current).map_err(|error| {
        RegistryError::InvalidResponse(format!("invalid request URL {current:?}: {error}"))
    })?;
    base.join(location).map_err(|error| {
        RegistryError::InvalidResponse(format!(
            "invalid upload location {location:?}: {error}"
        ))
    })
}

fn with_digest_query(url: &reqwest::Url, digest: &str) -> Result<String, RegistryError> {
    let mut url = url.clone();
    url.query_pairs_mut().append_pair("digest", digest);
    Ok(url.to_string())
}

fn form_urlencode(pairs: &[(&str, String)]) -> String {
    fn encode_component(value: &str) -> String {
        let mut out = String::new();
        for byte in value.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(byte as char);
                }
                b' ' => out.push('+'),
                _ => {
                    out.push('%');
                    out.push_str(&format!("{byte:02X}"));
                }
            }
        }
        out
    }
    pairs
        .iter()
        .map(|(key, value)| format!("{}={}", encode_component(key), encode_component(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn is_retryable_status(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS || (500..=504).contains(&status.as_u16())
}

fn is_retryable_transport_error(error: &reqwest::Error) -> bool {
    error.is_timeout() || error.is_connect() || error.is_request() || error.is_body()
}

async fn wait_before_retry(attempt: u32, fixed_delay: Option<Duration>) {
    let delay = match fixed_delay {
        Some(delay) if !delay.is_zero() => delay,
        _ => {
            let seconds = 1u64.checked_shl(attempt.min(5)).unwrap_or(32);
            Duration::from_secs(seconds.min(30))
        }
    };
    tokio::time::sleep(delay).await;
}

/// Computes the `sha256:<hex>` digest of a byte slice.
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("sha256:{}", hex::encode(digest))
}

/// Verifies bytes against a `sha256:` or `sha512:` digest.
pub fn verify_digest(digest: &str, bytes: &[u8]) -> Result<(), RegistryError> {
    let Some((algorithm, expected)) = digest.split_once(':') else {
        return Err(RegistryError::InvalidResponse(format!(
            "invalid digest {digest:?}"
        )));
    };
    let actual = match algorithm {
        "sha256" => hex::encode(Sha256::digest(bytes)),
        "sha512" => hex::encode(Sha512::digest(bytes)),
        other => {
            return Err(RegistryError::InvalidResponse(format!(
                "unsupported digest algorithm {other:?}"
            )));
        }
    };
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(RegistryError::InvalidResponse(format!(
            "digest mismatch: expected {digest}, got {algorithm}:{actual}"
        )))
    }
}
