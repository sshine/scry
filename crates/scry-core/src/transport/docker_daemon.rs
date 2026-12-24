//! `docker-daemon:` transport backed by the Docker Engine HTTP API.
//!
//! Sources call `GET /images/{name}/get` (via `/images/get?names=...`) to
//! download a `docker save` archive and decode it with the existing
//! [`crate::transport::docker_archive`] reader.
//!
//! Destinations collect blobs and a manifest, write a `docker save` tar via
//! the existing docker-archive writer, and upload it with
//! `POST /images/load?quiet=1`.
//!
//! Supported daemon hosts:
//! - `unix:///path/to/docker.sock` (default `/var/run/docker.sock`)
//! - `tcp://host:port` (TLS, matching the Docker CLI)
//! - `http://host:port` (plain HTTP)
//! - `https://host:port` (TLS)

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use reqwest::header::CONTENT_TYPE;
use serde_json::Value;
use tokio::sync::OnceCell;

use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::manifest::RawManifest;
use crate::reference::{ImageReference, ReferenceSpec};
use crate::transport::docker_archive::{DockerArchiveDestination, DockerArchiveSource};
use crate::transport::{DesiredCompression, ImageDestination, ImageSource, SystemContext};

const DEFAULT_DOCKER_HOST: &str = "unix:///var/run/docker.sock";

fn temp_path(prefix: &str, suffix: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    std::env::temp_dir().join(format!(
        "{prefix}-{}-{}{suffix}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

fn split_authority_and_base_path(rest: &str) -> (&str, &str) {
    match rest.split_once('/') {
        Some((authority, _)) => (authority, &rest[authority.len()..]),
        None => (rest, ""),
    }
}

struct DaemonClient {
    http: reqwest::Client,
    base_url: String,
    api_version: OnceCell<Option<String>>,
}

impl DaemonClient {
    fn new(sys: &SystemContext) -> Result<Self> {
        let host = sys
            .docker_daemon_host
            .clone()
            .unwrap_or_else(|| DEFAULT_DOCKER_HOST.to_string());
        let (http, base_url) = build_http_client(&host, sys)?;
        Ok(Self {
            http,
            base_url,
            api_version: OnceCell::new(),
        })
    }

    async fn detect_api_version(&self) -> Option<String> {
        let url = format!("{}/_ping", self.base_url.trim_end_matches('/'));
        let response = self.http.get(url).send().await.ok()?;
        if !response.status().is_success() {
            return None;
        }
        response
            .headers()
            .get("api-version")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|version| {
                !version.is_empty() && version.chars().all(|ch| ch.is_ascii_digit() || ch == '.')
            })
            .map(str::to_string)
    }

    async fn api_url(&self, path: &str) -> String {
        let version = self
            .api_version
            .get_or_init(|| async { self.detect_api_version().await })
            .await;
        let base = self.base_url.trim_end_matches('/');
        match version {
            Some(version) => format!("{base}/v{version}{path}"),
            None => format!("{base}{path}"),
        }
    }

    async fn get_image_save(&self, name: &str) -> Result<Vec<u8>> {
        let url = self.api_url("/images/get").await;
        let response = self
            .http
            .get(&url)
            .query(&[("names", name)])
            .send()
            .await
            .map_err(|error| {
                Error::Other(format!(
                    "loading image from docker engine: error during connect: {error}"
                ))
            })?;
        if !response.status().is_success() {
            return Err(daemon_response_error(response).await);
        }
        let bytes = response.bytes().await.map_err(|error| {
            Error::Other(format!(
                "loading image from docker engine: reading response: {error}"
            ))
        })?;
        Ok(bytes.to_vec())
    }

    async fn load_image(&self, tar_bytes: Vec<u8>) -> Result<()> {
        let url = self.api_url("/images/load").await;
        let mut url = reqwest::Url::parse(&url).map_err(|error| {
            Error::Other(format!("invalid docker daemon load URL {url:?}: {error}"))
        })?;
        url.query_pairs_mut().append_pair("quiet", "1");
        let response = self
            .http
            .post(url)
            .header(CONTENT_TYPE, "application/x-tar")
            .body(tar_bytes)
            .send()
            .await
            .map_err(|error| {
                Error::Other(format!(
                    "starting a load operation in docker engine: error during connect: {error}"
                ))
            })?;
        if !response.status().is_success() {
            return Err(daemon_response_error(response).await);
        }
        let body = response
            .bytes()
            .await
            .map_err(|error| Error::Other(format!("reading docker load response: {error}")))?;
        parse_load_stream(&body)
    }
}

fn build_http_client(host: &str, sys: &SystemContext) -> Result<(reqwest::Client, String)> {
    if let Some(socket_path) = host.strip_prefix("unix://") {
        if socket_path.is_empty() {
            return Err(Error::Other(format!(
                "unable to parse docker host `{host}`"
            )));
        }
        #[cfg(unix)]
        {
            let client = reqwest::Client::builder()
                .unix_socket(socket_path.to_string())
                .build()
                .map_err(|error| {
                    Error::Other(format!("initializing docker engine client: {error}"))
                })?;
            return Ok((client, "http://localhost".to_string()));
        }
        #[cfg(not(unix))]
        {
            let _ = socket_path;
            return Err(Error::Other(format!(
                "docker daemon unix sockets are not supported on this platform: {host}"
            )));
        }
    }

    let (use_tls, base_url) = if let Some(rest) = host.strip_prefix("tcp://") {
        if rest.is_empty() {
            return Err(Error::Other(format!(
                "unable to parse docker host `{host}`"
            )));
        }
        let (authority, base_path) = split_authority_and_base_path(rest);
        if authority.is_empty() {
            return Err(Error::Other(format!(
                "unable to parse docker host `{host}`"
            )));
        }
        (true, format!("https://{authority}{base_path}"))
    } else if let Some(rest) = host.strip_prefix("http://") {
        if rest.is_empty() {
            return Err(Error::Other(format!(
                "unable to parse docker host `{host}`"
            )));
        }
        let (authority, base_path) = split_authority_and_base_path(rest);
        if authority.is_empty() {
            return Err(Error::Other(format!(
                "unable to parse docker host `{host}`"
            )));
        }
        (false, format!("http://{authority}{base_path}"))
    } else if let Some(rest) = host.strip_prefix("https://") {
        if rest.is_empty() {
            return Err(Error::Other(format!(
                "unable to parse docker host `{host}`"
            )));
        }
        let (authority, base_path) = split_authority_and_base_path(rest);
        if authority.is_empty() {
            return Err(Error::Other(format!(
                "unable to parse docker host `{host}`"
            )));
        }
        (true, format!("https://{authority}{base_path}"))
    } else {
        return Err(Error::Other(format!(
            "unable to parse docker host `{host}`"
        )));
    };

    let mut builder = reqwest::Client::builder();
    if use_tls {
        if sys.docker_daemon_insecure_skip_tls_verify {
            builder = builder.danger_accept_invalid_certs(true);
        }
        if let Some(cert_dir) = &sys.docker_daemon_cert_path {
            if !sys.docker_daemon_insecure_skip_tls_verify {
                let ca_path = cert_dir.join("ca.pem");
                let ca_data = std::fs::read(&ca_path).map_err(|error| {
                    Error::Other(format!("reading CA file {:?}: {error}", ca_path.display()))
                })?;
                let certificate = reqwest::Certificate::from_pem(&ca_data).map_err(|_| {
                    Error::Other(format!("no certificate found in {:?}", ca_path.display()))
                })?;
                builder = builder.add_root_certificate(certificate);
            }
            let cert_path = cert_dir.join("cert.pem");
            let key_path = cert_dir.join("key.pem");
            let mut pem = std::fs::read(&cert_path).map_err(|error| {
                Error::Other(format!(
                    "loading X509 key pair: reading {:?}: {error}",
                    cert_path.display()
                ))
            })?;
            pem.push(b'\n');
            pem.extend_from_slice(&std::fs::read(&key_path).map_err(|error| {
                Error::Other(format!(
                    "loading X509 key pair: reading {:?}: {error}",
                    key_path.display()
                ))
            })?);
            let identity = reqwest::Identity::from_pem(&pem)
                .map_err(|error| Error::Other(format!("loading X509 key pair: {error}")))?;
            builder = builder.identity(identity);
        }
    }
    let client = builder
        .build()
        .map_err(|error| Error::Other(format!("initializing docker engine client: {error}")))?;
    Ok((client, base_url))
}

async fn daemon_response_error(response: reqwest::Response) -> Error {
    let status = response.status();
    let body = response
        .bytes()
        .await
        .map(|bytes| bytes.to_vec())
        .unwrap_or_default();
    let message = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|value| {
            value
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| {
            let text = String::from_utf8_lossy(&body).trim().to_string();
            if text.is_empty() {
                status.to_string()
            } else {
                text
            }
        });
    Error::Other(format!("Error response from daemon: {message}"))
}

fn parse_load_stream(body: &[u8]) -> Result<()> {
    if body.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Ok(());
    }
    let stream = serde_json::Deserializer::from_slice(body).into_iter::<Value>();
    for value in stream {
        let value = value
            .map_err(|error| Error::Other(format!("parsing docker load progress: {error}")))?;
        if let Some(error) = value.get("error").and_then(Value::as_str)
            && !error.is_empty()
        {
            return Err(Error::Other(format!("docker engine reported: {error:?}")));
        }
        if let Some(detail) = value
            .get("errorDetail")
            .and_then(|detail| detail.get("message"))
            .and_then(Value::as_str)
            && !detail.is_empty()
        {
            return Err(Error::Other(format!("docker engine reported: {detail:?}")));
        }
    }
    Ok(())
}

fn daemon_reference_name(reference: &ImageReference) -> Result<String> {
    match reference.spec() {
        ReferenceSpec::DockerDaemon { id, reference } => {
            if let Some(id) = id {
                Ok(id.to_string())
            } else if let Some(reference) = reference {
                Ok(reference.familiar_string())
            } else {
                Err(Error::Other(
                    "internal error: docker-daemon reference has neither ID nor name".into(),
                ))
            }
        }
        _ => Err(Error::Other(
            "internal error: expected docker-daemon: reference".into(),
        )),
    }
}

/// Source for `docker-daemon:<reference>` / `docker-daemon:<image-id>`.
pub struct DaemonSource {
    reference: ImageReference,
    name: String,
    client: DaemonClient,
    inner: tokio::sync::OnceCell<DockerArchiveSource>,
}

impl DaemonSource {
    /// Create a source; the image is downloaded from the Docker daemon lazily
    /// on the first manifest/blob request.
    pub fn open(reference: ImageReference, sys: &SystemContext) -> Result<Self> {
        let name = daemon_reference_name(&reference)?;
        let client = DaemonClient::new(sys)?;
        Ok(Self {
            reference,
            name,
            client,
            inner: tokio::sync::OnceCell::new(),
        })
    }

    async fn archive(&self) -> Result<&DockerArchiveSource> {
        self.inner
            .get_or_try_init(|| async {
                let bytes = self.client.get_image_save(&self.name).await?;
                let temp = temp_path("scry-daemon-src", ".tar");
                std::fs::write(&temp, &bytes).map_err(|error| {
                    Error::Other(format!(
                        "writing temporary docker archive {:?}: {error}",
                        temp.display()
                    ))
                })?;
                let inner = DockerArchiveSource::open(self.reference.clone(), &temp);
                let _ = std::fs::remove_file(&temp);
                inner.map_err(|error| {
                    Error::Other(format!("loading image from docker engine: {error}"))
                })
            })
            .await
    }
}

#[async_trait]
impl ImageSource for DaemonSource {
    fn reference(&self) -> &ImageReference {
        &self.reference
    }

    async fn manifest(&self) -> Result<RawManifest> {
        self.archive().await?.manifest().await
    }

    async fn manifest_instance(&self, digest: &Digest) -> Result<RawManifest> {
        self.archive().await?.manifest_instance(digest).await
    }

    async fn blob(&self, digest: &Digest) -> Result<Vec<u8>> {
        self.archive().await?.blob(digest).await
    }
}

/// Open a `docker-daemon:` source.
pub fn open_source(
    reference: &ImageReference,
    _spec: &ReferenceSpec,
    sys: &SystemContext,
) -> Result<DaemonSource> {
    DaemonSource::open(reference.clone(), sys)
}

/// Destination for `docker-daemon:<name>:<tag>`.
pub struct DaemonDestination {
    reference: ImageReference,
    client: DaemonClient,
    temp_path: PathBuf,
    inner: DockerArchiveDestination,
    committed: bool,
}

impl DaemonDestination {
    /// Create a destination that loads the image into the Docker daemon on commit.
    pub fn open(reference: ImageReference, sys: &SystemContext) -> Result<Self> {
        let docker_ref = match reference.spec() {
            ReferenceSpec::DockerDaemon { id: Some(id), .. } => {
                return Err(Error::Other(format!(
                    "Invalid destination docker-daemon:{id}: a destination must be a name:tag"
                )));
            }
            ReferenceSpec::DockerDaemon {
                reference: Some(docker_ref),
                ..
            } => docker_ref.clone(),
            _ => {
                return Err(Error::Other(
                    "internal error: expected docker-daemon: reference".into(),
                ));
            }
        };
        if docker_ref.tag().is_none() || docker_ref.digest().is_some() {
            return Err(Error::Other(format!(
                "Invalid destination docker-daemon:{}: a destination must be a name:tag",
                docker_ref.familiar_string()
            )));
        }
        let client = DaemonClient::new(sys)?;
        let temp_path = temp_path("scry-daemon-dst", ".tar");
        let archive_spec = format!(
            "docker-archive:{}:{}",
            temp_path.display(),
            docker_ref.familiar_string()
        );
        let archive_reference = ImageReference::parse(&archive_spec)?;
        let inner = DockerArchiveDestination::open(archive_reference, &temp_path, sys)?;
        Ok(Self {
            reference,
            client,
            temp_path,
            inner,
            committed: false,
        })
    }
}

impl Drop for DaemonDestination {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.temp_path);
    }
}

#[async_trait]
impl ImageDestination for DaemonDestination {
    fn reference(&self) -> &ImageReference {
        &self.reference
    }

    fn supported_manifest_types(&self) -> &'static [&'static str] {
        self.inner.supported_manifest_types()
    }

    fn desired_layer_compression(&self) -> DesiredCompression {
        self.inner.desired_layer_compression()
    }

    fn accepts_layer_media_type(&self, media_type: &str) -> bool {
        self.inner.accepts_layer_media_type(media_type)
    }

    async fn put_blob(
        &mut self,
        digest: &Digest,
        data: &[u8],
        media_type: Option<&str>,
    ) -> Result<()> {
        self.inner.put_blob(digest, data, media_type).await
    }

    async fn put_manifest(&mut self, manifest: &RawManifest) -> Result<()> {
        self.inner.put_manifest(manifest).await
    }

    async fn put_signatures(
        &mut self,
        instance: Option<&Digest>,
        signatures: &[Vec<u8>],
    ) -> Result<()> {
        self.inner.put_signatures(instance, signatures).await
    }

    async fn commit(&mut self) -> Result<()> {
        self.inner.commit().await?;
        let bytes = std::fs::read(&self.temp_path).map_err(|error| {
            Error::Other(format!(
                "reading temporary docker archive {:?}: {error}",
                self.temp_path.display()
            ))
        })?;
        let result = self.client.load_image(bytes).await;
        let _ = std::fs::remove_file(&self.temp_path);
        self.committed = true;
        result
    }

    async fn close(&mut self) -> Result<()> {
        if !self.committed {
            let _ = std::fs::remove_file(&self.temp_path);
        }
        Ok(())
    }
}

/// Open a `docker-daemon:` destination.
pub fn open_destination(
    reference: &ImageReference,
    _spec: &ReferenceSpec,
    sys: &SystemContext,
) -> Result<DaemonDestination> {
    DaemonDestination::open(reference.clone(), sys)
}
