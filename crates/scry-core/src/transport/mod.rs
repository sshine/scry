//! Transport abstraction and local transports.
//!
//! The copy engine works against the [`ImageSource`] and [`ImageDestination`]
//! traits. Local transports use in-memory `Vec<u8>` blobs; this keeps the API
//! simple and is sufficient for local images.
//!
//! Supported local transports:
//!
//! - `dir:<path>`
//! - `oci:<path>[:<tag>]` (also `:@<index>`)
//! - `oci-archive:<path>[:<tag>]`
//! - `docker-archive:<path>[:<name>:<tag>]` (also `:@<index>`)
//! - `tarball:<path>[:<path>...]` (read-only synthetic images)
//! - `docker-daemon:<docker-reference>` / `docker-daemon:<image-id>` (Docker Engine API)
//! - `sif:<path>` (read-only Singularity Image Format)
//!
//! The `docker://` transport is implemented elsewhere (registry client);
//! `containers-storage:` is recognized but returns [`Error::Unsupported`].

pub mod dir;
pub mod docker_archive;
pub mod docker_daemon;
pub mod oci;
pub mod oci_archive;
pub mod sif;
pub mod tarball;

use std::path::PathBuf;

use async_trait::async_trait;

pub use crate::compression::CompressionAlgorithm;
use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::manifest::{Platform, RawManifest, host_platform};
use crate::reference::{DockerReference, ImageReference, ReferenceSpec, Transport};

/// How a destination wants layers compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesiredCompression {
    /// Keep the source layer compression as-is.
    PreserveOriginal,
    /// Compress uncompressed layers (or recompress with the configured
    /// algorithm) before storing.
    Compress,
    /// Decompress layers to plain tar before storing (used by docker-archive).
    Decompress,
}

/// Options analogous to `containers/image`'s `types.SystemContext`, limited to
/// what local transports need.
#[derive(Debug, Clone)]
pub struct SystemContext {
    /// Compression algorithm used when a destination chooses `Compress`.
    pub compression_algorithm: CompressionAlgorithm,
    /// Optional compression level for [`SystemContext::compression_algorithm`].
    pub compression_level: Option<i32>,
    /// `dir:` destination forces compression (`--dest-compress`).
    pub dir_force_compress: bool,
    /// `dir:` destination forces decompression (`--dest-decompress`).
    pub dir_force_decompress: bool,
    /// `oci:`/`oci-archive:` destination accepts uncompressed layers instead
    /// of compressing them (skopeo's `OCIAcceptUncompressedLayers`).
    pub oci_accept_uncompressed_layers: bool,
    /// Optional shared blob directory for `oci:` layouts (`blobs/...` is
    /// written below it instead of below the layout directory).
    pub oci_shared_blob_dir: Option<PathBuf>,
    /// Additional fully-qualified tags to include in docker-archive
    /// `RepoTags`.
    pub docker_archive_additional_tags: Vec<DockerReference>,
    /// Preserve manifest bytes and digests as-is when writing OCI layouts
    /// (`--preserve-digests`). When false (default), OCI/OCI-archive
    /// destinations convert Docker v2 schema 2 manifests to OCI manifests.
    pub preserve_digests: bool,
    /// Platform overrides used when selecting a manifest list instance.
    pub override_os: Option<String>,
    pub override_arch: Option<String>,
    pub override_variant: Option<String>,
    /// Docker daemon host for the `docker-daemon:` transport
    /// (`unix:///var/run/docker.sock` by default, or `tcp://`, `http://`,
    /// `https://`).
    pub docker_daemon_host: Option<String>,
    /// Directory containing Docker daemon TLS files (`ca.pem`, `cert.pem`,
    /// `key.pem`).
    pub docker_daemon_cert_path: Option<PathBuf>,
    /// Skip TLS verification for `tcp://`/`https://` Docker daemon hosts.
    pub docker_daemon_insecure_skip_tls_verify: bool,
}

impl Default for SystemContext {
    fn default() -> Self {
        Self {
            compression_algorithm: CompressionAlgorithm::Gzip,
            compression_level: None,
            dir_force_compress: false,
            dir_force_decompress: false,
            oci_accept_uncompressed_layers: false,
            oci_shared_blob_dir: None,
            docker_archive_additional_tags: Vec::new(),
            preserve_digests: false,
            override_os: None,
            override_arch: None,
            override_variant: None,
            docker_daemon_host: None,
            docker_daemon_cert_path: None,
            docker_daemon_insecure_skip_tls_verify: false,
        }
    }
}

impl SystemContext {
    /// Create a default context.
    pub fn new() -> Self {
        Self::default()
    }

    /// Effective requested platform for manifest-list selection.
    pub fn platform(&self) -> Platform {
        let mut p = host_platform();
        if let Some(os) = &self.override_os {
            p.os = os.clone();
        }
        if let Some(arch) = &self.override_arch {
            p.architecture = arch.clone();
        }
        if let Some(variant) = &self.override_variant {
            p.variant = Some(variant.clone());
        }
        p
    }
}

/// A readable image.
#[async_trait]
pub trait ImageSource: Send + Sync {
    /// The reference this source was opened from.
    fn reference(&self) -> &ImageReference;

    /// Primary manifest.
    async fn manifest(&self) -> Result<RawManifest>;

    /// Retrieve a specific manifest instance (for multi-image indexes).
    ///
    /// The default implementation reports `Unsupported`.
    async fn manifest_instance(&self, digest: &Digest) -> Result<RawManifest> {
        let _ = digest;
        Err(Error::Unsupported(format!(
            "transport '{}' does not support retrieving manifest instances",
            self.reference().transport()
        )))
    }

    /// Retrieve a blob (config or layer) by digest.
    async fn blob(&self, digest: &Digest) -> Result<Vec<u8>>;

    /// Retrieve stored signature blobs for the primary manifest
    /// (`instance == None`) or a manifest-list instance.
    ///
    /// Transports that don't support signatures return an empty vector,
    /// matching `containers/image`'s `GetSignaturesWithFormat`.
    async fn signatures(&self, instance: Option<&Digest>) -> Result<Vec<Vec<u8>>> {
        let _ = instance;
        Ok(Vec::new())
    }

    /// List tags in a repository/archive, if the transport supports it.
    ///
    /// Matching skopeo, only `docker` and `docker-archive` support tag
    /// listing; the default returns a clear unsupported error.
    async fn list_tags(&self) -> Result<Vec<String>> {
        Err(Error::Unsupported(format!(
            "unsupported transport '{}' for tag listing. Only supported: docker, docker-archive",
            self.reference().transport()
        )))
    }

    /// Release any resources (in-memory implementations have nothing to do).
    async fn close(&self) -> Result<()> {
        Ok(())
    }
}

/// A writable image.
#[async_trait]
pub trait ImageDestination: Send + Sync {
    /// The reference this destination was opened from.
    fn reference(&self) -> &ImageReference;

    /// Manifest media types accepted by [`ImageDestination::put_manifest`].
    fn supported_manifest_types(&self) -> &'static [&'static str];

    /// Compression the destination wants the copy engine to apply to layers.
    fn desired_layer_compression(&self) -> DesiredCompression;

    /// Whether the destination accepts layers with the given media type.
    ///
    /// The default accepts any layer type.
    fn accepts_layer_media_type(&self, _media_type: &str) -> bool {
        true
    }

    /// Store a blob, verifying that its bytes match `digest`.
    ///
    /// `media_type` may be `None` when unknown; local layouts identify config
    /// blobs from the manifest, so a media type is helpful but not required.
    async fn put_blob(
        &mut self,
        digest: &Digest,
        data: &[u8],
        media_type: Option<&str>,
    ) -> Result<()>;

    /// Store the primary manifest and any metadata derived from it.
    async fn put_manifest(&mut self, manifest: &RawManifest) -> Result<()>;

    /// Store raw signature blobs for the primary manifest (`instance ==
    /// None`) or a manifest-list instance.
    ///
    /// Defaults to rejecting non-empty signature sets with a clear
    /// unsupported error; transports that store signatures override this.
    async fn put_signatures(
        &mut self,
        instance: Option<&Digest>,
        signatures: &[Vec<u8>],
    ) -> Result<()> {
        let _ = instance;
        if signatures.is_empty() {
            Ok(())
        } else {
            Err(Error::Unsupported(format!(
                "Storing signatures for {} is not supported",
                self.reference().transport()
            )))
        }
    }

    /// Store a secondary manifest instance referenced by an index.
    ///
    /// The default implementation reports `Unsupported`.
    async fn put_manifest_instance(
        &mut self,
        digest: &Digest,
        manifest: &RawManifest,
    ) -> Result<()> {
        let _ = (digest, manifest);
        Err(Error::Unsupported(format!(
            "transport '{}' does not support writing manifest instances",
            self.reference().transport()
        )))
    }

    /// Finalize the image. Must be called after all blobs and manifests.
    async fn commit(&mut self) -> Result<()>;

    /// Release resources; implementations may call `commit` semantics only in
    /// `commit`, not here.
    async fn close(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Verify `data` against `digest`; shared helper for destinations.
pub(crate) fn verify_blob_digest(digest: &Digest, data: &[u8]) -> Result<()> {
    digest.verify(data)
}

/// Open a local source for `reference`.
pub fn open_source(
    reference: &ImageReference,
    sys: &SystemContext,
) -> Result<Box<dyn ImageSource>> {
    reference.ensure_supported()?;
    match (reference.transport(), reference.spec()) {
        (Transport::Dir, ReferenceSpec::Dir { path }) => {
            Ok(Box::new(dir::open_source(reference, path)?))
        }
        (Transport::Oci, spec @ ReferenceSpec::Oci { .. }) => {
            Ok(Box::new(oci::open_source(reference, spec, sys)?))
        }
        (Transport::OciArchive, spec @ ReferenceSpec::OciArchive { .. }) => {
            Ok(Box::new(oci_archive::open_source(reference, spec, sys)?))
        }
        (Transport::DockerArchive, spec @ ReferenceSpec::DockerArchive { .. }) => {
            Ok(Box::new(docker_archive::open_source(reference, spec, sys)?))
        }
        (Transport::Tarball, ReferenceSpec::Tarball { paths }) => {
            Ok(Box::new(tarball::open_source(reference, paths)?))
        }
        (Transport::Sif, spec @ ReferenceSpec::Sif { .. }) => {
            Ok(Box::new(sif::open_source(reference, spec, sys)?))
        }
        (Transport::DockerDaemon, spec @ ReferenceSpec::DockerDaemon { .. }) => {
            Ok(Box::new(docker_daemon::open_source(reference, spec, sys)?))
        }
        (transport, _) => Err(Error::Unsupported(format!(
            "transport '{transport}' is not available in the local transport implementation"
        ))),
    }
}

/// Reject manifests whose declared or transport media type is unrecognized, or
/// where a registry/OCI descriptor media type disagrees with the manifest JSON.
///
/// This mirrors containers/image's manifest parsing: known OCI artifacts remain
/// readable, but explicit unknown media types and header/body mismatches are
/// errors rather than silently treated as image manifests.
pub(crate) fn validate_manifest_media_type(
    raw: &RawManifest,
    explicit_media_type: Option<&str>,
) -> Result<()> {
    let explicit = explicit_media_type
        .map(str::trim)
        .filter(|media_type| !media_type.is_empty());
    let explicit_normalized = match explicit {
        Some(media_type) => Some(
            crate::manifest::normalize_media_type(media_type)
                .ok_or_else(|| Error::UnsupportedManifestType(format!("{media_type:?}")))?,
        ),
        None => None,
    };
    let body_normalized = match raw.value.get("mediaType").and_then(|value| value.as_str()) {
        Some(media_type) => Some(
            crate::manifest::normalize_media_type(media_type)
                .ok_or_else(|| Error::UnsupportedManifestType(format!("{media_type:?}")))?,
        ),
        None => None,
    };
    if let (Some(explicit), Some(body)) = (explicit_normalized, body_normalized)
        && explicit != body
    {
        return Err(Error::InvalidManifest(format!(
            "manifest media type mismatch: expected {explicit:?}, manifest declares {body:?}"
        )));
    }
    Ok(())
}

/// Parse an image reference and open its local source.
pub fn open_source_from_str(spec: &str, sys: &SystemContext) -> Result<Box<dyn ImageSource>> {
    let reference = ImageReference::parse(spec)?;
    open_source(&reference, sys)
}

/// Open a local destination for `reference`.
pub fn open_destination(
    reference: &ImageReference,
    sys: &SystemContext,
) -> Result<Box<dyn ImageDestination>> {
    reference.ensure_supported()?;
    match (reference.transport(), reference.spec()) {
        (Transport::Dir, ReferenceSpec::Dir { path }) => {
            Ok(Box::new(dir::open_destination(reference, path, sys)?))
        }
        (Transport::Oci, spec @ ReferenceSpec::Oci { .. }) => {
            Ok(Box::new(oci::open_destination(reference, spec, sys)?))
        }
        (Transport::OciArchive, spec @ ReferenceSpec::OciArchive { .. }) => Ok(Box::new(
            oci_archive::open_destination(reference, spec, sys)?,
        )),
        (Transport::DockerArchive, spec @ ReferenceSpec::DockerArchive { .. }) => Ok(Box::new(
            docker_archive::open_destination(reference, spec, sys)?,
        )),
        (Transport::DockerDaemon, spec @ ReferenceSpec::DockerDaemon { .. }) => Ok(Box::new(
            docker_daemon::open_destination(reference, spec, sys)?,
        )),
        (Transport::Sif, spec @ ReferenceSpec::Sif { .. }) => {
            sif::open_destination(reference, spec, sys)
        }
        (Transport::Tarball, _) => Err(Error::Unsupported(
            "tarball: transport does not support writing images".into(),
        )),
        (transport, _) => Err(Error::Unsupported(format!(
            "transport '{transport}' is not available in the local transport implementation"
        ))),
    }
}

/// Parse an image reference and open its local destination.
pub fn open_destination_from_str(
    spec: &str,
    sys: &SystemContext,
) -> Result<Box<dyn ImageDestination>> {
    let reference = ImageReference::parse(spec)?;
    open_destination(&reference, sys)
}

/// Delete an image from a local transport.
///
/// Matching skopeo, only the `oci:` transport supports deletion. Other local
/// transports return a clear unsupported error.
///
/// This is synchronous (it only manipulates local files) so CLI command
/// handlers can call it without awaiting; [`delete_image_async`] is provided
/// as an async convenience wrapper.
pub fn delete_image(reference: &ImageReference, sys: &SystemContext) -> Result<()> {
    reference.ensure_supported()?;
    match (reference.transport(), reference.spec()) {
        (Transport::Oci, spec @ ReferenceSpec::Oci { .. }) => {
            oci::delete_image(reference, spec, sys)
        }
        (Transport::Dir, _) => Err(Error::Unsupported(
            "Deleting images not implemented for dir: images".into(),
        )),
        (Transport::DockerArchive, _) => Err(Error::Unsupported(
            "Deleting images not implemented for docker-archive: images".into(),
        )),
        (Transport::OciArchive, _) => Err(Error::Unsupported(
            "Deleting images not implemented for oci: images".into(),
        )),
        (Transport::Tarball, _) => Err(Error::Unsupported(
            "Deleting images not implemented for tarball: images".into(),
        )),
        (Transport::DockerDaemon, _) => Err(Error::Unsupported(
            "Deleting images not implemented for docker-daemon: images".into(),
        )),
        (Transport::Sif, _) => Err(Error::Unsupported(
            "Deleting images not implemented for sif: images".into(),
        )),
        (transport, _) => Err(Error::Unsupported(format!(
            "Deleting images not implemented for {transport}: images"
        ))),
    }
}

/// Async wrapper around [`delete_image`].
pub async fn delete_image_async(reference: &ImageReference, sys: &SystemContext) -> Result<()> {
    delete_image(reference, sys)
}
