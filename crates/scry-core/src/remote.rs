//! `docker://` transport adapter built on top of [`crate::registry::RegistryClient`].
//!
//! Signature storage mirrors containers/image:
//! - simple-signing signatures use `registries.d` lookaside storage at
//!   `<base>/<repo>@<algo>=<hex>/signature-<N>` (file or HTTP read; file write,
//!   using `lookaside-staging`/`sigstore-staging` when configured),
//! - sigstore signatures use OCI attachment manifests tagged
//!   `sha256-<hex>.sig` when `use-sigstore-attachments: true`.

use async_trait::async_trait;

use std::sync::Mutex;

use serde_json::{Value, json};

use crate::config::{ConfigOptions, RegistriesDConfig, load_registries_d};
use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::manifest::{
    Descriptor, ImageManifest, OCI_CONFIG_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPE, RawManifest,
};
use crate::reference::{DockerReference, ImageReference, ReferenceSpec};
use crate::registry::{RegistryClient, RegistryError, default_manifest_accepts};
use crate::signing::storage::sigstore_attachment_tag;
use crate::signing::{ImageSignature, SigstoreSignature};
use crate::transport::{DesiredCompression, ImageDestination, ImageSource};

fn map_registry_error(error: RegistryError, context: &str) -> Error {
    let is_not_found = error.is_not_found();
    let message = format!("{context}: {error}");
    if is_not_found {
        Error::ImageNotFound(message)
    } else {
        Error::Other(message)
    }
}

fn registry_reference(docker: &DockerReference) -> Result<crate::registry::ImageReference> {
    crate::registry::ImageReference::from_parts(
        docker.registry(),
        docker.repository(),
        docker.tag().map(str::to_string),
        docker.digest().map(ToString::to_string),
    )
    .map_err(|e| Error::InvalidReference(e.to_string()))
}

fn docker_ref_for(reference: &ImageReference) -> Result<&DockerReference> {
    match reference.spec() {
        ReferenceSpec::Docker(docker) => Ok(docker),
        _ => Err(Error::Other(format!(
            "expected docker:// reference, got {}",
            reference.original()
        ))),
    }
}

pub struct RemoteSource {
    reference: ImageReference,
    docker: DockerReference,
    registry_ref: crate::registry::ImageReference,
    client: RegistryClient,
    registries_d: RegistriesDConfig,
    manifest_digest: Mutex<Option<Digest>>,
}

impl RemoteSource {
    pub fn new(reference: ImageReference, client: RegistryClient) -> Result<Self> {
        let docker = docker_ref_for(&reference)?.clone();
        let registry_ref = registry_reference(&docker)?;
        Ok(Self {
            reference,
            docker,
            registry_ref,
            client,
            registries_d: RegistriesDConfig::default(),
            manifest_digest: Mutex::new(None),
        })
    }

    pub fn with_registries_d(mut self, config: RegistriesDConfig) -> Self {
        self.registries_d = config;
        self
    }

    fn image_ref_string(&self) -> String {
        self.docker
            .name_with_tag()
            .unwrap_or_else(|| self.docker.name())
    }

    async fn digest_for_signatures(&self, instance: Option<&Digest>) -> Result<Digest> {
        if let Some(digest) = instance {
            return Ok(digest.clone());
        }
        let cached = self
            .manifest_digest
            .lock()
            .ok()
            .and_then(|guard| guard.clone());
        match cached {
            Some(digest) => Ok(digest),
            None => {
                let manifest = self.manifest().await?;
                Ok(Digest::from_bytes(&manifest.bytes))
            }
        }
    }

    async fn fetch_sigstore_attachments(&self, digest: &Digest) -> Result<Vec<Vec<u8>>> {
        let Some(manifest) = get_sigstore_attachment_manifest(
            &self.client,
            &self.registry_ref.repository,
            digest,
        )
        .await?
        else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(manifest.layers.len());
        for layer in manifest.layers {
            let payload = self
                .client
                .get_blob_verified(
                    &self.registry_ref.repository,
                    &layer.digest.to_string(),
                )
                .await
                .map_err(|e| map_registry_error(e, "reading sigstore attachment blob"))?;
            let sig = SigstoreSignature {
                untrusted_mime_type: layer.media_type,
                untrusted_payload: payload,
                untrusted_annotations: layer.annotations.unwrap_or_default(),
            };
            let blob = ImageSignature::Sigstore(sig)
                .to_blob()
                .map_err(|e| Error::Other(format!("encoding sigstore signature: {e}")))?;
            out.push(blob);
        }
        Ok(out)
    }
}

fn decode_file_url(url: &str) -> Option<String> {
    url.strip_prefix("file://").map(str::to_string)
}

async fn read_lookaside_bytes(url: &str) -> Result<Option<Vec<u8>>> {
    if let Some(path) = decode_file_url(url) {
        return match std::fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Other(format!("reading signature {path}: {e}"))),
        };
    }
    if url.starts_with("http://") || url.starts_with("https://") {
        let response = reqwest::Client::new()
            .get(url)
            .send()
            .await
            .map_err(|e| Error::Other(format!("reading signature {url}: {e}")))?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(Error::Other(format!(
                "reading signature from {url}: HTTP {}",
                response.status()
            )));
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|e| Error::Other(format!("reading signature {url}: {e}")))?;
        return Ok(Some(bytes.to_vec()));
    }
    Err(Error::Other(format!(
        "Unsupported scheme when reading signature from {url}"
    )))
}

fn scheme_of(url: &str) -> &str {
    url.split_once(':').map(|(scheme, _)| scheme).unwrap_or("")
}

fn write_lookaside_bytes(url: &str, bytes: &[u8]) -> Result<()> {
    if let Some(path) = decode_file_url(url) {
        if let Some(parent) = std::path::Path::new(&path).parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                Error::Other(format!(
                    "creating signature directory {}: {e}",
                    parent.display()
                ))
            })?;
        }
        std::fs::write(&path, bytes)
            .map_err(|e| Error::Other(format!("writing signature {path}: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                &path,
                std::fs::Permissions::from_mode(0o644),
            );
        }
        return Ok(());
    }
    let scheme = scheme_of(url);
    if scheme == "http" || scheme == "https" {
        return Err(Error::Other(format!(
            "Writing directly to a {scheme} lookaside {url} is not supported. Configure a lookaside-staging: location"
        )));
    }
    Err(Error::Other(format!(
        "Unsupported scheme when writing signature to {url}"
    )))
}

/// Remove a lookaside signature. Returns `Ok(true)` if it did not exist.
fn delete_lookaside_file(url: &str) -> Result<bool> {
    if let Some(path) = decode_file_url(url) {
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(Error::Other(format!("removing signature {path}: {e}"))),
        }
    } else {
        let scheme = scheme_of(url);
        if scheme == "http" || scheme == "https" {
            Err(Error::Other(format!(
                "Writing directly to a {scheme} lookaside {url} is not supported. Configure a lookaside-staging: location"
            )))
        } else {
            Err(Error::Other(format!(
                "Unsupported scheme when deleting signature from {url}"
            )))
        }
    }
}

/// Fetch and parse a sigstore attachment manifest at tag `<algo>-<hex>.sig`.
/// Returns `None` when the tag does not exist.
async fn get_sigstore_attachment_manifest(
    client: &RegistryClient,
    repository: &str,
    digest: &Digest,
) -> Result<Option<ImageManifest>> {
    let tag = sigstore_attachment_tag(&digest.to_string())
        .map_err(|e| Error::Other(e.to_string()))?;
    let response = match client.get_manifest(repository, &tag, &[]).await {
        Ok(response) => response,
        Err(err) if err.is_not_found() || err.status_code() == Some(404) => {
            return Ok(None);
        }
        Err(err) => {
            return Err(map_registry_error(
                err,
                "fetching sigstore attachment manifest",
            ));
        }
    };
    let content_type = response
        .content_type
        .as_deref()
        .map(|ct| ct.split(';').next().unwrap_or("").trim())
        .unwrap_or("");
    if content_type != OCI_MANIFEST_MEDIA_TYPE {
        return Err(Error::Other(format!(
            "unexpected MIME type for sigstore attachment manifest {repository}:{tag}: {:?}",
            response.content_type
        )));
    }
    let manifest: ImageManifest = serde_json::from_slice(&response.bytes).map_err(|e| {
        Error::Other(format!(
            "parsing manifest {repository}:{tag}: {e}"
        ))
    })?;
    Ok(Some(manifest))
}

fn sigstore_layer_matches(layer: &Descriptor, sig: &SigstoreSignature) -> bool {
    let digest = Digest::from_bytes(&sig.untrusted_payload);
    layer.media_type == sig.untrusted_mime_type
        && layer.size == sig.untrusted_payload.len() as i64
        && layer.digest == digest
        && layer.annotations.clone().unwrap_or_default() == sig.untrusted_annotations
}

fn ensure_config_rootfs_diff_ids(config: &mut Value) -> Result<&mut Vec<Value>> {
    let obj = config
        .as_object_mut()
        .ok_or_else(|| Error::Other("parsing sigstore attachment config: not an object".into()))?;
    let rootfs = obj
        .entry("rootfs".to_string())
        .or_insert_with(|| json!({"type": "layers", "diff_ids": []}));
    let rootfs_obj = rootfs.as_object_mut().ok_or_else(|| {
        Error::Other("parsing sigstore attachment config: rootfs is not an object".into())
    })?;
    if !rootfs_obj.contains_key("type") {
        rootfs_obj.insert("type".to_string(), Value::String("layers".into()));
    }
    let diff_ids = rootfs_obj
        .entry("diff_ids".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if diff_ids.is_null() {
        *diff_ids = Value::Array(Vec::new());
    }
    diff_ids.as_array_mut().ok_or_else(|| {
        Error::Other("parsing sigstore attachment config: rootfs.diff_ids is not an array".into())
    })
}

#[async_trait]
impl ImageSource for RemoteSource {
    fn reference(&self) -> &ImageReference {
        &self.reference
    }

    async fn manifest(&self) -> Result<RawManifest> {
        let response = self
            .client
            .pull_manifest(&self.registry_ref, &[])
            .await
            .map_err(|e| map_registry_error(e, "retrieving manifest for image"))?;
        let digest = Digest::from_bytes(&response.bytes);
        if let Ok(mut cached) = self.manifest_digest.lock() {
            *cached = Some(digest);
        }
        RawManifest::new(
            response.bytes,
            response
                .content_type
                .as_deref()
                .or(response.digest.as_deref()),
        )
    }

    async fn manifest_instance(&self, digest: &Digest) -> Result<RawManifest> {
        let response = self
            .client
            .get_manifest(
                &self.registry_ref.repository,
                &digest.to_string(),
                &default_manifest_accepts(),
            )
            .await
            .map_err(|e| map_registry_error(e, "retrieving manifest instance"))?;
        RawManifest::new(response.bytes, response.content_type.as_deref())
    }

    async fn blob(&self, digest: &Digest) -> Result<Vec<u8>> {
        let digest_str = digest.to_string();
        match self
            .client
            .get_blob_verified(&self.registry_ref.repository, &digest_str)
            .await
        {
            Ok(bytes) => Ok(bytes),
            Err(error) => {
                if error.status_code() == Some(404) {
                    Err(Error::BlobNotFound(format!(
                        "blob {digest} not found: {error}"
                    )))
                } else {
                    Err(map_registry_error(error, "reading blob"))
                }
            }
        }
    }

    async fn signatures(&self, instance: Option<&Digest>) -> Result<Vec<Vec<u8>>> {
        let digest = self.digest_for_signatures(instance).await?;
        let digest_string = digest.to_string();
        let image_ref = self.image_ref_string();
        let mut signatures = Vec::new();
        let mut hit_missing = false;
        for index in 0..1024 {
            let url = self
                .registries_d
                .signature_storage_url(&image_ref, &digest_string, index, false)
                .map_err(|e| Error::Other(e.to_string()))?;
            match read_lookaside_bytes(&url).await? {
                Some(bytes) => signatures.push(bytes),
                None => {
                    hit_missing = true;
                    break;
                }
            }
        }
        if !hit_missing {
            return Err(Error::Other(
                "server provided 1024 signatures, assuming that's unreasonable and a server error"
                    .into(),
            ));
        }
        if self
            .registries_d
            .use_sigstore_attachments(&image_ref)
        {
            signatures.extend(self.fetch_sigstore_attachments(&digest).await?);
        }
        Ok(signatures)
    }

    async fn list_tags(&self) -> Result<Vec<String>> {
        self.client
            .list_tags(&self.registry_ref.repository)
            .await
            .map_err(|e| map_registry_error(e, "listing repository tags"))
    }
}

pub struct RemoteDestination {
    reference: ImageReference,
    docker: DockerReference,
    registry_ref: crate::registry::ImageReference,
    client: RegistryClient,
    registries_d: RegistriesDConfig,
    last_manifest_digest: Option<Digest>,
    /// Destination reference explicitly contains a digest.
    digest_destination: bool,
}

impl RemoteDestination {
    pub fn new(reference: ImageReference, client: RegistryClient) -> Result<Self> {
        let docker = docker_ref_for(&reference)?.clone();
        let digest_destination = docker.digest().is_some();
        if digest_destination {
            return Err(Error::Other(
                "Destination specifies a digest; pushing by digest is not supported".into(),
            ));
        }
        let registry_ref = registry_reference(&docker)?;
        Ok(Self {
            reference,
            docker,
            registry_ref,
            client,
            registries_d: RegistriesDConfig::default(),
            last_manifest_digest: None,
            digest_destination,
        })
    }

    pub fn with_registries_d(mut self, config: RegistriesDConfig) -> Self {
        self.registries_d = config;
        self
    }

    fn image_ref_string(&self) -> String {
        self.docker
            .name_with_tag()
            .unwrap_or_else(|| self.docker.name())
    }

    fn target_reference(&self) -> String {
        if self.digest_destination {
            self.registry_ref.reference()
        } else {
            self.registry_ref
                .tag
                .clone()
                .unwrap_or_else(|| "latest".to_string())
        }
    }

    async fn put_blob_bytes_as_oci(
        &self,
        contents: &[u8],
        media_type: &str,
    ) -> Result<Descriptor> {
        let digest = Digest::from_bytes(contents);
        self.client
            .push_blob(
                &self.registry_ref.repository,
                &digest.to_string(),
                contents,
            )
            .await
            .map_err(|e| map_registry_error(e, "uploading sigstore attachment blob"))?;
        Ok(Descriptor::new(media_type, digest, contents.len() as i64))
    }

    async fn put_sigstore_attachments(
        &self,
        manifest_digest: &Digest,
        signatures: &[SigstoreSignature],
    ) -> Result<()> {
        if !self
            .registries_d
            .use_sigstore_attachments(&self.image_ref_string())
        {
            return Err(Error::Other(
                "writing sigstore attachments is disabled by configuration".into(),
            ));
        }
        let existing = get_sigstore_attachment_manifest(
            &self.client,
            &self.registry_ref.repository,
            manifest_digest,
        )
        .await?;

        let (mut oci_manifest, mut config_value) = match existing {
            Some(manifest) => {
                let config_blob = self
                    .client
                    .get_blob_verified(
                        &self.registry_ref.repository,
                        &manifest.config.digest.to_string(),
                    )
                    .await
                    .map_err(|e| {
                        map_registry_error(e, "fetching sigstore attachment config")
                    })?;
                let config_value: Value = serde_json::from_slice(&config_blob).map_err(|e| {
                    Error::Other(format!(
                        "parsing sigstore attachment config {} in {}: {e}",
                        manifest.config.digest,
                        self.image_ref_string()
                    ))
                })?;
                (manifest, config_value)
            }
            None => (
                ImageManifest::new_oci(
                    Descriptor::new(OCI_CONFIG_MEDIA_TYPE, Digest::from_bytes(&[]), 0),
                    Vec::new(),
                ),
                json!({"rootfs": {"type": "layers", "diff_ids": []}}),
            ),
        };

        for sig in signatures {
            if oci_manifest
                .layers
                .iter()
                .any(|layer| sigstore_layer_matches(layer, sig))
            {
                continue;
            }
            let mut descriptor = self
                .put_blob_bytes_as_oci(&sig.untrusted_payload, &sig.untrusted_mime_type)
                .await?;
            let digest_string = descriptor.digest.to_string();
            descriptor.annotations = if sig.untrusted_annotations.is_empty() {
                None
            } else {
                Some(sig.untrusted_annotations.clone())
            };
            oci_manifest.layers.push(descriptor);
            ensure_config_rootfs_diff_ids(&mut config_value)?
                .push(Value::String(digest_string));
        }

        let config_blob = serde_json::to_vec(&config_value)?;
        let config_descriptor = self
            .put_blob_bytes_as_oci(&config_blob, OCI_CONFIG_MEDIA_TYPE)
            .await?;
        oci_manifest.config = config_descriptor;
        oci_manifest.schema_version = 2;
        oci_manifest.media_type = Some(OCI_MANIFEST_MEDIA_TYPE.to_string());
        let manifest_blob = serde_json::to_vec(&oci_manifest)?;
        let tag = sigstore_attachment_tag(&manifest_digest.to_string())
            .map_err(|e| Error::Other(e.to_string()))?;
        self.client
            .push_manifest(
                &self.registry_ref.repository,
                &tag,
                OCI_MANIFEST_MEDIA_TYPE,
                &manifest_blob,
            )
            .await
            .map_err(|e| map_registry_error(e, "uploading sigstore attachment manifest"))?;
        Ok(())
    }
}

#[async_trait]
impl ImageDestination for RemoteDestination {
    fn reference(&self) -> &ImageReference {
        &self.reference
    }

    fn supported_manifest_types(&self) -> &'static [&'static str] {
        &[
            crate::manifest::OCI_MANIFEST_MEDIA_TYPE,
            crate::manifest::OCI_INDEX_MEDIA_TYPE,
            crate::manifest::DOCKER_V2_MANIFEST_MEDIA_TYPE,
            crate::manifest::DOCKER_V2_LIST_MEDIA_TYPE,
        ]
    }

    fn desired_layer_compression(&self) -> DesiredCompression {
        DesiredCompression::PreserveOriginal
    }

    async fn put_blob(
        &mut self,
        digest: &Digest,
        data: &[u8],
        _media_type: Option<&str>,
    ) -> Result<()> {
        self.client
            .push_blob(&self.registry_ref.repository, &digest.to_string(), data)
            .await
            .map_err(|e| map_registry_error(e, "uploading blob"))?;
        Ok(())
    }

    async fn put_manifest(&mut self, manifest: &RawManifest) -> Result<()> {
        let media_type = if manifest.media_type.is_empty() {
            crate::manifest::detect_media_type(&manifest.bytes).unwrap_or_default()
        } else {
            manifest.media_type.clone()
        };
        self.client
            .push_manifest(
                &self.registry_ref.repository,
                &self.target_reference(),
                &media_type,
                &manifest.bytes,
            )
            .await
            .map_err(|e| map_registry_error(e, "uploading manifest"))?;
        self.last_manifest_digest = Some(Digest::from_bytes(&manifest.bytes));
        Ok(())
    }

    async fn put_manifest_instance(
        &mut self,
        digest: &Digest,
        manifest: &RawManifest,
    ) -> Result<()> {
        let media_type = if manifest.media_type.is_empty() {
            crate::manifest::detect_media_type(&manifest.bytes).unwrap_or_default()
        } else {
            manifest.media_type.clone()
        };
        self.client
            .push_manifest(
                &self.registry_ref.repository,
                &digest.to_string(),
                &media_type,
                &manifest.bytes,
            )
            .await
            .map_err(|e| map_registry_error(e, "uploading manifest instance"))?;
        Ok(())
    }

    async fn put_signatures(
        &mut self,
        instance: Option<&Digest>,
        signatures: &[Vec<u8>],
    ) -> Result<()> {
        if signatures.is_empty() {
            // Match containers/image: an empty signature list is a no-op for
            // both lookaside storage and sigstore attachments.
            return Ok(());
        }
        let digest = match instance {
            Some(digest) => digest.clone(),
            None => self
                .last_manifest_digest
                .clone()
                .ok_or_else(|| Error::Other("no manifest digest for signatures".into()))?,
        };
        let digest_string = digest.to_string();
        let image_ref = self.image_ref_string();
        let mut sigstore_signatures = Vec::new();
        let mut other_signatures: Vec<&Vec<u8>> = Vec::new();
        for signature in signatures {
            if signature.starts_with(b"\x00sigstore-json\n") {
                match ImageSignature::from_blob(signature) {
                    Ok(ImageSignature::Sigstore(sig)) => sigstore_signatures.push(sig),
                    Ok(other) => {
                        return Err(Error::Other(format!(
                            "unexpected signature format {:?} in sigstore envelope",
                            other.format_id()
                        )));
                    }
                    Err(err) => {
                        return Err(Error::Other(format!(
                            "parsing sigstore signature: {err}"
                        )));
                    }
                }
            } else {
                other_signatures.push(signature);
            }
        }

        if !sigstore_signatures.is_empty() {
            self.put_sigstore_attachments(&digest, &sigstore_signatures)
                .await?;
        }

        if !other_signatures.is_empty() {
            for (index, signature) in other_signatures.iter().enumerate() {
                let url = self
                    .registries_d
                    .signature_storage_url(&image_ref, &digest_string, index, true)
                    .map_err(|e| Error::Other(e.to_string()))?;
                write_lookaside_bytes(&url, signature)?;
            }
            // Remove stale trailing lookaside signatures; stop at the first
            // missing index like containers/image.
            let mut index = other_signatures.len();
            loop {
                let url = self
                    .registries_d
                    .signature_storage_url(&image_ref, &digest_string, index, true)
                    .map_err(|e| Error::Other(e.to_string()))?;
                if delete_lookaside_file(&url)? {
                    break;
                }
                index += 1;
            }
        }
        Ok(())
    }

    async fn commit(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Load registries.d configuration for signature storage, if configured.
pub fn load_signature_config(options: ConfigOptions) -> RegistriesDConfig {
    load_registries_d(&options).unwrap_or_default()
}

/// Fetch tags from a docker repository reference for `list-tags`.
pub async fn list_registry_tags(
    client: &RegistryClient,
    repository: &str,
) -> std::result::Result<Vec<String>, RegistryError> {
    client.list_tags(repository).await
}
