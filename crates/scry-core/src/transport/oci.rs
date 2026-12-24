//! `oci:` transport (OCI image layout directory).
//!
//! Layout:
//! - `oci-layout` containing `{"imageLayoutVersion":"1.0.0"}`
//! - `index.json` with descriptors; the tag is stored in the
//!   `org.opencontainers.image.ref.name` annotation (if a tag was given)
//! - `blobs/<algorithm>/<hex>` for configs, layers, manifests and nested indexes
//!
//! Reading an OCI layout with no tag chooses the only manifest, or fails if
//! there is more than one image. Deleting is supported (matching skopeo) and
//! prunes unreferenced blobs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use async_trait::async_trait;

use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::manifest::{
    ANNOTATION_REF_NAME, DOCKER_V1_MANIFEST_MEDIA_TYPE, DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE,
    Descriptor, ImageIndex, ManifestKind, OCI_INDEX_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPE,
    RawManifest,
};
use crate::reference::{ImageReference, ReferenceSpec};

use super::{DesiredCompression, ImageDestination, ImageSource, SystemContext, verify_blob_digest};

/// Relative blob path (`blobs/<algo>/<hex>`) used inside an OCI layout.
pub(crate) fn blob_rel_path(digest: &Digest) -> PathBuf {
    PathBuf::from("blobs")
        .join(digest.algorithm().as_str())
        .join(digest.hex())
}

/// Path of a blob in an OCI layout, optionally using a shared blob directory.
pub(crate) fn blob_path(root: &Path, shared: Option<&Path>, digest: &Digest) -> PathBuf {
    match shared {
        Some(shared) => shared.join(blob_rel_path(digest)),
        None => root.join(blob_rel_path(digest)),
    }
}

pub(crate) fn read_raw_blob(
    root: &Path,
    shared: Option<&Path>,
    digest: &Digest,
) -> Result<Vec<u8>> {
    let path = blob_path(root, shared, digest);
    fs::read(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Error::BlobNotFound(format!("blob {digest} not found at {}", path.display()))
        } else {
            Error::Other(format!("open {}: {e}", path.display()))
        }
    })
}

pub(crate) fn read_blob(root: &Path, shared: Option<&Path>, digest: &Digest) -> Result<Vec<u8>> {
    let data = read_raw_blob(root, shared, digest)?;
    verify_blob_digest(digest, &data)?;
    Ok(data)
}

pub(crate) fn write_raw_blob(
    root: &Path,
    shared: Option<&Path>,
    digest: &Digest,
    data: &[u8],
) -> Result<()> {
    let path = blob_path(root, shared, digest);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, data)
        .map_err(|e| Error::Other(format!("writing blob {}: {e}", path.display())))?;
    Ok(())
}

pub(crate) fn write_blob(
    root: &Path,
    shared: Option<&Path>,
    digest: &Digest,
    data: &[u8],
) -> Result<()> {
    verify_blob_digest(digest, data)?;
    write_raw_blob(root, shared, digest, data)
}

/// Read a manifest blob. Signed Docker schema 1 manifests are stored under
/// their payload digest, which is not the SHA-256 of the raw signed bytes.
pub(crate) fn read_manifest_blob(
    root: &Path,
    shared: Option<&Path>,
    digest: &Digest,
    media_type: Option<&str>,
) -> Result<Vec<u8>> {
    if media_type == Some(DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE) {
        read_raw_blob(root, shared, digest)
    } else {
        read_blob(root, shared, digest)
    }
}

pub(crate) fn manifest_from_stored_bytes(
    bytes: Vec<u8>,
    digest: &Digest,
    media_type: Option<&str>,
) -> Result<RawManifest> {
    let raw = RawManifest::new(bytes, media_type)?;
    super::validate_manifest_media_type(&raw, media_type)?;
    if raw.kind() == ManifestKind::DockerV1Signed {
        let actual = raw.digest()?;
        if &actual != digest {
            return Err(Error::Other(format!(
                "digest mismatch: expected {digest}, got {actual}"
            )));
        }
    }
    Ok(raw)
}

pub(crate) fn write_manifest_blob(
    root: &Path,
    shared: Option<&Path>,
    digest: &Digest,
    manifest: &RawManifest,
) -> Result<()> {
    if manifest.kind() == ManifestKind::DockerV1Signed {
        write_raw_blob(root, shared, digest, &manifest.bytes)
    } else {
        write_blob(root, shared, digest, &manifest.bytes)
    }
}

pub(crate) fn read_index_bytes(bytes: &[u8]) -> Result<ImageIndex> {
    serde_json::from_slice(bytes)
        .map_err(|e| Error::InvalidManifest(format!("decoding OCI index.json: {e}")))
}

pub(crate) fn read_index(root: &Path) -> Result<ImageIndex> {
    let path = root.join("index.json");
    let bytes =
        fs::read(&path).map_err(|e| Error::Other(format!("open {}: {e}", path.display())))?;
    read_index_bytes(&bytes)
}

/// Select a manifest descriptor from an OCI index.
///
/// Returns the descriptor and its index in `index.manifests`.
pub(crate) fn select_descriptor(
    index: &ImageIndex,
    tag: Option<&str>,
    source_index: Option<usize>,
) -> Result<(Descriptor, usize)> {
    if let Some(source_index) = source_index {
        let descriptor = index.manifests.get(source_index).ok_or_else(|| {
            Error::Other(format!(
                "index {source_index} is too large, only {} entries available",
                index.manifests.len()
            ))
        })?;
        return Ok((descriptor.clone(), source_index));
    }
    if let Some(tag) = tag {
        let supported = |mt: &str| {
            matches!(
                mt,
                OCI_MANIFEST_MEDIA_TYPE
                    | OCI_INDEX_MEDIA_TYPE
                    | crate::manifest::DOCKER_V2_MANIFEST_MEDIA_TYPE
                    | crate::manifest::DOCKER_V2_LIST_MEDIA_TYPE
                    | DOCKER_V1_MANIFEST_MEDIA_TYPE
                    | DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE
            )
        };
        let mut unsupported = Vec::new();
        for (i, descriptor) in index.manifests.iter().enumerate() {
            let ref_name = descriptor
                .annotations
                .as_ref()
                .and_then(|a| a.get(ANNOTATION_REF_NAME));
            if ref_name.is_some_and(|n| n == tag) {
                if supported(&descriptor.media_type) {
                    return Ok((descriptor.clone(), i));
                }
                unsupported.push(descriptor.media_type.clone());
            }
        }
        if !unsupported.is_empty() {
            return Err(Error::Other(format!(
                "reference {tag:?} matches unsupported manifest MIME types {:?}",
                unsupported
            )));
        }
        return Err(Error::ImageNotFound(format!(
            "no descriptor found for reference {tag:?}"
        )));
    }
    if index.manifests.len() == 1 {
        return Ok((index.manifests[0].clone(), 0));
    }
    if index.manifests.is_empty() {
        return Err(Error::ImageNotFound(
            "no descriptor found in OCI layout index".into(),
        ));
    }
    Err(Error::Other(
        "more than one image in oci, choose an image".into(),
    ))
}

pub(crate) fn select_descriptor_for_reference(
    index: &ImageIndex,
    spec: &ReferenceSpec,
) -> Result<(Descriptor, usize)> {
    match spec {
        ReferenceSpec::Oci {
            tag, index: pos, ..
        } => select_descriptor(index, tag.as_deref(), *pos),
        ReferenceSpec::OciArchive { tag, .. } => select_descriptor(index, tag.as_deref(), None),
        _ => Err(Error::Other(
            "internal error: reference is not an OCI reference".into(),
        )),
    }
}

/// Add a manifest descriptor to an index, matching `ociImageDestination.addManifest`.
pub(crate) fn add_manifest_descriptor(index: &mut ImageIndex, descriptor: Descriptor) {
    let new_ref_name = descriptor
        .annotations
        .as_ref()
        .and_then(|a| a.get(ANNOTATION_REF_NAME))
        .filter(|s| !s.is_empty())
        .cloned();
    if let Some(ref_name) = &new_ref_name {
        for manifest in &mut index.manifests {
            let matches = manifest
                .annotations
                .as_ref()
                .and_then(|a| a.get(ANNOTATION_REF_NAME))
                .is_some_and(|n| n == ref_name);
            if matches {
                if let Some(annotations) = &mut manifest.annotations {
                    annotations.remove(ANNOTATION_REF_NAME);
                    if annotations.is_empty() {
                        manifest.annotations = None;
                    }
                }
                break;
            }
        }
    }
    if let Some(existing) = index.manifests.iter_mut().find(|manifest| {
        manifest.digest == descriptor.digest
            && manifest
                .annotations
                .as_ref()
                .and_then(|a| a.get(ANNOTATION_REF_NAME))
                .is_none_or(|s| s.is_empty())
    }) {
        *existing = descriptor;
        return;
    }
    index.manifests.push(descriptor);
}

/// Convert a manifest to OCI format if it isn't already OCI.
pub(crate) fn ensure_oci_manifest(manifest: &RawManifest) -> Result<RawManifest> {
    match manifest.kind() {
        ManifestKind::OciManifest | ManifestKind::OciIndex => Ok(manifest.clone()),
        ManifestKind::DockerV2Manifest | ManifestKind::DockerV2List => manifest.to_oci(),
        ManifestKind::DockerV1 | ManifestKind::DockerV1Signed => {
            Err(Error::UnsupportedManifestType(format!(
                "cannot store Docker schema 1 manifest ({}) in an OCI layout",
                manifest.media_type
            )))
        }
        ManifestKind::Unknown => manifest.convert_to(if manifest.is_index() {
            OCI_INDEX_MEDIA_TYPE
        } else {
            OCI_MANIFEST_MEDIA_TYPE
        }),
    }
}

pub(crate) fn index_to_bytes(index: &ImageIndex) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(index)?)
}

/// Source for `oci:<path>[:<tag>]`.
pub struct OciSource {
    reference: ImageReference,
    root: PathBuf,
    shared_blob_dir: Option<PathBuf>,
    index: ImageIndex,
    descriptor: Descriptor,
}

impl OciSource {
    /// Open an existing OCI layout directory.
    pub fn open(reference: ImageReference, root: &Path, sys: &SystemContext) -> Result<Self> {
        let index = read_index(root)?;
        let descriptor = {
            let (descriptor, _) = select_descriptor_for_reference(&index, reference.spec())?;
            descriptor
        };
        Ok(Self {
            reference,
            root: root.to_path_buf(),
            shared_blob_dir: sys.oci_shared_blob_dir.clone(),
            index,
            descriptor,
        })
    }

    fn blob_root(&self) -> Option<&Path> {
        self.shared_blob_dir.as_deref()
    }
}

#[async_trait]
impl ImageSource for OciSource {
    fn reference(&self) -> &ImageReference {
        &self.reference
    }

    async fn manifest(&self) -> Result<RawManifest> {
        let bytes = read_manifest_blob(
            &self.root,
            self.blob_root(),
            &self.descriptor.digest,
            Some(&self.descriptor.media_type),
        )?;
        manifest_from_stored_bytes(
            bytes,
            &self.descriptor.digest,
            Some(&self.descriptor.media_type),
        )
    }

    async fn manifest_instance(&self, digest: &Digest) -> Result<RawManifest> {
        let media_type = self
            .index
            .manifests
            .iter()
            .find(|d| &d.digest == digest)
            .map(|d| d.media_type.clone());
        let bytes =
            read_manifest_blob(&self.root, self.blob_root(), digest, media_type.as_deref())?;
        manifest_from_stored_bytes(bytes, digest, media_type.as_deref())
    }

    async fn blob(&self, digest: &Digest) -> Result<Vec<u8>> {
        read_blob(&self.root, self.blob_root(), digest)
    }
}

pub fn open_source(
    reference: &ImageReference,
    spec: &ReferenceSpec,
    sys: &SystemContext,
) -> Result<OciSource> {
    let ReferenceSpec::Oci { path, .. } = spec else {
        return Err(Error::Other(
            "internal error: expected oci: reference".into(),
        ));
    };
    OciSource::open(reference.clone(), path, sys)
}

/// Destination for `oci:<path>[:<tag>]`.
pub struct OciDestination {
    reference: ImageReference,
    root: PathBuf,
    shared_blob_dir: Option<PathBuf>,
    tag: Option<String>,
    index: ImageIndex,
    desired: DesiredCompression,
    preserve_digests: bool,
}

impl OciDestination {
    /// Open/create an OCI layout destination.
    pub fn open(reference: ImageReference, path: &Path, sys: &SystemContext) -> Result<Self> {
        let tag = match reference.spec() {
            ReferenceSpec::Oci { tag, index, .. } => {
                if let Some(i) = index {
                    return Err(Error::Other(format!(
                        "Destination reference must not contain a manifest index @{i}"
                    )));
                }
                tag.clone()
            }
            _ => None,
        };
        fs::create_dir_all(path)
            .map_err(|e| Error::Other(format!("unable to create directory {:?}: {e}", path)))?;
        fs::create_dir_all(path.join("blobs"))?;
        let index_path = path.join("index.json");
        let index = if index_path.exists() {
            read_index(path)?
        } else {
            ImageIndex::new_oci(Vec::new())
        };
        let desired = if sys.oci_accept_uncompressed_layers {
            DesiredCompression::PreserveOriginal
        } else {
            DesiredCompression::Compress
        };
        Ok(Self {
            reference,
            root: path.to_path_buf(),
            shared_blob_dir: sys.oci_shared_blob_dir.clone(),
            tag,
            index,
            desired,
            preserve_digests: sys.preserve_digests,
        })
    }
}

#[async_trait]
impl ImageDestination for OciDestination {
    fn reference(&self) -> &ImageReference {
        &self.reference
    }

    fn supported_manifest_types(&self) -> &'static [&'static str] {
        if self.preserve_digests {
            &[
                OCI_MANIFEST_MEDIA_TYPE,
                OCI_INDEX_MEDIA_TYPE,
                crate::manifest::DOCKER_V2_MANIFEST_MEDIA_TYPE,
                crate::manifest::DOCKER_V2_LIST_MEDIA_TYPE,
            ]
        } else {
            &[OCI_MANIFEST_MEDIA_TYPE, OCI_INDEX_MEDIA_TYPE]
        }
    }

    fn desired_layer_compression(&self) -> DesiredCompression {
        self.desired
    }

    async fn put_blob(
        &mut self,
        digest: &Digest,
        data: &[u8],
        _media_type: Option<&str>,
    ) -> Result<()> {
        write_blob(&self.root, self.shared_blob_dir.as_deref(), digest, data)
    }

    async fn put_manifest(&mut self, manifest: &RawManifest) -> Result<()> {
        let manifest = if self.preserve_digests
            || matches!(
                manifest.kind(),
                ManifestKind::DockerV1 | ManifestKind::DockerV1Signed
            ) {
            manifest.clone()
        } else {
            ensure_oci_manifest(manifest)?
        };
        let digest = manifest.digest()?;
        let media_type = manifest.media_type.clone();
        write_manifest_blob(
            &self.root,
            self.shared_blob_dir.as_deref(),
            &digest,
            &manifest,
        )?;
        let mut descriptor = Descriptor::new(media_type, digest, manifest.bytes.len() as i64);
        if let Some(tag) = &self.tag {
            descriptor.annotations = Some(BTreeMap::from([(
                ANNOTATION_REF_NAME.to_string(),
                tag.clone(),
            )]));
        }
        add_manifest_descriptor(&mut self.index, descriptor);
        Ok(())
    }

    async fn put_signatures(
        &mut self,
        _instance: Option<&Digest>,
        signatures: &[Vec<u8>],
    ) -> Result<()> {
        if signatures.is_empty() {
            Ok(())
        } else {
            Err(Error::Unsupported(
                "Pushing signatures for OCI images is not supported".into(),
            ))
        }
    }

    async fn put_manifest_instance(
        &mut self,
        digest: &Digest,
        manifest: &RawManifest,
    ) -> Result<()> {
        let manifest = if self.preserve_digests
            || matches!(
                manifest.kind(),
                ManifestKind::DockerV1 | ManifestKind::DockerV1Signed
            ) {
            manifest.clone()
        } else {
            ensure_oci_manifest(manifest)?
        };
        if manifest.kind() == ManifestKind::DockerV1Signed {
            let actual = manifest.digest()?;
            if &actual != digest {
                return Err(Error::Other(format!(
                    "digest mismatch: expected {digest}, got {actual}"
                )));
            }
        } else {
            digest.verify(&manifest.bytes)?;
        }
        write_manifest_blob(
            &self.root,
            self.shared_blob_dir.as_deref(),
            digest,
            &manifest,
        )
    }

    async fn commit(&mut self) -> Result<()> {
        fs::create_dir_all(self.root.join("blobs"))?;
        let layout = br#"{"imageLayoutVersion":"1.0.0"}"#;
        fs::write(self.root.join("oci-layout"), layout).map_err(|e| {
            Error::Other(format!(
                "writing oci-layout in {}: {e}",
                self.root.display()
            ))
        })?;
        let index_bytes = index_to_bytes(&self.index)?;
        let index_path = self.root.join("index.json");
        fs::write(&index_path, index_bytes)
            .map_err(|e| Error::Other(format!("writing {}: {e}", index_path.display())))?;
        Ok(())
    }
}

pub fn open_destination(
    reference: &ImageReference,
    spec: &ReferenceSpec,
    sys: &SystemContext,
) -> Result<OciDestination> {
    let ReferenceSpec::Oci { path, .. } = spec else {
        return Err(Error::Other(
            "internal error: expected oci: reference".into(),
        ));
    };
    OciDestination::open(reference.clone(), path, sys)
}

fn collect_descriptor_blobs<F>(
    descriptor: &Descriptor,
    read: &F,
    out: &mut BTreeSet<Digest>,
    visited: &mut BTreeSet<Digest>,
) -> Result<()>
where
    F: Fn(&Digest) -> Result<Vec<u8>>,
{
    if !visited.insert(descriptor.digest.clone()) {
        return Ok(());
    }
    out.insert(descriptor.digest.clone());
    match descriptor.media_type.as_str() {
        OCI_MANIFEST_MEDIA_TYPE | crate::manifest::DOCKER_V2_MANIFEST_MEDIA_TYPE => {
            let bytes = read(&descriptor.digest)?;
            let raw = RawManifest::new(bytes, Some(&descriptor.media_type))?;
            let manifest = raw.as_image_manifest()?;
            out.insert(manifest.config.digest.clone());
            for layer in manifest.layers {
                out.insert(layer.digest);
            }
            if let Some(subject) = manifest.subject {
                collect_descriptor_blobs(&subject, read, out, visited)?;
            }
        }
        OCI_INDEX_MEDIA_TYPE | crate::manifest::DOCKER_V2_LIST_MEDIA_TYPE => {
            let bytes = read(&descriptor.digest)?;
            let raw = RawManifest::new(bytes, Some(&descriptor.media_type))?;
            let index = raw.as_index()?;
            for child in index.manifests {
                collect_descriptor_blobs(&child, read, out, visited)?;
            }
        }
        _ => {
            // Unknown media type (e.g. an artifact): only its own digest is known.
        }
    }
    Ok(())
}

fn collect_index_blobs<F>(
    index: &ImageIndex,
    read: &F,
    out: &mut BTreeSet<Digest>,
    visited: &mut BTreeSet<Digest>,
) -> Result<()>
where
    F: Fn(&Digest) -> Result<Vec<u8>>,
{
    for descriptor in &index.manifests {
        collect_descriptor_blobs(descriptor, read, out, visited)?;
    }
    Ok(())
}

/// Delete an image (tag or index entry) from an `oci:` layout, pruning blobs
/// that are no longer referenced by any remaining index entry.
pub fn delete_image(
    _reference: &ImageReference,
    spec: &ReferenceSpec,
    sys: &SystemContext,
) -> Result<()> {
    let ReferenceSpec::Oci { path, .. } = spec else {
        return Err(Error::Other(
            "internal error: expected oci: reference".into(),
        ));
    };
    let mut index = read_index(path)?;
    let (descriptor, descriptor_index) = select_descriptor_for_reference(&index, spec)?;
    let shared = sys.oci_shared_blob_dir.as_deref();
    let read = |digest: &Digest| -> Result<Vec<u8>> {
        // For deletion counting, read from shared dir or local layout.
        read_blob(path, shared, digest)
    };

    let mut removed_blobs = BTreeSet::new();
    let mut visited = BTreeSet::new();
    collect_descriptor_blobs(&descriptor, &read, &mut removed_blobs, &mut visited)?;

    index.manifests.remove(descriptor_index);
    let mut remaining_blobs = BTreeSet::new();
    let mut visited_remaining = BTreeSet::new();
    // Best effort: if a remaining image references missing blobs, don't fail
    // the deletion; simply keep whatever blobs are found.
    let _ = collect_index_blobs(&index, &read, &mut remaining_blobs, &mut visited_remaining);

    for digest in removed_blobs.difference(&remaining_blobs) {
        // Only remove from the layout's own blobs directory; never touch a
        // shared blob dir (other layouts may use it).
        let local_path = blob_path(path, None, digest);
        match fs::remove_file(&local_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(Error::Other(format!(
                    "deleting blob {}: {e}",
                    local_path.display()
                )));
            }
        }
    }

    let index_path = path.join("index.json");
    let bytes = index_to_bytes(&index)?;
    let mut bytes_with_newline = bytes;
    bytes_with_newline.push(b'\n');
    fs::write(&index_path, bytes_with_newline)
        .map_err(|e| Error::Other(format!("writing {}: {e}", index_path.display())))?;
    Ok(())
}
