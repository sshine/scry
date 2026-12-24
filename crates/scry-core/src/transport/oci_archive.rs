//! `oci-archive:` transport (a tar archive containing an OCI image layout).
//!
//! Reading extracts the archive into memory (suitable for local/small images)
//! and uses the same index/manifest rules as `oci:`. Writing builds the layout
//! in memory and writes a deterministic uncompressed tar archive on commit.
//!
//! `oci-archive:<path>[:<tag>]` is supported; there is no `@index` syntax in
//! skopeo for this transport. Deletion is not implemented (as in skopeo).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use async_trait::async_trait;

use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::manifest::{
    ANNOTATION_REF_NAME, DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE, Descriptor, ImageIndex,
    ManifestKind, OCI_INDEX_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPE, RawManifest,
};
use crate::reference::{ImageReference, ReferenceSpec};

use super::oci::{
    add_manifest_descriptor, blob_rel_path, ensure_oci_manifest, index_to_bytes,
    manifest_from_stored_bytes, read_index_bytes, select_descriptor,
};
use super::{DesiredCompression, ImageDestination, ImageSource, SystemContext, verify_blob_digest};

fn normalize_tar_path(name: &std::path::Path) -> String {
    let s = name.to_string_lossy();
    let s = s.trim_start_matches("./");
    s.trim_end_matches('/').to_string()
}

fn read_tar_entries(path: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::Other(format!(
                "creating temp directory: archive file not found: {:?}",
                path.display().to_string()
            )));
        }
        Err(e) => {
            return Err(Error::Other(format!(
                "opening archive {:?}: {e}",
                path.display()
            )));
        }
    };
    let mut entries = BTreeMap::new();
    let mut archive = tar::Archive::new(Cursor::new(bytes));
    for entry in archive
        .entries()
        .map_err(|e| Error::Other(format!("reading tar archive {:?}: {e}", path.display())))?
    {
        let mut entry = entry
            .map_err(|e| Error::Other(format!("reading tar archive {:?}: {e}", path.display())))?;
        let header = entry.header();
        let entry_type = header.entry_type();
        if !entry_type.is_file() {
            continue;
        }
        let name = normalize_tar_path(
            &entry
                .path()
                .map_err(|e| Error::Other(format!("reading tar entry path: {e}")))?,
        );
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut data)
            .map_err(|e| Error::Other(format!("reading tar entry {name:?}: {e}")))?;
        entries.insert(name, data);
    }
    Ok(entries)
}

fn entry_blob_path(digest: &Digest) -> String {
    blob_rel_path(digest).to_string_lossy().replace('\\', "/")
}

fn read_entry_raw_blob(entries: &BTreeMap<String, Vec<u8>>, digest: &Digest) -> Result<Vec<u8>> {
    let key = entry_blob_path(digest);
    entries
        .get(&key)
        .cloned()
        .ok_or_else(|| Error::BlobNotFound(format!("blob {digest} not found in OCI archive")))
}

fn read_entry_blob(entries: &BTreeMap<String, Vec<u8>>, digest: &Digest) -> Result<Vec<u8>> {
    let data = read_entry_raw_blob(entries, digest)?;
    verify_blob_digest(digest, &data)?;
    Ok(data)
}

fn read_entry_manifest_blob(
    entries: &BTreeMap<String, Vec<u8>>,
    digest: &Digest,
    media_type: Option<&str>,
) -> Result<Vec<u8>> {
    if media_type == Some(DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE) {
        read_entry_raw_blob(entries, digest)
    } else {
        read_entry_blob(entries, digest)
    }
}

/// Source for `oci-archive:<path>[:<tag>]`.
pub struct OciArchiveSource {
    reference: ImageReference,
    entries: BTreeMap<String, Vec<u8>>,
    index: ImageIndex,
    descriptor: Descriptor,
}

impl OciArchiveSource {
    /// Open an OCI archive file.
    pub fn open(reference: ImageReference, path: &Path) -> Result<Self> {
        let entries = read_tar_entries(path)?;
        let index_bytes = entries.get("index.json").ok_or_else(|| {
            Error::Other("loading tar component \"index.json\": not found".into())
        })?;
        let index = read_index_bytes(index_bytes)?;
        let tag = match reference.spec() {
            ReferenceSpec::OciArchive { tag, .. } => tag.as_deref(),
            _ => None,
        };
        let (descriptor, _) = select_descriptor(&index, tag, None)?;
        Ok(Self {
            reference,
            entries,
            index,
            descriptor,
        })
    }
}

#[async_trait]
impl ImageSource for OciArchiveSource {
    fn reference(&self) -> &ImageReference {
        &self.reference
    }

    async fn manifest(&self) -> Result<RawManifest> {
        let bytes = read_entry_manifest_blob(
            &self.entries,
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
        let bytes = read_entry_manifest_blob(&self.entries, digest, media_type.as_deref())?;
        manifest_from_stored_bytes(bytes, digest, media_type.as_deref())
    }

    async fn blob(&self, digest: &Digest) -> Result<Vec<u8>> {
        read_entry_blob(&self.entries, digest)
    }
}

pub fn open_source(
    reference: &ImageReference,
    spec: &ReferenceSpec,
    _sys: &SystemContext,
) -> Result<OciArchiveSource> {
    let ReferenceSpec::OciArchive { path, .. } = spec else {
        return Err(Error::Other(
            "internal error: expected oci-archive: reference".into(),
        ));
    };
    OciArchiveSource::open(reference.clone(), path)
}

/// Destination for `oci-archive:<path>[:<tag>]`.
pub struct OciArchiveDestination {
    reference: ImageReference,
    path: PathBuf,
    tag: Option<String>,
    blobs: BTreeMap<Digest, Vec<u8>>,
    index: ImageIndex,
    desired: DesiredCompression,
    preserve_digests: bool,
}

impl OciArchiveDestination {
    /// Create a new archive destination (always starts a fresh layout,
    /// matching skopeo, which overwrites the archive on commit).
    pub fn open(reference: ImageReference, path: &Path, sys: &SystemContext) -> Result<Self> {
        let tag = match reference.spec() {
            ReferenceSpec::OciArchive { tag, .. } => tag.clone(),
            _ => None,
        };
        let desired = if sys.oci_accept_uncompressed_layers {
            DesiredCompression::PreserveOriginal
        } else {
            DesiredCompression::Compress
        };
        Ok(Self {
            reference,
            path: path.to_path_buf(),
            tag,
            blobs: BTreeMap::new(),
            index: ImageIndex::new_oci(Vec::new()),
            desired,
            preserve_digests: sys.preserve_digests,
        })
    }

    fn write_tar(&self) -> Result<()> {
        let file = File::create(&self.path).map_err(|e| {
            Error::Other(format!("creating tar file {:?}: {e}", self.path.display()))
        })?;
        let mut builder = tar::Builder::new(file);

        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        entries.push((
            "oci-layout".to_string(),
            br#"{"imageLayoutVersion":"1.0.0"}"#.to_vec(),
        ));
        entries.push(("index.json".to_string(), index_to_bytes(&self.index)?));
        for (digest, data) in &self.blobs {
            entries.push((entry_blob_path(digest), data.clone()));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        // Add directories used by the layout for skopeo-like archives.
        let mut dirs = vec!["blobs".to_string()];
        let mut algos: Vec<String> = self
            .blobs
            .keys()
            .map(|d| d.algorithm().as_str().to_string())
            .collect();
        algos.sort();
        algos.dedup();
        for algo in algos {
            dirs.push(format!("blobs/{algo}"));
        }
        for dir in dirs {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_mode(0o755);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_size(0);
            builder
                .append_data(&mut header, format!("{dir}/"), std::io::empty())
                .map_err(|e| Error::Other(format!("writing tar directory {dir}: {e}")))?;
        }
        for (path, data) in &entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_size(data.len() as u64);
            builder
                .append_data(&mut header, path, data.as_slice())
                .map_err(|e| Error::Other(format!("writing tar entry {path}: {e}")))?;
        }
        builder
            .finish()
            .map_err(|e| Error::Other(format!("finishing OCI archive: {e}")))?;
        Ok(())
    }
}

#[async_trait]
impl ImageDestination for OciArchiveDestination {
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
        verify_blob_digest(digest, data)?;
        self.blobs.insert(digest.clone(), data.to_vec());
        Ok(())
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
        let size = manifest.bytes.len() as i64;
        self.blobs.insert(digest.clone(), manifest.bytes.clone());
        let mut descriptor = Descriptor::new(media_type, digest, size);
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
        self.blobs.insert(digest.clone(), manifest.bytes.clone());
        Ok(())
    }

    async fn commit(&mut self) -> Result<()> {
        self.write_tar()
    }
}

pub fn open_destination(
    reference: &ImageReference,
    spec: &ReferenceSpec,
    sys: &SystemContext,
) -> Result<OciArchiveDestination> {
    let ReferenceSpec::OciArchive { path, .. } = spec else {
        return Err(Error::Other(
            "internal error: expected oci-archive: reference".into(),
        ));
    };
    OciArchiveDestination::open(reference.clone(), path, sys)
}
