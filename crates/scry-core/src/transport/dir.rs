//! `dir:` transport (`containers/image` directory layout).
//!
//! Layout:
//! - `manifest.json`: raw manifest bytes
//! - `version`: `Directory Transport Version: 1.1\n` for sha256-only images,
//!   `Directory Transport Version: 1.2\n` if any non-sha256 digest is used
//! - `<hex>`: blobs (config and layers); for non-sha256 algorithms the name is
//!   `<algorithm>-<hex>`
//! - `<hex>.manifest.json` / `<algorithm>-<hex>.manifest.json`: secondary
//!   manifests referenced by a manifest list/index
//! - `signature-1`, `signature-N`: signatures (ignored by this implementation)
//!
//! When writing to a non-empty directory, it must already look like a `dir:`
//! transport directory (valid version file); its contents are then replaced,
//! matching skopeo.

use std::fs;
use std::path::{Path, PathBuf};

use async_trait::async_trait;

use crate::digest::{Algorithm, Digest};
use crate::error::{Error, Result};
use crate::manifest::RawManifest;
use crate::reference::ImageReference;

use super::{DesiredCompression, ImageDestination, ImageSource, SystemContext, verify_blob_digest};

/// Version file written when all digests are sha256.
pub const DIR_VERSION_SHA256: &str = "Directory Transport Version: 1.1\n";
/// Version file written when a sha256, sha512 or other non-sha256 digest is used.
pub const DIR_VERSION_NON_SHA256: &str = "Directory Transport Version: 1.2\n";

/// Transport version accepted when reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirVersion {
    V1_1,
    V1_2,
}

impl DirVersion {
    /// Parse the exact contents of a `dir:` version file.
    pub fn parse(contents: &str) -> Result<Self> {
        match contents {
            DIR_VERSION_SHA256 => Ok(DirVersion::V1_1),
            DIR_VERSION_NON_SHA256 => Ok(DirVersion::V1_2),
            other => Err(Error::Other(format!(
                "invalid version file content: {other:?}"
            ))),
        }
    }

    /// Exact string to write into the version file.
    pub const fn as_str(self) -> &'static str {
        match self {
            DirVersion::V1_1 => DIR_VERSION_SHA256,
            DirVersion::V1_2 => DIR_VERSION_NON_SHA256,
        }
    }
}

/// Blob path inside a dir layout: `<hex>` for sha256, `<algo>-<hex>` otherwise.
fn blob_path(dir: &Path, digest: &Digest) -> PathBuf {
    let filename = match digest.algorithm() {
        Algorithm::Sha256 => digest.hex().to_string(),
        algo => format!("{algo}-{}", digest.hex()),
    };
    dir.join(filename)
}

/// Secondary manifest path inside a dir layout.
fn manifest_instance_path(dir: &Path, digest: &Digest) -> PathBuf {
    let filename = match digest.algorithm() {
        Algorithm::Sha256 => format!("{}.manifest.json", digest.hex()),
        algo => format!("{algo}-{}.manifest.json", digest.hex()),
    };
    dir.join(filename)
}

/// Signature blob path: `signature-N` for primary images,
/// `<hex>.signature-N` (or `<algo>-<hex>.signature-N`) for instances.
fn signature_path(dir: &Path, index: usize, instance: Option<&Digest>) -> PathBuf {
    let number = index + 1;
    match instance {
        Some(digest) => {
            let prefix = match digest.algorithm() {
                Algorithm::Sha256 => digest.hex().to_string(),
                algo => format!("{algo}-{}", digest.hex()),
            };
            dir.join(format!("{prefix}.signature-{number}"))
        }
        None => dir.join(format!("signature-{number}")),
    }
}

fn read_manifest_file(path: &Path) -> Result<RawManifest> {
    let bytes =
        fs::read(path).map_err(|e| Error::Other(format!("open {}: {e}", path.display())))?;
    let raw = RawManifest::new(bytes, None)?;
    super::validate_manifest_media_type(&raw, None)?;
    Ok(raw)
}

/// Source for `dir:<path>`.
pub struct DirSource {
    reference: ImageReference,
    path: PathBuf,
}

impl DirSource {
    /// Open an existing `dir:` image directory.
    pub fn open(reference: ImageReference, path: &Path) -> Result<Self> {
        if !path.is_dir() {
            // Match skopeo's behavior: reading manifest.json fails with the
            // file path in the error when the directory does not exist.
            let manifest = path.join("manifest.json");
            return Err(Error::Other(format!(
                "open {}: no such file or directory",
                manifest.display()
            )));
        }
        let version_path = path.join("version");
        match fs::read_to_string(&version_path) {
            Ok(contents) => {
                DirVersion::parse(&contents)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Older versions of the transport allowed a missing version
                // file; skopeo still reads such directories.
            }
            Err(e) => {
                return Err(Error::Other(format!(
                    "reading version file {:?}: {e}",
                    version_path
                )));
            }
        }
        Ok(Self {
            reference,
            path: path.to_path_buf(),
        })
    }

    fn manifest_path(&self, instance: Option<&Digest>) -> PathBuf {
        match instance {
            Some(digest) => manifest_instance_path(&self.path, digest),
            None => self.path.join("manifest.json"),
        }
    }
}

#[async_trait]
impl ImageSource for DirSource {
    fn reference(&self) -> &ImageReference {
        &self.reference
    }

    async fn manifest(&self) -> Result<RawManifest> {
        read_manifest_file(&self.manifest_path(None))
    }

    async fn manifest_instance(&self, digest: &Digest) -> Result<RawManifest> {
        let path = self.manifest_path(Some(digest));
        let bytes = fs::read(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::BlobNotFound(format!(
                    "manifest instance {digest} not found in {}",
                    self.path.display()
                ))
            } else {
                Error::Other(format!("open {}: {e}", path.display()))
            }
        })?;
        RawManifest::new(bytes, None)
    }

    async fn blob(&self, digest: &Digest) -> Result<Vec<u8>> {
        let path = blob_path(&self.path, digest);
        let data = fs::read(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::BlobNotFound(format!(
                    "blob {digest} not found in {}",
                    self.path.display()
                ))
            } else {
                Error::Other(format!("open {}: {e}", path.display()))
            }
        })?;
        verify_blob_digest(digest, &data)?;
        Ok(data)
    }

    async fn signatures(&self, instance: Option<&Digest>) -> Result<Vec<Vec<u8>>> {
        let mut signatures = Vec::new();
        let mut index = 0;
        loop {
            let path = signature_path(&self.path, index, instance);
            match fs::read(&path) {
                Ok(sig) => signatures.push(sig),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => {
                    return Err(Error::Other(format!(
                        "reading signature {}: {e}",
                        path.display()
                    )));
                }
            }
            index += 1;
        }
        Ok(signatures)
    }
}

/// Open a `dir:` source.
pub fn open_source(reference: &ImageReference, path: &Path) -> Result<DirSource> {
    DirSource::open(reference.clone(), path)
}

/// Destination for `dir:<path>`.
pub struct DirDestination {
    reference: ImageReference,
    path: PathBuf,
    desired: DesiredCompression,
    uses_non_sha256: bool,
}

impl DirDestination {
    /// Create/open a destination dir, validating or clearing an existing dir
    /// transport directory just like skopeo.
    pub fn open(reference: ImageReference, path: &Path, sys: &SystemContext) -> Result<Self> {
        let desired = if sys.dir_force_compress {
            if sys.dir_force_decompress {
                return Err(Error::Other(
                    "Cannot compress and decompress at the same time".into(),
                ));
            }
            DesiredCompression::Compress
        } else if sys.dir_force_decompress {
            DesiredCompression::Decompress
        } else {
            DesiredCompression::PreserveOriginal
        };

        if path.exists() {
            if !path.is_dir() {
                return Err(Error::Other(format!(
                    "{} exists and is not a directory",
                    path.display()
                )));
            }
            let empty = fs::read_dir(path)?.next().is_none();
            if !empty {
                let version_path = path.join("version");
                let contents = match fs::read_to_string(&version_path) {
                    Ok(c) => c,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err(Error::Other(
                            "not a containers image directory, don't want to overwrite important data"
                                .into(),
                        ));
                    }
                    Err(e) => {
                        return Err(Error::Other(format!(
                            "checking if path exists {:?}: {e}",
                            version_path
                        )));
                    }
                };
                match DirVersion::parse(&contents) {
                    Ok(_) => {}
                    Err(_) => {
                        return Err(Error::Other(
                            "not a containers image directory, don't want to overwrite important data"
                                .into(),
                        ));
                    }
                }
                // Replace existing image directory contents.
                for entry in fs::read_dir(path)? {
                    let entry = entry?;
                    let entry_path = entry.path();
                    if entry.file_type()?.is_dir() {
                        fs::remove_dir_all(&entry_path)?;
                    } else {
                        fs::remove_file(&entry_path)?;
                    }
                }
            }
        } else {
            fs::create_dir_all(path)
                .map_err(|e| Error::Other(format!("unable to create directory {:?}: {e}", path)))?;
        }

        Ok(Self {
            reference,
            path: path.to_path_buf(),
            desired,
            uses_non_sha256: false,
        })
    }
}

#[async_trait]
impl ImageDestination for DirDestination {
    fn reference(&self) -> &ImageReference {
        &self.reference
    }

    fn supported_manifest_types(&self) -> &'static [&'static str] {
        // The dir transport can store any manifest verbatim.
        &[
            crate::manifest::OCI_MANIFEST_MEDIA_TYPE,
            crate::manifest::OCI_INDEX_MEDIA_TYPE,
            crate::manifest::DOCKER_V2_MANIFEST_MEDIA_TYPE,
            crate::manifest::DOCKER_V2_LIST_MEDIA_TYPE,
        ]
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
        if digest.algorithm() != Algorithm::Sha256 {
            self.uses_non_sha256 = true;
        }
        let path = blob_path(&self.path, digest);
        fs::write(&path, data)
            .map_err(|e| Error::Other(format!("writing blob {}: {e}", path.display())))?;
        Ok(())
    }

    async fn put_manifest(&mut self, manifest: &RawManifest) -> Result<()> {
        let path = self.path.join("manifest.json");
        fs::write(&path, &manifest.bytes)
            .map_err(|e| Error::Other(format!("writing manifest {}: {e}", path.display())))?;
        Ok(())
    }

    async fn put_signatures(
        &mut self,
        instance: Option<&Digest>,
        signatures: &[Vec<u8>],
    ) -> Result<()> {
        for (index, signature) in signatures.iter().enumerate() {
            if let Some(digest) = instance
                && digest.algorithm() != Algorithm::Sha256
            {
                self.uses_non_sha256 = true;
            }
            let path = signature_path(&self.path, index, instance);
            fs::write(&path, signature)
                .map_err(|e| Error::Other(format!("writing signature {}: {e}", path.display())))?;
        }
        Ok(())
    }

    async fn put_manifest_instance(
        &mut self,
        digest: &Digest,
        manifest: &RawManifest,
    ) -> Result<()> {
        digest.verify(&manifest.bytes)?;
        if digest.algorithm() != Algorithm::Sha256 {
            self.uses_non_sha256 = true;
        }
        let path = manifest_instance_path(&self.path, digest);
        fs::write(&path, &manifest.bytes)
            .map_err(|e| Error::Other(format!("writing manifest {}: {e}", path.display())))?;
        Ok(())
    }

    async fn commit(&mut self) -> Result<()> {
        let version = if self.uses_non_sha256 {
            DirVersion::V1_2
        } else {
            DirVersion::V1_1
        };
        let version_path = self.path.join("version");
        fs::write(&version_path, version.as_str())
            .map_err(|e| Error::Other(format!("writing version file {:?}: {e}", version_path)))?;
        Ok(())
    }
}

/// Open a `dir:` destination.
pub fn open_destination(
    reference: &ImageReference,
    path: &Path,
    sys: &SystemContext,
) -> Result<DirDestination> {
    DirDestination::open(reference.clone(), path, sys)
}
