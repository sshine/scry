//! `docker-archive:` transport (`docker save` / `docker load` tar format).
//!
//! Layout:
//! - `manifest.json`: JSON array of `{Config, RepoTags, Layers}` items
//! - `<config-hex>.json`: config blobs
//! - `<layer-hex>.tar`: layer tarballs (uncompressed in a canonical archive;
//!   readers also accept gzip/zstd compressed layer entries)
//! - legacy metadata for `docker load`: `<layer-id>/{VERSION,json,layer.tar}`
//!   and `repositories`
//!
//! Sources synthesize a Docker v2 schema 2 manifest from the config and layers,
//! using uncompressed digest (`diff_id`) values as layer digests and returning
//! decompressed layer bytes from [`ImageSource::blob`], matching
//! `containers/image`'s tarfile source. Destinations accept Docker v2 schema 2
//! manifests (OCI manifests are converted) and write uncompressed layers.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::compression;
use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::manifest::{
    DOCKER_V2_CONFIG_MEDIA_TYPE, DOCKER_V2_LAYER_GZIP_MEDIA_TYPE, DOCKER_V2_MANIFEST_MEDIA_TYPE,
    Descriptor, ImageConfig, ImageManifest, ManifestKind, RawManifest,
};
use crate::reference::{DockerReference, ImageReference, ReferenceSpec};

use super::{DesiredCompression, ImageDestination, ImageSource, SystemContext, verify_blob_digest};

/// One entry of the top-level `manifest.json` array in a Docker archive.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DockerArchiveManifestItem {
    #[serde(rename = "Config")]
    pub config: String,
    #[serde(rename = "RepoTags", default)]
    pub repo_tags: Vec<String>,
    #[serde(rename = "Layers", default)]
    pub layers: Vec<String>,
    #[serde(rename = "Parent", default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(
        rename = "LayerSources",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub layer_sources: Option<BTreeMap<String, Value>>,
}

/// A tar entry needed by the archive reader.
#[derive(Debug, Clone)]
enum TarEntry {
    File(Vec<u8>),
    Symlink(String),
    Hardlink(String),
}

fn normalize_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn parent_and_resolve(base_path: &str, target: &str) -> String {
    if target.starts_with('/') {
        return normalize_path(target);
    }
    let parent = base_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
    if parent.is_empty() {
        normalize_path(target)
    } else {
        normalize_path(&format!("{parent}/{target}"))
    }
}

/// An in-memory Docker archive reader with random access to tar components.
pub struct DockerArchive {
    path: PathBuf,
    entries: BTreeMap<String, TarEntry>,
    /// Parsed top-level `manifest.json`.
    pub manifest: Vec<DockerArchiveManifestItem>,
}

impl DockerArchive {
    /// Open and parse a Docker archive (auto-decompressing gzip/zstd).
    pub fn open(path: &Path) -> Result<Self> {
        let raw = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::Other(format!(
                    "opening file {:?}: no such file or directory",
                    path.display().to_string()
                )));
            }
            Err(e) => {
                return Err(Error::Other(format!(
                    "opening file {:?}: {e}",
                    path.display()
                )));
            }
        };
        if raw.starts_with(b"BZh") || raw.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) {
            return Err(Error::Unsupported(
                "bzip2/xz compressed docker archives are not supported".into(),
            ));
        }
        let bytes = compression::decompress_auto(&raw).map_err(|e| {
            Error::Other(format!(
                "detecting compression for file {:?}: {e}",
                path.display()
            ))
        })?;
        let mut entries = BTreeMap::new();
        let mut archive = tar::Archive::new(std::io::Cursor::new(bytes));
        for entry in archive
            .entries()
            .map_err(|e| Error::Other(format!("reading tar archive {:?}: {e}", path.display())))?
        {
            let mut entry = entry.map_err(|e| {
                Error::Other(format!("reading tar archive {:?}: {e}", path.display()))
            })?;
            let header = entry.header();
            let entry_type = header.entry_type();
            let entry_path = entry
                .path()
                .map_err(|e| Error::Other(format!("reading tar entry path: {e}")))?;
            let name = normalize_path(&entry_path.to_string_lossy());
            if entry_type.is_file() {
                let mut data = Vec::new();
                std::io::Read::read_to_end(&mut entry, &mut data)
                    .map_err(|e| Error::Other(format!("reading tar entry {name:?}: {e}")))?;
                entries.insert(name, TarEntry::File(data));
            } else if entry_type.is_symlink() {
                let target = header
                    .link_name()
                    .ok()
                    .flatten()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                entries.insert(name, TarEntry::Symlink(target));
            } else if entry_type.is_hard_link() {
                let target = header
                    .link_name()
                    .ok()
                    .flatten()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                entries.insert(name, TarEntry::Hardlink(target));
            }
        }
        let manifest_bytes = entries.get("manifest.json").ok_or_else(|| {
            Error::Other("loading tar component \"manifest.json\": not found".into())
        })?;
        let manifest_bytes = match manifest_bytes {
            TarEntry::File(data) => data,
            _ => {
                return Err(Error::Other(
                    "manifest.json in docker archive is not a regular file".into(),
                ));
            }
        };
        let manifest: Vec<DockerArchiveManifestItem> = serde_json::from_slice(manifest_bytes)
            .map_err(|e| Error::Other(format!("decoding tar manifest.json: {e}")))?;
        Ok(Self {
            path: path.to_path_buf(),
            entries,
            manifest,
        })
    }

    /// Original archive path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Read a component by path, following one level of symlink/hardlink.
    pub fn read_component(&self, component: &str) -> Result<Vec<u8>> {
        let mut current = normalize_path(component);
        for _ in 0..4 {
            match self.entries.get(&current) {
                Some(TarEntry::File(data)) => return Ok(data.clone()),
                Some(TarEntry::Symlink(target)) => {
                    current = parent_and_resolve(&current, target);
                }
                Some(TarEntry::Hardlink(target)) => {
                    current = normalize_path(target);
                }
                None => {
                    return Err(Error::BlobNotFound(format!(
                        "loading tar component {component:?}: not found"
                    )));
                }
            }
        }
        Err(Error::Other(format!(
            "too many symlinks resolving tar component {component:?}"
        )))
    }

    /// Choose a manifest item for a reference/index.
    pub fn choose_manifest_item(
        &self,
        reference: Option<&DockerReference>,
        source_index: Option<usize>,
    ) -> Result<DockerArchiveManifestItem> {
        if let (Some(reference), Some(index)) = (reference, source_index) {
            return Err(Error::Other(format!(
                "Internal error: Cannot have both ref {reference} and source index @{index}"
            )));
        }
        if let Some(reference) = reference {
            let ref_string = reference.to_string();
            for (i, item) in self.manifest.iter().enumerate() {
                for tag in &item.repo_tags {
                    let parsed = DockerReference::parse(tag).map_err(|e| {
                        Error::Other(format!(
                            "Invalid tag {tag:?} in manifest.json item @{i}: {e}"
                        ))
                    })?;
                    if parsed.to_string() == ref_string {
                        return Ok(item.clone());
                    }
                }
            }
            return Err(Error::Other(format!("Tag {ref_string:?} not found")));
        }
        if let Some(index) = source_index {
            return self.manifest.get(index).cloned().ok_or_else(|| {
                Error::Other(format!(
                    "Invalid source index @{index}, only {} manifest items available",
                    self.manifest.len()
                ))
            });
        }
        if self.manifest.len() != 1 {
            return Err(Error::Other(format!(
                "Unexpected tar manifest.json: expected 1 item, got {}",
                self.manifest.len()
            )));
        }
        Ok(self.manifest[0].clone())
    }

    /// Tags for `skopeo list-tags`: raw `RepoTags` entries, using `@<index>`
    /// for untagged manifest items.
    pub fn list_tags(&self) -> Vec<String> {
        let mut tags = Vec::new();
        for (i, item) in self.manifest.iter().enumerate() {
            if item.repo_tags.is_empty() {
                tags.push(format!("@{i}"));
            } else {
                tags.extend(item.repo_tags.iter().cloned());
            }
        }
        tags
    }
}

/// Source for `docker-archive:<path>[:<name>:<tag>]`.
pub struct DockerArchiveSource {
    reference: ImageReference,
    config_bytes: Vec<u8>,
    config_digest: Digest,
    layers: HashMap<Digest, Vec<u8>>,
    manifest: RawManifest,
    all_tags: Vec<String>,
}

impl DockerArchiveSource {
    /// Open a Docker archive source.
    pub fn open(reference: ImageReference, path: &Path) -> Result<Self> {
        let archive = DockerArchive::open(path)?;
        let docker_ref = match reference.spec() {
            ReferenceSpec::DockerArchive {
                reference, index, ..
            } => {
                // Both a tag and an index are rejected by the parser; still
                // guard here.
                if reference.is_some() && index.is_some() {
                    return Err(Error::Other(
                        "Internal error: Cannot have both a reference and source index".into(),
                    ));
                }
                (reference.clone(), *index)
            }
            _ => (None, None),
        };
        let (docker_ref, source_index) = docker_ref;
        let item = archive.choose_manifest_item(docker_ref.as_ref(), source_index)?;
        let config_bytes = archive
            .read_component(&item.config)
            .map_err(|e| Error::Other(format!("{e}")))?;
        let config = ImageConfig::parse(&config_bytes).map_err(|_| {
            Error::InvalidConfig(format!(
                "decoding tar config {:?}: invalid JSON",
                item.config
            ))
        })?;
        let rootfs = config.rootfs.as_ref().ok_or_else(|| {
            Error::InvalidConfig(format!(
                "Invalid image config (rootFS is not set): {:?}",
                item.config
            ))
        })?;
        let diff_ids = &rootfs.diff_ids;
        if item.layers.len() != diff_ids.len() {
            return Err(Error::Other(format!(
                "Inconsistent layer count: {} in manifest, {} in config",
                item.layers.len(),
                diff_ids.len()
            )));
        }
        let mut layers: HashMap<Digest, Vec<u8>> = HashMap::new();
        let mut paths_seen: HashMap<String, Digest> = HashMap::new();
        for (i, diff_id) in diff_ids.iter().enumerate() {
            let layer_path = normalize_path(&item.layers[i]);
            if let Some(existing) = paths_seen.get(&layer_path) {
                if existing != diff_id {
                    return Err(Error::Other(format!(
                        "Layer tarfile {layer_path:?} used for two different DiffID values"
                    )));
                }
                continue;
            }
            paths_seen.insert(layer_path.clone(), diff_id.clone());
            if layers.contains_key(diff_id) {
                // Duplicate layer content referenced by multiple descriptors.
                continue;
            }
            let raw = archive
                .read_component(&layer_path)
                .map_err(|e| Error::Other(format!("reading layer {layer_path:?}: {e}")))?;
            let uncompressed = compression::decompress_auto(&raw).map_err(|e| {
                Error::Other(format!(
                    "auto-decompressing {layer_path:?} to determine its size: {e}"
                ))
            })?;
            diff_id.verify(&uncompressed)?;
            layers.insert(diff_id.clone(), uncompressed);
        }
        let config_digest = Digest::from_bytes(&config_bytes);
        let config_descriptor = Descriptor::new(
            DOCKER_V2_CONFIG_MEDIA_TYPE,
            config_digest.clone(),
            config_bytes.len() as i64,
        );
        let mut layer_descriptors = Vec::with_capacity(diff_ids.len());
        for diff_id in diff_ids {
            let size = layers
                .get(diff_id)
                .map(|data| data.len() as i64)
                .ok_or_else(|| {
                    Error::Other(format!(
                        "Internal inconsistency: Information about layer {diff_id} missing"
                    ))
                })?;
            layer_descriptors.push(Descriptor::new(
                DOCKER_V2_LAYER_GZIP_MEDIA_TYPE,
                diff_id.clone(),
                size,
            ));
        }
        let image_manifest = ImageManifest::new_docker_v2s2(config_descriptor, layer_descriptors);
        let manifest = image_manifest.to_raw()?;
        let all_tags = archive.list_tags();
        Ok(Self {
            reference,
            config_bytes,
            config_digest,
            layers,
            manifest,
            all_tags,
        })
    }
}

#[async_trait]
impl ImageSource for DockerArchiveSource {
    fn reference(&self) -> &ImageReference {
        &self.reference
    }

    async fn manifest(&self) -> Result<RawManifest> {
        Ok(self.manifest.clone())
    }

    async fn manifest_instance(&self, _digest: &Digest) -> Result<RawManifest> {
        Err(Error::Unsupported(
            "Manifest lists are not supported by \"docker-archive:\"".into(),
        ))
    }

    async fn blob(&self, digest: &Digest) -> Result<Vec<u8>> {
        if digest == &self.config_digest {
            return Ok(self.config_bytes.clone());
        }
        if let Some(layer) = self.layers.get(digest) {
            return Ok(layer.clone());
        }
        Err(Error::BlobNotFound(format!("Unknown blob {digest}")))
    }

    async fn list_tags(&self) -> Result<Vec<String>> {
        Ok(self.all_tags.clone())
    }
}

pub fn open_source(
    reference: &ImageReference,
    spec: &ReferenceSpec,
    _sys: &SystemContext,
) -> Result<DockerArchiveSource> {
    let ReferenceSpec::DockerArchive { path, .. } = spec else {
        return Err(Error::Other(
            "internal error: expected docker-archive: reference".into(),
        ));
    };
    DockerArchiveSource::open(reference.clone(), path)
}

/// Destination for `docker-archive:<path>[:<name>:<tag>]`.
pub struct DockerArchiveDestination {
    reference: ImageReference,
    path: PathBuf,
    additional_tags: Vec<DockerReference>,
    blobs: HashMap<Digest, Vec<u8>>,
    blob_order: Vec<Digest>,
    manifest: Option<ImageManifest>,
}

impl DockerArchiveDestination {
    /// Create a destination for a new Docker archive.
    pub fn open(reference: ImageReference, path: &Path, sys: &SystemContext) -> Result<Self> {
        if let ReferenceSpec::DockerArchive { index, .. } = reference.spec()
            && let Some(i) = index
        {
            return Err(Error::Other(format!(
                "Destination reference must not contain a manifest index @{i}"
            )));
        }
        match std::fs::metadata(path) {
            Ok(meta) if meta.is_file() && meta.len() != 0 => {
                return Err(Error::Other(
                    "docker-archive doesn't support modifying existing images".into(),
                ));
            }
            Ok(meta) if meta.is_dir() => {
                return Err(Error::Other(format!(
                    "opening file {:?}: is a directory",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(Error::Other(format!(
                    "opening file {:?}: {e}",
                    path.display()
                )));
            }
        }
        Ok(Self {
            reference,
            path: path.to_path_buf(),
            additional_tags: sys.docker_archive_additional_tags.clone(),
            blobs: HashMap::new(),
            blob_order: Vec::new(),
            manifest: None,
        })
    }
}

fn write_tar_file<W: std::io::Write>(
    builder: &mut tar::Builder<W>,
    path: &str,
    data: &[u8],
    mode: u32,
) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(mode);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_size(data.len() as u64);
    builder
        .append_data(&mut header, path, data)
        .map_err(|e| Error::Other(format!("writing tar entry {path}: {e}")))?;
    Ok(())
}

fn write_tar_symlink<W: std::io::Write>(
    builder: &mut tar::Builder<W>,
    path: &str,
    target: &str,
) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Symlink);
    header.set_mode(0o777);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_size(0);
    builder
        .append_link(&mut header, path, target)
        .map_err(|e| Error::Other(format!("writing tar symlink {path}: {e}")))?;
    Ok(())
}

impl DockerArchiveDestination {
    fn repo_tags(&self) -> Vec<DockerReference> {
        let mut tags: Vec<DockerReference> = Vec::new();
        if let Some(r) = self.reference.docker_reference()
            && r.tag().is_some()
        {
            tags.push(r.clone());
        }
        for tag in &self.additional_tags {
            if !tags.contains(tag) {
                tags.push(tag.clone());
            }
        }
        tags
    }
}

#[async_trait]
impl ImageDestination for DockerArchiveDestination {
    fn reference(&self) -> &ImageReference {
        &self.reference
    }

    fn supported_manifest_types(&self) -> &'static [&'static str] {
        &[DOCKER_V2_MANIFEST_MEDIA_TYPE]
    }

    fn desired_layer_compression(&self) -> DesiredCompression {
        DesiredCompression::Decompress
    }

    async fn put_blob(
        &mut self,
        digest: &Digest,
        data: &[u8],
        _media_type: Option<&str>,
    ) -> Result<()> {
        verify_blob_digest(digest, data)?;
        if self.blobs.insert(digest.clone(), data.to_vec()).is_none() {
            self.blob_order.push(digest.clone());
        }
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
                "Storing signatures for docker tar files is not supported".into(),
            ))
        }
    }

    async fn put_manifest(&mut self, manifest: &RawManifest) -> Result<()> {
        if manifest.is_index() {
            return Err(Error::Other(
                "Manifest lists are not supported for docker tar files".into(),
            ));
        }
        let image_manifest = match manifest.kind() {
            ManifestKind::DockerV2Manifest | ManifestKind::OciManifest => {
                let parsed = manifest.as_image_manifest()?;
                if parsed.schema_version != 2 {
                    return Err(Error::Other(
                        "Unsupported manifest type, need a Docker schema 2 manifest".into(),
                    ));
                }
                parsed.to_docker_v2s2()?
            }
            _ => {
                return Err(Error::Other(
                    "Unsupported manifest type, need a Docker schema 2 manifest".into(),
                ));
            }
        };
        self.manifest = Some(image_manifest);
        Ok(())
    }

    async fn commit(&mut self) -> Result<()> {
        let manifest = self.manifest.clone().ok_or_else(|| {
            Error::Other("no manifest has been written to docker-archive destination".into())
        })?;
        let config_bytes = self
            .blobs
            .get(&manifest.config.digest)
            .cloned()
            .ok_or_else(|| {
                Error::BlobNotFound(format!("Unknown blob {}", manifest.config.digest))
            })?;
        let config_path = format!("{}.json", manifest.config.digest.hex());

        let tags = self.repo_tags();
        let file = File::create(&self.path).map_err(|e| {
            Error::Other(format!("creating archive {:?}: {e}", self.path.display()))
        })?;
        let mut builder = tar::Builder::new(file);
        let config_value: Value = serde_json::from_slice(&config_bytes)
            .map_err(|e| Error::InvalidConfig(format!("decoding image config: {e}")))?;

        // Physical layer files. containers/image writes every uploaded blob
        // immediately, so unreferenced blobs (such as the throwaway schema 1
        // empty layer) are part of the archive too. Reconstruct source layer
        // order from the config history so schema 1's throwaway layers land
        // between the right non-empty layers.
        let manifest_layer_digests: BTreeSet<Digest> =
            manifest.layers.iter().map(|l| l.digest.clone()).collect();
        let extra_layer_digests: Vec<Digest> = self
            .blob_order
            .iter()
            .filter(|digest| {
                **digest != manifest.config.digest && !manifest_layer_digests.contains(*digest)
            })
            .cloned()
            .collect();
        let mut ordered_layers = Vec::new();
        let mut next_layer = 0usize;
        let mut next_extra = 0usize;
        if let Some(history) = config_value.get("history").and_then(Value::as_array) {
            for item in history {
                let empty = item
                    .get("empty_layer")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if empty {
                    if next_extra < extra_layer_digests.len() {
                        ordered_layers.push(extra_layer_digests[next_extra].clone());
                        next_extra += 1;
                    }
                } else if next_layer < manifest.layers.len() {
                    ordered_layers.push(manifest.layers[next_layer].digest.clone());
                    next_layer += 1;
                }
            }
        }
        for layer in &manifest.layers[next_layer..] {
            ordered_layers.push(layer.digest.clone());
        }
        for digest in &extra_layer_digests[next_extra..] {
            ordered_layers.push(digest.clone());
        }

        let layer_paths: Vec<String> = manifest
            .layers
            .iter()
            .map(|layer| format!("{}.tar", layer.digest.hex()))
            .collect();
        let mut written_blobs: BTreeSet<Digest> = BTreeSet::new();
        for digest in &ordered_layers {
            if written_blobs.insert(digest.clone()) {
                let data = self
                    .blobs
                    .get(digest)
                    .ok_or_else(|| Error::BlobNotFound(format!("Unknown blob {digest}")))?;
                write_tar_file(&mut builder, &format!("{}.tar", digest.hex()), data, 0o444)?;
            }
        }
        write_tar_file(&mut builder, &config_path, &config_bytes, 0o444)?;

        // Legacy metadata (`<layer-id>/{layer.tar,VERSION,json}` and
        // `repositories`) consumed by classic `docker load` implementations.
        // Go marshals maps with sorted keys and HTML-escapes strings; matching
        // that keeps layer IDs and `json` entries byte-identical to skopeo.
        let mut chain_id = String::new();
        let mut last_layer_id = String::new();
        let mut legacy_written: BTreeSet<String> = BTreeSet::new();
        for (i, layer) in manifest.layers.iter().enumerate() {
            let mut layer_config: BTreeMap<String, Value> = BTreeMap::new();
            if !last_layer_id.is_empty() {
                layer_config.insert("parent".into(), Value::String(last_layer_id.clone()));
            }
            if i == manifest.layers.len().saturating_sub(1) {
                for attr in [
                    "architecture",
                    "config",
                    "container",
                    "container_config",
                    "created",
                    "docker_version",
                    "os",
                ] {
                    let value = config_value.get(attr).cloned().unwrap_or(Value::Null);
                    layer_config.insert(attr.to_string(), value);
                }
            }
            let digest_str = layer.digest.to_string();
            if chain_id.is_empty() {
                chain_id = digest_str;
            } else {
                let combined = format!("{chain_id} {digest_str}");
                chain_id = Digest::from_bytes(combined.as_bytes()).to_string();
            }
            layer_config.insert("layer_id".into(), Value::String(chain_id.clone()));
            let bytes_for_id = crate::schema1::go_json_escape(&serde_json::to_vec(&layer_config)?);
            let layer_id = Digest::from_bytes(&bytes_for_id).hex().to_string();
            layer_config.remove("layer_id");
            layer_config.insert("id".into(), Value::String(layer_id.clone()));
            let legacy_json = crate::schema1::go_json_escape(&serde_json::to_vec(&layer_config)?);

            if legacy_written.insert(layer_id.clone()) {
                let symlink_path = format!("{layer_id}/layer.tar");
                let symlink_target = format!("../{}", layer_paths[i]);
                write_tar_symlink(&mut builder, &symlink_path, &symlink_target)?;
                write_tar_file(&mut builder, &format!("{layer_id}/VERSION"), b"1.0", 0o444)?;
                write_tar_file(
                    &mut builder,
                    &format!("{layer_id}/json"),
                    &legacy_json,
                    0o444,
                )?;
            }
            last_layer_id = layer_id;
        }

        let manifest_item = DockerArchiveManifestItem {
            config: config_path,
            repo_tags: tags.iter().map(ToString::to_string).collect(),
            layers: layer_paths,
            parent: None,
            layer_sources: None,
        };
        let manifest_json = serde_json::to_vec(&vec![manifest_item])?;
        write_tar_file(&mut builder, "manifest.json", &manifest_json, 0o444)?;

        let mut repositories: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        if !last_layer_id.is_empty() {
            for tag in &tags {
                if let Some(tag_name) = tag.tag() {
                    repositories
                        .entry(tag.name())
                        .or_default()
                        .insert(tag_name.to_string(), last_layer_id.clone());
                }
            }
        }
        let repositories_json = serde_json::to_vec(&repositories)?;
        write_tar_file(&mut builder, "repositories", &repositories_json, 0o444)?;

        builder
            .finish()
            .map_err(|e| Error::Other(format!("finishing docker archive: {e}")))?;
        Ok(())
    }
}

pub fn open_destination(
    reference: &ImageReference,
    spec: &ReferenceSpec,
    sys: &SystemContext,
) -> Result<DockerArchiveDestination> {
    let ReferenceSpec::DockerArchive { path, .. } = spec else {
        return Err(Error::Other(
            "internal error: expected docker-archive: reference".into(),
        ));
    };
    DockerArchiveDestination::open(reference.clone(), path, sys)
}
