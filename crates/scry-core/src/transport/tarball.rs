//! `tarball:` transport — construct a synthetic OCI image from one or more
//! (optionally gzip/zstd compressed) tar archives, matching skopeo's
//! `tarball:` source behavior.
//!
//! This transport is read-only. Each input file becomes one layer; its
//! uncompressed digest is the config `diff_id`, and the compressed/original
//! bytes are stored as the layer blob. A minimal OCI config and manifest are
//! synthesized (architecture/os from `std::env::consts`, history entries with
//! comment `imported from tarball`). `-` reads from stdin.

use std::collections::HashMap;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;

use crate::compression;
use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::manifest::{
    Descriptor, History, ImageConfig, ImageManifest, OCI_CONFIG_MEDIA_TYPE,
    OCI_LAYER_TAR_MEDIA_TYPE, RawManifest, RootFs, runtime_arch, runtime_os,
};
use crate::reference::ImageReference;

use super::ImageSource;

/// Format a `SystemTime` as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
fn format_system_time(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Source for `tarball:<path>[:<path>...]`.
pub struct TarballSource {
    reference: ImageReference,
    blobs: HashMap<Digest, Vec<u8>>,
    manifest: RawManifest,
}

impl TarballSource {
    /// Build a synthetic image from the listed tar archives.
    pub fn open(reference: ImageReference, paths: &[String]) -> Result<Self> {
        let mut blobs: HashMap<Digest, Vec<u8>> = HashMap::new();
        let mut diff_ids: Vec<Digest> = Vec::new();
        let mut history: Vec<History> = Vec::new();
        let mut layer_descriptors: Vec<Descriptor> = Vec::new();
        let mut created: Option<SystemTime> = None;

        for filename in paths {
            let (raw, mtime) = if filename == "-" {
                let mut data = Vec::new();
                std::io::Read::read_to_end(&mut std::io::stdin().lock(), &mut data)
                    .map_err(|e| Error::Other(format!("error buffering stdin: {e}")))?;
                (data, SystemTime::now())
            } else {
                let data = fs::read(filename)
                    .map_err(|e| Error::Other(format!("error opening {filename:?}: {e}")))?;
                let mtime = fs::metadata(filename)
                    .and_then(|m| m.modified())
                    .unwrap_or(UNIX_EPOCH);
                (data, mtime)
            };

            let blob_id = Digest::from_bytes(&raw);
            let detected = compression::detect_compression(&raw);
            let (diff_id, media_type) = match detected {
                Some(algo) => {
                    let uncompressed = compression::decompress(&raw, algo)
                        .map_err(|e| Error::Other(format!("error reading {filename:?}: {e}")))?;
                    let diff_id = Digest::from_bytes(&uncompressed);
                    let media_type = algo.oci_layer_media_type();
                    (diff_id, media_type)
                }
                None => (blob_id.clone(), OCI_LAYER_TAR_MEDIA_TYPE),
            };

            diff_ids.push(diff_id.clone());
            blobs.insert(blob_id.clone(), raw.clone());
            history.push(History {
                created: Some(format_system_time(mtime)),
                author: None,
                created_by: Some(format!("/bin/sh -c #(nop) ADD file:{} in /", diff_id.hex())),
                comment: Some("imported from tarball".to_string()),
                empty_layer: false,
            });
            created = Some(match created {
                Some(prev) if prev >= mtime => prev,
                _ => mtime,
            });
            layer_descriptors.push(Descriptor::new(media_type, blob_id, raw.len() as i64));
        }

        let config = ImageConfig {
            created: created.map(format_system_time),
            architecture: runtime_arch().to_string(),
            os: runtime_os().to_string(),
            rootfs: Some(RootFs {
                fs_type: "layers".to_string(),
                diff_ids,
            }),
            history,
            ..ImageConfig::default()
        };
        let config_bytes = config.to_bytes()?;
        let config_digest = Digest::from_bytes(&config_bytes);
        blobs.insert(config_digest.clone(), config_bytes.clone());

        let manifest = ImageManifest::new_oci(
            Descriptor::new(
                OCI_CONFIG_MEDIA_TYPE,
                config_digest,
                config_bytes.len() as i64,
            ),
            layer_descriptors,
        );
        let manifest = manifest.to_raw()?;

        Ok(Self {
            reference,
            blobs,
            manifest,
        })
    }
}

#[async_trait]
impl ImageSource for TarballSource {
    fn reference(&self) -> &ImageReference {
        &self.reference
    }

    async fn manifest(&self) -> Result<RawManifest> {
        Ok(self.manifest.clone())
    }

    async fn manifest_instance(&self, _digest: &Digest) -> Result<RawManifest> {
        Err(Error::Unsupported(
            "manifest lists are not supported by the \"tarball\" transport".into(),
        ))
    }

    async fn blob(&self, digest: &Digest) -> Result<Vec<u8>> {
        let data = self
            .blobs
            .get(digest)
            .ok_or_else(|| Error::BlobNotFound(format!("no blob with digest {digest} found")))?;
        Ok(data.clone())
    }
}

pub fn open_source(reference: &ImageReference, paths: &[String]) -> Result<TarballSource> {
    TarballSource::open(reference.clone(), paths)
}
