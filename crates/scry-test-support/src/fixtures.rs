//! Deterministic synthetic container image fixtures.

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::Write;

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

pub fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

/// A tar archive containing one deterministic regular file.
pub fn tar_layer(name: &str, content: &[u8]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(content.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(0);
    header.set_cksum();
    builder
        .append_data(&mut header, name, content)
        .expect("append tar entry");
    builder.into_inner().expect("finish tar")
}

pub fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(bytes).expect("write gzip");
    enc.finish().expect("finish gzip")
}

/// A complete single-platform image.
#[derive(Clone, Debug)]
pub struct FixtureImage {
    pub tag: String,
    pub manifest: Vec<u8>,
    pub manifest_media_type: String,
    pub manifest_digest: String,
    pub config: Vec<u8>,
    pub config_digest: String,
    pub layers: Vec<(String, Vec<u8>, String)>,
}

impl FixtureImage {
    /// Build a single-layer Docker v2s2 or OCI image.
    pub fn single(tag: &str, content: &[u8], oci: bool) -> Self {
        let layer_tar = tar_layer("hello.txt", content);
        let uncompressed_digest = sha256_digest(&layer_tar);
        let layer_blob = gzip(&layer_tar);
        let layer_digest = sha256_digest(&layer_blob);
        let (layer_media_type, manifest_media_type, config_media_type) = if oci {
            (
                "application/vnd.oci.image.layer.v1.tar+gzip",
                "application/vnd.oci.image.manifest.v1+json",
                "application/vnd.oci.image.config.v1+json",
            )
        } else {
            (
                "application/vnd.docker.image.rootfs.diff.tar.gzip",
                "application/vnd.docker.distribution.manifest.v2+json",
                "application/vnd.docker.container.image.v1+json",
            )
        };

        let config = serde_json::to_vec(&json!({
            "created": "2024-01-01T00:00:00Z",
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "Env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
                "Labels": {"org.opencontainers.image.title": "scry-fixture"},
                "Cmd": ["/bin/sh"]
            },
            "rootfs": {
                "type": "layers",
                "diff_ids": [uncompressed_digest]
            },
            "history": [{"created": "2024-01-01T00:00:00Z", "created_by": "scry fixture"}]
        }))
        .expect("serialize config");
        let config_digest = sha256_digest(&config);

        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": manifest_media_type,
            "config": {
                "mediaType": config_media_type,
                "size": config.len(),
                "digest": config_digest
            },
            "layers": [{
                "mediaType": layer_media_type,
                "size": layer_blob.len(),
                "digest": layer_digest
            }]
        }))
        .expect("serialize manifest");
        let manifest_digest = sha256_digest(&manifest);

        Self {
            tag: tag.to_string(),
            manifest,
            manifest_media_type: manifest_media_type.to_string(),
            manifest_digest,
            config,
            config_digest,
            layers: vec![(layer_digest, layer_blob, layer_media_type.to_string())],
        }
    }

    pub fn blobs(&self) -> Vec<(String, Vec<u8>)> {
        let mut out = vec![(self.config_digest.clone(), self.config.clone())];
        for (digest, bytes, _) in &self.layers {
            out.push((digest.clone(), bytes.clone()));
        }
        out
    }

    pub fn index(&self, other: Option<&FixtureImage>) -> (Vec<u8>, String) {
        let mut manifests = vec![json!({
            "mediaType": self.manifest_media_type,
            "size": self.manifest.len(),
            "digest": self.manifest_digest,
            "platform": {"architecture": "amd64", "os": "linux"}
        })];
        if let Some(other) = other {
            manifests.push(json!({
                "mediaType": other.manifest_media_type,
                "size": other.manifest.len(),
                "digest": other.manifest_digest,
                "platform": {"architecture": "arm64", "os": "linux", "variant": "v8"}
            }));
        }
        let media_type = "application/vnd.oci.image.index.v1+json";
        let bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": media_type,
            "manifests": manifests
        }))
        .expect("serialize index");
        let digest = sha256_digest(&bytes);
        (bytes, digest)
    }
}

pub fn value(v: &[u8]) -> Value {
    serde_json::from_slice(v).expect("valid json")
}
