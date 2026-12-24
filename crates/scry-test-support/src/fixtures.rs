//! Deterministic synthetic container image fixtures.

use base64::Engine as _;
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use std::io::Write;

pub fn basic_auth_value(username: &str, password: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"))
}

pub fn decode_basic_auth(value: &str) -> String {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(value)
        .expect("valid base64 auth value");
    String::from_utf8(decoded).expect("valid utf8 auth value")
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

pub fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

pub fn sha512_digest(bytes: &[u8]) -> String {
    let mut h = Sha512::new();
    h.update(bytes);
    format!("sha512:{}", hex::encode(h.finalize()))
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

// ---------------------------------------------------------------------------
// Local transport layout writers
// ---------------------------------------------------------------------------

/// Decompress a gzip stream (used for fixtures that only use gzip layers).
pub fn gunzip(bytes: &[u8]) -> Vec<u8> {
    use flate2::read::MultiGzDecoder;
    use std::io::Read;
    let mut decoder = MultiGzDecoder::new(bytes);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).expect("gunzip fixture");
    out
}

fn hex_digest(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

fn write_oci_blob(root: &std::path::Path, digest: &str, bytes: &[u8]) -> std::io::Result<()> {
    let dir = root.join("blobs/sha256");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join(hex_digest(digest)), bytes)
}

fn add_tar_file(
    builder: &mut tar::Builder<std::fs::File>,
    path: &str,
    bytes: &[u8],
) -> std::io::Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_size(bytes.len() as u64);
    builder.append_data(&mut header, path, bytes)
}

impl FixtureImage {
    /// The uncompressed layer tarballs paired with their diff IDs.
    pub fn uncompressed_layers(&self) -> Vec<(String, Vec<u8>)> {
        self.layers
            .iter()
            .map(|(_, bytes, media_type)| {
                let uncompressed = if media_type.ends_with("+gzip") {
                    gunzip(bytes)
                } else {
                    bytes.clone()
                };
                (sha256_digest(&uncompressed), uncompressed)
            })
            .collect()
    }

    fn write_oci_objects(&self, root: &std::path::Path) -> std::io::Result<()> {
        std::fs::create_dir_all(root.join("blobs/sha256"))?;
        write_oci_blob(root, &self.config_digest, &self.config)?;
        for (digest, bytes, _) in &self.layers {
            write_oci_blob(root, digest, bytes)?;
        }
        write_oci_blob(root, &self.manifest_digest, &self.manifest)
    }

    /// Write a skopeo-compatible `dir:` layout.
    pub fn write_dir(&self, dir: &std::path::Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        std::fs::write(dir.join("manifest.json"), &self.manifest)?;
        std::fs::write(dir.join(hex_digest(&self.config_digest)), &self.config)?;
        for (digest, bytes, _) in &self.layers {
            std::fs::write(dir.join(hex_digest(digest)), bytes)?;
        }
        std::fs::write(
            dir.join("version"),
            "Directory Transport Version: 1.1\n",
        )?;
        Ok(())
    }

    fn index_json(&self, tag: Option<&str>) -> Vec<u8> {
        let mut descriptor = json!({
            "mediaType": self.manifest_media_type,
            "digest": self.manifest_digest,
            "size": self.manifest.len(),
        });
        if let Some(tag) = tag {
            descriptor["annotations"] = json!({"org.opencontainers.image.ref.name": tag});
        }
        let index = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [descriptor],
        });
        serde_json::to_vec(&index).expect("serialize oci index")
    }

    /// Write a single-image OCI layout directory.
    pub fn write_oci(&self, dir: &std::path::Path, tag: Option<&str>) -> std::io::Result<()> {
        self.write_oci_objects(dir)?;
        std::fs::write(
            dir.join("oci-layout"),
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )?;
        std::fs::write(dir.join("index.json"), self.index_json(tag))?;
        Ok(())
    }

    /// Write an OCI layout containing an OCI index (manifest list) and both
    /// platform instances.
    pub fn write_oci_index(
        &self,
        dir: &std::path::Path,
        other: Option<&FixtureImage>,
        tag: Option<&str>,
    ) -> std::io::Result<()> {
        self.write_oci_objects(dir)?;
        if let Some(other) = other {
            other.write_oci_objects(dir)?;
        }
        let (index_bytes, index_digest) = self.index(other);
        write_oci_blob(dir, &index_digest, &index_bytes)?;
        std::fs::write(
            dir.join("oci-layout"),
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )?;
        let mut descriptor = json!({
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "digest": index_digest,
            "size": index_bytes.len(),
        });
        if let Some(tag) = tag {
            descriptor["annotations"] = json!({"org.opencontainers.image.ref.name": tag});
        }
        let root_index = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [descriptor],
        });
        std::fs::write(
            dir.join("index.json"),
            serde_json::to_vec(&root_index).expect("serialize root index"),
        )?;
        Ok(())
    }

    /// Write a tar archive containing a `dir:`-compatible? No: OCI image
    /// layout archive (`oci-archive:`).
    pub fn write_oci_archive(
        &self,
        path: &std::path::Path,
        tag: Option<&str>,
    ) -> std::io::Result<()> {
        let file = std::fs::File::create(path)?;
        let mut builder = tar::Builder::new(file);
        let mut entries: Vec<(String, Vec<u8>)> = vec![
            (
                "oci-layout".to_string(),
                br#"{"imageLayoutVersion":"1.0.0"}"#.to_vec(),
            ),
            ("index.json".to_string(), self.index_json(tag)),
            (
                format!("blobs/sha256/{}", hex_digest(&self.config_digest)),
                self.config.clone(),
            ),
            (
                format!("blobs/sha256/{}", hex_digest(&self.manifest_digest)),
                self.manifest.clone(),
            ),
        ];
        for (digest, bytes, _) in &self.layers {
            entries.push((
                format!("blobs/sha256/{}", hex_digest(digest)),
                bytes.clone(),
            ));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, bytes) in &entries {
            add_tar_file(&mut builder, name, bytes)?;
        }
        builder.finish()?;
        Ok(())
    }

    /// Write a `docker save` style tar archive with uncompressed layers.
    pub fn write_docker_archive(
        &self,
        path: &std::path::Path,
        repo_tags: &[&str],
    ) -> std::io::Result<()> {
        let file = std::fs::File::create(path)?;
        let mut builder = tar::Builder::new(file);
        let config_name = format!("{}.json", hex_digest(&self.config_digest));
        let mut layer_names = Vec::new();
        for (diff_id, bytes) in self.uncompressed_layers() {
            let name = format!("{}.tar", hex_digest(&diff_id));
            add_tar_file(&mut builder, &name, &bytes)?;
            layer_names.push(name);
        }
        add_tar_file(&mut builder, &config_name, &self.config)?;
        let manifest_item = json!({
            "Config": config_name,
            "RepoTags": repo_tags,
            "Layers": layer_names,
        });
        let manifest = serde_json::to_vec(&vec![manifest_item]).expect("serialize docker manifest");
        add_tar_file(&mut builder, "manifest.json", &manifest)?;
        let repositories = json!({});
        add_tar_file(
            &mut builder,
            "repositories",
            &serde_json::to_vec(&repositories).expect("repositories"),
        )?;
        builder.finish()?;
        Ok(())
    }
}

/// Read all regular files from an uncompressed tar archive.
pub fn read_tar_files(
    path: &std::path::Path,
) -> std::io::Result<std::collections::BTreeMap<String, Vec<u8>>> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut archive = tar::Archive::new(file);
    let mut entries = std::collections::BTreeMap::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let name = entry.path()?.to_string_lossy().to_string();
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        entries.insert(name, data);
    }
    Ok(entries)
}
