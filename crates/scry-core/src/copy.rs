//! Image copy engine shared by the CLI `copy` and `sync` commands.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::compression::{self, CompressionAlgorithm};
use crate::digest::Digest;
use crate::encryption::{self, DecryptConfig, EncryptConfig};
use crate::error::{Error, Result};
use crate::manifest::{
    DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE, DOCKER_V2_FOREIGN_LAYER_GZIP_MEDIA_TYPE,
    DOCKER_V2_FOREIGN_LAYER_MEDIA_TYPE, DOCKER_V2_LAYER_GZIP_MEDIA_TYPE,
    DOCKER_V2_LAYER_UNCOMPRESSED_MEDIA_TYPE, DOCKER_V2_LAYER_ZSTD_MEDIA_TYPE,
    DOCKER_V2_LIST_MEDIA_TYPE, DOCKER_V2_MANIFEST_MEDIA_TYPE, Descriptor, ManifestKind,
    OCI_INDEX_MEDIA_TYPE, OCI_LAYER_GZIP_MEDIA_TYPE, OCI_LAYER_TAR_MEDIA_TYPE,
    OCI_LAYER_ZSTD_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPE, Platform, RawManifest,
    convert_config_media_type,
};
use crate::signing::{self, ImageSignature, SigstoreSigner};
use crate::transport::{DesiredCompression, ImageDestination, ImageSource};

/// How to treat a source manifest list/index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum MultiArchSelection {
    /// Copy only the image matching the requested platform.
    #[default]
    System,
    /// Copy every instance and the index.
    All,
    /// Copy only the index, leaving instances untouched at the destination.
    IndexOnly,
    /// Copy the listed platforms; the index is kept sparse unless
    /// `strip_removed_platforms` is set.
    Platforms(Vec<PlatformFilter>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformFilter {
    pub os: String,
    pub architecture: String,
    pub variant: Option<String>,
}

/// Encryption/decryption settings for layer payloads.
#[derive(Debug, Clone, Default)]
pub struct CryptoOptions {
    pub encryption_keys: Vec<String>,
    pub decrypt_keys: Vec<String>,
    pub encrypt_layers: Option<Vec<i32>>,
}

/// Signing options applied to the destination manifest/layers.
#[derive(Debug, Clone, Default)]
pub struct SigningOptions {
    pub sign_by: Option<String>,
    pub sign_by_sq_fingerprint: Option<String>,
    pub sign_by_sigstore_private_key: Option<String>,
    pub sign_by_sigstore_param_file: Option<String>,
    pub sign_passphrase_file: Option<String>,
    pub sign_identity: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CopyOptions {
    pub remove_signatures: bool,
    pub remove_list_signatures: bool,
    pub preserve_digests: bool,
    pub download_foreign_layers: bool,
    /// Explicit manifest format: oci, v2s2 (or v2s1 where supported).
    pub format: Option<String>,
    pub multi_arch: MultiArchSelection,
    pub strip_removed_platforms: bool,
    pub quiet: bool,
    /// Explicit `--dest-compress-format`.
    pub compression_format: Option<CompressionAlgorithm>,
    pub compression_level: Option<i32>,
    pub force_compression_format: bool,
    /// Default algorithm used when compressing uncompressed layers.
    pub default_compression: CompressionAlgorithm,
    pub crypto: CryptoOptions,
    pub signing: SigningOptions,
    pub platform: Platform,
}

impl Default for CopyOptions {
    fn default() -> Self {
        Self {
            remove_signatures: false,
            remove_list_signatures: false,
            preserve_digests: false,
            download_foreign_layers: false,
            format: None,
            multi_arch: MultiArchSelection::System,
            strip_removed_platforms: false,
            quiet: false,
            compression_format: None,
            compression_level: None,
            force_compression_format: false,
            default_compression: CompressionAlgorithm::Gzip,
            crypto: CryptoOptions::default(),
            signing: SigningOptions::default(),
            platform: Platform::new(
                std::env::consts::OS,
                match std::env::consts::ARCH {
                    "x86_64" => "amd64",
                    "aarch64" => "arm64",
                    "x86" => "386",
                    other => other,
                },
            ),
        }
    }
}

/// Result of a copy operation.
#[derive(Debug, Clone)]
pub struct CopyResult {
    pub manifest_digest: Digest,
    pub manifest_bytes: Vec<u8>,
    pub media_type: String,
    pub messages: Vec<String>,
}

/// Copy an image from an open source to an open destination.
pub async fn copy_image(
    source: &dyn ImageSource,
    dest: &mut dyn ImageDestination,
    options: &CopyOptions,
) -> Result<CopyResult> {
    let mut messages = Vec::new();
    if !options.quiet {
        messages.push("Getting image source signatures".to_string());
    }
    let raw = source.manifest().await?;
    let source_kind = raw.kind();
    let result = if matches!(
        source_kind,
        ManifestKind::DockerV1 | ManifestKind::DockerV1Signed
    ) {
        copy_schema1_source(source, dest, &raw, options, &mut messages).await?
    } else if raw.is_index() {
        copy_index(source, dest, &raw, options, &mut messages).await?
    } else {
        copy_single(source, dest, &raw, options, &mut messages, None).await?
    };

    dest.commit().await?;
    Ok(CopyResult {
        manifest_digest: result.digest,
        manifest_bytes: result.bytes,
        media_type: result.media_type,
        messages,
    })
}

struct WrittenManifest {
    bytes: Vec<u8>,
    media_type: String,
    digest: Digest,
}

fn choose_manifest_type(
    source_media_type: &str,
    is_index: bool,
    supported: &[&str],
    options: &CopyOptions,
) -> Result<String> {
    if let Some(format) = &options.format {
        let target = match format.as_str() {
            "oci" => {
                if is_index {
                    OCI_INDEX_MEDIA_TYPE
                } else {
                    OCI_MANIFEST_MEDIA_TYPE
                }
            }
            "v2s2" => {
                if is_index {
                    DOCKER_V2_LIST_MEDIA_TYPE
                } else {
                    DOCKER_V2_MANIFEST_MEDIA_TYPE
                }
            }
            "v2s1" => {
                if is_index {
                    return Err(Error::UnsupportedManifestType(
                        "cannot convert a manifest list to Docker schema 1".into(),
                    ));
                }
                DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE
            }
            other => {
                return Err(Error::Other(format!(
                    "unknown format {other:?}. Choose one of the supported formats: 'oci', 'v2s1', or 'v2s2'"
                )));
            }
        };
        return Ok(target.to_string());
    }
    if options.preserve_digests {
        return Ok(source_media_type.to_string());
    }
    if supported.contains(&source_media_type) {
        return Ok(source_media_type.to_string());
    }
    // Prefer OCI when the destination supports it; otherwise fall back to
    // Docker schema 2.
    let candidates: [&str; 2] = if is_index {
        [OCI_INDEX_MEDIA_TYPE, DOCKER_V2_LIST_MEDIA_TYPE]
    } else {
        [OCI_MANIFEST_MEDIA_TYPE, DOCKER_V2_MANIFEST_MEDIA_TYPE]
    };
    for candidate in candidates {
        if supported.contains(&candidate) {
            return Ok(candidate.to_string());
        }
    }
    if supported.is_empty() {
        Ok(source_media_type.to_string())
    } else {
        Err(Error::UnsupportedManifestType(format!(
            "no supported manifest type for destination (supported: {})",
            supported.join(", ")
        )))
    }
}

async fn copy_single(
    source: &dyn ImageSource,
    dest: &mut dyn ImageDestination,
    raw: &RawManifest,
    options: &CopyOptions,
    messages: &mut Vec<String>,
    instance_digest: Option<&Digest>,
) -> Result<WrittenManifest> {
    let mut manifest = raw.as_image_manifest()?;
    let target_type = choose_manifest_type(
        &raw.media_type,
        false,
        dest.supported_manifest_types(),
        options,
    )?;
    if target_type == DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE {
        return copy_single_schema1(
            source,
            dest,
            raw,
            &manifest,
            options,
            messages,
            instance_digest,
        )
        .await;
    }
    let encrypt_config = if options.crypto.encryption_keys.is_empty() {
        None
    } else {
        Some(
            EncryptConfig::from_key_specs(&options.crypto.encryption_keys)
                .map_err(|e| Error::Other(format!("invalid encryption keys: {e}")))?,
        )
    };
    let decrypt_config = if options.crypto.decrypt_keys.is_empty() {
        None
    } else {
        Some(
            DecryptConfig::from_key_specs(&options.crypto.decrypt_keys)
                .map_err(|e| Error::Other(format!("invalid decryption keys: {e}")))?,
        )
    };
    let has_encrypted_source = manifest
        .layers
        .iter()
        .any(|l| encryption::is_encrypted_media_type(&l.media_type));
    let mut target_type = target_type;
    if (encrypt_config.is_some() || (has_encrypted_source && decrypt_config.is_none()))
        && target_type != OCI_MANIFEST_MEDIA_TYPE
    {
        if options.format.as_deref() == Some("v2s2")
            || !dest
                .supported_manifest_types()
                .contains(&OCI_MANIFEST_MEDIA_TYPE)
        {
            return Err(Error::Other(format!(
                "encryption required but the destination only supports MIME types [{}], none of which support encryption",
                dest.supported_manifest_types().join(", ")
            )));
        }
        target_type = OCI_MANIFEST_MEDIA_TYPE.to_string();
    }
    let source_type = raw.media_type.clone();
    let type_changed = target_type != source_type;
    if options.preserve_digests && type_changed {
        return Err(Error::Other(format!(
            "Instructed to preserve digests, but the manifest would have to be converted from {source_type} to {target_type}"
        )));
    }

    let total_layers = manifest.layers.len();
    let encrypt_layers: BTreeMap<usize, ()> = if encrypt_config.is_some() {
        let mut set = BTreeMap::new();
        match &options.crypto.encrypt_layers {
            None => {}
            Some(indices) if indices.is_empty() => {
                for i in 0..total_layers {
                    set.insert(i, ());
                }
            }
            Some(indices) => {
                for &raw_index in indices {
                    let idx = if raw_index < 0 {
                        raw_index + total_layers as i32
                    } else {
                        raw_index
                    };
                    if idx < 0 || idx >= total_layers as i32 {
                        return Err(Error::Other(format!(
                            "when choosing layers to encrypt, layer index {raw_index} out of range ({total_layers} layers exist)"
                        )));
                    }
                    set.insert(idx as usize, ());
                }
            }
        }
        set
    } else {
        BTreeMap::new()
    };

    // Config blob.
    let source_config = source.blob(&manifest.config.digest).await?;
    let config = if type_changed && !options.preserve_digests {
        canonicalize_config(&source_config)?
    } else {
        source_config
    };
    let config_digest = Digest::from_bytes(&config);
    let mut config_descriptor = Descriptor::new(
        manifest.config.media_type.clone(),
        config_digest,
        config.len() as i64,
    );
    config_descriptor.urls = manifest.config.urls.clone();
    config_descriptor.annotations = manifest.config.annotations.clone();
    config_descriptor.extra = manifest.config.extra.clone();

    // Layers.
    let mut new_layers = Vec::with_capacity(manifest.layers.len());
    let mut layer_messages = Vec::new();
    for (index, layer) in manifest.layers.iter().enumerate() {
        let is_foreign = layer.urls.as_ref().is_some_and(|u| !u.is_empty())
            || layer.media_type.contains("nondistributable")
            || layer.media_type.contains("foreign");
        if is_foreign
            && !options.download_foreign_layers
            && dest.accepts_layer_media_type(&layer.media_type)
        {
            // Keep the descriptor as-is and do not upload the foreign blob.
            let mut keep = layer.clone();
            keep.media_type = convert_layer_type(&keep.media_type, &target_type);
            new_layers.push(keep);
            continue;
        }
        let mut data = source.blob(&layer.digest).await?;
        let mut effective_layer = layer.clone();
        let source_encrypted = encryption::is_encrypted_media_type(&layer.media_type);
        if source_encrypted {
            if let Some(decrypt) = &decrypt_config {
                let annotations = layer.annotations.clone().unwrap_or_default();
                let decrypted = encryption::decrypt_layer(decrypt, &data, &annotations)
                    .map_err(|e| Error::Other(format!("decrypting blob {}: {e}", layer.digest)))?;
                data = decrypted.data;
                let mut plain_annotations = annotations;
                encryption::filter_encryption_annotations(&mut plain_annotations);
                effective_layer.annotations = if plain_annotations.is_empty() {
                    None
                } else {
                    Some(plain_annotations)
                };
                effective_layer.media_type = encryption::decrypt_media_type(&layer.media_type)
                    .map_err(|e| Error::Other(format!("decrypting blob {}: {e}", layer.digest)))?;
            } else {
                // Keep an encrypted layer untouched (the manifest type above
                // was forced to OCI so it stays valid).
                let mut descriptor = layer.clone();
                descriptor.media_type = convert_layer_type(&descriptor.media_type, &target_type);
                dest.put_blob(&layer.digest, &data, Some(&descriptor.media_type))
                    .await?;
                if !options.quiet {
                    layer_messages.push(format!("Copying blob {}", layer.digest));
                }
                new_layers.push(descriptor);
                continue;
            }
        }
        let (new_data, new_media_type) = transform_layer(
            &data,
            &effective_layer,
            &target_type,
            dest,
            options,
            index,
            type_changed,
        )?;
        let mut descriptor = effective_layer.clone();
        if encrypt_config.is_some() && encrypt_layers.contains_key(&index) {
            let plain_digest = Digest::from_bytes(&new_data);
            let plain_desc = encryption::LayerDescriptor {
                media_type: new_media_type.clone(),
                digest: plain_digest.to_string(),
                size: new_data.len() as i64,
                annotations: descriptor.annotations.clone().unwrap_or_default(),
            };
            let encrypt = encrypt_config
                .as_ref()
                .ok_or_else(|| Error::Other("internal error: missing encryption config".into()))?;
            let encrypted = encryption::encrypt_layer(encrypt, &new_data, &plain_desc)
                .map_err(|e| Error::Other(format!("encrypting blob {}: {e}", layer.digest)))?;
            let enc_desc = encryption::encrypted_descriptor(&plain_desc, &encrypted)
                .map_err(|e| Error::Other(format!("encrypting blob {}: {e}", layer.digest)))?;
            let final_digest = Digest::parse(&enc_desc.digest)
                .map_err(|e| Error::Other(format!("encrypting blob {}: {e}", layer.digest)))?;
            if options.preserve_digests && final_digest != layer.digest {
                return Err(Error::Other(
                    "Instructed to preserve digests, but layer digest would change".into(),
                ));
            }
            dest.put_blob(&final_digest, &encrypted.data, Some(&enc_desc.media_type))
                .await?;
            if !options.quiet {
                layer_messages.push(format!("Copying blob {}", layer.digest));
            }
            descriptor.digest = final_digest;
            descriptor.size = enc_desc.size;
            descriptor.media_type = enc_desc.media_type;
            descriptor.annotations = if enc_desc.annotations.is_empty() {
                None
            } else {
                Some(enc_desc.annotations)
            };
            if descriptor.urls.as_ref().is_some_and(|u| u.is_empty()) {
                descriptor.urls = None;
            }
            new_layers.push(descriptor);
            continue;
        }
        let digest = Digest::from_bytes(&new_data);
        if options.preserve_digests && digest != layer.digest {
            return Err(Error::Other(
                "Instructed to preserve digests, but layer digest would change".into(),
            ));
        }
        dest.put_blob(&digest, &new_data, Some(&new_media_type))
            .await?;
        if !options.quiet {
            layer_messages.push(format!("Copying blob {}", layer.digest));
        }
        descriptor.digest = digest;
        descriptor.size = new_data.len() as i64;
        descriptor.media_type = new_media_type;
        if descriptor.urls.as_ref().is_some_and(|u| u.is_empty()) {
            descriptor.urls = None;
        }
        new_layers.push(descriptor);
    }

    // Config blob is uploaded after layers, matching skopeo's progress order.
    dest.put_blob(
        &config_descriptor.digest,
        &config,
        Some(&config_descriptor.media_type),
    )
    .await?;
    if !options.quiet {
        messages.extend(layer_messages);
        messages.push(format!("Copying config {}", config_descriptor.digest));
    }

    manifest.config = config_descriptor;
    manifest.layers = new_layers;
    manifest.media_type = Some(target_type.clone());
    manifest.config.media_type =
        convert_config_media_type(&manifest.config.media_type, &target_type);
    for layer in &mut manifest.layers {
        layer.media_type = convert_layer_type(&layer.media_type, &target_type);
    }

    // Preserve original bytes when nothing changed and no conversion was asked.
    let original = raw.as_image_manifest()?;
    let unchanged = !type_changed
        && manifest.config.digest == original.config.digest
        && manifest.config.media_type == original.config.media_type
        && manifest.layers.len() == original.layers.len()
        && manifest
            .layers
            .iter()
            .zip(original.layers.iter())
            .all(|(a, b)| a.digest == b.digest && a.media_type == b.media_type && a.size == b.size)
        && manifest.annotations == original.annotations;
    let final_raw = if unchanged {
        raw.clone()
    } else {
        manifest.to_raw()?
    };

    let mut all_signatures: Vec<Vec<u8>> = Vec::new();
    if !options.remove_signatures
        && let Ok(sigs) = source.signatures(instance_digest).await
    {
        all_signatures.extend(sigs);
    }
    if signing_requested(&options.signing) {
        all_signatures.extend(create_signatures(
            &final_raw.bytes,
            dest.reference(),
            &options.signing,
        )?);
    }

    dest.put_manifest(&final_raw).await?;
    if !options.quiet {
        messages.push("Writing manifest to image destination".to_string());
    }

    let digest = final_raw.digest()?;
    if !all_signatures.is_empty() {
        dest.put_signatures(instance_digest, &all_signatures)
            .await?;
        if !options.quiet {
            messages.push("Storing signatures".to_string());
        }
    } else if options.remove_signatures {
        dest.put_signatures(instance_digest, &[]).await?;
    }

    Ok(WrittenManifest {
        bytes: final_raw.bytes,
        media_type: final_raw.media_type,
        digest,
    })
}

struct Schema1ConvertedSource<'a> {
    reference: crate::reference::ImageReference,
    source: &'a dyn ImageSource,
    manifest: RawManifest,
    config_digest: Digest,
    config_bytes: Vec<u8>,
}

#[async_trait::async_trait]
impl ImageSource for Schema1ConvertedSource<'_> {
    fn reference(&self) -> &crate::reference::ImageReference {
        &self.reference
    }

    async fn manifest(&self) -> Result<RawManifest> {
        Ok(self.manifest.clone())
    }

    async fn manifest_instance(&self, digest: &Digest) -> Result<RawManifest> {
        self.source.manifest_instance(digest).await
    }

    async fn blob(&self, digest: &Digest) -> Result<Vec<u8>> {
        if digest == &self.config_digest {
            Ok(self.config_bytes.clone())
        } else {
            self.source.blob(digest).await
        }
    }

    async fn signatures(&self, instance: Option<&Digest>) -> Result<Vec<Vec<u8>>> {
        self.source.signatures(instance).await
    }

    async fn list_tags(&self) -> Result<Vec<String>> {
        self.source.list_tags().await
    }
}

async fn copy_schema1_source(
    source: &dyn ImageSource,
    dest: &mut dyn ImageDestination,
    raw: &RawManifest,
    options: &CopyOptions,
    messages: &mut Vec<String>,
) -> Result<WrittenManifest> {
    let dest_transport = dest.reference().transport();
    let preserve_schema1 = options.format.as_deref() == Some("v2s1")
        || (options.format.is_none() && dest_transport == crate::reference::Transport::Dir)
        // `--preserve-digests` forbids converting the manifest. Destinations
        // that can store a schema 1 manifest verbatim keep it even when a
        // different --format was requested, matching containers/image's
        // "cannot modify manifest" behavior.
        || (options.preserve_digests
            && matches!(
                dest_transport,
                crate::reference::Transport::Dir
                    | crate::reference::Transport::Oci
                    | crate::reference::Transport::OciArchive
            ));
    if preserve_schema1 {
        let value: serde_json::Value = serde_json::from_slice(&raw.bytes)
            .map_err(|e| Error::InvalidManifest(format!("invalid schema 1 manifest JSON: {e}")))?;
        let fs_layers = value
            .get("fsLayers")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| Error::InvalidManifest("schema 1 manifest has no fsLayers".into()))?;
        let mut seen = std::collections::BTreeSet::new();
        for layer in fs_layers.iter().rev() {
            let digest_str = layer
                .get("blobSum")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    Error::InvalidManifest("schema 1 fsLayers entry missing blobSum".into())
                })?;
            let digest = Digest::parse(digest_str)?;
            if !seen.insert(digest.clone()) {
                continue;
            }
            let data = match source.blob(&digest).await {
                Ok(data) => data,
                Err(_) if digest_str == crate::schema1::GZIPPED_EMPTY_LAYER_DIGEST => {
                    crate::schema1::GZIPPED_EMPTY_LAYER.to_vec()
                }
                Err(error) => return Err(error),
            };
            dest.put_blob(
                &digest,
                &data,
                Some("application/vnd.docker.image.rootfs.diff.tar.gzip"),
            )
            .await?;
            if !options.quiet {
                messages.push(format!("Copying blob {digest}"));
            }
        }
        let mut all_signatures: Vec<Vec<u8>> = Vec::new();
        if !options.remove_signatures
            && let Ok(sigs) = source.signatures(None).await
        {
            all_signatures.extend(sigs);
        }
        if signing_requested(&options.signing) {
            all_signatures.extend(create_signatures(
                &raw.bytes,
                dest.reference(),
                &options.signing,
            )?);
        }
        dest.put_manifest(raw).await?;
        if !options.quiet {
            messages.push("Writing manifest to image destination".to_string());
        }
        if !all_signatures.is_empty() {
            dest.put_signatures(None, &all_signatures).await?;
            if !options.quiet {
                messages.push("Storing signatures".to_string());
            }
        }
        let digest = raw.digest()?;
        return Ok(WrittenManifest {
            bytes: raw.bytes.clone(),
            media_type: raw.media_type.clone(),
            digest,
        });
    }

    // Convert schema1 -> schema2 (computing DiffIDs) and use the normal copy
    // engine so format conversion, compression and policy all apply.
    if options.preserve_digests {
        return Err(Error::Other(
            "Instructed to preserve digests, but the schema 1 manifest would have to be converted"
                .into(),
        ));
    }
    let value: serde_json::Value = serde_json::from_slice(&raw.bytes)
        .map_err(|e| Error::InvalidManifest(format!("invalid schema 1 manifest JSON: {e}")))?;
    let fs_layers = value
        .get("fsLayers")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| Error::InvalidManifest("schema 1 manifest has no fsLayers".into()))?;
    let mut blobs = BTreeMap::new();
    for layer in fs_layers {
        let digest_str = layer
            .get("blobSum")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                Error::InvalidManifest("schema 1 fsLayers entry missing blobSum".into())
            })?;
        if !blobs.contains_key(digest_str) {
            let digest = Digest::parse(digest_str)?;
            let data = match source.blob(&digest).await {
                Ok(data) => data,
                Err(_) if digest_str == crate::schema1::GZIPPED_EMPTY_LAYER_DIGEST => {
                    crate::schema1::GZIPPED_EMPTY_LAYER.to_vec()
                }
                Err(error) => return Err(error),
            };
            blobs.insert(digest_str.to_string(), data);
        }
    }
    let history = value
        .get("history")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| Error::InvalidManifest("schema 1 manifest has no history".into()))?;
    let is_throwaway = |index: usize| -> bool {
        history
            .get(index)
            .and_then(|h| h.get("v1Compatibility"))
            .and_then(serde_json::Value::as_str)
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .and_then(|v| v.get("throwaway").and_then(serde_json::Value::as_bool))
            .unwrap_or(false)
    };
    let layer_digest = |index: usize| -> Result<&str> {
        fs_layers[index]
            .get("blobSum")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| Error::InvalidManifest("schema 1 fsLayers entry missing blobSum".into()))
    };
    let (synthetic_manifest, config_bytes) =
        crate::schema1::convert_from_schema1(&raw.bytes, &blobs)?;
    let target_type = choose_manifest_type(
        &synthetic_manifest.media_type,
        false,
        dest.supported_manifest_types(),
        options,
    )?;
    let type_changed = target_type != DOCKER_V2_MANIFEST_MEDIA_TYPE;
    // containers/image copies every schema 1 layer, including `throwaway`
    // empty layers that the converted schema 2 manifest does not reference.
    // Preserve that behavior (and its progress output) for byte-for-byte
    // compatibility with skopeo.
    let mut uploaded_empty = std::collections::BTreeSet::new();
    for index in (0..fs_layers.len()).rev() {
        if !is_throwaway(index) {
            continue;
        }
        let digest_str = layer_digest(index)?;
        if !uploaded_empty.insert(digest_str.to_string()) {
            continue;
        }
        let data = blobs.get(digest_str).ok_or_else(|| {
            Error::BlobNotFound(format!("missing schema1 layer blob {digest_str}"))
        })?;
        let digest = Digest::parse(digest_str)?;
        let descriptor =
            Descriptor::new(DOCKER_V2_LAYER_GZIP_MEDIA_TYPE, digest, data.len() as i64);
        let (new_data, new_media_type) = transform_layer(
            data,
            &descriptor,
            &target_type,
            dest,
            options,
            0,
            type_changed,
        )?;
        let new_digest = Digest::from_bytes(&new_data);
        dest.put_blob(&new_digest, &new_data, Some(&new_media_type))
            .await?;
    }
    let config_digest = synthetic_manifest.config_descriptor()?.digest;
    let wrapper = Schema1ConvertedSource {
        reference: source.reference().clone(),
        source,
        manifest: synthetic_manifest,
        config_digest,
        config_bytes,
    };
    let raw2 = wrapper.manifest().await?;
    let messages_start = messages.len();
    let written = copy_single(&wrapper, dest, &raw2, options, messages, None).await?;
    if !options.quiet {
        let tail: Vec<String> = messages[messages_start..].to_vec();
        let mut reordered = Vec::with_capacity(tail.len() + uploaded_empty.len());
        let mut tail_index = 0;
        let mut seen_empty = std::collections::BTreeSet::new();
        for index in (0..fs_layers.len()).rev() {
            let digest_str = layer_digest(index)?;
            if is_throwaway(index) {
                if uploaded_empty.contains(digest_str) && seen_empty.insert(digest_str.to_string())
                {
                    reordered.push(format!("Copying blob {digest_str}"));
                }
            } else if tail_index < tail.len() && tail[tail_index].starts_with("Copying blob ") {
                reordered.push(tail[tail_index].clone());
                tail_index += 1;
            }
        }
        reordered.extend_from_slice(&tail[tail_index..]);
        messages.truncate(messages_start);
        messages.extend(reordered);
    }
    Ok(written)
}

async fn copy_single_schema1(
    source: &dyn ImageSource,
    dest: &mut dyn ImageDestination,
    raw: &RawManifest,
    manifest: &crate::manifest::ImageManifest,
    options: &CopyOptions,
    messages: &mut Vec<String>,
    instance_digest: Option<&Digest>,
) -> Result<WrittenManifest> {
    if options.preserve_digests {
        return Err(Error::Other(format!(
            "Instructed to preserve digests, but the manifest would have to be converted from {} to {DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE}",
            raw.media_type
        )));
    }
    let config_bytes = source.blob(&manifest.config.digest).await?;
    let mut layers = Vec::with_capacity(manifest.layers.len());
    let mut layer_messages = Vec::new();
    for (index, layer) in manifest.layers.iter().enumerate() {
        let data = source.blob(&layer.digest).await?;
        let (new_data, new_media_type) = transform_layer(
            &data,
            layer,
            DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE,
            dest,
            options,
            index,
            true,
        )?;
        if matches!(
            compression::detect_compression(&new_data),
            Some(CompressionAlgorithm::Zstd | CompressionAlgorithm::ZstdChunked)
        ) {
            return Err(Error::Other(format!(
                "preparing updated manifest, layer {:?}: zstd compression is not supported in schema1 manifests",
                layer.digest
            )));
        }
        let digest = Digest::from_bytes(&new_data);
        dest.put_blob(&digest, &new_data, Some(&new_media_type))
            .await?;
        if !options.quiet {
            layer_messages.push(format!("Copying blob {}", layer.digest));
        }
        let mut descriptor = layer.clone();
        descriptor.digest = digest;
        descriptor.size = new_data.len() as i64;
        descriptor.media_type = new_media_type;
        layers.push(descriptor);
    }
    let (name, tag) = dest
        .reference()
        .docker_reference()
        .map(|docker| {
            (
                docker.repository().to_string(),
                docker.tag().unwrap_or_default().to_string(),
            )
        })
        .unwrap_or_default();
    let conversion = crate::schema1::convert_to_schema1(&config_bytes, &layers, &name, &tag)?;
    for (digest, data) in &conversion.extra_blobs {
        dest.put_blob(
            digest,
            data,
            Some("application/vnd.docker.image.rootfs.diff.tar.gzip"),
        )
        .await?;
    }
    if !options.quiet {
        messages.extend(layer_messages);
    }
    let mut all_signatures: Vec<Vec<u8>> = Vec::new();
    if !options.remove_signatures
        && let Ok(sigs) = source.signatures(instance_digest).await
    {
        all_signatures.extend(sigs);
    }
    if signing_requested(&options.signing) {
        all_signatures.extend(create_signatures(
            &conversion.manifest.bytes,
            dest.reference(),
            &options.signing,
        )?);
    }
    dest.put_manifest(&conversion.manifest).await?;
    if !options.quiet {
        messages.push("Writing manifest to image destination".to_string());
    }
    let digest = conversion.manifest.digest()?;
    if !all_signatures.is_empty() {
        dest.put_signatures(instance_digest, &all_signatures)
            .await?;
        if !options.quiet {
            messages.push("Storing signatures".to_string());
        }
    } else if options.remove_signatures {
        dest.put_signatures(instance_digest, &[]).await?;
    }
    Ok(WrittenManifest {
        bytes: conversion.manifest.bytes,
        media_type: conversion.manifest.media_type,
        digest,
    })
}

fn signing_requested(signing: &SigningOptions) -> bool {
    signing.sign_by.is_some()
        || signing.sign_by_sq_fingerprint.is_some()
        || signing.sign_by_sigstore_private_key.is_some()
        || signing.sign_by_sigstore_param_file.is_some()
}

fn read_passphrase_file_arg(path: &str) -> Result<Option<String>> {
    if path.is_empty() {
        return Ok(None);
    }
    let bytes = std::fs::read(path)
        .map_err(|e| Error::Other(format!("opening passphrase file {path}: {e}")))?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(Some(text.split('\n').next().unwrap_or("").to_string()))
}

fn create_signatures(
    manifest: &[u8],
    dest_reference: &crate::reference::ImageReference,
    signing: &SigningOptions,
) -> Result<Vec<Vec<u8>>> {
    let passphrase = match &signing.sign_passphrase_file {
        Some(path) => read_passphrase_file_arg(path)?,
        None => None,
    };
    let identity = match &signing.sign_identity {
        Some(identity) => identity.clone(),
        None => dest_reference
            .docker_reference()
            .map(|d| d.to_string())
            .ok_or_else(|| {
                Error::Other(format!(
                    "Cannot determine canonical Docker reference for destination {}",
                    dest_reference.original()
                ))
            })?,
    };
    if let Some(key_id) = &signing.sign_by {
        let ring = signing::gpg::KeyRing::from_gnupg_home()
            .map_err(|e| Error::Other(format!("initializing GPG: {e}")))?;
        let sig = signing::gpg::sign_manifest_with_keyring(
            &ring,
            manifest,
            &identity,
            key_id,
            passphrase.as_deref(),
        )
        .map_err(|e| Error::Other(format!("creating signature: {e}")))?;
        return Ok(vec![sig]);
    }
    if let Some(key_id) = &signing.sign_by_sq_fingerprint {
        let ring = signing::gpg::KeyRing::from_gnupg_home()
            .map_err(|e| Error::Other(format!("initializing Sequoia: {e}")))?;
        let sig = signing::gpg::sign_manifest_with_keyring(
            &ring,
            manifest,
            &identity,
            key_id,
            passphrase.as_deref(),
        )
        .map_err(|e| Error::Other(format!("creating signature: {e}")))?;
        return Ok(vec![sig]);
    }
    if let Some(path) = &signing.sign_by_sigstore_private_key {
        let pass = passphrase.unwrap_or_default();
        let signer =
            SigstoreSigner::from_private_key_file(std::path::Path::new(path), pass.as_bytes())
                .map_err(|e| Error::Other(format!("initializing sigstore signer: {e}")))?;
        let sig = signer
            .sign_manifest(manifest, &identity)
            .map_err(|e| Error::Other(format!("creating sigstore signature: {e}")))?;
        let blob = ImageSignature::Sigstore(sig)
            .to_blob()
            .map_err(|e| Error::Other(format!("encoding sigstore signature: {e}")))?;
        return Ok(vec![blob]);
    }
    if let Some(param_file) = &signing.sign_by_sigstore_param_file {
        let text = std::fs::read_to_string(param_file).map_err(|e| {
            Error::Other(format!("reading sigstore parameter file {param_file}: {e}"))
        })?;
        let value: serde_json::Value = serde_yaml::from_str(&text).map_err(|e| {
            Error::Other(format!("parsing sigstore parameter file {param_file}: {e}"))
        })?;
        let mapping = value.as_object().ok_or_else(|| {
            Error::Other(format!(
                "using --sign-by-sigstore: malformed parameter file {param_file}: expected a mapping"
            ))
        })?;
        for key in mapping.keys() {
            match key.as_str() {
                "keyPath" | "keyPassphraseFile" => {}
                "fulcio" | "rekorURL" | "fulcioURL" | "oidcMode" | "oidcIDToken"
                | "oidcIssuerURL" | "oidcClientID" | "oidcClientSecret" => {
                    return Err(Error::Other(format!(
                        "using --sign-by-sigstore: unsupported online field {key:?}; only keyPath-based local signing is supported"
                    )));
                }
                other => {
                    return Err(Error::Other(format!(
                        "using --sign-by-sigstore: unsupported field {other:?}; only keyPath-based local signing is supported"
                    )));
                }
            }
        }
        let key_path = mapping
            .get("keyPath")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                Error::Other(
                    "using --sign-by-sigstore: only keyPath-based local signing is supported"
                        .into(),
                )
            })?;
        let pass = match mapping
            .get("keyPassphraseFile")
            .and_then(serde_json::Value::as_str)
        {
            Some(path) => read_passphrase_file_arg(path)?.unwrap_or_default(),
            None => passphrase.unwrap_or_default(),
        };
        let signer =
            SigstoreSigner::from_private_key_file(std::path::Path::new(key_path), pass.as_bytes())
                .map_err(|e| Error::Other(format!("using --sign-by-sigstore: {e}")))?;
        let sig = signer
            .sign_manifest(manifest, &identity)
            .map_err(|e| Error::Other(format!("creating sigstore signature: {e}")))?;
        let blob = ImageSignature::Sigstore(sig)
            .to_blob()
            .map_err(|e| Error::Other(format!("encoding sigstore signature: {e}")))?;
        return Ok(vec![blob]);
    }
    Ok(Vec::new())
}

fn transform_layer(
    data: &[u8],
    layer: &Descriptor,
    target_manifest_type: &str,
    dest: &dyn ImageDestination,
    options: &CopyOptions,
    layer_index: usize,
    type_changed: bool,
) -> Result<(Vec<u8>, String)> {
    let source_compression = compression::detect_compression(data);
    let desired = dest.desired_layer_compression();
    let explicit = options.compression_format;
    let is_foreign = layer.urls.as_ref().is_some_and(|u| !u.is_empty())
        || layer.media_type.contains("nondistributable")
        || layer.media_type.contains("foreign");

    let target_compression: Option<CompressionAlgorithm> = if let Some(format) = explicit {
        // Explicit format always converts layers whose compression differs, unless
        // the destination explicitly asks for decompression.
        if desired == DesiredCompression::Decompress {
            None
        } else {
            Some(format)
        }
    } else {
        match desired {
            DesiredCompression::Decompress => None,
            DesiredCompression::Compress => match source_compression {
                Some(alg) => Some(alg),
                None => Some(options.default_compression),
            },
            DesiredCompression::PreserveOriginal => source_compression,
        }
    };

    let needs_conversion = if explicit.is_some() {
        // Recompress only if the current compression differs from the target,
        // or force was requested.
        options.force_compression_format
            || source_compression != target_compression
            || (desired == DesiredCompression::Compress && source_compression.is_none())
    } else if desired == DesiredCompression::Compress {
        source_compression != target_compression || source_compression.is_none()
    } else if desired == DesiredCompression::Decompress {
        source_compression.is_some()
    } else {
        type_changed
            && matches!(target_manifest_type, DOCKER_V2_MANIFEST_MEDIA_TYPE)
            && source_compression == Some(CompressionAlgorithm::Zstd)
    };

    let _ = layer_index;
    let (out_bytes, compression_after) = if needs_conversion {
        if options.preserve_digests {
            return Err(Error::Other(
                "Instructed to preserve digests, but layer compression would change".into(),
            ));
        }
        let uncompressed = if source_compression.is_some() {
            compression::decompress_auto(data)?
        } else {
            data.to_vec()
        };
        let compressed = match target_compression {
            Some(alg) => compression::compress(&uncompressed, alg, options.compression_level)?,
            None => uncompressed,
        };
        (compressed, target_compression)
    } else {
        (data.to_vec(), source_compression)
    };

    let media_type = if !needs_conversion && !layer.media_type.is_empty() {
        // containers/image trusts the source descriptor's media type when the
        // layer bytes are passed through unchanged (notably schema 1 layers,
        // whose compression is not encoded in the manifest).
        convert_layer_type(&layer.media_type, target_manifest_type)
    } else {
        let base_type = layer_media_type(
            target_manifest_type,
            compression_after,
            is_foreign,
            &layer.media_type,
        );
        convert_layer_type(&base_type, target_manifest_type)
    };
    Ok((out_bytes, media_type))
}

fn layer_media_type(
    target_manifest_type: &str,
    compression: Option<CompressionAlgorithm>,
    is_foreign: bool,
    original: &str,
) -> String {
    if target_manifest_type == DOCKER_V2_MANIFEST_MEDIA_TYPE {
        if is_foreign {
            return match compression {
                None => DOCKER_V2_FOREIGN_LAYER_MEDIA_TYPE,
                Some(CompressionAlgorithm::Gzip) => DOCKER_V2_FOREIGN_LAYER_GZIP_MEDIA_TYPE,
                Some(CompressionAlgorithm::Zstd | CompressionAlgorithm::ZstdChunked) => {
                    // Docker foreign layers in the wild are gzip; keep the
                    // foreign media type when preserving compressed data.
                    if original == DOCKER_V2_FOREIGN_LAYER_MEDIA_TYPE {
                        DOCKER_V2_FOREIGN_LAYER_MEDIA_TYPE
                    } else {
                        DOCKER_V2_FOREIGN_LAYER_GZIP_MEDIA_TYPE
                    }
                }
            }
            .to_string();
        }
        match compression {
            None => DOCKER_V2_LAYER_UNCOMPRESSED_MEDIA_TYPE,
            Some(CompressionAlgorithm::Gzip) => DOCKER_V2_LAYER_GZIP_MEDIA_TYPE,
            Some(CompressionAlgorithm::Zstd | CompressionAlgorithm::ZstdChunked) => {
                DOCKER_V2_LAYER_ZSTD_MEDIA_TYPE
            }
        }
        .to_string()
    } else {
        let foreign = if is_foreign {
            match compression {
                None => "application/vnd.oci.image.layer.nondistributable.v1.tar",
                Some(CompressionAlgorithm::Gzip) => {
                    "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip"
                }
                Some(CompressionAlgorithm::Zstd | CompressionAlgorithm::ZstdChunked) => {
                    "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd"
                }
            }
        } else {
            match compression {
                None => OCI_LAYER_TAR_MEDIA_TYPE,
                Some(CompressionAlgorithm::Gzip) => OCI_LAYER_GZIP_MEDIA_TYPE,
                Some(CompressionAlgorithm::Zstd | CompressionAlgorithm::ZstdChunked) => {
                    OCI_LAYER_ZSTD_MEDIA_TYPE
                }
            }
        };
        foreign.to_string()
    }
}

fn convert_layer_type(media_type: &str, target_manifest_type: &str) -> String {
    if media_type.contains("nondistributable") {
        if target_manifest_type == DOCKER_V2_MANIFEST_MEDIA_TYPE {
            return if media_type.ends_with("+gzip") {
                DOCKER_V2_FOREIGN_LAYER_GZIP_MEDIA_TYPE.into()
            } else {
                DOCKER_V2_FOREIGN_LAYER_MEDIA_TYPE.into()
            };
        }
        return media_type.to_string();
    }
    if target_manifest_type == DOCKER_V2_MANIFEST_MEDIA_TYPE {
        if media_type == OCI_LAYER_GZIP_MEDIA_TYPE
            || media_type == "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip"
        {
            DOCKER_V2_LAYER_GZIP_MEDIA_TYPE.into()
        } else if media_type == OCI_LAYER_ZSTD_MEDIA_TYPE {
            DOCKER_V2_LAYER_ZSTD_MEDIA_TYPE.into()
        } else if media_type == OCI_LAYER_TAR_MEDIA_TYPE {
            DOCKER_V2_LAYER_UNCOMPRESSED_MEDIA_TYPE.into()
        } else {
            media_type.to_string()
        }
    } else {
        match media_type {
            DOCKER_V2_LAYER_GZIP_MEDIA_TYPE => OCI_LAYER_GZIP_MEDIA_TYPE.into(),
            DOCKER_V2_LAYER_ZSTD_MEDIA_TYPE => OCI_LAYER_ZSTD_MEDIA_TYPE.into(),
            DOCKER_V2_LAYER_UNCOMPRESSED_MEDIA_TYPE => OCI_LAYER_TAR_MEDIA_TYPE.into(),
            DOCKER_V2_FOREIGN_LAYER_MEDIA_TYPE => {
                "application/vnd.oci.image.layer.nondistributable.v1.tar".into()
            }
            DOCKER_V2_FOREIGN_LAYER_GZIP_MEDIA_TYPE => {
                "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip".into()
            }
            other => other.into(),
        }
    }
}

async fn copy_index(
    source: &dyn ImageSource,
    dest: &mut dyn ImageDestination,
    raw: &RawManifest,
    options: &CopyOptions,
    messages: &mut Vec<String>,
) -> Result<WrittenManifest> {
    let index = raw.as_index()?;
    let target_type = choose_manifest_type(
        &raw.media_type,
        true,
        dest.supported_manifest_types(),
        options,
    )?;
    let type_changed = target_type != raw.media_type;
    if options.preserve_digests && type_changed {
        return Err(Error::Other(format!(
            "Instructed to preserve digests, but the manifest list would have to be converted from {} to {target_type}",
            raw.media_type
        )));
    }

    let selection = &options.multi_arch;
    let selected_indices: Vec<usize> = match selection {
        MultiArchSelection::All => (0..index.manifests.len()).collect(),
        MultiArchSelection::System => {
            let idx = index.select_instance(Some(&options.platform))?;
            vec![idx]
        }
        MultiArchSelection::IndexOnly => Vec::new(),
        MultiArchSelection::Platforms(filters) => index
            .manifests
            .iter()
            .enumerate()
            .filter(|(_, d)| {
                d.platform
                    .as_ref()
                    .is_some_and(|p| platform_matches(p, filters))
            })
            .map(|(i, _)| i)
            .collect(),
    };

    if matches!(selection, MultiArchSelection::System) {
        let idx = selected_indices
            .first()
            .copied()
            .ok_or_else(|| Error::Other("manifest list has no matching platform".into()))?;
        let descriptor = &index.manifests[idx];
        let instance = source.manifest_instance(&descriptor.digest).await?;
        if !options.quiet {
            messages.push(format!(
                "Source is a manifest list; copying (only) instance {} for current system",
                descriptor.digest
            ));
        }
        return copy_single(
            source,
            dest,
            &instance,
            options,
            messages,
            Some(&descriptor.digest),
        )
        .await;
    }

    let mut out_manifests = Vec::new();
    let mut changed = false;
    for (idx, descriptor) in index.manifests.iter().enumerate() {
        if !selected_indices.contains(&idx) {
            if matches!(selection, MultiArchSelection::IndexOnly)
                || (matches!(selection, MultiArchSelection::Platforms(_))
                    && !options.strip_removed_platforms)
            {
                let mut keep = descriptor.clone();
                if type_changed && !options.preserve_digests {
                    keep.media_type =
                        convert_manifest_descriptor_media_type(&keep.media_type, &target_type);
                    changed = true;
                }
                out_manifests.push(keep);
            } else {
                changed = true;
            }
            continue;
        }
        let instance_raw = source.manifest_instance(&descriptor.digest).await?;
        let copied = copy_single_instance(
            source,
            dest,
            &instance_raw,
            options,
            &target_type,
            &descriptor.digest,
        )
        .await?;
        if copied.digest != descriptor.digest || copied.media_type != descriptor.media_type {
            changed = true;
        }
        let mut updated = descriptor.clone();
        updated.digest = copied.digest.clone();
        updated.size = copied.bytes.len() as i64;
        updated.media_type = copied.media_type.clone();
        dest.put_manifest_instance(&copied.digest, &copied_raw(&copied)?)
            .await?;
        out_manifests.push(updated);
        if !options.quiet {
            messages.push(format!(
                "Copying image {} ({}/{})",
                descriptor.digest,
                idx + 1,
                index.manifests.len()
            ));
        }
    }

    // If selection is System handled above; for All with no changes preserve original index.
    let final_raw = if !changed && !type_changed {
        raw.clone()
    } else {
        let mut new_index = index.clone();
        new_index.manifests = out_manifests;
        new_index.media_type = Some(target_type.clone());
        if !options.preserve_digests {
            for descriptor in &mut new_index.manifests {
                descriptor.media_type =
                    convert_manifest_descriptor_media_type(&descriptor.media_type, &target_type);
            }
        }
        new_index.to_raw()?
    };
    let mut all_signatures: Vec<Vec<u8>> = Vec::new();
    if !options.remove_signatures
        && !options.remove_list_signatures
        && let Ok(sigs) = source.signatures(None).await
    {
        all_signatures.extend(sigs);
    }
    if signing_requested(&options.signing) {
        all_signatures.extend(create_signatures(
            &final_raw.bytes,
            dest.reference(),
            &options.signing,
        )?);
    }
    dest.put_manifest(&final_raw).await?;
    if !options.quiet {
        messages.push("Writing manifest list to image destination".to_string());
    }

    if !all_signatures.is_empty() {
        dest.put_signatures(None, &all_signatures).await?;
        if !options.quiet {
            messages.push("Storing list signatures".to_string());
        }
    } else if options.remove_signatures || options.remove_list_signatures {
        dest.put_signatures(None, &[]).await?;
    }

    let digest = final_raw.digest()?;
    Ok(WrittenManifest {
        bytes: final_raw.bytes,
        media_type: final_raw.media_type,
        digest,
    })
}

struct CopiedInstance {
    bytes: Vec<u8>,
    media_type: String,
    digest: Digest,
}

fn copied_raw(copied: &CopiedInstance) -> Result<RawManifest> {
    RawManifest::new(copied.bytes.clone(), Some(&copied.media_type))
}

async fn copy_single_instance(
    source: &dyn ImageSource,
    dest: &mut dyn ImageDestination,
    raw: &RawManifest,
    options: &CopyOptions,
    target_index_type: &str,
    source_instance_digest: &Digest,
) -> Result<CopiedInstance> {
    let mut single_options = options.clone();
    single_options.format = Some(if target_index_type == OCI_INDEX_MEDIA_TYPE {
        "oci".to_string()
    } else {
        "v2s2".to_string()
    });
    let mut messages = Vec::new();
    // copy_single calls put_manifest, which would add a top-level entry to an
    // OCI layout. Capture it here and let copy_index install it with
    // put_manifest_instance instead.
    let mut staging = InstanceStaging {
        dest,
        manifest: None,
        signatures: Vec::new(),
        signature_instance: None,
    };
    let written = copy_single(
        source,
        &mut staging,
        raw,
        &single_options,
        &mut messages,
        Some(source_instance_digest),
    )
    .await?;
    let staged_signatures = staging.signatures.clone();
    drop(staging);
    if !staged_signatures.is_empty() {
        dest.put_signatures(Some(&written.digest), &staged_signatures)
            .await?;
    }
    Ok(CopiedInstance {
        bytes: written.bytes,
        media_type: written.media_type,
        digest: written.digest,
    })
}

/// Destination wrapper used while copying an index instance. It forwards blob
/// writes to the real destination and captures the manifest instead of
/// registering it as a top-level image.
struct InstanceStaging<'a> {
    dest: &'a mut dyn ImageDestination,
    manifest: Option<RawManifest>,
    signatures: Vec<Vec<u8>>,
    signature_instance: Option<Digest>,
}

#[async_trait::async_trait]
impl ImageDestination for InstanceStaging<'_> {
    fn reference(&self) -> &crate::reference::ImageReference {
        self.dest.reference()
    }

    fn supported_manifest_types(&self) -> &'static [&'static str] {
        self.dest.supported_manifest_types()
    }

    fn desired_layer_compression(&self) -> DesiredCompression {
        self.dest.desired_layer_compression()
    }

    fn accepts_layer_media_type(&self, media_type: &str) -> bool {
        self.dest.accepts_layer_media_type(media_type)
    }

    async fn put_blob(
        &mut self,
        digest: &Digest,
        data: &[u8],
        media_type: Option<&str>,
    ) -> Result<()> {
        self.dest.put_blob(digest, data, media_type).await
    }

    async fn put_manifest(&mut self, manifest: &RawManifest) -> Result<()> {
        self.manifest = Some(manifest.clone());
        Ok(())
    }

    async fn put_manifest_instance(
        &mut self,
        digest: &Digest,
        manifest: &RawManifest,
    ) -> Result<()> {
        self.dest.put_manifest_instance(digest, manifest).await
    }

    async fn commit(&mut self) -> Result<()> {
        Ok(())
    }

    async fn put_signatures(
        &mut self,
        instance: Option<&Digest>,
        signatures: &[Vec<u8>],
    ) -> Result<()> {
        self.signatures = signatures.to_vec();
        self.signature_instance = instance.cloned();
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        Ok(())
    }
}

fn platform_matches(platform: &Platform, filters: &[PlatformFilter]) -> bool {
    filters.iter().any(|f| {
        platform.os == f.os
            && platform.architecture == f.architecture
            && f.variant
                .as_ref()
                .is_none_or(|v| platform.variant.as_deref() == Some(v.as_str()))
    })
}

fn convert_manifest_descriptor_media_type(media_type: &str, target_index_type: &str) -> String {
    if target_index_type == OCI_INDEX_MEDIA_TYPE {
        match media_type {
            DOCKER_V2_MANIFEST_MEDIA_TYPE => OCI_MANIFEST_MEDIA_TYPE.into(),
            DOCKER_V2_LIST_MEDIA_TYPE => OCI_INDEX_MEDIA_TYPE.into(),
            other => other.into(),
        }
    } else {
        match media_type {
            OCI_MANIFEST_MEDIA_TYPE => DOCKER_V2_MANIFEST_MEDIA_TYPE.into(),
            OCI_INDEX_MEDIA_TYPE => DOCKER_V2_LIST_MEDIA_TYPE.into(),
            other => other.into(),
        }
    }
}

/// Re-encode an image config through the canonical OCI image config struct
/// order, matching containers/image's manifest/config conversion behaviour.
pub fn canonicalize_config(bytes: &[u8]) -> Result<Vec<u8>> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|e| Error::InvalidConfig(format!("decoding image config: {e}")))?;
    let obj = value
        .as_object()
        .ok_or_else(|| Error::InvalidConfig("image config must be a JSON object".into()))?;
    let mut out = serde_json::Map::new();
    for key in [
        "created",
        "author",
        "architecture",
        "os",
        "os.version",
        "os.features",
        "variant",
    ] {
        if let Some(v) = obj.get(key)
            && should_emit_top(key, v)
        {
            out.insert(key.to_string(), v.clone());
        }
    }
    if let Some(config) = obj.get("config").and_then(Value::as_object) {
        let mut cfg = serde_json::Map::new();
        for key in [
            "User",
            "ExposedPorts",
            "Env",
            "Entrypoint",
            "Cmd",
            "Volumes",
            "WorkingDir",
            "Labels",
            "StopSignal",
            "ArgsEscaped",
        ] {
            if let Some(v) = config.get(key)
                && !is_empty_value(v)
            {
                cfg.insert(key.to_string(), v.clone());
            }
        }
        if !cfg.is_empty() {
            out.insert("config".to_string(), Value::Object(cfg));
        }
    } else if let Some(v) = obj.get("config")
        && !is_empty_value(v)
    {
        out.insert("config".to_string(), v.clone());
    }
    if let Some(rootfs) = obj.get("rootfs").and_then(Value::as_object) {
        let mut rf = serde_json::Map::new();
        for key in ["type", "diff_ids"] {
            if let Some(v) = rootfs.get(key) {
                rf.insert(key.to_string(), v.clone());
            }
        }
        out.insert("rootfs".to_string(), Value::Object(rf));
    }
    if let Some(history) = obj.get("history").and_then(Value::as_array)
        && !history.is_empty()
    {
        let items: Vec<Value> = history
            .iter()
            .map(|h| {
                let mut m = serde_json::Map::new();
                if let Some(ho) = h.as_object() {
                    for key in ["created", "created_by", "author", "comment", "empty_layer"] {
                        if let Some(v) = ho.get(key)
                            && !is_empty_value(v)
                        {
                            m.insert(key.to_string(), v.clone());
                        }
                    }
                }
                Value::Object(m)
            })
            .collect();
        out.insert("history".to_string(), Value::Array(items));
    }
    let bytes = serde_json::to_vec(&Value::Object(out))
        .map_err(|e| Error::InvalidConfig(format!("encoding image config: {e}")))?;
    Ok(crate::schema1::go_json_escape(&bytes))
}

fn should_emit_top(key: &str, value: &Value) -> bool {
    if value.is_null() {
        return false;
    }
    match key {
        "author" => value.as_str() != Some(""),
        "os.features" => !value.as_array().is_some_and(Vec::is_empty),
        _ => true,
    }
}

fn is_empty_value(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        Value::Bool(b) => !b,
        _ => false,
    }
}
