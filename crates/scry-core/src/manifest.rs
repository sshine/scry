//! Image manifests, manifest lists, descriptors, configs and conversions.
//!
//! `skopeo` is deliberately flexible about unknown fields and manifest formats.
//! [`RawManifest`] preserves the original bytes and parsed JSON value while the
//! typed structs ([`ImageManifest`], [`ImageIndex`], [`Descriptor`],
//! [`Platform`], [`ImageConfig`]) provide convenient, forward-compatible access
//! (unknown fields are collected in an `extra` map and re-serialized).

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::digest::{Algorithm, Digest};
use crate::error::{Error, Result};

// ---------------------------------------------------------------------------
// Media types
// ---------------------------------------------------------------------------

pub const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
pub const OCI_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
pub const OCI_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
pub const OCI_LAYER_TAR_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar";
pub const OCI_LAYER_GZIP_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
pub const OCI_LAYER_ZSTD_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+zstd";
pub const OCI_LAYER_NONDISTRIBUTABLE_TAR_MEDIA_TYPE: &str =
    "application/vnd.oci.image.layer.nondistributable.v1.tar";
pub const OCI_LAYER_NONDISTRIBUTABLE_GZIP_MEDIA_TYPE: &str =
    "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip";
pub const OCI_LAYER_NONDISTRIBUTABLE_ZSTD_MEDIA_TYPE: &str =
    "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd";

pub const DOCKER_V2_MANIFEST_MEDIA_TYPE: &str =
    "application/vnd.docker.distribution.manifest.v2+json";
pub const DOCKER_V2_LIST_MEDIA_TYPE: &str =
    "application/vnd.docker.distribution.manifest.list.v2+json";
pub const DOCKER_V2_CONFIG_MEDIA_TYPE: &str = "application/vnd.docker.container.image.v1+json";
pub const DOCKER_V2_LAYER_GZIP_MEDIA_TYPE: &str =
    "application/vnd.docker.image.rootfs.diff.tar.gzip";
pub const DOCKER_V2_LAYER_UNCOMPRESSED_MEDIA_TYPE: &str =
    "application/vnd.docker.image.rootfs.diff.tar";
pub const DOCKER_V2_LAYER_ZSTD_MEDIA_TYPE: &str =
    "application/vnd.docker.image.rootfs.diff.tar.zstd";
pub const DOCKER_V2_FOREIGN_LAYER_MEDIA_TYPE: &str =
    "application/vnd.docker.image.rootfs.foreign.diff.tar";
pub const DOCKER_V2_FOREIGN_LAYER_GZIP_MEDIA_TYPE: &str =
    "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip";
pub const DOCKER_V1_MANIFEST_MEDIA_TYPE: &str =
    "application/vnd.docker.distribution.manifest.v1+json";
pub const DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE: &str =
    "application/vnd.docker.distribution.manifest.v1+prettyjws";

/// The annotation used by the OCI layout to name an image in `index.json`.
pub const ANNOTATION_REF_NAME: &str = "org.opencontainers.image.ref.name";

/// Shorter aliases for convenience.
pub const OCI_IMAGE_MANIFEST_MEDIA_TYPE: &str = OCI_MANIFEST_MEDIA_TYPE;
pub const OCI_IMAGE_INDEX_MEDIA_TYPE: &str = OCI_INDEX_MEDIA_TYPE;
pub const OCI_IMAGE_CONFIG_MEDIA_TYPE: &str = OCI_CONFIG_MEDIA_TYPE;
pub const DOCKER_V2_IMAGE_MANIFEST_MEDIA_TYPE: &str = DOCKER_V2_MANIFEST_MEDIA_TYPE;
pub const DOCKER_V2_MANIFEST_LIST_MEDIA_TYPE: &str = DOCKER_V2_LIST_MEDIA_TYPE;

/// High-level manifest format classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestKind {
    OciManifest,
    OciIndex,
    DockerV2Manifest,
    DockerV2List,
    DockerV1,
    DockerV1Signed,
    Unknown,
}

impl ManifestKind {
    /// Whether the kind is a multi-image list/index.
    pub const fn is_index(self) -> bool {
        matches!(self, ManifestKind::OciIndex | ManifestKind::DockerV2List)
    }

    /// Whether the kind is a single-image manifest.
    pub const fn is_image(self) -> bool {
        matches!(
            self,
            ManifestKind::OciManifest | ManifestKind::DockerV2Manifest
        )
    }
}

/// Returns true for OCI index and Docker manifest list media types.
pub fn is_index_media_type(media_type: &str) -> bool {
    matches!(media_type, OCI_INDEX_MEDIA_TYPE | DOCKER_V2_LIST_MEDIA_TYPE)
}

/// Strip media-type parameters and normalize known aliases.
///
/// Returns `None` if the input is not a recognized manifest media type.
pub fn normalize_media_type(input: &str) -> Option<String> {
    let base = input.split(';').next().unwrap_or(input).trim();
    Some(match base {
        "application/json" => DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE.to_string(),
        OCI_MANIFEST_MEDIA_TYPE
        | OCI_INDEX_MEDIA_TYPE
        | DOCKER_V2_MANIFEST_MEDIA_TYPE
        | DOCKER_V2_LIST_MEDIA_TYPE
        | DOCKER_V1_MANIFEST_MEDIA_TYPE
        | DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE => base.to_string(),
        _ => return None,
    })
}

/// Guess the manifest media type from its JSON fields, matching
/// `containers/image`'s `GuessMIMEType`.
pub fn detect_media_type(bytes: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let obj = value.as_object()?;
    if let Some(mt) = obj.get("mediaType").and_then(Value::as_str)
        && matches!(
            mt,
            OCI_MANIFEST_MEDIA_TYPE
                | OCI_INDEX_MEDIA_TYPE
                | DOCKER_V2_MANIFEST_MEDIA_TYPE
                | DOCKER_V2_LIST_MEDIA_TYPE
        )
    {
        return Some(mt.to_string());
    }
    let schema_version = obj
        .get("schemaVersion")
        .and_then(Value::as_i64)
        .unwrap_or_default();
    match schema_version {
        1 => {
            let signed = obj.get("signatures").is_some_and(|v| !v.is_null());
            if signed {
                Some(DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE.to_string())
            } else {
                Some(DOCKER_V1_MANIFEST_MEDIA_TYPE.to_string())
            }
        }
        2 => {
            let config_media_type = obj
                .get("config")
                .and_then(|c| c.get("mediaType"))
                .and_then(Value::as_str)
                .unwrap_or("");
            match config_media_type {
                OCI_CONFIG_MEDIA_TYPE => return Some(OCI_MANIFEST_MEDIA_TYPE.to_string()),
                DOCKER_V2_CONFIG_MEDIA_TYPE => {
                    return Some(DOCKER_V2_MANIFEST_MEDIA_TYPE.to_string());
                }
                _ => {}
            }
            let has_manifests = obj
                .get("manifests")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
            if has_manifests {
                if config_media_type.is_empty() {
                    return Some(OCI_INDEX_MEDIA_TYPE.to_string());
                }
                return Some(config_media_type.to_string());
            }
            // Most likely an OCI artifact with a custom config media type, or
            // an OCI manifest for image-spec < 1.0.2 without a top-level
            // mediaType.
            Some(OCI_MANIFEST_MEDIA_TYPE.to_string())
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Descriptors and platforms
// ---------------------------------------------------------------------------

/// A content descriptor as used in OCI manifests and Docker schema 2.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Descriptor {
    #[serde(default)]
    pub media_type: String,
    pub digest: Digest,
    #[serde(default)]
    pub size: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urls: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<Platform>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Descriptor {
    /// Create a basic descriptor.
    pub fn new(media_type: impl Into<String>, digest: Digest, size: i64) -> Self {
        Self {
            media_type: media_type.into(),
            digest,
            size,
            urls: None,
            annotations: None,
            platform: None,
            artifact_type: None,
            data: None,
            extra: BTreeMap::new(),
        }
    }

    /// Layer data shape used by `skopeo inspect` (`LayersData` entries).
    pub fn layer_data(&self) -> LayerData {
        LayerData {
            mime_type: self.media_type.clone(),
            digest: self.digest.clone(),
            size: self.size,
            annotations: self.annotations.clone(),
        }
    }
}

/// Data exposed for `skopeo inspect`'s `LayersData`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LayerData {
    #[serde(rename = "MIMEType")]
    pub mime_type: String,
    #[serde(rename = "Digest")]
    pub digest: Digest,
    #[serde(rename = "Size")]
    pub size: i64,
    #[serde(rename = "Annotations")]
    pub annotations: Option<BTreeMap<String, String>>,
}

/// Platform selector in an OCI index / Docker manifest list.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Platform {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub architecture: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub os: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    #[serde(
        default,
        rename = "os.version",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_version: Option<String>,
    #[serde(
        default,
        rename = "os.features",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_features: Option<Vec<String>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Platform {
    /// Construct a platform from OCI architecture/os names.
    pub fn new(os: impl Into<String>, architecture: impl Into<String>) -> Self {
        Self {
            os: os.into(),
            architecture: architecture.into(),
            ..Self::default()
        }
    }

    /// Whether this descriptor platform matches the current host.
    pub fn matches_host(&self) -> bool {
        self.matches(&host_platform())
    }

    /// Whether this platform matches the requested `(os, arch, variant)`.
    pub fn matches(&self, requested: &Platform) -> bool {
        if !requested.os.is_empty() && self.os != requested.os {
            return false;
        }
        if !requested.architecture.is_empty() && self.architecture != requested.architecture {
            return false;
        }
        match requested.variant.as_deref() {
            Some(variant) if !variant.is_empty() => match self.variant.as_deref() {
                Some(v) => v == variant,
                // OCI arm64/v8 consumers frequently accept a missing variant.
                None => self.architecture == "arm64" && variant == "v8",
            },
            _ => true,
        }
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.os, self.architecture)?;
        if let Some(v) = &self.variant {
            write!(f, "/{v}")?;
        }
        Ok(())
    }
}

/// Normalize `std::env::consts::ARCH` to an OCI architecture name.
pub fn runtime_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "powerpc64" => "ppc64le",
        "arm" => "arm",
        "riscv64" => "riscv64",
        "s390x" => "s390x",
        other => other,
    }
}

/// Current host OS name (`std::env::consts::OS`).
pub fn runtime_os() -> &'static str {
    std::env::consts::OS
}

/// Platform descriptor for the machine running `scry`.
pub fn host_platform() -> Platform {
    Platform::new(runtime_os(), runtime_arch())
}

// ---------------------------------------------------------------------------
// Image manifest and index structs
// ---------------------------------------------------------------------------

/// An OCI image manifest or Docker schema 2 manifest.
///
/// Serialization matches the field order used by `containers/image` and the
/// OCI/Docker specs so that manifest digests are stable across implementations:
/// OCI descriptors serialize `mediaType,digest,size` while Docker schema 2
/// descriptors serialize `mediaType,size,digest`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ImageManifest {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    pub config: Descriptor,
    #[serde(default)]
    pub layers: Vec<Descriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Descriptor>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Serializes a descriptor with Docker schema 2's field order
/// (`mediaType,size,digest,urls,...`) instead of OCI's
/// (`mediaType,digest,size,...`).
struct DockerDescriptor<'a>(&'a Descriptor);

impl Serialize for DockerDescriptor<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let d = self.0;
        let extra_len = d.extra.len();
        let has_optional = |present: bool| if present { 1 } else { 0 };
        let len = 3
            + has_optional(d.urls.is_some())
            + has_optional(d.annotations.is_some())
            + has_optional(d.platform.is_some())
            + has_optional(d.artifact_type.is_some())
            + has_optional(d.data.is_some())
            + extra_len;
        let mut map = serializer.serialize_map(Some(len))?;
        map.serialize_entry("mediaType", &d.media_type)?;
        map.serialize_entry("size", &d.size)?;
        map.serialize_entry("digest", &d.digest)?;
        if let Some(urls) = &d.urls {
            map.serialize_entry("urls", urls)?;
        }
        if let Some(annotations) = &d.annotations {
            map.serialize_entry("annotations", annotations)?;
        }
        if let Some(platform) = &d.platform {
            map.serialize_entry("platform", platform)?;
        }
        if let Some(artifact_type) = &d.artifact_type {
            map.serialize_entry("artifactType", artifact_type)?;
        }
        if let Some(data) = &d.data {
            map.serialize_entry("data", data)?;
        }
        for (k, v) in &d.extra {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

impl Serialize for ImageManifest {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let docker = self.media_type.as_deref() == Some(DOCKER_V2_MANIFEST_MEDIA_TYPE);
        let len = 3
            + usize::from(self.media_type.is_some())
            + usize::from(self.annotations.is_some())
            + usize::from(self.subject.is_some())
            + self.extra.len();
        let mut map = serializer.serialize_map(Some(len))?;
        map.serialize_entry("schemaVersion", &self.schema_version)?;
        if let Some(mt) = &self.media_type {
            map.serialize_entry("mediaType", mt)?;
        }
        if docker {
            map.serialize_entry("config", &DockerDescriptor(&self.config))?;
            map.serialize_entry("layers", &DockerLayers(&self.layers))?;
        } else {
            map.serialize_entry("config", &self.config)?;
            map.serialize_entry("layers", &self.layers)?;
        }
        if let Some(subject) = &self.subject {
            if docker {
                map.serialize_entry("subject", &DockerDescriptor(subject))?;
            } else {
                map.serialize_entry("subject", subject)?;
            }
        }
        if let Some(annotations) = &self.annotations {
            map.serialize_entry("annotations", annotations)?;
        }
        for (k, v) in &self.extra {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

struct DockerLayers<'a>(&'a [Descriptor]);

impl Serialize for DockerLayers<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for layer in self.0 {
            seq.serialize_element(&DockerDescriptor(layer))?;
        }
        seq.end()
    }
}

impl ImageManifest {
    /// Construct an OCI image manifest.
    pub fn new_oci(config: Descriptor, layers: Vec<Descriptor>) -> Self {
        Self {
            schema_version: 2,
            media_type: Some(OCI_MANIFEST_MEDIA_TYPE.to_string()),
            config,
            layers,
            annotations: None,
            subject: None,
            extra: BTreeMap::new(),
        }
    }

    /// Construct a Docker schema 2 manifest.
    pub fn new_docker_v2s2(config: Descriptor, layers: Vec<Descriptor>) -> Self {
        Self {
            schema_version: 2,
            media_type: Some(DOCKER_V2_MANIFEST_MEDIA_TYPE.to_string()),
            config,
            layers,
            annotations: None,
            subject: None,
            extra: BTreeMap::new(),
        }
    }

    /// Effective media type, falling back to `detect_media_type` semantics.
    pub fn effective_media_type(&self) -> &str {
        self.media_type
            .as_deref()
            .unwrap_or(OCI_MANIFEST_MEDIA_TYPE)
    }

    /// Convert between OCI and Docker schema 2 image manifests.
    ///
    /// Descriptor digests, sizes, URLs, annotations, platforms and unknown
    /// fields are preserved; media types are translated.
    pub fn convert_to(&self, target_media_type: &str) -> Result<Self> {
        if !matches!(
            target_media_type,
            OCI_MANIFEST_MEDIA_TYPE | DOCKER_V2_MANIFEST_MEDIA_TYPE
        ) {
            return Err(Error::UnsupportedManifestType(
                target_media_type.to_string(),
            ));
        }
        let mut out = self.clone();
        out.media_type = Some(target_media_type.to_string());
        out.config.media_type =
            convert_config_media_type(&self.config.media_type, target_media_type);
        for layer in &mut out.layers {
            layer.media_type = convert_layer_media_type(&layer.media_type, target_media_type);
        }
        if target_media_type == DOCKER_V2_MANIFEST_MEDIA_TYPE {
            // Docker schema 2 does not define an `annotations` field.
            if out.annotations.as_ref().is_some_and(|a| a.is_empty()) {
                out.annotations = None;
            }
        }
        Ok(out)
    }

    /// Convert to an OCI image manifest.
    pub fn to_oci(&self) -> Result<Self> {
        self.convert_to(OCI_MANIFEST_MEDIA_TYPE)
    }

    /// Convert to a Docker v2 schema 2 manifest.
    pub fn to_docker_v2s2(&self) -> Result<Self> {
        self.convert_to(DOCKER_V2_MANIFEST_MEDIA_TYPE)
    }

    /// Serialize into a [`RawManifest`].
    pub fn to_raw(&self) -> Result<RawManifest> {
        let bytes = serde_json::to_vec(self)?;
        RawManifest::new(bytes, self.media_type.as_deref())
    }

    /// Layer data list suitable for inspect output.
    pub fn layers_data(&self) -> Vec<LayerData> {
        self.layers.iter().map(Descriptor::layer_data).collect()
    }
}

/// An OCI image index or Docker manifest list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ImageIndex {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default)]
    pub manifests: Vec<Descriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Descriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl ImageIndex {
    /// Construct an OCI image index.
    pub fn new_oci(manifests: Vec<Descriptor>) -> Self {
        Self {
            schema_version: 2,
            media_type: Some(OCI_INDEX_MEDIA_TYPE.to_string()),
            manifests,
            annotations: None,
            subject: None,
            artifact_type: None,
            extra: BTreeMap::new(),
        }
    }

    /// Construct a Docker manifest list.
    pub fn new_docker_list(manifests: Vec<Descriptor>) -> Self {
        Self {
            schema_version: 2,
            media_type: Some(DOCKER_V2_LIST_MEDIA_TYPE.to_string()),
            manifests,
            annotations: None,
            subject: None,
            artifact_type: None,
            extra: BTreeMap::new(),
        }
    }

    /// Serialize into a [`RawManifest`].
    pub fn to_raw(&self) -> Result<RawManifest> {
        let bytes = serde_json::to_vec(self)?;
        RawManifest::new(bytes, self.media_type.as_deref())
    }

    /// Select the index of the instance matching `platform`.
    ///
    /// If `platform` is `None`, the current host platform is used
    /// (`os = std::env::consts::OS`, `arch` mapped from
    /// `std::env::consts::ARCH`).
    pub fn select_instance(&self, platform: Option<&Platform>) -> Result<usize> {
        let requested = platform.cloned().unwrap_or_else(host_platform);
        if let Some(idx) = self
            .manifests
            .iter()
            .position(|d| d.platform.as_ref().is_some_and(|p| p.matches(&requested)))
        {
            return Ok(idx);
        }
        // Single unplatformed manifest: a reasonable fallback.
        if self.manifests.len() == 1 && self.manifests[0].platform.is_none() {
            return Ok(0);
        }
        let available: Vec<String> = self
            .manifests
            .iter()
            .map(|d| match &d.platform {
                Some(p) => p.to_string(),
                None => "<unknown>".to_string(),
            })
            .collect();
        // Platform mismatch is not a missing-image error (skopeo exits 1, not 2).
        Err(Error::Other(format!(
            "no image found in manifest list for architecture {}, variant {:?}, OS {} (available: {})",
            requested.architecture,
            requested.variant,
            requested.os,
            available.join(", ")
        )))
    }

    /// Find a manifest descriptor by `org.opencontainers.image.ref.name`.
    pub fn find_ref_name(&self, name: &str) -> Option<(usize, &Descriptor)> {
        self.manifests.iter().enumerate().find(|(_, d)| {
            d.annotations
                .as_ref()
                .and_then(|a| a.get(ANNOTATION_REF_NAME))
                .is_some_and(|v| v == name)
        })
    }

    /// All ref names present in the index, in order.
    pub fn ref_names(&self) -> Vec<String> {
        self.manifests
            .iter()
            .filter_map(|d| {
                d.annotations
                    .as_ref()
                    .and_then(|a| a.get(ANNOTATION_REF_NAME))
                    .cloned()
            })
            .collect()
    }

    /// Convert between OCI index and Docker manifest list.
    pub fn convert_to(&self, target_media_type: &str) -> Result<Self> {
        if !matches!(
            target_media_type,
            OCI_INDEX_MEDIA_TYPE | DOCKER_V2_LIST_MEDIA_TYPE
        ) {
            return Err(Error::UnsupportedManifestType(
                target_media_type.to_string(),
            ));
        }
        let mut out = self.clone();
        out.media_type = Some(target_media_type.to_string());
        for descriptor in &mut out.manifests {
            descriptor.media_type =
                convert_manifest_descriptor_media_type(&descriptor.media_type, target_media_type);
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Image configuration
// ---------------------------------------------------------------------------

/// The `rootfs` section of an image config.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct RootFs {
    #[serde(rename = "type", default)]
    pub fs_type: String,
    #[serde(default)]
    pub diff_ids: Vec<Digest>,
}

/// A history entry from an image config.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct History {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub empty_layer: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// The inner `config` object of an image configuration (container settings).
///
/// OCI/Docker image configs use capitalized field names (`Env`, `Labels`,
/// `Cmd`, `WorkingDir`, ...); lowercase aliases are accepted when reading.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ContainerConfig {
    #[serde(
        default,
        rename = "Env",
        alias = "env",
        skip_serializing_if = "Option::is_none"
    )]
    pub env: Option<Vec<String>>,
    #[serde(
        default,
        rename = "Labels",
        alias = "labels",
        skip_serializing_if = "Option::is_none"
    )]
    pub labels: Option<BTreeMap<String, String>>,
    #[serde(
        default,
        rename = "Cmd",
        alias = "cmd",
        skip_serializing_if = "Option::is_none"
    )]
    pub cmd: Option<Vec<String>>,
    #[serde(
        default,
        rename = "Entrypoint",
        alias = "entrypoint",
        skip_serializing_if = "Option::is_none"
    )]
    pub entrypoint: Option<Vec<String>>,
    #[serde(
        default,
        rename = "User",
        alias = "user",
        skip_serializing_if = "Option::is_none"
    )]
    pub user: Option<String>,
    #[serde(
        default,
        rename = "WorkingDir",
        alias = "workingDir",
        alias = "working_dir",
        skip_serializing_if = "Option::is_none"
    )]
    pub working_dir: Option<String>,
    #[serde(
        default,
        rename = "Image",
        alias = "image",
        skip_serializing_if = "Option::is_none"
    )]
    pub image: Option<String>,
    #[serde(
        default,
        rename = "Shell",
        alias = "shell",
        skip_serializing_if = "Option::is_none"
    )]
    pub shell: Option<Vec<String>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Parsed OCI/Docker image configuration blob.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct ImageConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub architecture: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub os: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<ContainerConfig>,
    #[serde(
        default,
        rename = "docker_version",
        skip_serializing_if = "Option::is_none"
    )]
    pub docker_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs: Option<RootFs>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<History>,
    #[serde(
        default,
        rename = "os.version",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_version: Option<String>,
    #[serde(
        default,
        rename = "os.features",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_features: Option<Vec<String>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl ImageConfig {
    /// Parse a config blob.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes)
            .map_err(|e| Error::InvalidConfig(format!("decoding image config: {e}")))
    }

    /// Serialize the config blob.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(Into::into)
    }

    /// Environment variables (`config.Env`), if any.
    pub fn env(&self) -> &[String] {
        self.config
            .as_ref()
            .and_then(|c| c.env.as_deref())
            .unwrap_or(&[])
    }

    /// Labels (`config.Labels`), if any.
    pub fn labels(&self) -> Option<&BTreeMap<String, String>> {
        self.config.as_ref().and_then(|c| c.labels.as_ref())
    }

    /// Diff IDs from `rootfs.diff_ids`, if present.
    pub fn diff_ids(&self) -> &[Digest] {
        self.rootfs
            .as_ref()
            .map(|r| r.diff_ids.as_slice())
            .unwrap_or(&[])
    }
}

// ---------------------------------------------------------------------------
// RawManifest
// ---------------------------------------------------------------------------

/// A manifest with its original bytes, effective media type and parsed value.
#[derive(Debug, Clone)]
pub struct RawManifest {
    pub bytes: Vec<u8>,
    pub media_type: String,
    pub value: Value,
}

impl RawManifest {
    /// Wrap raw manifest bytes.
    ///
    /// `media_type` is used if it is a recognized manifest content type (or
    /// `application/json`); otherwise the media type is guessed from the JSON
    /// fields via [`detect_media_type`]. Empty `media_type` is treated as
    /// absent.
    pub fn new(bytes: Vec<u8>, media_type: Option<&str>) -> Result<Self> {
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|e| Error::InvalidManifest(format!("manifest is not valid JSON: {e}")))?;
        if !value.is_object() {
            return Err(Error::InvalidManifest(
                "manifest JSON must be an object".into(),
            ));
        }
        let media_type = media_type
            .and_then(normalize_media_type)
            .or_else(|| detect_media_type(&bytes))
            .unwrap_or_default();
        Ok(Self {
            bytes,
            media_type,
            value,
        })
    }

    /// Convenience wrapper around [`RawManifest::new`].
    pub fn parse(bytes: &[u8], media_type: Option<&str>) -> Result<Self> {
        Self::new(bytes.to_vec(), media_type)
    }

    /// Build a manifest from a JSON value (serialized compactly).
    pub fn from_value(value: Value, media_type: Option<&str>) -> Result<Self> {
        let bytes = serde_json::to_vec(&value)?;
        Self::new(bytes, media_type)
    }

    /// Effective manifest media type.
    pub fn media_type(&self) -> &str {
        &self.media_type
    }

    /// Original manifest bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Parsed JSON value of the manifest.
    pub fn value(&self) -> &Value {
        &self.value
    }

    /// Manifest format classification.
    pub fn kind(&self) -> ManifestKind {
        match self.media_type.as_str() {
            OCI_MANIFEST_MEDIA_TYPE => ManifestKind::OciManifest,
            OCI_INDEX_MEDIA_TYPE => ManifestKind::OciIndex,
            DOCKER_V2_MANIFEST_MEDIA_TYPE => ManifestKind::DockerV2Manifest,
            DOCKER_V2_LIST_MEDIA_TYPE => ManifestKind::DockerV2List,
            DOCKER_V1_MANIFEST_MEDIA_TYPE => ManifestKind::DockerV1,
            DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE => ManifestKind::DockerV1Signed,
            _ => ManifestKind::Unknown,
        }
    }

    /// Whether this is an index or manifest list.
    pub fn is_index(&self) -> bool {
        self.kind().is_index() || is_index_media_type(&self.media_type)
    }

    /// Parse as an image manifest.
    pub fn as_image_manifest(&self) -> Result<ImageManifest> {
        match self.kind() {
            ManifestKind::OciManifest | ManifestKind::DockerV2Manifest => {
                serde_json::from_value(self.value.clone())
                    .map_err(|e| Error::InvalidManifest(format!("decoding image manifest: {e}")))
            }
            ManifestKind::OciIndex | ManifestKind::DockerV2List => {
                Err(Error::UnsupportedManifestType(format!(
                    "{} is a manifest list/index, not an image manifest",
                    self.media_type
                )))
            }
            ManifestKind::DockerV1 | ManifestKind::DockerV1Signed => {
                Err(Error::UnsupportedManifestType(format!(
                    "{} (Docker schema 1) is not supported for this operation",
                    self.media_type
                )))
            }
            ManifestKind::Unknown => {
                // Be permissive: if the fields look like an image manifest,
                // parse them.
                serde_json::from_value(self.value.clone())
                    .map_err(|e| Error::InvalidManifest(format!("decoding image manifest: {e}")))
            }
        }
    }

    /// Parse as an image index / manifest list.
    pub fn as_index(&self) -> Result<ImageIndex> {
        match self.kind() {
            ManifestKind::OciIndex | ManifestKind::DockerV2List => {
                serde_json::from_value(self.value.clone())
                    .map_err(|e| Error::InvalidManifest(format!("decoding manifest index: {e}")))
            }
            ManifestKind::Unknown => serde_json::from_value(self.value.clone())
                .map_err(|e| Error::InvalidManifest(format!("decoding manifest index: {e}"))),
            _ => Err(Error::UnsupportedManifestType(format!(
                "{} is an image manifest, not an index",
                self.media_type
            ))),
        }
    }

    /// Config descriptor of an image manifest.
    pub fn config_descriptor(&self) -> Result<Descriptor> {
        Ok(self.as_image_manifest()?.config)
    }

    /// Config digest of an image manifest, if this is a single-image manifest.
    pub fn config_digest(&self) -> Option<Digest> {
        self.as_image_manifest().ok().map(|m| m.config.digest)
    }

    /// Layer descriptors of an image manifest.
    pub fn layers(&self) -> Result<Vec<Descriptor>> {
        Ok(self.as_image_manifest()?.layers)
    }

    /// Layer data list suitable for inspect output.
    pub fn layers_data(&self) -> Result<Vec<LayerData>> {
        Ok(self.as_image_manifest()?.layers_data())
    }

    /// Compute the digest of this manifest with an explicit algorithm.
    ///
    /// For signed Docker schema 1 manifests, the JWS payload is hashed (the
    /// `signatures` wrapper is not part of the digest), matching
    /// `manifest.DigestWithAlgorithm`.
    pub fn digest_with(&self, algorithm: Algorithm) -> Result<Digest> {
        if self.kind() == ManifestKind::DockerV1Signed {
            let payload = schema1_signed_payload(&self.bytes)?;
            return Ok(Digest::compute(algorithm, &payload));
        }
        Ok(Digest::compute(algorithm, &self.bytes))
    }

    /// Compute the digest with the default algorithm (sha256).
    pub fn digest(&self) -> Result<Digest> {
        self.digest_with(Algorithm::Sha256)
    }

    /// Compute the manifest digest the way `skopeo inspect --manifest-digest`
    /// does: an explicit override wins, otherwise the config digest's
    /// algorithm is used, otherwise sha256.
    pub fn manifest_digest(&self, override_algorithm: Option<Algorithm>) -> Result<Digest> {
        let algorithm = match override_algorithm {
            Some(a) => a,
            None => self
                .config_digest()
                .map(|d| d.algorithm())
                .unwrap_or(Algorithm::Sha256),
        };
        self.digest_with(algorithm)
    }

    /// Convert to OCI format (image manifest or index).
    pub fn to_oci(&self) -> Result<RawManifest> {
        self.convert_to(if self.is_index() {
            OCI_INDEX_MEDIA_TYPE
        } else {
            OCI_MANIFEST_MEDIA_TYPE
        })
    }

    /// Convert to Docker v2 schema 2 format (manifest or manifest list).
    pub fn to_docker_v2s2(&self) -> Result<RawManifest> {
        self.convert_to(if self.is_index() {
            DOCKER_V2_LIST_MEDIA_TYPE
        } else {
            DOCKER_V2_MANIFEST_MEDIA_TYPE
        })
    }

    /// Convert to the requested manifest media type.
    pub fn convert_to(&self, target_media_type: &str) -> Result<RawManifest> {
        match self.kind() {
            ManifestKind::OciManifest | ManifestKind::DockerV2Manifest => {
                let manifest = self.as_image_manifest()?;
                manifest.convert_to(target_media_type)?.to_raw()
            }
            ManifestKind::OciIndex | ManifestKind::DockerV2List => {
                let index = self.as_index()?;
                index.convert_to(target_media_type)?.to_raw()
            }
            ManifestKind::DockerV1 | ManifestKind::DockerV1Signed => {
                Err(Error::UnsupportedManifestType(format!(
                    "cannot convert Docker schema 1 manifest ({}); schema 1 is not supported",
                    self.media_type
                )))
            }
            ManifestKind::Unknown => {
                // Try image manifest first, then index.
                if let Ok(manifest) = self.as_image_manifest() {
                    return manifest.convert_to(target_media_type)?.to_raw();
                }
                let index = self.as_index()?;
                index.convert_to(target_media_type)?.to_raw()
            }
        }
    }
}

/// Compute a manifest digest from raw bytes using an explicit algorithm,
/// handling signed Docker schema 1 manifests like `manifest.DigestWithAlgorithm`.
pub fn manifest_digest(bytes: &[u8], algorithm: Algorithm) -> Result<Digest> {
    let media_type = detect_media_type(bytes).unwrap_or_default();
    if media_type == DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE {
        let payload = schema1_signed_payload(bytes)?;
        Ok(Digest::compute(algorithm, &payload))
    } else {
        Ok(Digest::compute(algorithm, bytes))
    }
}

/// Compute a manifest digest using the config digest's algorithm when no
/// explicit algorithm is supplied.
pub fn manifest_digest_auto(
    bytes: &[u8],
    config_digest: Option<&Digest>,
    override_algorithm: Option<Algorithm>,
) -> Result<Digest> {
    let algorithm = match override_algorithm {
        Some(a) => a,
        None => config_digest
            .map(Digest::algorithm)
            .unwrap_or(Algorithm::Sha256),
    };
    manifest_digest(bytes, algorithm)
}

/// Extract the JWS payload bytes of a signed Docker schema 1 manifest and
/// verify (as `containers/image` does) that the payload describes the same
/// manifest fields as the outer JSON (ignoring `signatures`).
fn schema1_signed_payload(manifest: &[u8]) -> Result<Vec<u8>> {
    let value: Value = serde_json::from_slice(manifest)
        .map_err(|e| Error::InvalidManifest(format!("invalid schema 1 manifest JSON: {e}")))?;
    let obj = value
        .as_object()
        .ok_or_else(|| Error::InvalidManifest("schema 1 manifest is not an object".into()))?;
    let signatures = obj
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            Error::InvalidManifest("schema 1 manifest signatures field is not an array".into())
        })?;
    let mut payload: Option<Vec<u8>> = None;
    for signature in signatures {
        let Some(protected) = signature.get("protected").and_then(Value::as_str) else {
            return Err(Error::InvalidManifest(
                "schema 1 signature is missing protected header".into(),
            ));
        };
        let protected_bytes = decode_base64url(protected).map_err(|e| {
            Error::InvalidManifest(format!("decoding schema 1 protected header: {e}"))
        })?;
        let header: Value = serde_json::from_slice(&protected_bytes).map_err(|e| {
            Error::InvalidManifest(format!("parsing schema 1 protected header: {e}"))
        })?;
        let format_length = header
            .get("formatLength")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                Error::InvalidManifest("schema 1 protected header missing formatLength".into())
            })? as usize;
        let format_tail = header
            .get("formatTail")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Error::InvalidManifest("schema 1 protected header missing formatTail".into())
            })?;
        let format_tail = decode_base64url(format_tail)
            .map_err(|e| Error::InvalidManifest(format!("decoding schema 1 formatTail: {e}")))?;
        if format_length > manifest.len() {
            return Err(Error::InvalidManifest(
                "schema 1 formatLength is larger than the manifest".into(),
            ));
        }
        let mut reconstructed = Vec::with_capacity(format_length + format_tail.len());
        reconstructed.extend_from_slice(&manifest[..format_length]);
        reconstructed.extend_from_slice(&format_tail);
        if payload.is_none() {
            payload = Some(reconstructed);
        }
    }
    let payload = payload.ok_or_else(|| {
        Error::InvalidManifest("schema 1 signed manifest has no signatures".into())
    })?;
    // Verify the reconstructed payload matches the outer manifest sans
    // signatures, as containers/image does.
    let mut outer_without_signatures = value.clone();
    if let Some(map) = outer_without_signatures.as_object_mut() {
        map.remove("signatures");
    }
    let payload_value: Value = serde_json::from_slice(&payload).map_err(|e| {
        Error::InvalidManifest(format!("parsing reconstructed schema 1 payload: {e}"))
    })?;
    if outer_without_signatures != payload_value {
        return Err(Error::InvalidManifest(
            "schema1 manifest signature payload does not match the manifest contents".into(),
        ));
    }
    Ok(payload)
}

fn decode_base64url(input: &str) -> std::result::Result<Vec<u8>, base64::DecodeError> {
    let trimmed = input.trim_end_matches('=');
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed)
}

// ---------------------------------------------------------------------------
// Media type conversion helpers
// ---------------------------------------------------------------------------

/// Translate config media type between OCI and Docker schema 2.
pub fn convert_config_media_type(media_type: &str, target_manifest_media_type: &str) -> String {
    match target_manifest_media_type {
        OCI_MANIFEST_MEDIA_TYPE => match media_type {
            DOCKER_V2_CONFIG_MEDIA_TYPE => OCI_CONFIG_MEDIA_TYPE.to_string(),
            other => other.to_string(),
        },
        DOCKER_V2_MANIFEST_MEDIA_TYPE => match media_type {
            OCI_CONFIG_MEDIA_TYPE => DOCKER_V2_CONFIG_MEDIA_TYPE.to_string(),
            other => other.to_string(),
        },
        _ => media_type.to_string(),
    }
}

/// Translate layer media type between OCI and Docker schema 2.
pub fn convert_layer_media_type(media_type: &str, target_manifest_media_type: &str) -> String {
    match target_manifest_media_type {
        OCI_MANIFEST_MEDIA_TYPE => match media_type {
            DOCKER_V2_LAYER_GZIP_MEDIA_TYPE => OCI_LAYER_GZIP_MEDIA_TYPE.to_string(),
            DOCKER_V2_LAYER_UNCOMPRESSED_MEDIA_TYPE => OCI_LAYER_TAR_MEDIA_TYPE.to_string(),
            DOCKER_V2_LAYER_ZSTD_MEDIA_TYPE => OCI_LAYER_ZSTD_MEDIA_TYPE.to_string(),
            DOCKER_V2_FOREIGN_LAYER_GZIP_MEDIA_TYPE => {
                OCI_LAYER_NONDISTRIBUTABLE_GZIP_MEDIA_TYPE.to_string()
            }
            DOCKER_V2_FOREIGN_LAYER_MEDIA_TYPE => {
                OCI_LAYER_NONDISTRIBUTABLE_TAR_MEDIA_TYPE.to_string()
            }
            other => other.to_string(),
        },
        DOCKER_V2_MANIFEST_MEDIA_TYPE => match media_type {
            OCI_LAYER_GZIP_MEDIA_TYPE => DOCKER_V2_LAYER_GZIP_MEDIA_TYPE.to_string(),
            OCI_LAYER_TAR_MEDIA_TYPE => DOCKER_V2_LAYER_UNCOMPRESSED_MEDIA_TYPE.to_string(),
            OCI_LAYER_ZSTD_MEDIA_TYPE => DOCKER_V2_LAYER_ZSTD_MEDIA_TYPE.to_string(),
            OCI_LAYER_NONDISTRIBUTABLE_GZIP_MEDIA_TYPE => {
                DOCKER_V2_FOREIGN_LAYER_GZIP_MEDIA_TYPE.to_string()
            }
            OCI_LAYER_NONDISTRIBUTABLE_TAR_MEDIA_TYPE => {
                DOCKER_V2_FOREIGN_LAYER_MEDIA_TYPE.to_string()
            }
            other => other.to_string(),
        },
        _ => media_type.to_string(),
    }
}

fn convert_manifest_descriptor_media_type(
    media_type: &str,
    target_index_media_type: &str,
) -> String {
    match target_index_media_type {
        OCI_INDEX_MEDIA_TYPE => match media_type {
            DOCKER_V2_MANIFEST_MEDIA_TYPE => OCI_MANIFEST_MEDIA_TYPE.to_string(),
            DOCKER_V2_LIST_MEDIA_TYPE => OCI_INDEX_MEDIA_TYPE.to_string(),
            other => other.to_string(),
        },
        DOCKER_V2_LIST_MEDIA_TYPE => match media_type {
            OCI_MANIFEST_MEDIA_TYPE => DOCKER_V2_MANIFEST_MEDIA_TYPE.to_string(),
            OCI_INDEX_MEDIA_TYPE => DOCKER_V2_LIST_MEDIA_TYPE.to_string(),
            other => other.to_string(),
        },
        _ => media_type.to_string(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sample_config() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "architecture": "amd64",
            "os": "linux",
            "created": "2024-01-01T00:00:00Z",
            "docker_version": "24.0.0",
            "config": {
                "Env": ["PATH=/usr/bin"],
                "Labels": {"org.example.label": "value"}
            },
            "rootfs": {"type": "layers", "diff_ids": []}
        }))
        .unwrap()
    }

    #[test]
    fn config_parsing_and_unknown_fields() {
        let bytes = sample_config();
        let cfg = ImageConfig::parse(&bytes).unwrap();
        assert_eq!(cfg.architecture, "amd64");
        assert_eq!(cfg.os, "linux");
        assert_eq!(cfg.created.as_deref(), Some("2024-01-01T00:00:00Z"));
        assert_eq!(cfg.docker_version.as_deref(), Some("24.0.0"));
        assert_eq!(cfg.env(), &["PATH=/usr/bin"]);
        assert_eq!(
            cfg.labels().unwrap().get("org.example.label").unwrap(),
            "value"
        );
    }

    #[test]
    fn detect_media_types() {
        let oci = br#"{"schemaVersion":2,"config":{"mediaType":"application/vnd.oci.image.config.v1+json"},"layers":[]}"#;
        assert_eq!(detect_media_type(oci).unwrap(), OCI_MANIFEST_MEDIA_TYPE);
        let docker = br#"{"schemaVersion":2,"config":{"mediaType":"application/vnd.docker.container.image.v1+json"},"layers":[]}"#;
        assert_eq!(
            detect_media_type(docker).unwrap(),
            DOCKER_V2_MANIFEST_MEDIA_TYPE
        );
        let index = br#"{"schemaVersion":2,"manifests":[]}"#;
        assert_eq!(detect_media_type(index).unwrap(), OCI_MANIFEST_MEDIA_TYPE);
        let index = br#"{"schemaVersion":2,"manifests":[{"mediaType":"x"}]}"#;
        assert_eq!(detect_media_type(index).unwrap(), OCI_INDEX_MEDIA_TYPE);
        let v1 = br#"{"schemaVersion":1,"fsLayers":[],"history":[]}"#;
        assert_eq!(
            detect_media_type(v1).unwrap(),
            DOCKER_V1_MANIFEST_MEDIA_TYPE
        );
        let v1signed = br#"{"schemaVersion":1,"signatures":[{}]}"#;
        assert_eq!(
            detect_media_type(v1signed).unwrap(),
            DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE
        );
        let explicit = br#"{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json","manifests":[]}"#;
        assert_eq!(
            detect_media_type(explicit).unwrap(),
            DOCKER_V2_LIST_MEDIA_TYPE
        );
    }

    #[test]
    fn raw_manifest_roundtrip_and_digests() {
        let cfg_digest = Digest::from_bytes(&sample_config());
        let layer_digest = Digest::from_bytes(b"layer");
        let manifest = ImageManifest::new_oci(
            Descriptor::new(OCI_CONFIG_MEDIA_TYPE, cfg_digest, 10),
            vec![Descriptor::new(OCI_LAYER_TAR_MEDIA_TYPE, layer_digest, 5)],
        );
        let raw = manifest.to_raw().unwrap();
        assert_eq!(raw.kind(), ManifestKind::OciManifest);
        assert!(!raw.is_index());
        assert_eq!(raw.config_digest().unwrap(), manifest.config.digest);
        assert_eq!(raw.layers().unwrap().len(), 1);
        assert_eq!(raw.digest().unwrap(), Digest::from_bytes(&raw.bytes));
        assert_eq!(
            raw.manifest_digest(None).unwrap(),
            Digest::compute(Algorithm::Sha256, &raw.bytes)
        );
        // sha512 override
        let d512 = raw.manifest_digest(Some(Algorithm::Sha512)).unwrap();
        assert_eq!(d512.algorithm(), Algorithm::Sha512);
    }

    #[test]
    fn manifest_digest_uses_config_digest_algorithm() {
        let cfg_digest = Digest::compute(Algorithm::Sha512, b"config");
        let manifest = ImageManifest::new_oci(
            Descriptor::new(OCI_CONFIG_MEDIA_TYPE, cfg_digest, 6),
            vec![],
        );
        let raw = manifest.to_raw().unwrap();
        let d = raw.manifest_digest(None).unwrap();
        assert_eq!(d.algorithm(), Algorithm::Sha512);
        assert_eq!(d, Digest::compute(Algorithm::Sha512, &raw.bytes));
    }

    #[test]
    fn conversion_preserves_fields_and_translates_media_types() {
        let mut manifest = ImageManifest::new_oci(
            Descriptor::new(OCI_CONFIG_MEDIA_TYPE, Digest::from_bytes(b"c"), 1),
            vec![
                Descriptor::new(OCI_LAYER_GZIP_MEDIA_TYPE, Digest::from_bytes(b"l1"), 2),
                Descriptor::new(OCI_LAYER_TAR_MEDIA_TYPE, Digest::from_bytes(b"l2"), 3),
            ],
        );
        manifest.layers[0]
            .annotations
            .get_or_insert_default()
            .insert("k".into(), "v".into());
        manifest.layers[1].urls = Some(vec!["https://example.invalid/layer".into()]);
        let docker = manifest.to_docker_v2s2().unwrap();
        assert_eq!(
            docker.media_type.as_deref(),
            Some(DOCKER_V2_MANIFEST_MEDIA_TYPE)
        );
        assert_eq!(docker.config.media_type, DOCKER_V2_CONFIG_MEDIA_TYPE);
        assert_eq!(docker.layers[0].media_type, DOCKER_V2_LAYER_GZIP_MEDIA_TYPE);
        assert_eq!(
            docker.layers[1].media_type,
            DOCKER_V2_LAYER_UNCOMPRESSED_MEDIA_TYPE
        );
        assert_eq!(
            docker.layers[0]
                .annotations
                .as_ref()
                .unwrap()
                .get("k")
                .unwrap(),
            "v"
        );
        assert_eq!(
            docker.layers[1].urls.as_ref().unwrap(),
            &vec!["https://example.invalid/layer".to_string()]
        );
        let oci = docker.to_oci().unwrap();
        assert_eq!(oci, manifest);
    }

    #[test]
    fn strut_type_serialization() {
        let platform = Platform {
            os: "linux".into(),
            architecture: "arm64".into(),
            variant: Some("v8".into()),
            os_version: Some("1".into()),
            ..Platform::default()
        };
        let json = serde_json::to_value(&platform).unwrap();
        assert_eq!(json["os"], "linux");
        assert_eq!(json["architecture"], "arm64");
        assert_eq!(json["variant"], "v8");
        assert_eq!(json["os.version"], "1");
        let back: Platform = serde_json::from_value(json).unwrap();
        assert_eq!(back, platform);
    }

    #[test]
    fn platform_selection() {
        let mut p_amd = Descriptor::new(OCI_MANIFEST_MEDIA_TYPE, Digest::from_bytes(b"amd"), 10);
        p_amd.platform = Some(Platform::new("linux", "amd64"));
        let mut p_arm = Descriptor::new(OCI_MANIFEST_MEDIA_TYPE, Digest::from_bytes(b"arm"), 10);
        let mut p = Platform::new("linux", "arm64");
        p.variant = Some("v8".into());
        p_arm.platform = Some(p);
        let mut p_win = Descriptor::new(OCI_MANIFEST_MEDIA_TYPE, Digest::from_bytes(b"win"), 10);
        p_win.platform = Some(Platform::new("windows", "amd64"));
        let index = ImageIndex::new_oci(vec![p_amd, p_arm, p_win]);
        assert_eq!(
            index
                .select_instance(Some(&Platform::new("linux", "amd64")))
                .unwrap(),
            0
        );
        let mut req = Platform::new("linux", "arm64");
        req.variant = Some("v8".into());
        assert_eq!(index.select_instance(Some(&req)).unwrap(), 1);
        // Variant ignored when not requested.
        assert_eq!(
            index
                .select_instance(Some(&Platform::new("linux", "arm64")))
                .unwrap(),
            1
        );
        assert!(
            index
                .select_instance(Some(&Platform::new("darwin", "amd64")))
                .is_err()
        );
    }

    #[test]
    fn index_roundtrip_and_ref_names() {
        let mut d = Descriptor::new(OCI_MANIFEST_MEDIA_TYPE, Digest::from_bytes(b"m"), 3);
        d.annotations = Some(BTreeMap::from([(
            ANNOTATION_REF_NAME.to_string(),
            "latest".to_string(),
        )]));
        let mut index = ImageIndex::new_oci(vec![d]);
        index.annotations = Some(BTreeMap::from([("a".into(), "b".into())]));
        let raw = index.to_raw().unwrap();
        assert!(raw.is_index());
        assert_eq!(raw.as_index().unwrap(), index);
        assert_eq!(index.ref_names(), vec!["latest"]);
        assert!(index.find_ref_name("latest").is_some());
        let docker = raw.to_docker_v2s2().unwrap();
        let d_index = docker.as_index().unwrap();
        assert_eq!(
            d_index.media_type.as_deref(),
            Some(DOCKER_V2_LIST_MEDIA_TYPE)
        );
        assert_eq!(
            d_index.manifests[0].media_type,
            DOCKER_V2_MANIFEST_MEDIA_TYPE
        );
    }

    #[test]
    fn manifest_digest_file_helper() {
        let bytes = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824","size":5},"layers":[]}"#;
        let d = manifest_digest(bytes, Algorithm::Sha256).unwrap();
        assert_eq!(d, Digest::from_bytes(bytes));
        let auto = manifest_digest_auto(bytes, None, Some(Algorithm::Sha512)).unwrap();
        assert_eq!(auto.algorithm(), Algorithm::Sha512);
    }
}
