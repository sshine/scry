use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::error::{CliError, CliResult};

#[derive(Debug, Serialize)]
pub struct InspectOutput {
    #[serde(rename = "Name", skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(rename = "Tag", skip_serializing_if = "String::is_empty")]
    pub tag: String,
    #[serde(rename = "Digest")]
    pub digest: String,
    #[serde(rename = "RepoTags")]
    pub repo_tags: Vec<String>,
    #[serde(rename = "Created")]
    pub created: Option<String>,
    #[serde(rename = "DockerVersion")]
    pub docker_version: String,
    #[serde(rename = "Labels")]
    pub labels: Option<BTreeMap<String, String>>,
    #[serde(rename = "Architecture")]
    pub architecture: String,
    #[serde(rename = "Os")]
    pub os: String,
    #[serde(rename = "Layers")]
    pub layers: Vec<String>,
    #[serde(rename = "LayersData")]
    pub layers_data: Vec<LayerData>,
    #[serde(rename = "Env")]
    pub env: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
pub struct LayerData {
    #[serde(rename = "MIMEType")]
    pub mime_type: String,
    #[serde(rename = "Digest")]
    pub digest: String,
    #[serde(rename = "Size")]
    pub size: i64,
    #[serde(rename = "Annotations")]
    pub annotations: Option<BTreeMap<String, String>>,
}

pub fn inspect_output(
    manifest_bytes: &[u8],
    config_bytes: &[u8],
    digest: String,
    name: String,
    tag: String,
    repo_tags: Vec<String>,
) -> CliResult<InspectOutput> {
    let manifest: Value = serde_json::from_slice(manifest_bytes)
        .map_err(|e| CliError::new(format!("parsing manifest for image: {e}")))?;
    let config: Value = serde_json::from_slice(config_bytes)
        .map_err(|e| CliError::new(format!("reading configuration blob: {e}")))?;

    let layers_data = manifest
        .get("layers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|layer| LayerData {
                    mime_type: layer
                        .get("mediaType")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    digest: layer
                        .get("digest")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    size: layer.get("size").and_then(Value::as_i64).unwrap_or(0),
                    annotations: layer.get("annotations").and_then(annotation_map),
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let layers = layers_data.iter().map(|l| l.digest.clone()).collect();

    let config_blob = config.get("config").cloned().unwrap_or(Value::Null);
    let labels = config_blob
        .get("Labels")
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect::<BTreeMap<_, _>>()
        });
    let env = config_blob.get("Env").and_then(Value::as_array).map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect::<Vec<_>>()
    });

    Ok(InspectOutput {
        name,
        tag,
        digest,
        repo_tags,
        created: config
            .get("created")
            .and_then(Value::as_str)
            .map(str::to_string),
        docker_version: config
            .get("docker_version")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        labels,
        architecture: config
            .get("architecture")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        os: config
            .get("os")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        layers,
        layers_data,
        env,
    })
}

fn annotation_map(value: &Value) -> Option<BTreeMap<String, String>> {
    let map = value.as_object()?;
    let result: BTreeMap<String, String> = map
        .iter()
        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
        .collect();
    if result.is_empty() {
        None
    } else {
        Some(result)
    }
}

pub fn json_pretty<T: Serialize>(value: &T) -> CliResult<String> {
    let mut s = serde_json::to_string_pretty(value)
        .map_err(|e| CliError::new(format!("marshaling JSON: {e}")))?;
    s.push('\n');
    Ok(s)
}

/// Render an OCI/Docker image config in skopeo's `inspect --config` layout.
pub fn pretty_config(config_bytes: &[u8]) -> CliResult<String> {
    let value: Value = serde_json::from_slice(config_bytes)
        .map_err(|e| CliError::new(format!("reading configuration blob: {e}")))?;
    // `serde_json::Value` preserves source key order only with preserve_order;
    // construct the canonical OCI field order explicitly.
    let mut out = serde_json::Map::new();
    for key in [
        "created",
        "author",
        "architecture",
        "os",
        "os.version",
        "os.features",
        "variant",
        "config",
        "rootfs",
        "history",
    ] {
        if let Some(v) = value.get(key) {
            if v.is_null() {
                continue;
            }
            if key == "author" && v.as_str() == Some("") {
                continue;
            }
            if key == "os.features" && v.as_array().is_some_and(Vec::is_empty) {
                continue;
            }
            if key == "history" && v.as_array().is_some_and(Vec::is_empty) {
                continue;
            }
            out.insert(key.to_string(), v.clone());
        }
    }
    let mut s = serde_json::to_string_pretty(&Value::Object(out))
        .map_err(|e| CliError::new(format!("marshaling JSON: {e}")))?;
    s.push('\n');
    Ok(s)
}
