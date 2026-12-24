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

/// Convert a Docker schema 1 manifest's v1Compatibility data into an OCI/Docker
/// schema 2 config JSON blob, matching `skopeo inspect --config` on schema 1.
pub fn schema1_config_bytes(manifest_bytes: &[u8]) -> CliResult<Vec<u8>> {
    let manifest: Value = serde_json::from_slice(manifest_bytes)
        .map_err(|e| CliError::new(format!("parsing manifest for image: {e}")))?;
    let history = manifest
        .get("history")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut compats = Vec::with_capacity(history.len());
    for entry in &history {
        let text = entry
            .get("v1Compatibility")
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::new("parsing manifest for image: missing v1Compatibility"))?;
        let value: Value = serde_json::from_str(text)
            .map_err(|e| CliError::new(format!("parsing manifest for image: {e}")))?;
        compats.push(value);
    }
    let top = compats.first().ok_or_else(|| {
        CliError::new("parsing manifest for image: schema1 manifest has no history")
    })?;
    let object = top.as_object().ok_or_else(|| {
        CliError::new("parsing manifest for image: v1Compatibility is not an object")
    })?;
    let mut config = serde_json::Map::new();
    for (key, value) in object {
        if matches!(
            key.as_str(),
            "id" | "parent" | "parent_id" | "layer_id" | "throwaway" | "Size"
        ) {
            continue;
        }
        config.insert(key.clone(), value.clone());
    }
    let mut diff_ids = Vec::new();
    let mut converted_history: Vec<Value> = Vec::new();
    for compat in compats.iter().rev() {
        let Some(obj) = compat.as_object() else {
            continue;
        };
        let throwaway = obj
            .get("throwaway")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !throwaway {
            diff_ids.push(Value::String(String::new()));
        }
        let mut history_item = serde_json::Map::new();
        if let Some(created) = obj.get("created") {
            history_item.insert("created".into(), created.clone());
        }
        if let Some(author) = obj.get("author").and_then(Value::as_str)
            && !author.is_empty()
        {
            history_item.insert("author".into(), Value::String(author.to_string()));
        }
        if let Some(cmd) = obj
            .get("container_config")
            .and_then(|c| c.get("Cmd"))
            .and_then(Value::as_array)
        {
            let joined = cmd
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" ");
            if !joined.is_empty() {
                history_item.insert("created_by".into(), Value::String(joined));
            }
        }
        if let Some(comment) = obj.get("comment").and_then(Value::as_str)
            && !comment.is_empty()
        {
            history_item.insert("comment".into(), Value::String(comment.to_string()));
        }
        if throwaway {
            history_item.insert("empty_layer".into(), Value::Bool(true));
        }
        converted_history.push(Value::Object(history_item));
    }
    config.insert(
        "rootfs".into(),
        serde_json::json!({"type": "layers", "diff_ids": diff_ids}),
    );
    config.insert("history".into(), Value::Array(converted_history));
    let value = Value::Object(config);
    // Canonicalize to OCI config field order/types.
    scry_core::copy::canonicalize_config(
        &serde_json::to_vec(&value)
            .map_err(|e| CliError::new(format!("parsing manifest for image: {e}")))?,
    )
    .map_err(|e| CliError::new(format!("parsing manifest for image: {e}")))
}

/// Build inspect output for a Docker schema 1 manifest.
pub fn inspect_schema1_output(
    manifest_bytes: &[u8],
    digest: String,
    name: String,
    repo_tags: Vec<String>,
) -> CliResult<InspectOutput> {
    let manifest: Value = serde_json::from_slice(manifest_bytes)
        .map_err(|e| CliError::new(format!("parsing manifest for image: {e}")))?;
    let fs_layers = manifest
        .get("fsLayers")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let history = manifest
        .get("history")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let top_compat = history
        .first()
        .and_then(|h| h.get("v1Compatibility"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            CliError::new("parsing manifest for image: schema1 manifest has no history")
        })?;
    let config: Value = serde_json::from_str(top_compat)
        .map_err(|e| CliError::new(format!("parsing manifest for image: {e}")))?;

    // LayerInfos reverses fsLayers (schema1 stores top layer first).
    let layers_vec: Vec<String> = fs_layers
        .iter()
        .rev()
        .filter_map(|layer| {
            layer
                .get("blobSum")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect();
    let layers_data = layers_vec
        .iter()
        .map(|digest| LayerData {
            mime_type: String::new(),
            digest: digest.clone(),
            size: -1,
            annotations: None,
        })
        .collect::<Vec<_>>();
    let layers = layers_vec;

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
    let tag = manifest
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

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

fn to_pretty_4<T: Serialize>(value: &T) -> CliResult<String> {
    let mut buf = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut serializer = serde_json::Serializer::with_formatter(&mut buf, formatter);
    value
        .serialize(&mut serializer)
        .map_err(|e| CliError::new(format!("marshaling JSON: {e}")))?;
    let mut s =
        String::from_utf8(buf).map_err(|e| CliError::new(format!("marshaling JSON: {e}")))?;
    // Match Go's `encoding/json.MarshalIndent`, which HTML-escapes these
    // characters even in pretty-printed output. They can only occur inside
    // JSON string literals, so replacing them globally after serialization is
    // safe and preserves valid JSON.
    s = s
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    s.push('\n');
    Ok(s)
}

pub fn json_pretty<T: Serialize>(value: &T) -> CliResult<String> {
    to_pretty_4(value)
}

/// Render an OCI/Docker image config in skopeo's `inspect --config` layout.
pub fn pretty_config(config_bytes: &[u8]) -> CliResult<String> {
    let canonical = scry_core::copy::canonicalize_config(config_bytes)
        .map_err(|e| CliError::new(format!("reading configuration blob: {e}")))?;
    let value: Value = serde_json::from_slice(&canonical)
        .map_err(|e| CliError::new(format!("reading configuration blob: {e}")))?;
    to_pretty_4(&value)
}

/// Build the template data shape for `inspect` output. Unlike JSON output,
/// Go templates can still reference omitted fields such as Name/Tag; they
/// simply render as the zero value.
pub fn inspect_template_value(output: &InspectOutput) -> CliResult<Value> {
    let mut map = serde_json::Map::new();
    map.insert("Name".into(), Value::String(output.name.clone()));
    map.insert("Tag".into(), Value::String(output.tag.clone()));
    map.insert("Digest".into(), Value::String(output.digest.clone()));
    map.insert(
        "RepoTags".into(),
        serde_json::to_value(&output.repo_tags)
            .map_err(|e| CliError::new(format!("marshaling JSON: {e}")))?,
    );
    map.insert(
        "Created".into(),
        output
            .created
            .clone()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    map.insert(
        "DockerVersion".into(),
        Value::String(output.docker_version.clone()),
    );
    map.insert(
        "Labels".into(),
        output
            .labels
            .as_ref()
            .map(|labels| {
                serde_json::to_value(labels)
                    .unwrap_or_else(|_| Value::Object(serde_json::Map::new()))
            })
            .unwrap_or(Value::Null),
    );
    map.insert(
        "Architecture".into(),
        Value::String(output.architecture.clone()),
    );
    map.insert("Os".into(), Value::String(output.os.clone()));
    map.insert(
        "Layers".into(),
        serde_json::to_value(&output.layers)
            .map_err(|e| CliError::new(format!("marshaling JSON: {e}")))?,
    );
    map.insert(
        "LayersData".into(),
        serde_json::to_value(&output.layers_data)
            .map_err(|e| CliError::new(format!("marshaling JSON: {e}")))?,
    );
    map.insert(
        "Env".into(),
        output
            .env
            .as_ref()
            .map(|env| serde_json::to_value(env).unwrap_or_else(|_| Value::Array(Vec::new())))
            .unwrap_or(Value::Null),
    );
    Ok(Value::Object(map))
}
