//! Docker schema 1 manifest conversion (`--format v2s1`).
//!
//! The conversion follows containers/image's `convertToManifestSchema1`:
//! history entries become `v1Compatibility` objects, non-empty history entries
//! refer to the copied layer blobs (top layer first), empty history entries use
//! the canonical gzipped-empty-layer blob, and the resulting manifest is
//! wrapped in a dummy ES256 JWS signature so registries accept it.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};

use crate::compression;
use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::manifest::{
    DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE, DOCKER_V2_CONFIG_MEDIA_TYPE,
    DOCKER_V2_LAYER_GZIP_MEDIA_TYPE, DOCKER_V2_MANIFEST_MEDIA_TYPE, Descriptor, ImageManifest,
    RawManifest,
};

/// Gzip-compressed tar of an empty layer (1024 NUL bytes), byte-for-byte from
/// docker/distribution's schema1 config builder.
pub const GZIPPED_EMPTY_LAYER: &[u8] = &[
    31, 139, 8, 0, 0, 9, 110, 136, 0, 255, 98, 24, 5, 163, 96, 20, 140, 88, 0, 8, 0, 0, 255, 255,
    46, 175, 181, 239, 0, 4, 0, 0,
];
pub const GZIPPED_EMPTY_LAYER_DIGEST: &str =
    "sha256:a3ed95caeb02ffe68cdd9fd84406680ae93d633cb16422d00e8a7c22955b46d4";

/// Result of converting an image manifest to schema 1.
pub struct Schema1Conversion {
    pub manifest: RawManifest,
    /// Blobs the destination needs beyond the copied layers (currently only the
    /// gzipped empty layer when history contains `empty_layer` entries).
    pub extra_blobs: Vec<(Digest, Vec<u8>)>,
}

struct HistoryEntry {
    created: String,
    created_by: String,
    author: Option<String>,
    comment: Option<String>,
    empty_layer: bool,
}

/// Apply Go's `encoding/json` HTML escaping to serialized JSON.
///
/// Go escapes `<`, `>`, `&` (and the line separators U+2028/U+2029) inside
/// JSON strings by default. `containers/image` relies on that when it
/// re-encodes configs and schema 1 compatibility objects, so matching its
/// output bytes (and therefore config/manifest digests) requires the same
/// escaping.
pub(crate) fn go_json_escape(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'<' => {
                out.extend_from_slice(b"\\u003c");
                index += 1;
            }
            b'>' => {
                out.extend_from_slice(b"\\u003e");
                index += 1;
            }
            b'&' => {
                out.extend_from_slice(b"\\u0026");
                index += 1;
            }
            0xE2 if index + 2 < bytes.len()
                && bytes[index + 1] == 0x80
                && bytes[index + 2] == 0xA8 =>
            {
                out.extend_from_slice(b"\\u2028");
                index += 3;
            }
            0xE2 if index + 2 < bytes.len()
                && bytes[index + 1] == 0x80
                && bytes[index + 2] == 0xA9 =>
            {
                out.extend_from_slice(b"\\u2029");
                index += 3;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    out
}

fn go_json_value(value: &Value) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)?;
    Ok(go_json_escape(&bytes))
}

fn go_json_string(value: &Value, context: &str) -> Result<String> {
    let bytes = go_json_value(value).map_err(|e| Error::Other(format!("{context}: {e}")))?;
    String::from_utf8(bytes).map_err(|e| Error::Other(format!("{context}: {e}")))
}

fn version_less_than(version: &str, other: &str) -> bool {
    if version == other {
        return false;
    }
    let current: Vec<i64> = version
        .split('.')
        .map(|part| part.parse::<i64>().unwrap_or(0))
        .collect();
    let target: Vec<i64> = other
        .split('.')
        .map(|part| part.parse::<i64>().unwrap_or(0))
        .collect();
    let length = current.len().max(target.len());
    for index in 0..length {
        let a = current.get(index).copied().unwrap_or(0);
        let b = target.get(index).copied().unwrap_or(0);
        if a > b {
            return false;
        }
        if a < b {
            return true;
        }
    }
    false
}

/// Mirrors Go's marshaling of `Schema2Config` for images created with Docker
/// versions older than 1.8.3, where `ToSchema2Config` re-encodes the v1
/// compatibility config through the typed struct (filling in zero values for
/// fields without `omitempty` and dropping unknown fields).
fn legacy_container_config(value: Option<&Value>) -> Map<String, Value> {
    let object = value.and_then(Value::as_object);
    let mut out = Map::new();
    let string_field = |key: &str| -> String {
        object
            .and_then(|o| o.get(key))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let bool_field = |key: &str| -> bool {
        object
            .and_then(|o| o.get(key))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    };
    let list_field = |key: &str| -> Value {
        match object.and_then(|o| o.get(key)) {
            Some(Value::Array(items)) => Value::Array(items.clone()),
            _ => Value::Null,
        }
    };
    let string_map_field = |key: &str| -> Value {
        match object.and_then(|o| o.get(key)) {
            Some(Value::Object(map)) => Value::Object(map.clone()),
            _ => Value::Null,
        }
    };
    let port_map_field = |key: &str| -> Option<Value> {
        let map = object.and_then(|o| o.get(key)).and_then(Value::as_object)?;
        if map.is_empty() {
            return None;
        }
        let mut normalized = Map::new();
        for key in map.keys() {
            normalized.insert(key.clone(), Value::Object(Map::new()));
        }
        Some(Value::Object(normalized))
    };
    let volumes_field = |key: &str| -> Value {
        match object.and_then(|o| o.get(key)) {
            Some(Value::Object(map)) => {
                let mut normalized = Map::new();
                for key in map.keys() {
                    normalized.insert(key.clone(), Value::Object(Map::new()));
                }
                Value::Object(normalized)
            }
            _ => Value::Null,
        }
    };

    out.insert("Hostname".into(), Value::String(string_field("Hostname")));
    out.insert(
        "Domainname".into(),
        Value::String(string_field("Domainname")),
    );
    out.insert("User".into(), Value::String(string_field("User")));
    out.insert("AttachStdin".into(), Value::Bool(bool_field("AttachStdin")));
    out.insert(
        "AttachStdout".into(),
        Value::Bool(bool_field("AttachStdout")),
    );
    out.insert(
        "AttachStderr".into(),
        Value::Bool(bool_field("AttachStderr")),
    );
    if let Some(ports) = port_map_field("ExposedPorts") {
        out.insert("ExposedPorts".into(), ports);
    }
    out.insert("Tty".into(), Value::Bool(bool_field("Tty")));
    out.insert("OpenStdin".into(), Value::Bool(bool_field("OpenStdin")));
    out.insert("StdinOnce".into(), Value::Bool(bool_field("StdinOnce")));
    out.insert("Env".into(), list_field("Env"));
    out.insert("Cmd".into(), list_field("Cmd"));
    if let Some(healthcheck) = object
        .and_then(|o| o.get("Healthcheck"))
        .filter(|v| !v.is_null())
    {
        out.insert("Healthcheck".into(), healthcheck.clone());
    }
    if bool_field("ArgsEscaped") {
        out.insert("ArgsEscaped".into(), Value::Bool(true));
    }
    out.insert("Image".into(), Value::String(string_field("Image")));
    out.insert("Volumes".into(), volumes_field("Volumes"));
    out.insert(
        "WorkingDir".into(),
        Value::String(string_field("WorkingDir")),
    );
    out.insert("Entrypoint".into(), list_field("Entrypoint"));
    if bool_field("NetworkDisabled") {
        out.insert("NetworkDisabled".into(), Value::Bool(true));
    }
    let mac_address = string_field("MacAddress");
    if !mac_address.is_empty() {
        out.insert("MacAddress".into(), Value::String(mac_address));
    }
    out.insert("OnBuild".into(), list_field("OnBuild"));
    out.insert("Labels".into(), string_map_field("Labels"));
    let stop_signal = string_field("StopSignal");
    if !stop_signal.is_empty() {
        out.insert("StopSignal".into(), Value::String(stop_signal));
    }
    if let Some(timeout) = object
        .and_then(|o| o.get("StopTimeout"))
        .filter(|v| !v.is_null())
    {
        out.insert("StopTimeout".into(), timeout.clone());
    }
    if let Some(Value::Array(shell)) = object.and_then(|o| o.get("Shell"))
        && !shell.is_empty()
    {
        out.insert("Shell".into(), Value::Array(shell.clone()));
    }
    out
}

fn legacy_reencode_compat(top: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    let string_field = |key: &str| -> String {
        top.get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    for key in [
        "id",
        "parent",
        "comment",
        "container",
        "docker_version",
        "author",
        "architecture",
        "variant",
        "os",
    ] {
        let value = string_field(key);
        if !value.is_empty() {
            out.insert(key.into(), Value::String(value));
        }
    }
    let created = top
        .get("created")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or("0001-01-01T00:00:00Z")
        .to_string();
    out.insert("created".into(), Value::String(created));
    out.insert(
        "container_config".into(),
        Value::Object(legacy_container_config(top.get("container_config"))),
    );
    if let Some(config) = top.get("config")
        && config.is_object()
    {
        out.insert(
            "config".into(),
            Value::Object(legacy_container_config(Some(config))),
        );
    }
    if let Some(size) = top.get("Size").and_then(Value::as_i64)
        && size != 0
    {
        out.insert("Size".into(), Value::from(size));
    }
    out
}

fn parse_history(config_bytes: &[u8]) -> Result<Vec<HistoryEntry>> {
    let value: Value = serde_json::from_slice(config_bytes)
        .map_err(|e| Error::InvalidConfig(format!("decoding image config: {e}")))?;
    let history = value
        .get("history")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            Error::Other(format!(
                "Cannot convert an image with 0 history entries to {DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE}"
            ))
        })?;
    if history.is_empty() {
        return Err(Error::Other(format!(
            "Cannot convert an image with 0 history entries to {DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE}"
        )));
    }
    let mut entries = Vec::with_capacity(history.len());
    for entry in history {
        let object = entry.as_object();
        let get_str = |key: &str| {
            object
                .and_then(|o| o.get(key))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        let empty_layer = object
            .and_then(|o| o.get("empty_layer"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        entries.push(HistoryEntry {
            created: get_str("created").unwrap_or_else(|| "0001-01-01T00:00:00Z".to_string()),
            created_by: get_str("created_by").unwrap_or_default(),
            author: get_str("author"),
            comment: get_str("comment"),
            empty_layer,
        });
    }
    Ok(entries)
}

fn v1_id(blob_digest: &str, others: &[&str]) -> Result<String> {
    let digest = Digest::parse(blob_digest)?;
    let mut input = String::from(digest.hex());
    for other in others {
        input.push(' ');
        input.push_str(other);
    }
    let hash = Sha256::digest(input.as_bytes());
    Ok(hex::encode(hash))
}

fn fake_v1_compatibility(id: &str, parent: &str, entry: &HistoryEntry) -> Result<String> {
    let mut map = Map::new();
    map.insert("id".into(), Value::String(id.to_string()));
    if !parent.is_empty() {
        map.insert("parent".into(), Value::String(parent.to_string()));
    }
    if let Some(comment) = &entry.comment
        && !comment.is_empty()
    {
        map.insert("comment".into(), Value::String(comment.clone()));
    }
    map.insert("created".into(), Value::String(entry.created.clone()));
    map.insert(
        "container_config".into(),
        json!({"Cmd": [entry.created_by]}),
    );
    if let Some(author) = &entry.author
        && !author.is_empty()
    {
        map.insert("author".into(), Value::String(author.clone()));
    }
    if entry.empty_layer {
        map.insert("throwaway".into(), Value::Bool(true));
    }
    go_json_string(&Value::Object(map), "encoding schema1 history")
}

fn top_v1_compatibility(
    config_bytes: &[u8],
    id: &str,
    parent: &str,
    throwaway: bool,
) -> Result<String> {
    let value: Value = serde_json::from_slice(config_bytes)
        .map_err(|e| Error::InvalidConfig(format!("decoding image config: {e}")))?;
    let object = value
        .as_object()
        .ok_or_else(|| Error::InvalidConfig("image config must be a JSON object".into()))?;
    // Go unmarshals into map[string]*json.RawMessage and json.Marshal sorts map
    // keys, so a BTreeMap reproduces the layout while preserving raw config values.
    let mut map: BTreeMap<String, Value> = BTreeMap::new();
    for (key, value) in object {
        if key == "rootfs" || key == "history" {
            continue;
        }
        map.insert(key.clone(), value.clone());
    }
    map.insert("id".into(), Value::String(id.to_string()));
    if !parent.is_empty() {
        map.insert("parent".into(), Value::String(parent.to_string()));
    }
    if throwaway {
        map.insert("throwaway".into(), Value::Bool(true));
    }
    go_json_string(
        &Value::Object(map.into_iter().collect()),
        "encoding schema1 top compatibility",
    )
}

fn rfc3339_utc_z(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let secs_of_day = seconds.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn base64url(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

fn base32_upper_nopad(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let index = ((buffer >> bits) & 0x1f) as usize;
            out.push(ALPHABET[index] as char);
        }
    }
    if bits > 0 {
        let index = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(ALPHABET[index] as char);
    }
    out
}

fn key_id_from_spki_der(der: &[u8]) -> String {
    let hash = Sha256::digest(der);
    let encoded = base32_upper_nopad(&hash[..30]);
    let mut out = String::new();
    for (index, ch) in encoded.chars().enumerate() {
        if index > 0 && index % 4 == 0 {
            out.push(':');
        }
        out.push(ch);
    }
    out
}

fn bytes_to_i64(value: &openssl::bn::BigNumRef, width: i32) -> Result<Vec<u8>> {
    value
        .to_vec_padded(width)
        .map_err(|e| Error::Other(format!("encoding EC coordinate: {e}")))
}

fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Convert a Docker schema 1 manifest into a Docker schema 2 manifest and
/// configuration. `layer_blobs` must contain the compressed layer bytes for
/// every layer referenced by `fsLayers` (keyed by digest string); they are
/// decompressed to compute the config's DiffIDs.
pub fn convert_from_schema1(
    manifest_bytes: &[u8],
    layer_blobs: &BTreeMap<String, Vec<u8>>,
) -> Result<(RawManifest, Vec<u8>)> {
    let value: Value = serde_json::from_slice(manifest_bytes)
        .map_err(|e| Error::InvalidManifest(format!("invalid schema 1 manifest JSON: {e}")))?;
    let fs_layers = value
        .get("fsLayers")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::InvalidManifest("schema 1 manifest has no fsLayers".into()))?;
    let history = value
        .get("history")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::InvalidManifest("schema 1 manifest has no history".into()))?;
    if fs_layers.is_empty() {
        return Err(Error::InvalidManifest(
            "schema 1 manifest has no layers".into(),
        ));
    }
    if fs_layers.len() != history.len() {
        return Err(Error::InvalidManifest(format!(
            "Inconsistent schema 1 manifest: {} history entries, {} fsLayers entries",
            history.len(),
            fs_layers.len()
        )));
    }
    let mut compats = Vec::with_capacity(history.len());
    for entry in history {
        let text = entry
            .get("v1Compatibility")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Error::InvalidManifest("schema 1 history entry missing v1Compatibility".into())
            })?;
        let compat: Value = serde_json::from_str(text)
            .map_err(|e| Error::InvalidManifest(format!("parsing v1Compatibility: {e}")))?;
        compats.push(compat);
    }
    let top = compats
        .first()
        .and_then(Value::as_object)
        .ok_or_else(|| Error::InvalidManifest("schema 1 manifest has no top config".into()))?;

    let mut layers: Vec<Descriptor> = Vec::new();
    let mut diff_ids: Vec<String> = Vec::new();
    for index in (0..fs_layers.len()).rev() {
        let throwaway = compats[index]
            .get("throwaway")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if throwaway {
            continue;
        }
        let blob_sum = fs_layers[index]
            .get("blobSum")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Error::InvalidManifest("schema 1 fsLayers entry missing blobSum".into())
            })?;
        let digest = Digest::parse(blob_sum)?;
        let blob = layer_blobs
            .get(blob_sum)
            .ok_or_else(|| Error::BlobNotFound(format!("missing schema1 layer blob {blob_sum}")))?;
        let uncompressed = compression::decompress_auto(blob)?;
        let diff_id = Digest::from_bytes(&uncompressed);
        diff_ids.push(diff_id.to_string());
        layers.push(Descriptor::new(
            DOCKER_V2_LAYER_GZIP_MEDIA_TYPE,
            digest,
            blob.len() as i64,
        ));
    }

    let legacy = top
        .get("docker_version")
        .and_then(Value::as_str)
        .is_some_and(|version| !version.is_empty() && version_less_than(version, "1.8.3"));
    let reencoded = if legacy {
        Some(legacy_reencode_compat(top))
    } else {
        None
    };
    let mut config: BTreeMap<String, Value> = BTreeMap::new();
    if let Some(reencoded) = &reencoded {
        for (key, value) in reencoded {
            if matches!(
                key.as_str(),
                "id" | "parent" | "parent_id" | "layer_id" | "throwaway" | "Size"
            ) {
                continue;
            }
            config.insert(key.clone(), value.clone());
        }
    } else {
        for (key, value) in top {
            if matches!(
                key.as_str(),
                "id" | "parent" | "parent_id" | "layer_id" | "throwaway" | "Size"
            ) {
                continue;
            }
            config.insert(key.clone(), value.clone());
        }
    }
    let mut converted_history = Vec::new();
    for compat in compats.iter().rev() {
        let Some(object) = compat.as_object() else {
            continue;
        };
        let throwaway = object
            .get("throwaway")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut item = Map::new();
        item.insert(
            "created".into(),
            object
                .get("created")
                .cloned()
                .unwrap_or_else(|| Value::String("0001-01-01T00:00:00Z".into())),
        );
        if let Some(author) = object.get("author").and_then(Value::as_str)
            && !author.is_empty()
        {
            item.insert("author".into(), Value::String(author.to_string()));
        }
        if let Some(cmd) = object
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
                item.insert("created_by".into(), Value::String(joined));
            }
        }
        if let Some(comment) = object.get("comment").and_then(Value::as_str)
            && !comment.is_empty()
        {
            item.insert("comment".into(), Value::String(comment.to_string()));
        }
        if throwaway {
            item.insert("empty_layer".into(), Value::Bool(true));
        }
        converted_history.push(Value::Object(item));
    }
    config.insert(
        "rootfs".into(),
        json!({"type": "layers", "diff_ids": diff_ids}),
    );
    config.insert("history".into(), Value::Array(converted_history));
    let config_json = serde_json::to_vec(&config)
        .map_err(|e| Error::InvalidConfig(format!("encoding converted config: {e}")))?;
    let config_bytes = go_json_escape(&config_json);
    let config_digest = Digest::from_bytes(&config_bytes);
    let config_descriptor = Descriptor::new(
        DOCKER_V2_CONFIG_MEDIA_TYPE,
        config_digest,
        config_bytes.len() as i64,
    );
    let manifest = ImageManifest::new_docker_v2s2(config_descriptor, layers);
    let mut raw = manifest.to_raw()?;
    // Keep the media type explicit (Docker v2s2) for downstream conversions.
    raw.media_type = DOCKER_V2_MANIFEST_MEDIA_TYPE.to_string();
    Ok((raw, config_bytes))
}

/// Wrap unsigned manifest JSON in a dummy ES256 JWS `signatures` array.
fn add_dummy_signature(manifest_json: &[u8]) -> Result<Vec<u8>> {
    if manifest_json.last() != Some(&b'}') {
        return Err(Error::Other(
            "schema1 manifest JSON does not end with '}'".into(),
        ));
    }
    let format_length = manifest_json.len() - 1;
    let tail = &manifest_json[format_length..];
    let payload_b64 = base64url(manifest_json);

    let mut protected = Map::new();
    protected.insert("formatLength".into(), Value::from(format_length as u64));
    protected.insert("formatTail".into(), Value::String(base64url(tail)));
    protected.insert(
        "time".into(),
        Value::String(rfc3339_utc_z(now_unix_seconds())),
    );
    let protected_bytes = serde_json::to_vec(&Value::Object(protected))
        .map_err(|e| Error::Other(format!("encoding schema1 protected header: {e}")))?;
    let protected_b64 = base64url(&protected_bytes);

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)
        .map_err(|e| Error::Other(format!("creating P-256 group: {e}")))?;
    let key =
        EcKey::generate(&group).map_err(|e| Error::Other(format!("generating P-256 key: {e}")))?;
    let pkey =
        PKey::from_ec_key(key).map_err(|e| Error::Other(format!("converting EC key: {e}")))?;
    let ec_key = pkey
        .ec_key()
        .map_err(|e| Error::Other(format!("reading EC key: {e}")))?;
    let mut context =
        BigNumContext::new().map_err(|e| Error::Other(format!("creating bignum context: {e}")))?;
    let mut x = BigNum::new().map_err(|e| Error::Other(e.to_string()))?;
    let mut y = BigNum::new().map_err(|e| Error::Other(e.to_string()))?;
    ec_key
        .public_key()
        .affine_coordinates(&group, &mut x, &mut y, &mut context)
        .map_err(|e| Error::Other(format!("reading EC coordinates: {e}")))?;
    let x_bytes = bytes_to_i64(&x, 32)?;
    let y_bytes = bytes_to_i64(&y, 32)?;
    let spki_der = pkey
        .public_key_to_der()
        .map_err(|e| Error::Other(format!("encoding SPKI: {e}")))?;
    let kid = key_id_from_spki_der(&spki_der);

    let mut jwk = Map::new();
    jwk.insert("crv".into(), Value::String("P-256".into()));
    jwk.insert("kid".into(), Value::String(kid));
    jwk.insert("kty".into(), Value::String("EC".into()));
    jwk.insert("x".into(), Value::String(base64url(&x_bytes)));
    jwk.insert("y".into(), Value::String(base64url(&y_bytes)));

    let mut header = Map::new();
    header.insert("jwk".into(), Value::Object(jwk));
    header.insert("alg".into(), Value::String("ES256".into()));

    let sign_input = format!("{protected_b64}.{payload_b64}");
    let digest = Sha256::digest(sign_input.as_bytes());
    let ecdsa = EcdsaSig::sign(digest.as_slice(), &ec_key)
        .map_err(|e| Error::Other(format!("signing schema1 manifest: {e}")))?;
    let r = bytes_to_i64(ecdsa.r(), 32)?;
    let s = bytes_to_i64(ecdsa.s(), 32)?;
    let mut sig_bytes = r;
    sig_bytes.extend_from_slice(&s);

    let mut signature = Map::new();
    signature.insert("header".into(), Value::Object(header));
    signature.insert("signature".into(), Value::String(base64url(&sig_bytes)));
    signature.insert("protected".into(), Value::String(protected_b64));

    let mut out = Vec::with_capacity(manifest_json.len() + 512);
    out.extend_from_slice(&manifest_json[..format_length]);
    out.extend_from_slice(b",\"signatures\":[");
    out.extend_from_slice(
        &serde_json::to_vec(&Value::Object(signature))
            .map_err(|e| Error::Other(format!("encoding schema1 signature: {e}")))?,
    );
    out.extend_from_slice(b"]}");
    Ok(out)
}

/// Convert a Docker/OCI image manifest and its config to a signed schema 1
/// manifest. `layers` are the final descriptors (already copied/transformed)
/// in bottom-to-top order.
pub fn convert_to_schema1(
    config_bytes: &[u8],
    layers: &[Descriptor],
    name: &str,
    tag: &str,
) -> Result<Schema1Conversion> {
    let architecture = serde_json::from_slice::<Value>(config_bytes)
        .ok()
        .and_then(|v| {
            v.get("architecture")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();
    let history_entries = parse_history(config_bytes)?;

    let mut fs_layers: Vec<Option<(String, String, String, String)>> =
        vec![None; history_entries.len()]; // digest, id, parent, v1compat
    let mut nonempty_index = 0usize;
    let mut v1_id_current = String::new();
    let mut need_empty_layer = false;

    for (v2_index, entry) in history_entries.iter().enumerate() {
        let parent = v1_id_current.clone();
        let v1_index = history_entries.len() - 1 - v2_index;
        let blob_digest = if entry.empty_layer {
            need_empty_layer = true;
            GZIPPED_EMPTY_LAYER_DIGEST.to_string()
        } else {
            if nonempty_index >= layers.len() {
                return Err(Error::Other(format!(
                    "Invalid image configuration, needs more than the {} distributed layers",
                    layers.len()
                )));
            }
            let digest = layers[nonempty_index].digest.to_string();
            nonempty_index += 1;
            digest
        };
        let id = v1_id(&blob_digest, &[&parent])?;
        v1_id_current = id.clone();
        let compat = fake_v1_compatibility(&id, &parent, entry)?;
        fs_layers[v1_index] = Some((blob_digest, id, parent, compat));
    }
    if nonempty_index < layers.len() {
        return Err(Error::Other(format!(
            "Invalid image configuration, has {} distributed layers but history only references {}",
            layers.len(),
            nonempty_index
        )));
    }
    let top = fs_layers[0]
        .clone()
        .ok_or_else(|| Error::Other("schema1 conversion produced no layers".into()))?;
    let top_entry = &history_entries[history_entries.len() - 1];
    let top_id = v1_id(&top.0, &[&top.2, &String::from_utf8_lossy(config_bytes)])?;
    let top_compat = top_v1_compatibility(config_bytes, &top_id, &top.2, top_entry.empty_layer)?;

    let mut fslayer_values = Vec::with_capacity(fs_layers.len());
    let mut history_values = Vec::with_capacity(fs_layers.len());
    for (index, item) in fs_layers.into_iter().enumerate() {
        let Some((blob_sum, _id, _parent, compat)) = item else {
            continue;
        };
        let compat = if index == 0 {
            top_compat.clone()
        } else {
            compat
        };
        fslayer_values.push(json!({"blobSum": blob_sum}));
        history_values.push(json!({"v1Compatibility": compat}));
    }

    let mut manifest_map = Map::new();
    manifest_map.insert("name".into(), Value::String(name.to_string()));
    manifest_map.insert("tag".into(), Value::String(tag.to_string()));
    manifest_map.insert("architecture".into(), Value::String(architecture));
    manifest_map.insert("fsLayers".into(), Value::Array(fslayer_values));
    manifest_map.insert("history".into(), Value::Array(history_values));
    manifest_map.insert("schemaVersion".into(), Value::from(1));
    let unsigned_json = serde_json::to_vec(&Value::Object(manifest_map))
        .map_err(|e| Error::Other(format!("encoding schema1 manifest: {e}")))?;
    let unsigned = go_json_escape(&unsigned_json);
    let signed = add_dummy_signature(&unsigned)?;
    let manifest = RawManifest::new(signed, Some(DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE))?;
    let mut extra_blobs = Vec::new();
    if need_empty_layer {
        let digest = Digest::parse(GZIPPED_EMPTY_LAYER_DIGEST)?;
        extra_blobs.push((digest, GZIPPED_EMPTY_LAYER.to_vec()));
    }
    Ok(Schema1Conversion {
        manifest,
        extra_blobs,
    })
}
