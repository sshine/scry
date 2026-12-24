#![allow(clippy::unwrap_used)]

//! Docker schema 1 source conversion tests.
//!
//! The expected JSON bytes and digests below follow skopeo 1.25.2
//! (`containers/image`) behavior, including Go's default HTML escaping of JSON
//! strings and the legacy `< 1.8.3` config re-encoding path.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use scry_core::compression;
use scry_core::copy::CopyOptions;
use scry_core::digest::Digest;
use scry_core::manifest::{
    DOCKER_V1_MANIFEST_MEDIA_TYPE, DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE,
    DOCKER_V2_CONFIG_MEDIA_TYPE, DOCKER_V2_LAYER_GZIP_MEDIA_TYPE, DOCKER_V2_MANIFEST_MEDIA_TYPE,
    Descriptor, OCI_MANIFEST_MEDIA_TYPE,
};
use scry_core::schema1::{
    GZIPPED_EMPTY_LAYER, GZIPPED_EMPTY_LAYER_DIGEST, convert_from_schema1, convert_to_schema1,
};
use scry_core::transport::{self, SystemContext};
use scry_test_support::fixtures::{gzip, read_tar_files, sha256_digest, tar_layer};
use serde_json::{Value, json};

fn id(value: u8) -> String {
    format!("{value:02x}").repeat(32)
}

struct MultiFixture {
    manifest: Vec<u8>,
    layer1_tar: Vec<u8>,
    layer1_blob: Vec<u8>,
    layer1_digest: String,
    layer2_tar: Vec<u8>,
    layer2_blob: Vec<u8>,
    layer2_digest: String,
}

fn multi_fixture_manifest(docker_version: &str) -> MultiFixture {
    let layer1_tar = tar_layer("one.txt", b"first layer\n");
    let layer2_tar = tar_layer("two.txt", b"second layer\n");
    let layer1_blob = gzip(&layer1_tar);
    let layer2_blob = gzip(&layer2_tar);
    let layer1_digest = sha256_digest(&layer1_blob);
    let layer2_digest = sha256_digest(&layer2_blob);

    let top = json!({
        "architecture": "amd64",
        "author": "Fixture Author <fix@example.com>",
        "config": {
            "Env": ["PATH=/bin"],
            "Labels": {"org.example.multi": "yes"},
            "Cmd": ["/bin/sh"]
        },
        "created": "2024-02-02T00:00:00Z",
        "docker_version": docker_version,
        "id": id(1),
        "os": "linux",
        "parent": id(2),
    });
    let middle = json!({
        "id": id(2),
        "parent": id(3),
        "comment": "metadata",
        "created": "2024-02-02T00:00:01Z",
        "container_config": {"Cmd": ["ENV X=1"]},
        "throwaway": true,
    });
    let bottom = json!({
        "id": id(3),
        "comment": "base layer",
        "created": "2024-02-02T00:00:00Z",
        "container_config": {"Cmd": ["layer one"]},
        "author": "Author One <one@example.com>",
    });
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "name": "",
        "tag": "",
        "architecture": "amd64",
        "fsLayers": [
            {"blobSum": layer2_digest},
            {"blobSum": GZIPPED_EMPTY_LAYER_DIGEST},
            {"blobSum": layer1_digest},
        ],
        "history": [
            {"v1Compatibility": serde_json::to_string(&top).unwrap()},
            {"v1Compatibility": serde_json::to_string(&middle).unwrap()},
            {"v1Compatibility": serde_json::to_string(&bottom).unwrap()},
        ],
    }))
    .unwrap();
    MultiFixture {
        manifest,
        layer1_tar,
        layer1_blob,
        layer1_digest,
        layer2_tar,
        layer2_blob,
        layer2_digest,
    }
}

fn single_fixture(
    docker_version: &str,
    author: &str,
    container_config: Value,
    config_value: Value,
    layer_blob: &[u8],
) -> Vec<u8> {
    let layer_digest = sha256_digest(layer_blob);
    let top = json!({
        "architecture": "amd64",
        "author": author,
        "config": config_value,
        "container_config": container_config,
        "created": "2024-02-02T00:00:00Z",
        "docker_version": docker_version,
        "id": id(4),
        "os": "linux",
    });
    serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "name": "",
        "tag": "",
        "architecture": "amd64",
        "fsLayers": [{"blobSum": layer_digest}],
        "history": [{"v1Compatibility": serde_json::to_string(&top).unwrap()}],
    }))
    .unwrap()
}

#[test]
fn convert_from_schema1_matches_skopeo_config_and_manifest_bytes() {
    let fixture = multi_fixture_manifest("20.10.24");
    let diff1 = sha256_digest(&fixture.layer1_tar);
    let diff2 = sha256_digest(&fixture.layer2_tar);
    let mut blobs = BTreeMap::new();
    blobs.insert(fixture.layer1_digest.clone(), fixture.layer1_blob.clone());
    blobs.insert(fixture.layer2_digest.clone(), fixture.layer2_blob.clone());
    blobs.insert(
        GZIPPED_EMPTY_LAYER_DIGEST.to_string(),
        GZIPPED_EMPTY_LAYER.to_vec(),
    );

    let (raw, config_bytes) = convert_from_schema1(&fixture.manifest, &blobs).unwrap();
    let expected_config = r#"{"architecture":"amd64","author":"Fixture Author \u003cfix@example.com\u003e","config":{"Env":["PATH=/bin"],"Labels":{"org.example.multi":"yes"},"Cmd":["/bin/sh"]},"created":"2024-02-02T00:00:00Z","docker_version":"20.10.24","history":[{"created":"2024-02-02T00:00:00Z","author":"Author One \u003cone@example.com\u003e","created_by":"layer one","comment":"base layer"},{"created":"2024-02-02T00:00:01Z","created_by":"ENV X=1","comment":"metadata","empty_layer":true},{"created":"2024-02-02T00:00:00Z","author":"Fixture Author \u003cfix@example.com\u003e"}],"os":"linux","rootfs":{"type":"layers","diff_ids":["__D1__","__D2__"]}}"#
        .replace("__D1__", &diff1)
        .replace("__D2__", &diff2);
    assert_eq!(
        String::from_utf8(config_bytes.clone()).unwrap(),
        expected_config
    );

    let config_digest = sha256_digest(&config_bytes);
    let expected_manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"{DOCKER_V2_MANIFEST_MEDIA_TYPE}","config":{{"mediaType":"{DOCKER_V2_CONFIG_MEDIA_TYPE}","size":{},"digest":"{config_digest}"}},"layers":[{{"mediaType":"{DOCKER_V2_LAYER_GZIP_MEDIA_TYPE}","size":{},"digest":"{}"}},{{"mediaType":"{DOCKER_V2_LAYER_GZIP_MEDIA_TYPE}","size":{},"digest":"{}"}}]}}"#,
        config_bytes.len(),
        fixture.layer1_blob.len(),
        fixture.layer1_digest,
        fixture.layer2_blob.len(),
        fixture.layer2_digest,
    );
    assert_eq!(
        String::from_utf8(raw.bytes.clone()).unwrap(),
        expected_manifest
    );
    assert_eq!(raw.media_type, DOCKER_V2_MANIFEST_MEDIA_TYPE);
    assert_eq!(
        raw.digest().unwrap(),
        Digest::from_bytes(expected_manifest.as_bytes())
    );

    let parsed = raw.as_image_manifest().unwrap();
    assert_eq!(parsed.config.digest, Digest::parse(&config_digest).unwrap());
    assert_eq!(parsed.layers.len(), 2);
    assert_eq!(
        parsed.layers[0].digest,
        Digest::parse(&fixture.layer1_digest).unwrap()
    );
    assert_eq!(
        parsed.layers[1].digest,
        Digest::parse(&fixture.layer2_digest).unwrap()
    );
}

#[test]
fn convert_from_schema1_computes_diff_ids_for_zstd_layers() {
    let layer_tar = tar_layer("z.txt", b"zstd layer\n");
    let layer_blob = compression::compress_zstd(&layer_tar, None).unwrap();
    let layer_digest = sha256_digest(&layer_blob);
    let diff_id = sha256_digest(&layer_tar);
    let manifest = single_fixture(
        "20.10.24",
        "Zstd Author",
        json!({"Cmd": ["zstd"]}),
        json!({"Env": ["A=B"]}),
        &layer_blob,
    );
    let mut blobs = BTreeMap::new();
    blobs.insert(layer_digest.clone(), layer_blob.clone());

    let (raw, config_bytes) = convert_from_schema1(&manifest, &blobs).unwrap();
    let config: Value = serde_json::from_slice(&config_bytes).unwrap();
    assert_eq!(config["rootfs"]["diff_ids"], json!([diff_id]));
    let parsed = raw.as_image_manifest().unwrap();
    assert_eq!(parsed.layers.len(), 1);
    // Schema 1 carries no media type; containers/image labels layers as gzip
    // even when the blob bytes use another compression algorithm.
    assert_eq!(parsed.layers[0].media_type, DOCKER_V2_LAYER_GZIP_MEDIA_TYPE);
    assert_eq!(
        parsed.layers[0].digest,
        Digest::parse(&layer_digest).unwrap()
    );
    assert_eq!(parsed.layers[0].size as usize, layer_blob.len());
}

#[test]
fn convert_from_schema1_skips_throwaway_empty_layer_without_blob() {
    let fixture = multi_fixture_manifest("20.10.24");
    let diff1 = sha256_digest(&fixture.layer1_tar);
    let diff2 = sha256_digest(&fixture.layer2_tar);
    let mut blobs = BTreeMap::new();
    blobs.insert(fixture.layer1_digest.clone(), fixture.layer1_blob.clone());
    blobs.insert(fixture.layer2_digest.clone(), fixture.layer2_blob.clone());
    // Deliberately omit GZIPPED_EMPTY_LAYER_DIGEST: throwaway history entries
    // do not contribute a layer or a diff ID.
    let (raw, config_bytes) = convert_from_schema1(&fixture.manifest, &blobs).unwrap();
    let config: Value = serde_json::from_slice(&config_bytes).unwrap();
    assert_eq!(config["rootfs"]["diff_ids"], json!([diff1, diff2]));
    assert_eq!(raw.as_image_manifest().unwrap().layers.len(), 2);
}

#[test]
fn convert_from_schema1_reencodes_legacy_docker_configs() {
    let layer_tar = tar_layer("legacy.txt", b"legacy\n");
    let layer_blob = gzip(&layer_tar);
    let layer_digest = sha256_digest(&layer_blob);
    let diff_id = sha256_digest(&layer_tar);
    let mut top = json!({
        "id": id(1),
        "created": "2024-02-02T00:00:00Z",
        "docker_version": "1.8.2",
        "architecture": "amd64",
        "os": "linux",
        "author": "Old <old@example.com>",
        "unknown_field": "dropped",
        "container_config": {
            "Cmd": ["legacy cmd"],
            "UnknownContainerField": "dropped"
        },
        "config": {
            "Env": ["X=1"],
            "Cmd": ["/bin/sh"],
            "UnknownConfigField": "dropped"
        }
    });
    top.as_object_mut().unwrap().remove("id");
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "name": "",
        "tag": "",
        "architecture": "amd64",
        "fsLayers": [{"blobSum": layer_digest}],
        "history": [{"v1Compatibility": serde_json::to_string(&top).unwrap()}],
    }))
    .unwrap();
    let mut blobs = BTreeMap::new();
    blobs.insert(layer_digest, layer_blob);

    let (_raw, config_bytes) = convert_from_schema1(&manifest, &blobs).unwrap();
    let raw_text = String::from_utf8(config_bytes.clone()).unwrap();
    assert!(
        raw_text.contains(r#"Old \u003cold@example.com\u003e"#),
        "config was not Go HTML-escaped: {raw_text}"
    );
    assert!(!raw_text.contains("dropped"));
    let config: Value = serde_json::from_slice(&config_bytes).unwrap();
    assert_eq!(config["docker_version"], "1.8.2");
    assert_eq!(config["author"], "Old <old@example.com>");
    assert_eq!(config["rootfs"]["diff_ids"], json!([diff_id]));
    assert_eq!(config["config"]["Hostname"], "");
    assert_eq!(config["config"]["Domainname"], "");
    assert_eq!(config["config"]["User"], "");
    assert_eq!(config["config"]["AttachStdin"], false);
    assert_eq!(config["config"]["AttachStdout"], false);
    assert_eq!(config["config"]["AttachStderr"], false);
    assert_eq!(config["config"]["Tty"], false);
    assert_eq!(config["config"]["Env"], json!(["X=1"]));
    assert_eq!(config["config"]["Cmd"], json!(["/bin/sh"]));
    assert_eq!(config["config"]["Image"], "");
    assert_eq!(config["config"]["Volumes"], Value::Null);
    assert_eq!(config["config"]["WorkingDir"], "");
    assert_eq!(config["config"]["Entrypoint"], Value::Null);
    assert_eq!(config["config"]["OnBuild"], Value::Null);
    assert_eq!(config["config"]["Labels"], Value::Null);
    assert!(config["config"].get("UnknownConfigField").is_none());
    assert_eq!(config["container_config"]["Hostname"], "");
    assert_eq!(config["container_config"]["Cmd"], json!(["legacy cmd"]));
    assert_eq!(config["container_config"]["Env"], Value::Null);
    assert!(
        config["container_config"]
            .get("UnknownContainerField")
            .is_none()
    );
    assert!(config.get("unknown_field").is_none());
    assert_eq!(config["history"][0]["created_by"], "legacy cmd");
    assert_eq!(config["history"][0]["author"], "Old <old@example.com>");
}

#[test]
fn convert_to_schema1_escapes_html_and_emits_empty_layer_blob() {
    let config = serde_json::to_vec(&json!({
        "created": "2024-02-02T00:00:00Z",
        "architecture": "amd64",
        "os": "linux",
        "author": "Author <a@example.com>",
        "config": {"Cmd": ["/bin/sh"], "Labels": {"x": "<&>"}},
        "rootfs": {"type": "layers", "diff_ids": [sha256_digest(b"one")]},
        "history": [
            {"created": "2024-02-02T00:00:00Z", "created_by": "RUN echo <one>", "comment": "base <layer>", "author": "Author <a@example.com>"},
            {"created": "2024-02-02T00:00:01Z", "created_by": "ENV A=<B>&C", "empty_layer": true}
        ]
    }))
    .unwrap();
    let layer_digest = Digest::from_bytes(b"one-layer-blob");
    let layers = vec![Descriptor::new(
        DOCKER_V2_LAYER_GZIP_MEDIA_TYPE,
        layer_digest.clone(),
        b"one-layer-blob".len() as i64,
    )];
    let conversion = convert_to_schema1(&config, &layers, "repo/img", "tag").unwrap();
    assert_eq!(conversion.extra_blobs.len(), 1);
    assert_eq!(
        conversion.extra_blobs[0].0.to_string(),
        GZIPPED_EMPTY_LAYER_DIGEST
    );
    assert_eq!(conversion.extra_blobs[0].1, GZIPPED_EMPTY_LAYER);
    assert_eq!(
        conversion.manifest.media_type,
        DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE
    );

    let manifest: Value = serde_json::from_slice(&conversion.manifest.bytes).unwrap();
    let history = manifest["history"].as_array().unwrap();
    assert_eq!(history.len(), 2);
    for entry in history {
        let compat = entry["v1Compatibility"].as_str().unwrap();
        assert!(!compat.contains('<'), "compat not escaped: {compat}");
        assert!(!compat.contains('>'), "compat not escaped: {compat}");
        assert!(compat.contains(r"\u003c"), "missing escape: {compat}");
        let parsed: Value = serde_json::from_str(compat).unwrap();
        assert!(parsed.is_object());
    }
    let top: Value = serde_json::from_str(history[0]["v1Compatibility"].as_str().unwrap()).unwrap();
    assert_eq!(top["author"], "Author <a@example.com>");
    assert_eq!(top["config"]["Labels"]["x"], "<&>");
    assert_eq!(top["throwaway"], true);
    let bottom: Value =
        serde_json::from_str(history[1]["v1Compatibility"].as_str().unwrap()).unwrap();
    assert_eq!(bottom["container_config"]["Cmd"][0], "RUN echo <one>");
    assert_eq!(bottom["comment"], "base <layer>");
    assert_eq!(
        manifest["fsLayers"][0]["blobSum"],
        GZIPPED_EMPTY_LAYER_DIGEST
    );
    assert_eq!(manifest["fsLayers"][1]["blobSum"], layer_digest.to_string());
}

#[tokio::test]
async fn copy_schema1_dir_uses_canonical_empty_layer_when_blob_is_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let fixture = multi_fixture_manifest("20.10.24");
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("manifest.json"), &fixture.manifest).unwrap();
    fs::write(
        src.join(fixture.layer1_digest.trim_start_matches("sha256:")),
        &fixture.layer1_blob,
    )
    .unwrap();
    fs::write(
        src.join(fixture.layer2_digest.trim_start_matches("sha256:")),
        &fixture.layer2_blob,
    )
    .unwrap();
    fs::write(src.join("version"), "Directory Transport Version: 1.1\n").unwrap();
    // The schema 1 manifest references the canonical empty-layer digest, but
    // the directory intentionally does not contain that blob.

    let sys = SystemContext::default();
    let source = transport::open_source_from_str(&format!("dir:{}", src.display()), &sys).unwrap();
    let mut dest =
        transport::open_destination_from_str(&format!("dir:{}", dst.display()), &sys).unwrap();
    let result =
        scry_core::copy::copy_image(source.as_ref(), dest.as_mut(), &CopyOptions::default())
            .await
            .unwrap();
    assert_eq!(result.manifest_bytes, fixture.manifest);
    assert_eq!(result.media_type, DOCKER_V1_MANIFEST_MEDIA_TYPE);
    let empty_path = dst.join(GZIPPED_EMPTY_LAYER_DIGEST.trim_start_matches("sha256:"));
    assert_eq!(fs::read(&empty_path).unwrap(), GZIPPED_EMPTY_LAYER);
    assert!(
        dst.join(fixture.layer1_digest.trim_start_matches("sha256:"))
            .is_file()
    );
    assert!(
        dst.join(fixture.layer2_digest.trim_start_matches("sha256:"))
            .is_file()
    );
    assert!(
        !fs::read_to_string(dst.join("manifest.json"))
            .unwrap()
            .is_empty()
    );
}

struct SignedFixture {
    manifest: Vec<u8>,
    manifest_digest: String,
    layer1_tar: Vec<u8>,
    layer1_blob: Vec<u8>,
    layer1_digest: String,
    layer2_tar: Vec<u8>,
    layer2_blob: Vec<u8>,
    layer2_digest: String,
    diff1: String,
    diff2: String,
    expected_v2s2_config: Vec<u8>,
}

fn hex(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

fn signed_fixture() -> SignedFixture {
    let layer1_tar = tar_layer("one.txt", b"first layer\n");
    let layer2_tar = tar_layer("two.txt", b"second layer\n");
    let layer1_blob = gzip(&layer1_tar);
    let layer2_blob = gzip(&layer2_tar);
    let layer1_digest = sha256_digest(&layer1_blob);
    let layer2_digest = sha256_digest(&layer2_blob);
    let diff1 = sha256_digest(&layer1_tar);
    let diff2 = sha256_digest(&layer2_tar);
    let config = serde_json::to_vec(&json!({
        "created": "2024-02-02T00:00:00Z",
        "architecture": "amd64",
        "os": "linux",
        "author": "Fixture Author <fix@example.com>",
        "docker_version": "20.10.24",
        "config": {
            "Env": ["PATH=/bin"],
            "Labels": {"org.example.multi": "yes", "org.example.escape": "<&>"},
            "Cmd": ["/bin/sh"]
        },
        "rootfs": {"type": "layers", "diff_ids": [diff1, diff2]},
        "history": [
            {"created": "2024-02-02T00:00:00Z", "created_by": "layer one", "author": "Author One <one@example.com>", "comment": "base layer"},
            {"created": "2024-02-02T00:00:01Z", "created_by": "ENV X=1", "comment": "metadata", "empty_layer": true},
            {"created": "2024-02-02T00:00:02Z", "created_by": "layer two"}
        ]
    }))
    .unwrap();
    let layers = vec![
        Descriptor::new(
            DOCKER_V2_LAYER_GZIP_MEDIA_TYPE,
            Digest::parse(&layer1_digest).unwrap(),
            layer1_blob.len() as i64,
        ),
        Descriptor::new(
            DOCKER_V2_LAYER_GZIP_MEDIA_TYPE,
            Digest::parse(&layer2_digest).unwrap(),
            layer2_blob.len() as i64,
        ),
    ];
    let conversion = convert_to_schema1(&config, &layers, "", "").unwrap();
    let manifest_digest = conversion.manifest.digest().unwrap().to_string();
    let expected_v2s2_config = r#"{"architecture":"amd64","author":"Fixture Author \u003cfix@example.com\u003e","config":{"Env":["PATH=/bin"],"Labels":{"org.example.multi":"yes","org.example.escape":"\u003c\u0026\u003e"},"Cmd":["/bin/sh"]},"created":"2024-02-02T00:00:00Z","docker_version":"20.10.24","history":[{"created":"2024-02-02T00:00:00Z","author":"Author One \u003cone@example.com\u003e","created_by":"layer one","comment":"base layer"},{"created":"2024-02-02T00:00:01Z","created_by":"ENV X=1","comment":"metadata","empty_layer":true},{"created":"2024-02-02T00:00:00Z","author":"Fixture Author \u003cfix@example.com\u003e"}],"os":"linux","rootfs":{"type":"layers","diff_ids":["__D1__","__D2__"]}}"#
        .replace("__D1__", &diff1)
        .replace("__D2__", &diff2)
        .into_bytes();
    SignedFixture {
        manifest: conversion.manifest.bytes,
        manifest_digest,
        layer1_tar,
        layer1_blob,
        layer1_digest,
        layer2_tar,
        layer2_blob,
        layer2_digest,
        diff1,
        diff2,
        expected_v2s2_config,
    }
}

fn write_signed_source(dir: &std::path::Path, fixture: &SignedFixture) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("manifest.json"), &fixture.manifest).unwrap();
    fs::write(dir.join("version"), "Directory Transport Version: 1.1\n").unwrap();
    fs::write(dir.join(hex(&fixture.layer1_digest)), &fixture.layer1_blob).unwrap();
    fs::write(dir.join(hex(&fixture.layer2_digest)), &fixture.layer2_blob).unwrap();
    fs::write(
        dir.join(hex(GZIPPED_EMPTY_LAYER_DIGEST)),
        GZIPPED_EMPTY_LAYER,
    )
    .unwrap();
}

fn tar_entry_names(path: &std::path::Path) -> Vec<String> {
    let file = fs::File::open(path).unwrap();
    let mut archive = tar::Archive::new(file);
    archive
        .entries()
        .unwrap()
        .map(|entry| {
            entry
                .unwrap()
                .path()
                .unwrap()
                .to_string_lossy()
                .trim_start_matches("./")
                .to_string()
        })
        .collect()
}

#[tokio::test]
async fn copy_schema1_preserves_manifest_verbatim_in_oci_and_oci_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let fixture = signed_fixture();
    write_signed_source(&src, &fixture);
    assert_ne!(
        sha256_digest(&fixture.manifest),
        fixture.manifest_digest,
        "signed schema 1 is keyed by payload digest, not raw bytes SHA-256"
    );

    let expected_index = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"{DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE}","digest":"{}","size":{},"annotations":{{"org.opencontainers.image.ref.name":"tag"}}}}]}}"#,
        fixture.manifest_digest,
        fixture.manifest.len()
    )
    .into_bytes();
    let expected_messages = vec![
        "Getting image source signatures".to_string(),
        format!("Copying blob {}", fixture.layer1_digest),
        format!("Copying blob {GZIPPED_EMPTY_LAYER_DIGEST}"),
        format!("Copying blob {}", fixture.layer2_digest),
        "Writing manifest to image destination".to_string(),
    ];
    let sys = SystemContext::default();
    let src_spec = format!("dir:{}", src.display());

    for (archive, format, preserve_digests) in [
        (false, Some("v2s1"), false),
        (false, None, true),
        (true, Some("v2s1"), false),
        (true, None, true),
    ] {
        let name = format!(
            "{}-{}-{}",
            if archive { "oci-archive" } else { "oci" },
            format.unwrap_or("default"),
            preserve_digests
        );
        let path = tmp.path().join(&name);
        let spec = if archive {
            format!("oci-archive:{}:tag", path.display())
        } else {
            format!("oci:{}:tag", path.display())
        };
        let options = CopyOptions {
            format: format.map(str::to_string),
            preserve_digests,
            ..CopyOptions::default()
        };
        let source = transport::open_source_from_str(&src_spec, &sys).unwrap();
        let mut dest = transport::open_destination_from_str(&spec, &sys).unwrap();
        let result = scry_core::copy::copy_image(source.as_ref(), dest.as_mut(), &options)
            .await
            .unwrap();
        assert_eq!(
            result.media_type, DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE,
            "{name}"
        );
        assert_eq!(result.manifest_bytes, fixture.manifest, "{name}");
        assert_eq!(
            result.manifest_digest,
            Digest::parse(&fixture.manifest_digest).unwrap(),
            "{name}"
        );
        assert_eq!(result.messages, expected_messages, "{name}");

        let blob_files = [
            (
                fixture.manifest_digest.as_str(),
                fixture.manifest.as_slice(),
            ),
            (
                fixture.layer1_digest.as_str(),
                fixture.layer1_blob.as_slice(),
            ),
            (
                fixture.layer2_digest.as_str(),
                fixture.layer2_blob.as_slice(),
            ),
            (GZIPPED_EMPTY_LAYER_DIGEST, GZIPPED_EMPTY_LAYER),
        ];
        if archive {
            let entries = read_tar_files(&path).unwrap();
            let mut expected_keys: Vec<String> =
                vec!["index.json".to_string(), "oci-layout".to_string()];
            expected_keys.extend(
                blob_files
                    .iter()
                    .map(|(digest, _)| format!("blobs/sha256/{}", hex(digest))),
            );
            expected_keys.sort();
            let mut actual_keys: Vec<String> = entries.keys().cloned().collect();
            actual_keys.sort();
            assert_eq!(actual_keys, expected_keys, "{name}");
            assert_eq!(entries["index.json"], expected_index, "{name}");
            assert_eq!(
                entries["oci-layout"], br#"{"imageLayoutVersion":"1.0.0"}"#,
                "{name}"
            );
            for (digest, data) in blob_files {
                assert_eq!(
                    entries[&format!("blobs/sha256/{}", hex(digest))],
                    data,
                    "{name}"
                );
            }
        } else {
            let expected_root_blob = format!("blobs/sha256/{}", hex(&fixture.manifest_digest));
            assert_eq!(fs::read(path.join("index.json")).unwrap(), expected_index);
            assert_eq!(
                fs::read(path.join("oci-layout")).unwrap(),
                br#"{"imageLayoutVersion":"1.0.0"}"#
            );
            assert_eq!(
                fs::read(path.join(&expected_root_blob)).unwrap(),
                fixture.manifest
            );
            for (digest, data) in blob_files {
                assert_eq!(
                    fs::read(path.join("blobs/sha256").join(hex(digest))).unwrap(),
                    data,
                    "{name}"
                );
            }
            let mut files = Vec::new();
            fn walk(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<String>) {
                for entry in fs::read_dir(dir).unwrap() {
                    let entry = entry.unwrap();
                    let path = entry.path();
                    if path.is_dir() {
                        walk(&path, root, out);
                    } else {
                        out.push(
                            path.strip_prefix(root)
                                .unwrap()
                                .to_string_lossy()
                                .to_string(),
                        );
                    }
                }
            }
            walk(&path, &path, &mut files);
            files.sort();
            let mut expected_files = vec![
                "index.json".to_string(),
                "oci-layout".to_string(),
                expected_root_blob,
                format!("blobs/sha256/{}", hex(&fixture.layer1_digest)),
                format!("blobs/sha256/{}", hex(&fixture.layer2_digest)),
                format!("blobs/sha256/{}", hex(GZIPPED_EMPTY_LAYER_DIGEST)),
            ];
            expected_files.sort();
            assert_eq!(files, expected_files, "{name}");
        }

        // Reading the stored layout back works with both tagged and untagged
        // references and validates the schema 1 payload digest.
        let source = transport::open_source_from_str(&spec, &sys).unwrap();
        let raw = source.manifest().await.unwrap();
        assert_eq!(raw.bytes, fixture.manifest, "{name}");
        assert_eq!(
            raw.media_type, DOCKER_V1_SIGNED_MANIFEST_MEDIA_TYPE,
            "{name}"
        );
        assert_eq!(
            raw.digest().unwrap(),
            Digest::parse(&fixture.manifest_digest).unwrap(),
            "{name}"
        );
        assert_eq!(
            source
                .blob(&Digest::parse(&fixture.layer1_digest).unwrap())
                .await
                .unwrap(),
            fixture.layer1_blob,
            "{name}"
        );
        assert_eq!(
            source
                .blob(&Digest::parse(GZIPPED_EMPTY_LAYER_DIGEST).unwrap())
                .await
                .unwrap(),
            GZIPPED_EMPTY_LAYER,
            "{name}"
        );
    }

    // Default schema1 -> oci still converts to an OCI manifest (only v2s1 /
    // preserve-digests keep schema 1 verbatim).
    let default_path = tmp.path().join("oci-default");
    let default_spec = format!("oci:{}:tag", default_path.display());
    let source = transport::open_source_from_str(&src_spec, &sys).unwrap();
    let mut dest = transport::open_destination_from_str(&default_spec, &sys).unwrap();
    let result =
        scry_core::copy::copy_image(source.as_ref(), dest.as_mut(), &CopyOptions::default())
            .await
            .unwrap();
    assert_eq!(result.media_type, OCI_MANIFEST_MEDIA_TYPE);
    assert_ne!(result.manifest_bytes, fixture.manifest);
    let index: Value =
        serde_json::from_slice(&fs::read(default_path.join("index.json")).unwrap()).unwrap();
    assert_eq!(index["manifests"][0]["mediaType"], OCI_MANIFEST_MEDIA_TYPE);
}

#[tokio::test]
async fn copy_schema1_to_docker_archive_matches_skopeo_tar_layout() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let fixture = signed_fixture();
    write_signed_source(&src, &fixture);
    let archive_path = tmp.path().join("out.tar");
    let sys = SystemContext::default();
    let source = transport::open_source_from_str(&format!("dir:{}", src.display()), &sys).unwrap();
    let spec = format!("docker-archive:{}:repo/img:v1", archive_path.display());
    let mut dest = transport::open_destination_from_str(&spec, &sys).unwrap();
    let result =
        scry_core::copy::copy_image(source.as_ref(), dest.as_mut(), &CopyOptions::default())
            .await
            .unwrap();
    assert_eq!(result.media_type, DOCKER_V2_MANIFEST_MEDIA_TYPE);

    let config_digest = sha256_digest(&fixture.expected_v2s2_config);
    let empty_tar = compression::decompress_auto(GZIPPED_EMPTY_LAYER).unwrap();
    let empty_diff = sha256_digest(&empty_tar);
    assert_eq!(
        &empty_diff[..],
        "sha256:5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"
    );

    // containers/image writes blobs in upload/source order, including the
    // unreferenced throwaway empty-layer tar between the real layers.
    let expected_layer_files = vec![
        format!("{}.tar", hex(&fixture.diff1)),
        format!("{}.tar", hex(&empty_diff)),
        format!("{}.tar", hex(&fixture.diff2)),
        format!("{}.json", hex(&config_digest)),
    ];
    let names = tar_entry_names(&archive_path);
    assert_eq!(
        &names[..expected_layer_files.len()],
        expected_layer_files.as_slice()
    );
    assert_eq!(&names[names.len() - 2..], ["manifest.json", "repositories"]);

    let entries = read_tar_files(&archive_path).unwrap();
    assert_eq!(
        entries[&format!("{}.tar", hex(&fixture.diff1))],
        fixture.layer1_tar
    );
    assert_eq!(entries[&format!("{}.tar", hex(&empty_diff))], empty_tar);
    assert_eq!(
        entries[&format!("{}.tar", hex(&fixture.diff2))],
        fixture.layer2_tar
    );
    assert_eq!(
        entries[&format!("{}.json", hex(&config_digest))],
        fixture.expected_v2s2_config
    );
    assert!(!entries.contains_key(&format!("{}.tar", hex(GZIPPED_EMPTY_LAYER_DIGEST))));

    let manifest: Value = serde_json::from_slice(&entries["manifest.json"]).unwrap();
    assert_eq!(
        manifest[0]["Layers"],
        json!([
            format!("{}.tar", hex(&fixture.diff1)),
            format!("{}.tar", hex(&fixture.diff2)),
        ])
    );
    assert_eq!(
        manifest[0]["Config"],
        format!("{}.json", hex(&config_digest))
    );
    assert_eq!(manifest[0]["RepoTags"], json!(["docker.io/repo/img:v1"]));

    // Legacy layer metadata must use Go's sorted-map key order and HTML
    // escaping, matching skopeo's layer IDs and json files.
    let mut legacy_json_names: Vec<&String> = entries
        .keys()
        .filter(|name| name.ends_with("/json"))
        .collect();
    legacy_json_names.sort();
    assert_eq!(legacy_json_names.len(), 2);
    let mut legacy_ids = BTreeSet::new();
    for name in legacy_json_names {
        let dir = name.trim_end_matches("/json");
        let raw = String::from_utf8(entries[name].clone()).unwrap();
        let value: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["id"], dir);
        let keys: Vec<&String> = value.as_object().unwrap().keys().collect();
        let mut sorted_keys = keys.clone();
        sorted_keys.sort();
        assert_eq!(keys, sorted_keys, "legacy json keys not sorted: {raw}");
        assert!(!raw.contains('<') && !raw.contains('>') && !raw.contains('&'));
        if value.get("config").is_some() {
            assert_eq!(value["architecture"], "amd64");
            assert!(
                raw.contains(r#"org.example.escape":"\u003c\u0026\u003e""#),
                "legacy json not Go-escaped: {raw}"
            );
        }
        legacy_ids.insert(dir.to_string());
        assert_eq!(entries[&format!("{dir}/VERSION")], b"1.0");
    }
    let repositories: Value = serde_json::from_slice(&entries["repositories"]).unwrap();
    let repo_layer = repositories["docker.io/repo/img"]["v1"].as_str().unwrap();
    assert!(legacy_ids.contains(repo_layer));

    // The archive is still readable; the unreferenced blob is ignored.
    let read_source = transport::open_source_from_str(&spec, &sys).unwrap();
    let manifest = read_source.manifest().await.unwrap();
    assert_eq!(manifest.media_type(), DOCKER_V2_MANIFEST_MEDIA_TYPE);
    let parsed = manifest.as_image_manifest().unwrap();
    assert_eq!(parsed.layers.len(), 2);
    assert_eq!(
        read_source.blob(&parsed.config.digest).await.unwrap(),
        fixture.expected_v2s2_config
    );
}
