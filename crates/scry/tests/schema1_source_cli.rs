#![allow(clippy::unwrap_used)]

//! End-to-end Docker schema 1 (`v2s1`) source handling tests.
//!
//! Fixtures and expected bytes mirror skopeo 1.25.2 (`containers/image`):
//! schema 1 manifests converted to schema 2/OCI must have byte-identical
//! configs/manifests (including Go JSON HTML escaping), correct gzip/zstd
//! DiffIDs and history, and preserve the canonical empty-layer blob.
mod common;

use std::fs;
use std::path::Path;

use common::{code, json_stdout, run_async, stderr, stdout};
use scry_core::compression;
use scry_core::digest::Digest;
use scry_core::manifest::{DOCKER_V2_LAYER_GZIP_MEDIA_TYPE, Descriptor};
use scry_core::schema1::{GZIPPED_EMPTY_LAYER, GZIPPED_EMPTY_LAYER_DIGEST, convert_to_schema1};
use scry_test_support::fixtures::{gzip, read_tar_files, sha256_digest, tar_layer};
use serde_json::{Value, json};

fn hex(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

fn diff_ids_placeholder(template: &str, d1: &str, d2: &str) -> String {
    template.replace("__D1__", d1).replace("__D2__", d2)
}

struct Schema1Fixture {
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
    expected_oci_config: Vec<u8>,
    expected_v2s2_manifest: Vec<u8>,
    expected_oci_manifest: Vec<u8>,
    expected_oci_index: Vec<u8>,
}

fn write_schema1_fixture(root: &Path, include_empty_blob: bool) -> Schema1Fixture {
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
            "Labels": {"org.example.multi": "yes"},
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
    let manifest = conversion.manifest.bytes.clone();
    let manifest_digest = conversion.manifest.digest().unwrap().to_string();

    fs::create_dir_all(root).unwrap();
    fs::write(root.join("manifest.json"), &manifest).unwrap();
    fs::write(root.join("version"), "Directory Transport Version: 1.1\n").unwrap();
    fs::write(root.join(hex(&layer1_digest)), &layer1_blob).unwrap();
    fs::write(root.join(hex(&layer2_digest)), &layer2_blob).unwrap();
    assert_eq!(conversion.extra_blobs.len(), 1);
    assert_eq!(
        conversion.extra_blobs[0].0.to_string(),
        GZIPPED_EMPTY_LAYER_DIGEST
    );
    if include_empty_blob {
        fs::write(
            root.join(hex(GZIPPED_EMPTY_LAYER_DIGEST)),
            GZIPPED_EMPTY_LAYER,
        )
        .unwrap();
    }

    let expected_v2s2_config = diff_ids_placeholder(
        r#"{"architecture":"amd64","author":"Fixture Author \u003cfix@example.com\u003e","config":{"Env":["PATH=/bin"],"Labels":{"org.example.multi":"yes"},"Cmd":["/bin/sh"]},"created":"2024-02-02T00:00:00Z","docker_version":"20.10.24","history":[{"created":"2024-02-02T00:00:00Z","author":"Author One \u003cone@example.com\u003e","created_by":"layer one","comment":"base layer"},{"created":"2024-02-02T00:00:01Z","created_by":"ENV X=1","comment":"metadata","empty_layer":true},{"created":"2024-02-02T00:00:00Z","author":"Fixture Author \u003cfix@example.com\u003e"}],"os":"linux","rootfs":{"type":"layers","diff_ids":["__D1__","__D2__"]}}"#,
        &diff1,
        &diff2,
    )
    .into_bytes();
    let expected_oci_config = diff_ids_placeholder(
        r#"{"created":"2024-02-02T00:00:00Z","author":"Fixture Author \u003cfix@example.com\u003e","architecture":"amd64","os":"linux","config":{"Env":["PATH=/bin"],"Cmd":["/bin/sh"],"Labels":{"org.example.multi":"yes"}},"rootfs":{"type":"layers","diff_ids":["__D1__","__D2__"]},"history":[{"created":"2024-02-02T00:00:00Z","created_by":"layer one","author":"Author One \u003cone@example.com\u003e","comment":"base layer"},{"created":"2024-02-02T00:00:01Z","created_by":"ENV X=1","comment":"metadata","empty_layer":true},{"created":"2024-02-02T00:00:00Z","author":"Fixture Author \u003cfix@example.com\u003e"}]}"#,
        &diff1,
        &diff2,
    )
    .into_bytes();
    let v2s2_config_digest = sha256_digest(&expected_v2s2_config);
    let oci_config_digest = sha256_digest(&expected_oci_config);
    let expected_v2s2_manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{{"mediaType":"application/vnd.docker.container.image.v1+json","size":{},"digest":"{v2s2_config_digest}"}},"layers":[{{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","size":{},"digest":"{layer1_digest}"}},{{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","size":{},"digest":"{layer2_digest}"}}]}}"#,
        expected_v2s2_config.len(),
        layer1_blob.len(),
        layer2_blob.len(),
    )
    .into_bytes();
    let expected_oci_manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{oci_config_digest}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{layer1_digest}","size":{}}},{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{layer2_digest}","size":{}}}]}}"#,
        expected_oci_config.len(),
        layer1_blob.len(),
        layer2_blob.len(),
    )
    .into_bytes();
    let oci_manifest_digest = sha256_digest(&expected_oci_manifest);
    let expected_oci_index = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{oci_manifest_digest}","size":{},"annotations":{{"org.opencontainers.image.ref.name":"tag"}}}}]}}"#,
        expected_oci_manifest.len()
    )
    .into_bytes();

    Schema1Fixture {
        manifest,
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
        expected_oci_config,
        expected_v2s2_manifest,
        expected_oci_manifest,
        expected_oci_index,
    }
}

fn expected_v2s2_stdout(fixture: &Schema1Fixture) -> String {
    let config_digest = sha256_digest(&fixture.expected_v2s2_config);
    format!(
        "Getting image source signatures\nCopying blob {}\nCopying blob {}\nCopying blob {}\nCopying config {}\nWriting manifest to image destination\n",
        fixture.layer1_digest, GZIPPED_EMPTY_LAYER_DIGEST, fixture.layer2_digest, config_digest
    )
}

fn expected_oci_stdout(fixture: &Schema1Fixture) -> String {
    let config_digest = sha256_digest(&fixture.expected_oci_config);
    format!(
        "Getting image source signatures\nCopying blob {}\nCopying blob {}\nCopying blob {}\nCopying config {}\nWriting manifest to image destination\n",
        fixture.layer1_digest, GZIPPED_EMPTY_LAYER_DIGEST, fixture.layer2_digest, config_digest
    )
}

fn expected_preserve_stdout(fixture: &Schema1Fixture) -> String {
    format!(
        "Getting image source signatures\nCopying blob {}\nCopying blob {}\nCopying blob {}\nWriting manifest to image destination\n",
        fixture.layer1_digest, GZIPPED_EMPTY_LAYER_DIGEST, fixture.layer2_digest
    )
}

fn expected_schema1_oci_index(fixture: &Schema1Fixture) -> Vec<u8> {
    format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"application/vnd.docker.distribution.manifest.v1+prettyjws","digest":"{}","size":{},"annotations":{{"org.opencontainers.image.ref.name":"tag"}}}}]}}"#,
        fixture.manifest_digest,
        fixture.manifest.len()
    )
    .into_bytes()
}

fn expected_schema1_inspect_value(fixture: &Schema1Fixture) -> Value {
    json!({
        "Digest": fixture.manifest_digest,
        "RepoTags": [],
        "Created": "2024-02-02T00:00:00Z",
        "DockerVersion": "20.10.24",
        "Labels": {"org.example.multi": "yes"},
        "Architecture": "amd64",
        "Os": "linux",
        "Layers": [
            fixture.layer1_digest,
            GZIPPED_EMPTY_LAYER_DIGEST,
            fixture.layer2_digest,
        ],
        "LayersData": [
            {"MIMEType": "", "Digest": fixture.layer1_digest, "Size": -1, "Annotations": null},
            {"MIMEType": "", "Digest": GZIPPED_EMPTY_LAYER_DIGEST, "Size": -1, "Annotations": null},
            {"MIMEType": "", "Digest": fixture.layer2_digest, "Size": -1, "Annotations": null},
        ],
        "Env": ["PATH=/bin"]
    })
}

fn tar_entry_names(path: &Path) -> Vec<String> {
    let bytes = fs::read(path).unwrap();
    let mut names = Vec::new();
    let mut offset = 0usize;
    while offset + 512 <= bytes.len() {
        let header = &bytes[offset..offset + 512];
        if header.iter().all(|&byte| byte == 0) {
            break;
        }
        let name_end = header[..100]
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(100);
        let name = String::from_utf8_lossy(&header[..name_end])
            .trim_start_matches("./")
            .to_string();
        let size_field = String::from_utf8_lossy(&header[124..136]);
        let size =
            usize::from_str_radix(size_field.trim_matches(char::from(0)).trim(), 8).unwrap_or(0);
        names.push(name);
        offset += 512 + size.div_ceil(512) * 512;
    }
    names
}

fn directory_names(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    names
}

fn read_oci_manifest_and_config(root: &Path) -> (Vec<u8>, Vec<u8>, Value) {
    let index_bytes = fs::read(root.join("index.json")).unwrap();
    let index: Value = serde_json::from_slice(&index_bytes).unwrap();
    let digest = index["manifests"][0]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap();
    let manifest_bytes = fs::read(root.join("blobs/sha256").join(digest)).unwrap();
    let manifest: Value = serde_json::from_slice(&manifest_bytes).unwrap();
    let config_digest = manifest["config"]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap();
    let config_bytes = fs::read(root.join("blobs/sha256").join(config_digest)).unwrap();
    (manifest_bytes, config_bytes, index)
}

#[tokio::test]
async fn copy_schema1_dir_default_and_v2s1_preserve_manifest_and_layers() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let fixture = write_schema1_fixture(&src, true);
    let src_spec = format!("dir:{}", src.display());

    for format in [None, Some("v2s1")] {
        let dst = tmp
            .path()
            .join(format!("out-{}", format.unwrap_or("default")));
        let dst_spec = format!("dir:{}", dst.display());
        let mut args = vec!["copy", "--insecure-policy"];
        if let Some(format) = format {
            args.push("--format");
            args.push(format);
        }
        args.push(&src_spec);
        args.push(&dst_spec);
        let out = run_async(&args).await;
        assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
        assert_eq!(stdout(&out), expected_preserve_stdout(&fixture));
        assert_eq!(
            fs::read(dst.join("manifest.json")).unwrap(),
            fixture.manifest
        );
        assert_eq!(
            fs::read_to_string(dst.join("version")).unwrap(),
            "Directory Transport Version: 1.1\n"
        );
        assert_eq!(
            fs::read(dst.join(hex(&fixture.layer1_digest))).unwrap(),
            fixture.layer1_blob
        );
        assert_eq!(
            fs::read(dst.join(hex(&fixture.layer2_digest))).unwrap(),
            fixture.layer2_blob
        );
        assert_eq!(
            fs::read(dst.join(hex(GZIPPED_EMPTY_LAYER_DIGEST))).unwrap(),
            GZIPPED_EMPTY_LAYER
        );
        let mut names: Vec<String> = fs::read_dir(&dst)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        names.sort();
        let mut expected = vec![
            "manifest.json".to_string(),
            "version".to_string(),
            hex(&fixture.layer1_digest).to_string(),
            hex(&fixture.layer2_digest).to_string(),
            hex(GZIPPED_EMPTY_LAYER_DIGEST).to_string(),
        ];
        expected.sort();
        assert_eq!(names, expected, "no config blob should be written");
    }
}

#[tokio::test]
async fn copy_schema1_format_v2s2_matches_skopeo_bytes_and_layout() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let fixture = write_schema1_fixture(&src, true);
    let dst = tmp.path().join("out");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--format",
        "v2s2",
        &format!("dir:{}", src.display()),
        &format!("dir:{}", dst.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), expected_v2s2_stdout(&fixture));
    assert_eq!(
        fs::read(dst.join("manifest.json")).unwrap(),
        fixture.expected_v2s2_manifest
    );
    let config_digest = sha256_digest(&fixture.expected_v2s2_config);
    assert_eq!(
        fs::read(dst.join(hex(&config_digest))).unwrap(),
        fixture.expected_v2s2_config
    );
    // containers/image also uploads the schema 1 throwaway empty layer even
    // though the converted schema 2 manifest does not reference it.
    assert_eq!(
        fs::read(dst.join(hex(GZIPPED_EMPTY_LAYER_DIGEST))).unwrap(),
        GZIPPED_EMPTY_LAYER
    );
    assert_eq!(
        fs::read(dst.join(hex(&fixture.layer1_digest))).unwrap(),
        fixture.layer1_blob
    );
    assert_eq!(
        fs::read(dst.join(hex(&fixture.layer2_digest))).unwrap(),
        fixture.layer2_blob
    );
}

#[tokio::test]
async fn copy_schema1_to_oci_matches_skopeo_conversion_and_diff_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let fixture = write_schema1_fixture(&src, true);
    let dst = tmp.path().join("out-oci");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        &format!("dir:{}", src.display()),
        &format!("oci:{}:tag", dst.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), expected_oci_stdout(&fixture));

    assert_eq!(
        fs::read(dst.join("index.json")).unwrap(),
        fixture.expected_oci_index
    );
    let (manifest_bytes, config_bytes, _index) = read_oci_manifest_and_config(&dst);
    assert_eq!(manifest_bytes, fixture.expected_oci_manifest);
    assert_eq!(config_bytes, fixture.expected_oci_config);
    let config: Value = serde_json::from_slice(&config_bytes).unwrap();
    assert_eq!(
        config["rootfs"]["diff_ids"],
        json!([fixture.diff1, fixture.diff2])
    );
    assert_eq!(config["history"].as_array().unwrap().len(), 3);
    assert_eq!(config["history"][0]["created_by"], "layer one");
    assert_eq!(config["history"][1]["empty_layer"], true);
    assert!(config["history"][2].get("created_by").is_none());

    for (digest, bytes) in [
        (
            fixture.layer1_digest.as_str(),
            fixture.layer1_blob.as_slice(),
        ),
        (
            fixture.layer2_digest.as_str(),
            fixture.layer2_blob.as_slice(),
        ),
        (GZIPPED_EMPTY_LAYER_DIGEST, GZIPPED_EMPTY_LAYER),
    ] {
        let blob = fs::read(dst.join("blobs/sha256").join(hex(digest))).unwrap();
        assert_eq!(blob, bytes);
        assert_eq!(sha256_digest(&blob), digest);
    }
}

#[tokio::test]
async fn copy_schema1_to_docker_archive_converts_manifest_and_layers() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let fixture = write_schema1_fixture(&src, true);
    let archive = tmp.path().join("out.tar");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        &format!("dir:{}", src.display()),
        &format!("docker-archive:{}:repo/img:v1", archive.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), expected_v2s2_stdout(&fixture));

    let files = read_tar_files(&archive).unwrap();
    let config_digest = sha256_digest(&fixture.expected_v2s2_config);
    assert_eq!(
        files.get(&format!("{}.json", hex(&config_digest))).unwrap(),
        &fixture.expected_v2s2_config
    );
    assert_eq!(
        files.get(&format!("{}.tar", hex(&fixture.diff1))).unwrap(),
        &fixture.layer1_tar
    );
    assert_eq!(
        files.get(&format!("{}.tar", hex(&fixture.diff2))).unwrap(),
        &fixture.layer2_tar
    );
    let manifest: Value = serde_json::from_slice(files.get("manifest.json").unwrap()).unwrap();
    let item = &manifest[0];
    assert_eq!(item["Config"], format!("{}.json", hex(&config_digest)));
    assert_eq!(item["RepoTags"], json!(["docker.io/repo/img:v1"]));
    assert_eq!(
        item["Layers"],
        json!([
            format!("{}.tar", hex(&fixture.diff1)),
            format!("{}.tar", hex(&fixture.diff2)),
        ])
    );

    // The throwaway schema 1 empty layer is transformed to an uncompressed
    // tar blob and left in the archive unreferenced, matching skopeo.
    let empty_tar = compression::decompress_auto(GZIPPED_EMPTY_LAYER).unwrap();
    let empty_diff = sha256_digest(&empty_tar);
    assert_eq!(
        empty_diff,
        "sha256:5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"
    );
    assert_eq!(
        files.get(&format!("{}.tar", hex(&empty_diff))).unwrap(),
        &empty_tar
    );
    assert!(!files.contains_key(&format!("{}.tar", hex(GZIPPED_EMPTY_LAYER_DIGEST))));

    // Archive file list and order match skopeo: physical blobs in source order
    // (including the unreferenced empty layer), config, legacy metadata, then
    // manifest.json and repositories.
    let names = tar_entry_names(&archive);
    let physical_files = vec![
        format!("{}.tar", hex(&fixture.diff1)),
        format!("{}.tar", hex(&empty_diff)),
        format!("{}.tar", hex(&fixture.diff2)),
        format!("{}.json", hex(&config_digest)),
    ];
    assert_eq!(&names[..physical_files.len()], physical_files.as_slice());
    assert_eq!(names.len(), 12);
    assert_eq!(&names[names.len() - 2..], ["manifest.json", "repositories"]);

    let legacy_ids: Vec<String> = files
        .keys()
        .filter(|key| key.ends_with("/json"))
        .map(|key| key.trim_end_matches("/json").to_string())
        .collect();
    assert_eq!(legacy_ids.len(), 2);
    let mut expected_names = physical_files.clone();
    expected_names.extend(["manifest.json".to_string(), "repositories".to_string()]);
    for id in &legacy_ids {
        expected_names.extend([
            format!("{id}/layer.tar"),
            format!("{id}/VERSION"),
            format!("{id}/json"),
        ]);
        assert_eq!(files[&format!("{id}/VERSION")], b"1.0");
        let raw = String::from_utf8(files[&format!("{id}/json")].clone()).unwrap();
        let value: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["id"], id.as_str());
        let keys: Vec<&String> = value.as_object().unwrap().keys().collect();
        let mut sorted_keys = keys.clone();
        sorted_keys.sort();
        assert_eq!(keys, sorted_keys, "legacy json keys not sorted: {raw}");
    }
    let mut sorted_names = names.clone();
    sorted_names.sort();
    expected_names.sort();
    assert_eq!(sorted_names, expected_names);

    let repositories: Value = serde_json::from_slice(&files["repositories"]).unwrap();
    let repo_layer = repositories["docker.io/repo/img"]["v1"].as_str().unwrap();
    assert!(legacy_ids.iter().any(|id| id == repo_layer));
}

#[tokio::test]
async fn copy_schema1_missing_empty_layer_blob_uses_gzipped_empty_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let fixture = write_schema1_fixture(&src, false);
    assert!(!src.join(hex(GZIPPED_EMPTY_LAYER_DIGEST)).exists());

    let dir_dst = tmp.path().join("out-dir");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        &format!("dir:{}", src.display()),
        &format!("dir:{}", dir_dst.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), expected_preserve_stdout(&fixture));
    assert_eq!(
        fs::read(dir_dst.join(hex(GZIPPED_EMPTY_LAYER_DIGEST))).unwrap(),
        GZIPPED_EMPTY_LAYER
    );

    let oci_dst = tmp.path().join("out-oci");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        &format!("dir:{}", src.display()),
        &format!("oci:{}:tag", oci_dst.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let (manifest_bytes, config_bytes, _) = read_oci_manifest_and_config(&oci_dst);
    assert_eq!(manifest_bytes, fixture.expected_oci_manifest);
    assert_eq!(config_bytes, fixture.expected_oci_config);
    assert_eq!(
        fs::read(
            oci_dst
                .join("blobs/sha256")
                .join(hex(GZIPPED_EMPTY_LAYER_DIGEST))
        )
        .unwrap(),
        GZIPPED_EMPTY_LAYER
    );
}

#[tokio::test]
async fn copy_schema1_zstd_layers_have_correct_diff_ids() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let layer_tar = tar_layer("z.txt", b"zstd layer\n");
    let layer_blob = compression::compress_zstd(&layer_tar, None).unwrap();
    let layer_digest = sha256_digest(&layer_blob);
    let diff_id = sha256_digest(&layer_tar);
    let config = serde_json::to_vec(&json!({
        "created": "2024-02-02T00:00:00Z",
        "architecture": "amd64",
        "os": "linux",
        "author": "Zstd <z@example.com>",
        "docker_version": "20.10.24",
        "config": {"Env": ["Z=1"], "Cmd": ["/bin/sh"]},
        "rootfs": {"type": "layers", "diff_ids": [diff_id]},
        "history": [{"created": "2024-02-02T00:00:00Z", "created_by": "zstd layer"}]
    }))
    .unwrap();
    let layers = vec![Descriptor::new(
        DOCKER_V2_LAYER_GZIP_MEDIA_TYPE,
        Digest::parse(&layer_digest).unwrap(),
        layer_blob.len() as i64,
    )];
    let conversion = convert_to_schema1(&config, &layers, "", "").unwrap();
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("manifest.json"), &conversion.manifest.bytes).unwrap();
    fs::write(src.join("version"), "Directory Transport Version: 1.1\n").unwrap();
    fs::write(src.join(hex(&layer_digest)), &layer_blob).unwrap();

    let v2s2 = tmp.path().join("v2s2");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--format",
        "v2s2",
        &format!("dir:{}", src.display()),
        &format!("dir:{}", v2s2.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let manifest: Value =
        serde_json::from_slice(&fs::read(v2s2.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(
        manifest["layers"][0]["mediaType"],
        DOCKER_V2_LAYER_GZIP_MEDIA_TYPE
    );
    assert_eq!(manifest["layers"][0]["digest"], layer_digest);
    assert_eq!(manifest["layers"][0]["size"], layer_blob.len());
    let config_digest = manifest["config"]["digest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();
    let config_bytes = fs::read(v2s2.join(&config_digest)).unwrap();
    assert!(
        String::from_utf8(config_bytes.clone())
            .unwrap()
            .contains(r#"Zstd \u003cz@example.com\u003e"#)
    );
    let config: Value = serde_json::from_slice(&config_bytes).unwrap();
    assert_eq!(config["rootfs"]["diff_ids"], json!([diff_id]));
    // With a single history entry, the schema 1 top compatibility object is
    // the config itself and does not carry container_config/created_by.
    assert!(config["history"][0].get("created_by").is_none());
    assert_eq!(config["history"][0]["author"], "Zstd <z@example.com>");
    assert_eq!(fs::read(v2s2.join(hex(&layer_digest))).unwrap(), layer_blob);

    let oci = tmp.path().join("oci");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        &format!("dir:{}", src.display()),
        &format!("oci:{}:tag", oci.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let (manifest_bytes, config_bytes, _) = read_oci_manifest_and_config(&oci);
    let manifest: Value = serde_json::from_slice(&manifest_bytes).unwrap();
    // Schema 1 does not encode compression; containers/image labels the layer
    // as gzip in converted Docker v2s2 and OCI manifests.
    assert_eq!(
        manifest["layers"][0]["mediaType"],
        "application/vnd.oci.image.layer.v1.tar+gzip"
    );
    assert_eq!(manifest["layers"][0]["digest"], layer_digest);
    let config: Value = serde_json::from_slice(&config_bytes).unwrap();
    assert_eq!(config["rootfs"]["diff_ids"], json!([diff_id]));
    assert_eq!(
        fs::read(oci.join("blobs/sha256").join(hex(&layer_digest))).unwrap(),
        layer_blob
    );
}

#[tokio::test]
async fn copy_schema1_preserve_digests_keeps_dir_source_and_rejects_archive_conversion() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let fixture = write_schema1_fixture(&src, true);
    let src_spec = format!("dir:{}", src.display());

    // With a destination that can hold the schema 1 manifest verbatim,
    // --preserve-digests keeps it even when a different --format was requested.
    for format in ["v2s2", "oci"] {
        let dst = tmp.path().join(format!("preserve-{format}"));
        let out = run_async(&[
            "copy",
            "--insecure-policy",
            "--preserve-digests",
            "--format",
            format,
            &src_spec,
            &format!("dir:{}", dst.display()),
        ])
        .await;
        assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
        assert_eq!(stdout(&out), expected_preserve_stdout(&fixture));
        assert_eq!(
            fs::read(dst.join("manifest.json")).unwrap(),
            fixture.manifest
        );
    }

    let archive = tmp.path().join("rejected.tar");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--preserve-digests",
        &src_spec,
        &format!("docker-archive:{}:repo/img:v1", archive.display()),
    ])
    .await;
    assert_eq!(code(&out), 1, "stdout: {}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.contains("Instructed to preserve digests"),
        "unexpected stderr: {err}"
    );
    assert!(!archive.exists());
}

#[tokio::test]
async fn copy_schema1_verbatim_to_oci_matches_skopeo_layout_and_roundtrips() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let fixture = write_schema1_fixture(&src, true);
    let src_spec = format!("dir:{}", src.display());
    let expected_index = expected_schema1_oci_index(&fixture);
    assert_ne!(
        sha256_digest(&fixture.manifest),
        fixture.manifest_digest,
        "signed schema 1 is stored under its payload digest"
    );
    let expected_messages = expected_preserve_stdout(&fixture);

    for (name, extra_args) in [
        ("format-v2s1", vec!["--format", "v2s1"]),
        ("preserve-digests", vec!["--preserve-digests"]),
    ] {
        let dst = tmp.path().join(format!("oci-{name}"));
        let dst_spec = format!("oci:{}:tag", dst.display());
        let mut args = vec!["copy", "--insecure-policy"];
        args.extend(extra_args);
        args.push(&src_spec);
        args.push(&dst_spec);
        let out = run_async(&args).await;
        assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
        assert_eq!(stdout(&out), expected_messages);

        assert_eq!(fs::read(dst.join("index.json")).unwrap(), expected_index);
        assert_eq!(
            fs::read(dst.join("oci-layout")).unwrap(),
            br#"{"imageLayoutVersion":"1.0.0"}"#
        );
        assert_eq!(
            directory_names(&dst),
            vec!["blobs", "index.json", "oci-layout"]
        );
        let payload_blob = dst.join("blobs/sha256").join(hex(&fixture.manifest_digest));
        assert_eq!(fs::read(&payload_blob).unwrap(), fixture.manifest);
        assert_eq!(directory_names(&dst.join("blobs/sha256")), {
            let mut names = vec![
                hex(&fixture.manifest_digest).to_string(),
                hex(&fixture.layer1_digest).to_string(),
                hex(&fixture.layer2_digest).to_string(),
                hex(GZIPPED_EMPTY_LAYER_DIGEST).to_string(),
            ];
            names.sort();
            names
        });
        for (digest, bytes) in [
            (
                fixture.layer1_digest.as_str(),
                fixture.layer1_blob.as_slice(),
            ),
            (
                fixture.layer2_digest.as_str(),
                fixture.layer2_blob.as_slice(),
            ),
            (GZIPPED_EMPTY_LAYER_DIGEST, GZIPPED_EMPTY_LAYER),
        ] {
            assert_eq!(
                fs::read(dst.join("blobs/sha256").join(hex(digest))).unwrap(),
                bytes
            );
        }

        // Untagged inspect works and matches the source schema 1 metadata.
        let untagged = format!("oci:{}", dst.display());
        let out = run_async(&["inspect", "--insecure-policy", &untagged]).await;
        assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
        assert_eq!(json_stdout(&out), expected_schema1_inspect_value(&fixture));

        // Raw manifest output works tagged and untagged.
        let out = run_async(&["inspect", "--insecure-policy", "--raw", &untagged]).await;
        assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
        assert_eq!(out.stdout, fixture.manifest);
        let out = run_async(&["inspect", "--insecure-policy", "--raw", &dst_spec]).await;
        assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
        assert_eq!(out.stdout, fixture.manifest);

        // Copying back to dir preserves the schema 1 manifest bytes by default
        // (matching skopeo's schema1 -> dir default behavior).
        let back = tmp.path().join(format!("back-{name}"));
        let out = run_async(&[
            "copy",
            "--insecure-policy",
            &untagged,
            &format!("dir:{}", back.display()),
        ])
        .await;
        assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
        assert_eq!(stdout(&out), expected_messages);
        assert_eq!(
            fs::read(back.join("manifest.json")).unwrap(),
            fixture.manifest
        );
        assert_eq!(
            fs::read(back.join(hex(&fixture.layer1_digest))).unwrap(),
            fixture.layer1_blob
        );
        assert_eq!(
            fs::read(back.join(hex(&fixture.layer2_digest))).unwrap(),
            fixture.layer2_blob
        );
        assert_eq!(
            fs::read(back.join(hex(GZIPPED_EMPTY_LAYER_DIGEST))).unwrap(),
            GZIPPED_EMPTY_LAYER
        );
    }
}

#[tokio::test]
async fn copy_schema1_verbatim_to_oci_archive_matches_skopeo_and_roundtrips() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let fixture = write_schema1_fixture(&src, true);
    let src_spec = format!("dir:{}", src.display());
    let expected_index = expected_schema1_oci_index(&fixture);
    let expected_messages = expected_preserve_stdout(&fixture);

    for (name, extra_args) in [
        ("format-v2s1", vec!["--format", "v2s1"]),
        ("preserve-digests", vec!["--preserve-digests"]),
    ] {
        let archive = tmp.path().join(format!("oci-{name}.tar"));
        let archive_spec = format!("oci-archive:{}:tag", archive.display());
        let mut args = vec!["copy", "--insecure-policy"];
        args.extend(extra_args);
        args.push(&src_spec);
        args.push(&archive_spec);
        let out = run_async(&args).await;
        assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
        assert_eq!(stdout(&out), expected_messages);

        let entries = read_tar_files(&archive).unwrap();
        let mut expected_keys = vec![
            "index.json".to_string(),
            "oci-layout".to_string(),
            format!("blobs/sha256/{}", hex(&fixture.manifest_digest)),
            format!("blobs/sha256/{}", hex(&fixture.layer1_digest)),
            format!("blobs/sha256/{}", hex(&fixture.layer2_digest)),
            format!("blobs/sha256/{}", hex(GZIPPED_EMPTY_LAYER_DIGEST)),
        ];
        expected_keys.sort();
        let mut actual_keys: Vec<String> = entries.keys().cloned().collect();
        actual_keys.sort();
        assert_eq!(actual_keys, expected_keys);
        assert_eq!(entries["index.json"], expected_index);
        assert_eq!(entries["oci-layout"], br#"{"imageLayoutVersion":"1.0.0"}"#);
        assert_eq!(
            entries[&format!("blobs/sha256/{}", hex(&fixture.manifest_digest))],
            fixture.manifest
        );
        for (digest, bytes) in [
            (
                fixture.layer1_digest.as_str(),
                fixture.layer1_blob.as_slice(),
            ),
            (
                fixture.layer2_digest.as_str(),
                fixture.layer2_blob.as_slice(),
            ),
            (GZIPPED_EMPTY_LAYER_DIGEST, GZIPPED_EMPTY_LAYER),
        ] {
            assert_eq!(entries[&format!("blobs/sha256/{}", hex(digest))], bytes);
        }

        let untagged = format!("oci-archive:{}", archive.display());
        let out = run_async(&["inspect", "--insecure-policy", &untagged]).await;
        assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
        assert_eq!(json_stdout(&out), expected_schema1_inspect_value(&fixture));
        let out = run_async(&["inspect", "--insecure-policy", "--raw", &untagged]).await;
        assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
        assert_eq!(out.stdout, fixture.manifest);

        let back = tmp.path().join(format!("back-{name}"));
        let out = run_async(&[
            "copy",
            "--insecure-policy",
            &archive_spec,
            &format!("dir:{}", back.display()),
        ])
        .await;
        assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
        assert_eq!(stdout(&out), expected_messages);
        assert_eq!(
            fs::read(back.join("manifest.json")).unwrap(),
            fixture.manifest
        );
        assert_eq!(
            fs::read(back.join(hex(&fixture.layer1_digest))).unwrap(),
            fixture.layer1_blob
        );
        assert_eq!(
            fs::read(back.join(hex(GZIPPED_EMPTY_LAYER_DIGEST))).unwrap(),
            GZIPPED_EMPTY_LAYER
        );
    }
}

#[tokio::test]
async fn inspect_multi_layer_schema1_matches_skopeo_fields() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let fixture = write_schema1_fixture(&src, true);
    let spec = format!("dir:{}", src.display());

    let out = run_async(&["inspect", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let expected = json!({
        "Digest": fixture.manifest_digest,
        "RepoTags": [],
        "Created": "2024-02-02T00:00:00Z",
        "DockerVersion": "20.10.24",
        "Labels": {"org.example.multi": "yes"},
        "Architecture": "amd64",
        "Os": "linux",
        "Layers": [
            fixture.layer1_digest,
            GZIPPED_EMPTY_LAYER_DIGEST,
            fixture.layer2_digest,
        ],
        "LayersData": [
            {"MIMEType": "", "Digest": fixture.layer1_digest, "Size": -1, "Annotations": null},
            {"MIMEType": "", "Digest": GZIPPED_EMPTY_LAYER_DIGEST, "Size": -1, "Annotations": null},
            {"MIMEType": "", "Digest": fixture.layer2_digest, "Size": -1, "Annotations": null},
        ],
        "Env": ["PATH=/bin"]
    });
    assert_eq!(json_stdout(&out), expected);

    let out = run_async(&["inspect", "--insecure-policy", "--raw", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(out.stdout, fixture.manifest);

    let out = run_async(&["inspect", "--insecure-policy", "--config", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let config: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let expected_config = json!({
        "created": "2024-02-02T00:00:00Z",
        "author": "Fixture Author <fix@example.com>",
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Env": ["PATH=/bin"],
            "Cmd": ["/bin/sh"],
            "Labels": {"org.example.multi": "yes"}
        },
        "rootfs": {"type": "layers", "diff_ids": ["", ""]},
        "history": [
            {
                "created": "2024-02-02T00:00:00Z",
                "created_by": "layer one",
                "author": "Author One <one@example.com>",
                "comment": "base layer"
            },
            {
                "created": "2024-02-02T00:00:01Z",
                "created_by": "ENV X=1",
                "comment": "metadata",
                "empty_layer": true
            },
            {
                "created": "2024-02-02T00:00:00Z",
                "author": "Fixture Author <fix@example.com>"
            }
        ]
    });
    assert_eq!(config, expected_config);

    let out = run_async(&["inspect", "--insecure-policy", "--config", "--raw", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(out.stdout.is_empty());
    assert!(stderr(&out).is_empty());

    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--format",
        "{{.Name}}|{{.Tag}}|{{.Digest}}|{{.DockerVersion}}|{{.Architecture}}|{{.Os}}|{{.Layers}}|{{.Env}}",
        &spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "||{}|20.10.24|amd64|linux|[{} {} {}]|[PATH=/bin]\n",
            fixture.manifest_digest,
            fixture.layer1_digest,
            GZIPPED_EMPTY_LAYER_DIGEST,
            fixture.layer2_digest
        )
    );
}

#[tokio::test]
async fn inspect_single_layer_schema1_raw_config_and_format() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let layer_tar = tar_layer("only.txt", b"only\n");
    let layer_blob = gzip(&layer_tar);
    let layer_digest = sha256_digest(&layer_blob);
    let diff_id = sha256_digest(&layer_tar);
    let config = serde_json::to_vec(&json!({
        "created": "2024-03-03T00:00:00Z",
        "architecture": "amd64",
        "os": "linux",
        "author": "Single <s@example.com>",
        "docker_version": "20.10.24",
        "config": {"Env": ["S=1"], "Cmd": ["/bin/sh"], "Labels": {"single": "yes"}},
        "rootfs": {"type": "layers", "diff_ids": [diff_id]},
        "history": [{"created": "2024-03-03T00:00:00Z", "created_by": "single command"}]
    }))
    .unwrap();
    let layers = vec![Descriptor::new(
        DOCKER_V2_LAYER_GZIP_MEDIA_TYPE,
        Digest::parse(&layer_digest).unwrap(),
        layer_blob.len() as i64,
    )];
    let conversion = convert_to_schema1(&config, &layers, "", "").unwrap();
    let manifest = conversion.manifest.bytes.clone();
    let manifest_digest = conversion.manifest.digest().unwrap().to_string();
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("manifest.json"), &manifest).unwrap();
    fs::write(src.join("version"), "Directory Transport Version: 1.1\n").unwrap();
    fs::write(src.join(hex(&layer_digest)), &layer_blob).unwrap();
    let spec = format!("dir:{}", src.display());

    let out = run_async(&["inspect", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let value = json_stdout(&out);
    assert_eq!(value["Digest"], manifest_digest);
    assert_eq!(value["Created"], "2024-03-03T00:00:00Z");
    assert_eq!(value["DockerVersion"], "20.10.24");
    assert_eq!(value["Labels"], json!({"single": "yes"}));
    assert_eq!(value["Layers"], json!([layer_digest]));
    assert_eq!(value["LayersData"].as_array().unwrap().len(), 1);
    assert_eq!(value["LayersData"][0]["Size"], -1);
    assert_eq!(value["Env"], json!(["S=1"]));
    assert!(value.get("Name").is_none());
    assert!(value.get("Tag").is_none());

    let out = run_async(&["inspect", "--insecure-policy", "--raw", &spec]).await;
    assert_eq!(code(&out), 0);
    assert_eq!(out.stdout, manifest);

    let out = run_async(&["inspect", "--insecure-policy", "--config", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let config: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(config["created"], "2024-03-03T00:00:00Z");
    assert_eq!(config["author"], "Single <s@example.com>");
    assert_eq!(config["rootfs"]["diff_ids"], json!([""]));
    assert!(config["history"][0].get("created_by").is_none());
    assert_eq!(config["history"][0]["author"], "Single <s@example.com>");

    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--format",
        "{{.Name}}|{{.Tag}}|{{.Digest}}|{{.Architecture}}|{{.Os}}|{{.Layers}}|{{.Env}}",
        &spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("||{manifest_digest}|amd64|linux|[{layer_digest}]|[S=1]\n")
    );
}
