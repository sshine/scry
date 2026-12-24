#![allow(clippy::unwrap_used)]

//! Docker schema 1 (`--format v2s1`) conversion/inspect tests and the hidden
//! `layers` command.
mod common;

use std::fs;
use std::path::Path;

use common::{code, json_stdout, run_async, run_async_in_dir, stderr, stdout};
use scry_test_support::fixtures::{FixtureImage, gzip, sha256_digest, tar_layer, value};
use serde_json::{Value, json};

fn hex(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

fn make_multi_layer_image() -> (FixtureImage, Vec<(String, Vec<u8>)>) {
    let layer1_tar = tar_layer("one.txt", b"first layer\n");
    let layer2_tar = tar_layer("two.txt", b"second layer\n");
    let diff1 = sha256_digest(&layer1_tar);
    let diff2 = sha256_digest(&layer2_tar);
    let layer1 = gzip(&layer1_tar);
    let layer2 = gzip(&layer2_tar);
    let layer1_digest = sha256_digest(&layer1);
    let layer2_digest = sha256_digest(&layer2);
    let config = serde_json::to_vec(&json!({
        "created": "2024-02-02T00:00:00Z",
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Env": ["PATH=/bin"],
            "Labels": {"org.example.multi": "yes"},
            "Cmd": ["/bin/sh"]
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": [diff1, diff2]
        },
        "history": [
            {"created": "2024-02-02T00:00:00Z", "created_by": "layer one"},
            {"created": "2024-02-02T00:00:01Z", "created_by": "ENV X=1", "empty_layer": true},
            {"created": "2024-02-02T00:00:02Z", "created_by": "layer two"}
        ]
    }))
    .unwrap();
    let config_digest = sha256_digest(&config);
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": config.len()
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer1_digest,
                "size": layer1.len()
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer2_digest,
                "size": layer2.len()
            }
        ]
    }))
    .unwrap();
    let manifest_digest = sha256_digest(&manifest);
    let image = FixtureImage {
        tag: "latest".to_string(),
        manifest,
        manifest_media_type: "application/vnd.oci.image.manifest.v1+json".to_string(),
        manifest_digest,
        config,
        config_digest,
        layers: vec![
            (
                layer1_digest.clone(),
                layer1.clone(),
                "application/vnd.oci.image.layer.v1.tar+gzip".to_string(),
            ),
            (
                layer2_digest.clone(),
                layer2.clone(),
                "application/vnd.oci.image.layer.v1.tar+gzip".to_string(),
            ),
        ],
    };
    (
        image,
        vec![(layer1_digest, layer1), (layer2_digest, layer2)],
    )
}

fn list_files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn copy_format_v2s1_single_layer_manifest_shape_and_blobs() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"schema1-single", true);
    let src = tmp.path().join("src");
    let dst = tmp.path().join("schema1-dir");
    image.write_dir(&src).unwrap();

    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--format",
        "v2s1",
        &format!("dir:{}", src.display()),
        &format!("dir:{}", dst.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "Getting image source signatures\nCopying blob {}\nWriting manifest to image destination\n",
            image.layers[0].0
        )
    );

    let raw_manifest = fs::read(dst.join("manifest.json")).unwrap();
    let manifest: Value = serde_json::from_slice(&raw_manifest).unwrap();
    assert_eq!(manifest["schemaVersion"], 1);
    assert_eq!(manifest["architecture"], "amd64");
    assert!(manifest.get("mediaType").is_none());
    assert_eq!(
        manifest["fsLayers"],
        json!([{"blobSum": image.layers[0].0}])
    );
    let history = manifest["history"].as_array().unwrap();
    assert_eq!(history.len(), 1);
    let compat: Value =
        serde_json::from_str(history[0]["v1Compatibility"].as_str().unwrap()).unwrap();
    assert_eq!(compat["architecture"], "amd64");
    assert_eq!(compat["os"], "linux");
    assert_eq!(compat["created"], "2024-01-01T00:00:00Z");
    assert!(compat["id"].as_str().is_some_and(|id| id.len() == 64));
    assert_eq!(
        compat["config"]["Env"][0],
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    );
    assert!(compat.get("throwaway").is_none());
    let signatures = manifest["signatures"].as_array().unwrap();
    assert_eq!(signatures.len(), 1);
    assert_eq!(signatures[0]["header"]["alg"], "ES256");
    assert_eq!(signatures[0]["header"]["jwk"]["crv"], "P-256");
    assert!(
        signatures[0]["protected"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        signatures[0]["signature"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    // Only the layer blob is copied; schema1 has no separate config blob.
    assert_eq!(list_files(&dst), {
        let mut expected = vec![
            "manifest.json".to_string(),
            "version".to_string(),
            hex(&image.layers[0].0).to_string(),
        ];
        expected.sort();
        expected
    });
    assert_eq!(
        fs::read(dst.join(hex(&image.layers[0].0))).unwrap(),
        image.layers[0].1
    );
    assert!(!dst.join(hex(&image.config_digest)).exists());
    assert_eq!(
        fs::read_to_string(dst.join("version")).unwrap(),
        "Directory Transport Version: 1.1\n"
    );
}

#[tokio::test]
async fn copy_format_v2s1_multi_layer_with_empty_layer_blob_and_throwaway() {
    let tmp = tempfile::tempdir().unwrap();
    let (image, layer_blobs) = make_multi_layer_image();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("schema1-multi");
    image.write_dir(&src).unwrap();

    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--format",
        "v2s1",
        &format!("dir:{}", src.display()),
        &format!("dir:{}", dst.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let manifest: Value = value(&fs::read(dst.join("manifest.json")).unwrap());
    assert_eq!(manifest["schemaVersion"], 1);
    let fs_layers = manifest["fsLayers"].as_array().unwrap();
    assert_eq!(fs_layers.len(), 3, "two real layers + one empty layer");
    let empty_digest = "sha256:a3ed95caeb02ffe68cdd9fd84406680ae93d633cb16422d00e8a7c22955b46d4";
    let blob_sums: Vec<&str> = fs_layers
        .iter()
        .map(|layer| layer["blobSum"].as_str().unwrap())
        .collect();
    // Schema1 lists layers top-first: layer2, empty layer, layer1.
    assert_eq!(blob_sums[0], image.layers[1].0);
    assert_eq!(blob_sums[1], empty_digest);
    assert_eq!(blob_sums[2], image.layers[0].0);

    let history = manifest["history"].as_array().unwrap();
    assert_eq!(history.len(), 3);
    let compats: Vec<Value> = history
        .iter()
        .map(|entry| serde_json::from_str(entry["v1Compatibility"].as_str().unwrap()).unwrap())
        .collect();
    // Top compat (first) has the full image config; the empty layer compat
    // has throwaway=true and appears in the middle.
    assert_eq!(compats[0]["architecture"], "amd64");
    assert!(compats[0].get("throwaway").is_none());
    let throwaway_indices: Vec<usize> = compats
        .iter()
        .enumerate()
        .filter(|(_, compat)| compat["throwaway"] == true)
        .map(|(index, _)| index)
        .collect();
    assert_eq!(throwaway_indices, vec![1]);
    assert_eq!(compats[1]["container_config"]["Cmd"][0], "ENV X=1");
    // Note: history is listed top-to-bottom so the last compat is layer1.
    assert_eq!(compats[2]["container_config"]["Cmd"][0], "layer one");
    assert_eq!(compats[1]["id"].as_str().unwrap().len(), 64);

    // The fixed compressed-empty-layer blob must be written.
    let empty_path = dst.join(hex(empty_digest));
    assert!(
        empty_path.exists(),
        "missing empty-layer blob {}",
        empty_path.display()
    );
    let empty_bytes = fs::read(&empty_path).unwrap();
    assert_eq!(sha256_digest(&empty_bytes), empty_digest);
    assert_eq!(&empty_bytes[..3], &[0x1f, 0x8b, 0x08]);

    for (digest, bytes) in &layer_blobs {
        assert_eq!(fs::read(dst.join(hex(digest))).unwrap(), *bytes);
    }
    assert!(!dst.join(hex(&image.config_digest)).exists());
    assert_eq!(
        list_files(&dst).len(),
        5,
        "manifest, version, 2 layers, empty layer"
    );
}

#[tokio::test]
async fn copy_format_v2s1_preserve_digests_and_docker_archive_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"schema1-errors", true);
    let src = tmp.path().join("src");
    image.write_dir(&src).unwrap();
    let src_spec = format!("dir:{}", src.display());

    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--format",
        "v2s1",
        "--preserve-digests",
        &src_spec,
        &format!("dir:{}", tmp.path().join("pd").display()),
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("Instructed to preserve digests"),
        "stderr: {}",
        stderr(&out)
    );

    let archive = tmp.path().join("schema1-docker.tar");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--format",
        "v2s1",
        &src_spec,
        &format!("docker-archive:{}:repo/img:v1", archive.display()),
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("Unsupported manifest type, need a Docker schema 2 manifest")
            || err.to_ascii_lowercase().contains("manifest type"),
        "stderr: {err}"
    );
}

#[tokio::test]
async fn inspect_schema1_manifest_raw_config_digest_and_fields() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"schema1-inspect", true);
    let src = tmp.path().join("src");
    let dst = tmp.path().join("schema1");
    image.write_dir(&src).unwrap();
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--format",
        "v2s1",
        &format!("dir:{}", src.display()),
        &format!("dir:{}", dst.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let spec = format!("dir:{}", dst.display());
    let raw_bytes = fs::read(dst.join("manifest.json")).unwrap();
    let manifest: Value = serde_json::from_slice(&raw_bytes).unwrap();

    let out = run_async(&["inspect", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = json_stdout(&out);
    assert_eq!(
        v.as_object().unwrap().keys().cloned().collect::<Vec<_>>(),
        vec![
            "Digest",
            "RepoTags",
            "Created",
            "DockerVersion",
            "Labels",
            "Architecture",
            "Os",
            "Layers",
            "LayersData",
            "Env",
        ]
    );
    assert_eq!(v["RepoTags"], json!([]));
    assert_eq!(v["Created"], "2024-01-01T00:00:00Z");
    assert_eq!(v["DockerVersion"], "");
    assert_eq!(
        v["Labels"]["org.opencontainers.image.title"],
        "scry-fixture"
    );
    assert_eq!(v["Architecture"], "amd64");
    assert_eq!(v["Os"], "linux");
    assert_eq!(v["Layers"], json!([image.layers[0].0]));
    assert_eq!(v["LayersData"][0]["MIMEType"], "");
    assert_eq!(v["LayersData"][0]["Digest"], image.layers[0].0);
    assert_eq!(v["LayersData"][0]["Size"], -1);
    assert!(v["LayersData"][0]["Annotations"].is_null());
    assert_eq!(
        v["Env"],
        json!(["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"])
    );

    // Schema1 manifest digest hashes the unsigned JWS payload, not the raw
    // signed JSON wrapper.
    let digest_file = tmp.path().join("schema1-manifest.json");
    fs::write(&digest_file, &raw_bytes).unwrap();
    let out = run_async(&["manifest-digest", digest_file.to_str().unwrap()]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let manifest_digest = stdout(&out).trim().to_string();
    assert_eq!(v["Digest"], manifest_digest);
    assert_ne!(
        manifest_digest,
        sha256_digest(&raw_bytes),
        "schema1 digest must hash the unsigned JWS payload, not the signed wrapper"
    );
    assert_ne!(manifest_digest, image.manifest_digest);
    let _ = manifest;

    let out = run_async(&["inspect", "--raw", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0);
    assert_eq!(out.stdout, raw_bytes);

    let out = run_async(&["inspect", "--config", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let cfg: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(cfg["created"], "2024-01-01T00:00:00Z");
    assert_eq!(cfg["architecture"], "amd64");
    assert_eq!(cfg["os"], "linux");
    assert_eq!(
        cfg["config"]["Env"][0],
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    );
    assert_eq!(
        cfg["config"]["Labels"]["org.opencontainers.image.title"],
        "scry-fixture"
    );
    assert_eq!(cfg["rootfs"]["type"], "layers");
    assert_eq!(cfg["rootfs"]["diff_ids"], json!([""]));
    assert_eq!(cfg["history"][0]["created"], "2024-01-01T00:00:00Z");

    // Skopeo's schema1 config has no blob; --config --raw prints nothing.
    let out = run_async(&["inspect", "--config", "--raw", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(out.stdout.is_empty(), "stdout: {:?}", stdout(&out));
    assert!(stderr(&out).is_empty());

    // Format templates work on schema1 too.
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--format",
        "{{.Architecture}} {{.Os}}",
        &spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "amd64 linux\n");
}

#[tokio::test]
async fn layers_command_deprecation_layout_all_and_subset() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"layers-command", true);
    let src = tmp.path().join("src");
    image.write_dir(&src).unwrap();
    let work = tmp.path().join("work");
    fs::create_dir(&work).unwrap();
    let spec = format!("dir:{}", src.display());

    let out = run_async_in_dir(&work, &["layers", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("DEPRECATED: skopeo layers is deprecated in favor of skopeo copy"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(stdout(&out).is_empty());
    let created: Vec<_> = fs::read_dir(&work)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("layers-")
        })
        .collect();
    assert_eq!(created.len(), 1, "created dirs: {created:?}");
    let dir = &created[0];
    assert_eq!(fs::read(dir.join("manifest.json")).unwrap(), image.manifest);
    assert_eq!(
        fs::read_to_string(dir.join("version")).unwrap(),
        "Directory Transport Version: 1.1\n"
    );
    assert_eq!(
        fs::read(dir.join(hex(&image.layers[0].0))).unwrap(),
        image.layers[0].1
    );
    assert_eq!(
        fs::read(dir.join(hex(&image.config_digest))).unwrap(),
        image.config
    );

    // Requesting a specific layer digest (with or without the sha256: prefix)
    // writes only the requested layer blob plus manifest/version.
    let work2 = tmp.path().join("work2");
    fs::create_dir(&work2).unwrap();
    let layer_hex = hex(&image.layers[0].0);
    let out = run_async_in_dir(&work2, &["layers", "--insecure-policy", &spec, layer_hex]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let dir2 = fs::read_dir(&work2)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.is_dir())
        .unwrap();
    assert!(dir2.join(layer_hex).exists());
    assert!(!dir2.join(hex(&image.config_digest)).exists());
    assert_eq!(list_files(&dir2), {
        let mut v = vec![
            "manifest.json".to_string(),
            "version".to_string(),
            layer_hex.to_string(),
        ];
        v.sort();
        v
    });
}

#[tokio::test]
async fn layers_command_invalid_image_and_arity_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    fs::create_dir(&work).unwrap();
    let missing = format!("dir:{}", tmp.path().join("missing").display());
    let out = run_async_in_dir(&work, &["layers", "--insecure-policy", &missing]).await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("DEPRECATED: skopeo layers is deprecated in favor of skopeo copy"),
        "stderr: {err}"
    );
    assert!(
        err.starts_with("DEPRECATED:") || err.contains("Error: "),
        "stderr: {err}"
    );
    assert!(err.contains("Error: "), "stderr: {err}");
    assert!(
        std::fs::read_dir(&work).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("layers-")),
        "no layers directory should be created for a failed open"
    );

    let out = run_async(&["layers"]).await;
    assert_eq!(code(&out), 1);
    let err = stderr(&out);
    assert!(
        err.contains("at least one argument expected"),
        "stderr: {err}"
    );
    assert!(
        err.contains("Usage:") && err.contains("Options:"),
        "stderr: {err}"
    );
}

#[tokio::test]
async fn encrypt_layer_accepts_bare_negative_index() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"negative-layer-index", true);
    let src = tmp.path().join("src");
    image.write_dir(&src).unwrap();
    // A nonexistent key file makes the error clearly an encryption key error
    // rather than a clap argument parsing error.
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--encryption-key",
        "jwe:/definitely/missing/key.pem",
        "--encrypt-layer",
        "-1",
        &format!("dir:{}", src.display()),
        &format!("dir:{}", tmp.path().join("dst").display()),
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("invalid encryption keys") || err.contains("Unable to read file"),
        "expected encryption key error, stderr: {err}"
    );
    assert!(
        !err.contains("unexpected argument")
            && !err.contains("unrecognized")
            && !err.contains("unexpected value"),
        "bare negative layer index was rejected by argument parsing: {err}"
    );

    // Comma-separated negative indices parse as well.
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--encryption-key",
        "jwe:/definitely/missing/key.pem",
        "--encrypt-layer",
        "-2,-1",
        &format!("dir:{}", src.display()),
        &format!("dir:{}", tmp.path().join("dst2").display()),
    ])
    .await;
    assert_eq!(code(&out), 1);
    let err = stderr(&out);
    assert!(
        err.contains("invalid encryption keys") || err.contains("Unable to read file"),
        "stderr: {err}"
    );
    assert!(!err.contains("unexpected argument"), "stderr: {err}");
}
