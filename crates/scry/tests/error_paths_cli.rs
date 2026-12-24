#![allow(clippy::unwrap_used)]

//! CLI error classification, exit-code mapping, and `Error: ...` framing for
//! corrupted local inputs and registry failures.
mod common;

use std::fs;
use std::path::Path;
use std::process::Output;

use base64::Engine as _;
use common::{code, run_async, stderr, stdout};
use scry_core::digest::Digest;
use scry_core::manifest::{DOCKER_V2_LAYER_GZIP_MEDIA_TYPE, Descriptor};
use scry_core::schema1::convert_to_schema1;
use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::{FixtureImage, gzip, sha256_digest, tar_layer};
use serde_json::{Value, json};

fn expect_error(out: &Output, expected_code: i32, needle: &str) {
    let actual_code = code(out);
    let err = stderr(out);
    assert_eq!(
        actual_code,
        expected_code,
        "stdout:\n{}\nstderr:\n{}",
        stdout(out),
        err
    );
    assert!(
        err.starts_with("Error: "),
        "error is not framed with `Error: `: {err:?}"
    );
    assert!(
        !err.contains("panicked at") && !err.contains("RUST_BACKTRACE"),
        "error leaked a panic: {err:?}"
    );
    if !needle.is_empty() {
        assert!(
            err.contains(needle),
            "stderr {err:?} does not contain expected {needle:?}"
        );
    }
}

fn hex(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

fn write_invalid_config_dir(dir: &Path, image: &FixtureImage) {
    image.write_dir(dir).unwrap();
    fs::remove_file(dir.join(hex(&image.config_digest))).unwrap();
    let bad = b"{not-json";
    let bad_digest = Digest::from_bytes(bad);
    fs::write(dir.join(bad_digest.hex()), bad).unwrap();
    let mut manifest: Value = serde_json::from_slice(&image.manifest).unwrap();
    manifest["config"]["digest"] = json!(bad_digest.to_string());
    manifest["config"]["size"] = json!(bad.len());
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
}

fn mutate_manifest(path: &Path, mutate: impl FnOnce(&mut Value)) {
    let bytes = fs::read(path).unwrap();
    let mut value: Value = serde_json::from_slice(&bytes).unwrap();
    mutate(&mut value);
    fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
}

fn signed_schema1_bytes() -> Vec<u8> {
    let layer_tar = tar_layer("file.txt", b"schema1 error path\n");
    let layer_blob = gzip(&layer_tar);
    let layer_digest = sha256_digest(&layer_blob);
    let diff_id = sha256_digest(&layer_tar);
    let config = serde_json::to_vec(&json!({
        "created": "2024-01-01T00:00:00Z",
        "architecture": "amd64",
        "os": "linux",
        "config": {"Env": ["A=B"]},
        "rootfs": {"type": "layers", "diff_ids": [diff_id]},
        "history": [{"created": "2024-01-01T00:00:00Z", "created_by": "layer"}]
    }))
    .unwrap();
    let layers = vec![Descriptor::new(
        DOCKER_V2_LAYER_GZIP_MEDIA_TYPE,
        Digest::parse(&layer_digest).unwrap(),
        layer_blob.len() as i64,
    )];
    convert_to_schema1(&config, &layers, "", "")
        .unwrap()
        .manifest
        .bytes
}

#[tokio::test]
async fn local_corruption_errors_exit_codes_and_framing() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"cli-error-paths", true);
    let valid_dir = tmp.path().join("valid-dir");
    image.write_dir(&valid_dir).unwrap();
    let valid_oci = tmp.path().join("valid-oci");
    image.write_oci(&valid_oci, Some("tag")).unwrap();
    let valid_oci_archive = tmp.path().join("valid-oci.tar");
    image
        .write_oci_archive(&valid_oci_archive, Some("tag"))
        .unwrap();
    let docker_image = FixtureImage::single("latest", b"cli-docker-errors", false);
    let valid_docker = tmp.path().join("valid-docker.tar");
    docker_image
        .write_docker_archive(&valid_docker, &["docker.io/repo/img:v1"])
        .unwrap();

    let missing_dir = tmp.path().join("missing-dir");
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("dir:{}", missing_dir.display()),
    ])
    .await;
    expect_error(&out, 1, "manifest.json");

    let empty_dir = tmp.path().join("empty-dir");
    fs::create_dir(&empty_dir).unwrap();
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("dir:{}", empty_dir.display()),
    ])
    .await;
    expect_error(&out, 1, "manifest.json");

    let bad_version = tmp.path().join("bad-version");
    image.write_dir(&bad_version).unwrap();
    fs::write(bad_version.join("version"), "garbage\n").unwrap();
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("dir:{}", bad_version.display()),
    ])
    .await;
    expect_error(&out, 1, "invalid version file content");

    let bad_manifest = tmp.path().join("bad-manifest");
    image.write_dir(&bad_manifest).unwrap();
    fs::write(bad_manifest.join("manifest.json"), b"{bad").unwrap();
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("dir:{}", bad_manifest.display()),
    ])
    .await;
    expect_error(&out, 1, "manifest is not valid JSON");

    let missing_config = tmp.path().join("missing-config");
    image.write_dir(&missing_config).unwrap();
    fs::remove_file(missing_config.join(hex(&image.config_digest))).unwrap();
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("dir:{}", missing_config.display()),
    ])
    .await;
    expect_error(&out, 1, "not found");

    let corrupt_config = tmp.path().join("corrupt-config");
    image.write_dir(&corrupt_config).unwrap();
    fs::write(
        corrupt_config.join(hex(&image.config_digest)),
        b"corrupted config",
    )
    .unwrap();
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("dir:{}", corrupt_config.display()),
    ])
    .await;
    expect_error(&out, 1, "digest mismatch");

    let invalid_config_json = tmp.path().join("invalid-config-json");
    write_invalid_config_dir(&invalid_config_json, &image);
    let invalid_config_spec = format!("dir:{}", invalid_config_json.display());
    for extra in [vec![], vec!["--config"]] {
        let mut args = vec!["inspect", "--insecure-policy"];
        args.extend(extra);
        args.push(&invalid_config_spec);
        let out = run_async(&args).await;
        expect_error(&out, 1, "configuration");
    }

    let corrupt_layer = tmp.path().join("corrupt-layer");
    image.write_dir(&corrupt_layer).unwrap();
    fs::write(
        corrupt_layer.join(hex(&image.layers[0].0)),
        b"corrupted layer",
    )
    .unwrap();
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        &format!("dir:{}", corrupt_layer.display()),
        &format!("dir:{}", tmp.path().join("out-corrupt-layer").display()),
    ])
    .await;
    expect_error(&out, 1, "digest mismatch");

    let missing_layer = tmp.path().join("missing-layer");
    image.write_dir(&missing_layer).unwrap();
    fs::remove_file(missing_layer.join(hex(&image.layers[0].0))).unwrap();
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        &format!("dir:{}", missing_layer.display()),
        &format!("dir:{}", tmp.path().join("out-missing-layer").display()),
    ])
    .await;
    expect_error(&out, 1, "not found");

    let unknown_media = tmp.path().join("unknown-media");
    image.write_dir(&unknown_media).unwrap();
    mutate_manifest(&unknown_media.join("manifest.json"), |manifest| {
        manifest["mediaType"] = json!("application/vnd.example.unknown+json");
    });
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("dir:{}", unknown_media.display()),
    ])
    .await;
    expect_error(&out, 1, "application/vnd.example.unknown+json");

    // OCI manifest/tag missing is image-not-found (exit code 2).
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("oci:{}:missing", valid_oci.display()),
    ])
    .await;
    expect_error(&out, 2, "no descriptor found for reference");

    let bad_oci_index = tmp.path().join("bad-oci-index");
    image.write_oci(&bad_oci_index, Some("tag")).unwrap();
    fs::write(bad_oci_index.join("index.json"), b"{bad").unwrap();
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("oci:{}:tag", bad_oci_index.display()),
    ])
    .await;
    expect_error(&out, 1, "decoding OCI index");

    // Invalid oci-layout is tolerated when reading an otherwise valid layout,
    // matching skopeo.
    let bad_oci_layout = tmp.path().join("bad-oci-layout");
    image.write_oci(&bad_oci_layout, Some("tag")).unwrap();
    fs::write(bad_oci_layout.join("oci-layout"), b"garbage").unwrap();
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("oci:{}:tag", bad_oci_layout.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));

    let valid_oci_archive_bytes = fs::read(&valid_oci_archive).unwrap();
    let truncated_oci_archive = tmp.path().join("truncated-oci.tar");
    fs::write(
        &truncated_oci_archive,
        &valid_oci_archive_bytes[..valid_oci_archive_bytes.len().min(100)],
    )
    .unwrap();
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("oci-archive:{}:tag", truncated_oci_archive.display()),
    ])
    .await;
    expect_error(&out, 1, "reading tar archive");

    let valid_docker_bytes = fs::read(&valid_docker).unwrap();
    let truncated_docker = tmp.path().join("truncated-docker.tar");
    fs::write(
        &truncated_docker,
        &valid_docker_bytes[..valid_docker_bytes.len() / 4],
    )
    .unwrap();
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("docker-archive:{}", truncated_docker.display()),
    ])
    .await;
    expect_error(&out, 1, "tar");

    let empty_docker = tmp.path().join("empty-docker.tar");
    fs::write(&empty_docker, vec![0u8; 1024]).unwrap();
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("docker-archive:{}", empty_docker.display()),
    ])
    .await;
    expect_error(&out, 1, "manifest.json");

    // Missing docker-archive entry is a generic (exit 1) error in skopeo too.
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("docker-archive:{}:repo/img:missing", valid_docker.display()),
    ])
    .await;
    expect_error(&out, 1, "not found");

    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("tarball:{}", tmp.path().join("missing.tar").display()),
    ])
    .await;
    expect_error(&out, 1, "error opening");

    let corrupt_tarball = tmp.path().join("corrupt.tar.gz");
    fs::write(&corrupt_tarball, b"\x1f\x8b\x08\x00garbage").unwrap();
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("tarball:{}", corrupt_tarball.display()),
    ])
    .await;
    expect_error(&out, 1, "error reading");

    let malformed_schema1 = tmp.path().join("malformed-schema1");
    fs::create_dir(&malformed_schema1).unwrap();
    let mut schema1: Value = serde_json::from_slice(&signed_schema1_bytes()).unwrap();
    schema1["signatures"][0]["protected"] = json!("!!!");
    fs::write(
        malformed_schema1.join("manifest.json"),
        serde_json::to_vec(&schema1).unwrap(),
    )
    .unwrap();
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("dir:{}", malformed_schema1.display()),
    ])
    .await;
    expect_error(&out, 1, "computing manifest digest");
}

#[tokio::test]
async fn manifest_digest_schema1_errors_and_plain_fallback_match_skopeo() {
    let tmp = tempfile::tempdir().unwrap();
    let valid = signed_schema1_bytes();
    let valid_value: Value = serde_json::from_slice(&valid).unwrap();

    let mut bad_protected = valid_value.clone();
    bad_protected["signatures"][0]["protected"] = json!("!!!");
    let bad_protected_path = tmp.path().join("bad-protected.json");
    fs::write(
        &bad_protected_path,
        serde_json::to_vec(&bad_protected).unwrap(),
    )
    .unwrap();
    let out = run_async(&["manifest-digest", bad_protected_path.to_str().unwrap()]).await;
    expect_error(&out, 1, "computing digest");

    let mut empty_signatures = valid_value.clone();
    empty_signatures["signatures"] = json!([]);
    let empty_signatures_path = tmp.path().join("empty-signatures.json");
    fs::write(
        &empty_signatures_path,
        serde_json::to_vec(&empty_signatures).unwrap(),
    )
    .unwrap();
    let out = run_async(&["manifest-digest", empty_signatures_path.to_str().unwrap()]).await;
    expect_error(&out, 1, "computing digest");

    // Point the JWS protected header at the original payload while changing a
    // field in the outer manifest: both are valid JSON but disagree.
    let marker = b",\"signatures\":[";
    let marker_pos = valid
        .windows(marker.len())
        .position(|window| window == marker)
        .unwrap();
    let mut unsigned_payload = valid[..marker_pos].to_vec();
    unsigned_payload.push(b'}');
    let protected = serde_json::to_vec(&json!({
        "formatLength": 0,
        "formatTail": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&unsigned_payload),
    }))
    .unwrap();
    let protected_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(protected);
    let mut mismatch: Value = valid_value.clone();
    mismatch["name"] = json!("different-name");
    mismatch["signatures"][0]["protected"] = json!(protected_b64);
    let mismatch_path = tmp.path().join("payload-mismatch.json");
    fs::write(&mismatch_path, serde_json::to_vec(&mismatch).unwrap()).unwrap();
    let out = run_async(&["manifest-digest", mismatch_path.to_str().unwrap()]).await;
    expect_error(&out, 1, "computing digest");
    assert!(
        stderr(&out).contains("does not match the manifest contents"),
        "stderr: {}",
        stderr(&out)
    );

    // Plain non-JSON input falls back to hashing raw bytes, matching skopeo.
    let plain = tmp.path().join("plain.txt");
    fs::write(&plain, b"not json at all").unwrap();
    let out = run_async(&["manifest-digest", plain.to_str().unwrap()]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out).trim(), sha256_digest(b"not json at all"));
}

#[tokio::test]
async fn registry_error_injection_exit_codes_and_framing() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let image = FixtureImage::single("latest", b"cli-registry-errors", true);
    registry.state.seed(&image, "repo", "latest");

    let missing = registry.docker_ref("repo", "missing");
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--tls-verify=false",
        &missing,
    ])
    .await;
    expect_error(&out, 2, "manifest");

    let tmp = tempfile::tempdir().unwrap();
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--src-tls-verify=false",
        &missing,
        &format!("dir:{}", tmp.path().join("missing-out").display()),
    ])
    .await;
    expect_error(&out, 2, "manifest");

    registry
        .state
        .fail_next_path("/manifests/latest", 500, "INTERNAL_ERROR");
    let latest = registry.docker_ref("repo", "latest");
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--tls-verify=false",
        &latest,
    ])
    .await;
    expect_error(&out, 1, "INTERNAL_ERROR");

    registry
        .state
        .fail_next_raw_path("/manifests/latest", 502, b"<html>bad gateway</html>");
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--tls-verify=false",
        &latest,
    ])
    .await;
    expect_error(&out, 1, "unexpected HTTP status: 502");
    assert!(
        stderr(&out).contains("<html>bad gateway</html>"),
        "stderr: {}",
        stderr(&out)
    );

    // 401 authentication failure is not an image-not-found error.
    let auth_registry = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let auth_image = FixtureImage::single("latest", b"cli-registry-auth", true);
    auth_registry.state.seed(&auth_image, "repo", "latest");
    let auth_ref = auth_registry.docker_ref("repo", "latest");
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--tls-verify=false",
        &auth_ref,
    ])
    .await;
    expect_error(&out, 1, "authentication required");

    // Unknown Content-Type, header/body mismatch, and malformed manifest body.
    registry.state.put_manifest(
        "repo",
        "unknown-media",
        "application/vnd.example.unknown+json",
        image.manifest.clone(),
    );
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--tls-verify=false",
        &registry.docker_ref("repo", "unknown-media"),
    ])
    .await;
    expect_error(&out, 1, "unsupported manifest type");

    let docker_image = FixtureImage::single("latest", b"cli-registry-mismatch", false);
    registry.state.put_manifest(
        "repo",
        "mismatch",
        "application/vnd.oci.image.manifest.v1+json",
        docker_image.manifest.clone(),
    );
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--tls-verify=false",
        &registry.docker_ref("repo", "mismatch"),
    ])
    .await;
    expect_error(&out, 1, "manifest media type mismatch");

    registry.state.put_manifest(
        "repo",
        "bad-body",
        &image.manifest_media_type,
        b"{bad".to_vec(),
    );
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--tls-verify=false",
        &registry.docker_ref("repo", "bad-body"),
    ])
    .await;
    expect_error(&out, 1, "manifest is not valid JSON");

    // Corrupt blob response is caught by verified blob reads.
    let corrupt_registry = FakeRegistry::start(AuthMode::None).await;
    let corrupt_image = FixtureImage::single("latest", b"cli-registry-corrupt", true);
    corrupt_registry
        .state
        .seed(&corrupt_image, "repo", "latest");
    corrupt_registry
        .state
        .put_blob(&corrupt_image.config_digest, b"corrupted config".to_vec());
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--tls-verify=false",
        &corrupt_registry.docker_ref("repo", "latest"),
    ])
    .await;
    expect_error(&out, 1, "digest mismatch");

    let corrupt_layer_registry = FakeRegistry::start(AuthMode::None).await;
    let corrupt_layer_image = FixtureImage::single("latest", b"cli-registry-layer", true);
    corrupt_layer_registry
        .state
        .seed(&corrupt_layer_image, "repo", "latest");
    corrupt_layer_registry.state.put_blob(
        &corrupt_layer_image.layers[0].0,
        b"corrupted layer".to_vec(),
    );
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--src-tls-verify=false",
        &corrupt_layer_registry.docker_ref("repo", "latest"),
        &format!("dir:{}", tmp.path().join("corrupt-layer-out").display()),
    ])
    .await;
    expect_error(&out, 1, "digest mismatch");

    // Push failure during blob upload.
    let push_registry = FakeRegistry::start(AuthMode::None).await;
    let push_image = FixtureImage::single("latest", b"cli-registry-push", true);
    let push_src = tmp.path().join("push-src");
    push_image.write_dir(&push_src).unwrap();
    push_registry
        .state
        .fail_next_path("/blobs/uploads/", 500, "INTERNAL_ERROR");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--dest-tls-verify=false",
        &format!("dir:{}", push_src.display()),
        &push_registry.docker_ref("dest/img", "tag"),
    ])
    .await;
    expect_error(&out, 1, "INTERNAL_ERROR");
    assert!(push_registry.state.manifest("dest/img", "tag").is_none());

    // Deleting a missing image exits 2.
    let out = run_async(&[
        "delete",
        "--insecure-policy",
        "--tls-verify=false",
        &registry.docker_ref("repo", "missing-delete"),
    ])
    .await;
    expect_error(&out, 2, "manifest");

    // Connection refused is a generic transport failure (exit 1).
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--tls-verify=false",
        &format!("docker://{addr}/repo:latest"),
    ])
    .await;
    expect_error(&out, 1, "127.0.0.1");
}
