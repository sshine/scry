#![allow(clippy::unwrap_used)]

use std::fs;

use scry_test_support::fixtures::{FixtureImage, sha256_digest};

mod common;
use common::{code, run_async, stderr, stdout};

#[tokio::test]
async fn manifest_digest_oci_manifest_file() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"manifest-digest-oci", true);
    let path = tmp.path().join("oci.manifest.json");
    fs::write(&path, &image.manifest).unwrap();

    let out = run_async(&["manifest-digest", path.to_str().unwrap()]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), format!("{}\n", image.manifest_digest));
    assert_eq!(image.manifest_digest, sha256_digest(&image.manifest));
    assert!(stderr(&out).is_empty());
}

#[tokio::test]
async fn manifest_digest_docker_v2s2_manifest_file() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"manifest-digest-docker", false);
    let path = tmp.path().join("docker.manifest.json");
    fs::write(&path, &image.manifest).unwrap();

    let out = run_async(&["manifest-digest", path.to_str().unwrap()]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), format!("{}\n", image.manifest_digest));
    assert_eq!(image.manifest_digest, sha256_digest(&image.manifest));
}

#[tokio::test]
async fn manifest_digest_schema1_unsigned_hashes_raw_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let bytes = br#"{"schemaVersion":1,"name":"repo/img","tag":"latest","architecture":"amd64","fsLayers":[],"history":[]}"#;
    let path = tmp.path().join("v1.json");
    fs::write(&path, bytes).unwrap();

    let out = run_async(&["manifest-digest", path.to_str().unwrap()]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), format!("{}\n", sha256_digest(bytes)));
}

#[tokio::test]
async fn manifest_digest_invalid_json_matches_skopeo_raw_hash_behavior() {
    // Reference skopeo 1.25.2 does not require the file to be valid JSON: when
    // the media type cannot be guessed it hashes the raw bytes with sha256.
    let tmp = tempfile::tempdir().unwrap();
    let bytes = b"not json at all\n";
    let path = tmp.path().join("not-json");
    fs::write(&path, bytes).unwrap();

    let out = run_async(&["manifest-digest", path.to_str().unwrap()]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), format!("{}\n", sha256_digest(bytes)));
}

#[tokio::test]
async fn manifest_digest_missing_file_reports_read_error() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("missing.json");
    let out = run_async(&["manifest-digest", path.to_str().unwrap()]).await;
    assert_eq!(code(&out), 1);
    assert!(stdout(&out).is_empty());
    let err = stderr(&out);
    assert!(err.starts_with("Error: "), "stderr: {err}");
    assert!(
        err.contains("reading manifest from"),
        "stderr should mention reading manifest: {err}"
    );
    assert!(
        err.contains(path.to_str().unwrap()),
        "stderr should mention path: {err}"
    );
}

#[tokio::test]
async fn manifest_digest_directory_is_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run_async(&["manifest-digest", tmp.path().to_str().unwrap()]).await;
    assert_eq!(code(&out), 1);
    let err = stderr(&out);
    assert!(err.contains("reading manifest from"), "stderr: {err}");
}

#[tokio::test]
async fn manifest_digest_wrong_arity_shows_usage_and_error() {
    for args in [vec!["manifest-digest"], vec!["manifest-digest", "a", "b"]] {
        let out = run_async(&args).await;
        assert_eq!(code(&out), 1, "args={args:?}");
        assert!(
            stdout(&out).is_empty(),
            "stdout should be empty: {:?}",
            stdout(&out)
        );
        let err = stderr(&out);
        assert!(
            err.contains("exactly one argument expected"),
            "stderr missing arity error for {args:?}: {err}"
        );
        assert!(
            err.contains("manifest-digest") && err.contains("Usage:"),
            "stderr should include manifest-digest help for {args:?}: {err}"
        );
    }
}

#[tokio::test]
async fn manifest_digest_invalid_schema1_signatures_is_an_error() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("bad-v1.json");
    fs::write(
        &path,
        br#"{"schemaVersion":1,"name":"r/i","tag":"latest","architecture":"amd64","fsLayers":[],"history":[],"signatures":1}"#,
    )
    .unwrap();
    let out = run_async(&["manifest-digest", path.to_str().unwrap()]).await;
    assert_eq!(code(&out), 1);
    assert!(stdout(&out).is_empty());
    assert!(
        stderr(&out).starts_with("Error: "),
        "stderr: {}",
        stderr(&out)
    );
}
