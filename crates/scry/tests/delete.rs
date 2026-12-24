#![allow(clippy::unwrap_used)]

mod common;
use std::fs;

use common::{code, json_stdout, run_async, stderr, stdout};
use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::FixtureImage;
use serde_json::Value;

#[tokio::test]
async fn delete_registry_image_by_tag() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let image = FixtureImage::single("latest", b"delete-registry", true);
    reg.state.seed(&image, "repo/img", "latest");
    let url = reg.docker_ref("repo/img", "latest");
    assert!(reg.state.manifest("repo/img", "latest").is_some());
    assert!(
        reg.state
            .manifest("repo/img", &image.manifest_digest)
            .is_some()
    );

    let out = run_async(&["delete", "--insecure-policy", "--tls-verify=false", &url]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty());
    assert!(
        reg.state.manifest("repo/img", "latest").is_none(),
        "tag should be removed"
    );
    assert!(
        reg.state
            .manifest("repo/img", &image.manifest_digest)
            .is_none(),
        "digest manifest should be removed"
    );
    let requests = reg.state.requests();
    assert!(
        requests
            .iter()
            .any(|r| r.method == "DELETE" && r.path.starts_with("/v2/repo/img/manifests/")),
        "expected DELETE manifest request: {requests:?}"
    );

    // Deleting again reports a not-found error with exit code 2.
    let out = run_async(&["delete", "--insecure-policy", "--tls-verify=false", &url]).await;
    assert_eq!(code(&out), 2, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).starts_with("Error: "),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn delete_registry_image_with_basic_auth() {
    let reg = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let image = FixtureImage::single("latest", b"delete-auth", true);
    reg.state.seed(&image, "repo", "latest");
    let url = reg.docker_ref("repo", "latest");
    let out = run_async(&[
        "delete",
        "--insecure-policy",
        "--tls-verify=false",
        "--creds",
        "alice:secret",
        &url,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(reg.state.manifest("repo", "latest").is_none());
}

#[tokio::test]
async fn delete_oci_layout_tag_removes_index_entry_and_blobs() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"delete-oci", true);
    let oci = tmp.path().join("oci");
    image.write_oci(&oci, Some("tag")).unwrap();
    let blob = oci
        .join("blobs/sha256")
        .join(image.layers[0].0.strip_prefix("sha256:").unwrap());
    assert!(blob.exists());

    let out = run_async(&[
        "delete",
        "--insecure-policy",
        &format!("oci:{}:tag", oci.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(stdout(&out).is_empty());
    let index: Value = serde_json::from_slice(&fs::read(oci.join("index.json")).unwrap()).unwrap();
    assert_eq!(index["manifests"], serde_json::json!([]));
    assert!(!blob.exists(), "unreferenced layer blob should be pruned");

    let out = run_async(&[
        "delete",
        "--insecure-policy",
        &format!("oci:{}:tag", oci.display()),
    ])
    .await;
    assert_eq!(code(&out), 2, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("no descriptor found for reference"),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn delete_oci_layout_one_tag_keeps_other_tag() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"delete-oci-multi", true);
    let oci = tmp.path().join("oci");
    image.write_oci(&oci, Some("a")).unwrap();
    // Add tag b to the same layout by copying a new descriptor into index.json.
    let mut index: Value =
        serde_json::from_slice(&fs::read(oci.join("index.json")).unwrap()).unwrap();
    let mut second = index["manifests"][0].clone();
    second["annotations"]["org.opencontainers.image.ref.name"] = serde_json::json!("b");
    index["manifests"].as_array_mut().unwrap().push(second);
    fs::write(oci.join("index.json"), serde_json::to_vec(&index).unwrap()).unwrap();

    let out = run_async(&[
        "delete",
        "--insecure-policy",
        &format!("oci:{}:a", oci.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let index: Value = serde_json::from_slice(&fs::read(oci.join("index.json")).unwrap()).unwrap();
    assert_eq!(index["manifests"].as_array().unwrap().len(), 1);
    assert_eq!(
        index["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"],
        "b"
    );
    // Remaining tag b still reads fine.
    let inspected = run_async(&[
        "inspect",
        "--insecure-policy",
        &format!("oci:{}:b", oci.display()),
    ])
    .await;
    assert_eq!(code(&inspected), 0, "stderr: {}", stderr(&inspected));
    assert_eq!(json_stdout(&inspected)["Digest"], image.manifest_digest);
}

#[tokio::test]
async fn delete_local_transports_not_implemented() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"delete-local", true);
    let dir = tmp.path().join("dir");
    image.write_dir(&dir).unwrap();
    let archive = tmp.path().join("oci.tar");
    image.write_oci_archive(&archive, Some("tag")).unwrap();
    let docker_archive = tmp.path().join("docker.tar");
    image
        .write_docker_archive(&docker_archive, &["repo/img:v1"])
        .unwrap();

    for (spec, expected) in [
        (
            format!("dir:{}", dir.display()),
            "Deleting images not implemented for dir: images",
        ),
        (
            format!("docker-archive:{}", docker_archive.display()),
            "Deleting images not implemented for docker-archive: images",
        ),
        (
            format!("oci-archive:{}:tag", archive.display()),
            "Deleting images not implemented for oci: images",
        ),
    ] {
        let out = run_async(&["delete", "--insecure-policy", &spec]).await;
        assert_eq!(code(&out), 1, "spec={spec}");
        assert!(
            stderr(&out).contains(expected),
            "spec={spec} stderr: {}",
            stderr(&out)
        );
    }
}
