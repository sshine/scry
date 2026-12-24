#![allow(clippy::unwrap_used)]

mod common;
use std::fs;

use common::{code, json_stdout, run_async, stderr, stdout};
use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::FixtureImage;
use serde_json::Value;

fn oci_root_index(dir: &std::path::Path) -> Value {
    serde_json::from_slice(&fs::read(dir.join("index.json")).expect("index.json")).expect("json")
}

fn blob_bytes(dir: &std::path::Path, digest: &str) -> Vec<u8> {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    fs::read(dir.join("blobs/sha256").join(hex)).expect("blob exists")
}

fn blob_exists(dir: &std::path::Path, digest: &str) -> bool {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    dir.join("blobs/sha256").join(hex).exists()
}

#[tokio::test]
async fn copy_index_default_system_selects_host_platform() {
    let tmp = tempfile::tempdir().unwrap();
    let amd = FixtureImage::single("latest", b"multi-system-amd64", true);
    let arm = FixtureImage::single("arm", b"multi-system-arm64", true);
    let oci = tmp.path().join("index-layout");
    amd.write_oci_index(&oci, Some(&arm), Some("multi"))
        .unwrap();
    let out_dir = tmp.path().join("out");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        &format!("oci:{}:multi", oci.display()),
        &format!("dir:{}", out_dir.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains(&format!(
            "Source is a manifest list; copying (only) instance {} for current system",
            amd.manifest_digest
        )),
        "stdout: {text}"
    );
    assert_eq!(
        fs::read(out_dir.join("manifest.json")).unwrap(),
        amd.manifest
    );
    assert_eq!(
        fs::read(out_dir.join(amd.layers[0].0.trim_start_matches("sha256:"))).unwrap(),
        amd.layers[0].1
    );

    // --override-arch selects the other instance.
    let out_arm = tmp.path().join("out-arm");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--override-arch",
        "arm64",
        &format!("oci:{}:multi", oci.display()),
        &format!("dir:{}", out_arm.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(out_arm.join("manifest.json")).unwrap(),
        arm.manifest
    );

    // No matching platform is an error.
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--override-os",
        "darwin",
        &format!("oci:{}:multi", oci.display()),
        &format!("dir:{}", tmp.path().join("none").display()),
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("no image found in manifest list"),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn copy_index_multi_arch_all_writes_index_and_instances() {
    let tmp = tempfile::tempdir().unwrap();
    let amd = FixtureImage::single("latest", b"multi-all-amd", true);
    let arm = FixtureImage::single("arm", b"multi-all-arm", true);
    let oci = tmp.path().join("index-layout");
    amd.write_oci_index(&oci, Some(&arm), Some("multi"))
        .unwrap();
    let (index_bytes, index_digest) = amd.index(Some(&arm));
    let out_dir = tmp.path().join("out-oci");
    let out_spec = format!("oci:{}:all", out_dir.display());

    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--multi-arch=all",
        &format!("oci:{}:multi", oci.display()),
        &out_spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("Writing manifest list to image destination"),
        "stdout: {text}"
    );
    assert!(
        text.contains(&format!("Copying image {}", amd.manifest_digest)),
        "stdout: {text}"
    );
    assert!(
        text.contains(&format!("Copying image {}", arm.manifest_digest)),
        "stdout: {text}"
    );

    let root = oci_root_index(&out_dir);
    let desc = &root["manifests"][0];
    assert_eq!(desc["mediaType"], "application/vnd.oci.image.index.v1+json");
    assert_eq!(desc["digest"], index_digest);
    assert_eq!(
        desc["annotations"]["org.opencontainers.image.ref.name"],
        "all"
    );
    assert_eq!(blob_bytes(&out_dir, &index_digest), index_bytes);
    assert_eq!(blob_bytes(&out_dir, &amd.manifest_digest), amd.manifest);
    assert_eq!(blob_bytes(&out_dir, &arm.manifest_digest), arm.manifest);
    assert_eq!(blob_bytes(&out_dir, &amd.config_digest), amd.config);
    assert_eq!(blob_bytes(&out_dir, &arm.config_digest), arm.config);

    let inspect = run_async(&["inspect", "--raw", "--insecure-policy", &out_spec]).await;
    assert_eq!(code(&inspect), 0, "stderr: {}", stderr(&inspect));
    assert_eq!(inspect.stdout, index_bytes);
}

#[tokio::test]
async fn copy_index_only_does_not_copy_instances() {
    let tmp = tempfile::tempdir().unwrap();
    let amd = FixtureImage::single("latest", b"multi-indexonly-amd", true);
    let arm = FixtureImage::single("arm", b"multi-indexonly-arm", true);
    let oci = tmp.path().join("index-layout");
    amd.write_oci_index(&oci, Some(&arm), Some("multi"))
        .unwrap();
    let (index_bytes, index_digest) = amd.index(Some(&arm));
    let out_dir = tmp.path().join("out-index");
    let out_spec = format!("oci:{}:idx", out_dir.display());

    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--multi-arch=index-only",
        &format!("oci:{}:multi", oci.display()),
        &out_spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        !text.contains("Copying blob"),
        "index-only should not copy blobs: {text}"
    );
    assert!(
        text.contains("Writing manifest list to image destination"),
        "stdout: {text}"
    );

    let root = oci_root_index(&out_dir);
    assert_eq!(root["manifests"][0]["digest"], index_digest);
    assert_eq!(blob_bytes(&out_dir, &index_digest), index_bytes);
    assert!(
        !blob_exists(&out_dir, &amd.manifest_digest),
        "instance manifest should not be copied in index-only mode"
    );
    assert!(!blob_exists(&out_dir, &arm.manifest_digest));
}

#[tokio::test]
async fn copy_platform_filter_keeps_or_strips_other_platforms() {
    let tmp = tempfile::tempdir().unwrap();
    let amd = FixtureImage::single("latest", b"multi-platform-amd", true);
    let arm = FixtureImage::single("arm", b"multi-platform-arm", true);
    let oci = tmp.path().join("index-layout");
    amd.write_oci_index(&oci, Some(&arm), Some("multi"))
        .unwrap();
    let (index_bytes, index_digest) = amd.index(Some(&arm));

    // Filter linux/amd64 without --strip-removed-platforms: keep the index
    // descriptor for arm64 untouched but copy only the amd64 instance.
    let keep_dir = tmp.path().join("out-keep");
    let keep_spec = format!("oci:{}:keep", keep_dir.display());
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--multi-arch=linux/amd64",
        &format!("oci:{}:multi", oci.display()),
        &keep_spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let root = oci_root_index(&keep_dir);
    assert_eq!(root["manifests"][0]["digest"], index_digest);
    assert_eq!(blob_bytes(&keep_dir, &index_digest), index_bytes);
    assert!(blob_exists(&keep_dir, &amd.manifest_digest));
    assert!(
        !blob_exists(&keep_dir, &arm.manifest_digest),
        "unselected instance should not be copied"
    );
    let parsed_index: Value = serde_json::from_slice(&index_bytes).unwrap();
    assert_eq!(parsed_index["manifests"].as_array().unwrap().len(), 2);

    // With --strip-removed-platforms the resulting index only lists amd64.
    let strip_dir = tmp.path().join("out-strip");
    let strip_spec = format!("oci:{}:strip", strip_dir.display());
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--multi-arch=linux/amd64",
        "--strip-removed-platforms",
        "--remove-signatures",
        &format!("oci:{}:multi", oci.display()),
        &strip_spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let raw = run_async(&["inspect", "--raw", "--insecure-policy", &strip_spec]).await;
    assert_eq!(code(&raw), 0, "stderr: {}", stderr(&raw));
    let stripped: Value = serde_json::from_slice(&raw.stdout).unwrap();
    assert_eq!(stripped["manifests"].as_array().unwrap().len(), 1);
    assert_eq!(stripped["manifests"][0]["digest"], amd.manifest_digest);
    assert_eq!(
        stripped["manifests"][0]["platform"]["architecture"],
        "amd64"
    );
    let stripped_digest = scry_test_support::fixtures::sha256_digest(&raw.stdout);
    assert_eq!(
        oci_root_index(&strip_dir)["manifests"][0]["digest"],
        stripped_digest
    );
    assert_eq!(blob_bytes(&strip_dir, &stripped_digest), raw.stdout);
    assert!(blob_exists(&strip_dir, &amd.manifest_digest));
    assert!(!blob_exists(&strip_dir, &arm.manifest_digest));
}

#[tokio::test]
async fn copy_all_flag_and_multi_arch_validation() {
    let tmp = tempfile::tempdir().unwrap();
    let amd = FixtureImage::single("latest", b"multi-all-flag-amd", true);
    let arm = FixtureImage::single("arm", b"multi-all-flag-arm", true);
    let oci = tmp.path().join("index-layout");
    amd.write_oci_index(&oci, Some(&arm), Some("multi"))
        .unwrap();

    let out_all = tmp.path().join("out-all");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--all",
        &format!("oci:{}:multi", oci.display()),
        &format!("oci:{}:all", out_all.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        oci_root_index(&out_all)["manifests"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--all",
        "--multi-arch=all",
        &format!("oci:{}:multi", oci.display()),
        &format!("oci:{}:bad", tmp.path().join("bad").display()),
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("cannot use --all and --multi-arch flags together"),
        "stderr: {}",
        stderr(&out)
    );

    for bad in ["bogus", "linux"] {
        let out = run_async(&[
            "copy",
            "--insecure-policy",
            &format!("--multi-arch={bad}"),
            &format!("oci:{}:multi", oci.display()),
            &format!("oci:{}:bad", tmp.path().join("bad").display()),
        ])
        .await;
        assert_eq!(code(&out), 1, "bad={bad} stderr: {}", stderr(&out));
        assert!(
            stderr(&out).contains("multi-arch") || stderr(&out).contains("platform"),
            "bad={bad} stderr: {}",
            stderr(&out)
        );
    }
}

#[tokio::test]
async fn registry_manifest_list_inspect_and_copy_selection() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let amd = FixtureImage::single("latest", b"multi-reg-amd64", true);
    let arm = FixtureImage::single("arm", b"multi-reg-arm64", true);
    reg.state.seed_index(&amd, Some(&arm), "multi", "latest");
    let (index_bytes, index_digest) = amd.index(Some(&arm));
    let url = reg.docker_ref("multi", "latest");

    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--raw",
        "--tls-verify=false",
        &url,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(out.stdout, index_bytes);

    let out = run_async(&["inspect", "--insecure-policy", "--tls-verify=false", &url]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = json_stdout(&out);
    assert_eq!(v["Digest"], index_digest);
    assert_eq!(v["Layers"], serde_json::json!([amd.layers[0].0]));
    assert_eq!(v["RepoTags"], serde_json::json!(["latest"]));

    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--tls-verify=false",
        "--override-arch",
        "arm64",
        &url,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = json_stdout(&out);
    assert_eq!(v["Layers"], serde_json::json!([arm.layers[0].0]));

    let tmp = tempfile::tempdir().unwrap();
    let out_dir = tmp.path().join("dir");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--src-tls-verify=false",
        &url,
        &format!("dir:{}", out_dir.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(out_dir.join("manifest.json")).unwrap(),
        amd.manifest
    );

    let all_dir = tmp.path().join("oci-all");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--src-tls-verify=false",
        "--multi-arch=all",
        &url,
        &format!("oci:{}:all", all_dir.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(blob_bytes(&all_dir, &index_digest), index_bytes);
    assert_eq!(blob_bytes(&all_dir, &amd.manifest_digest), amd.manifest);
    assert_eq!(blob_bytes(&all_dir, &arm.manifest_digest), arm.manifest);
}
