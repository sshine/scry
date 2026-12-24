#![allow(clippy::unwrap_used)]

mod common;
use common::{code, json_stdout, run_async, stderr, stdout};
use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::{FixtureImage, sha256_digest, sha512_digest, value};
use serde_json::Value;

fn inspect_output_fields(value: &Value) -> Vec<String> {
    value
        .as_object()
        .expect("inspect output object")
        .keys()
        .cloned()
        .collect()
}

#[tokio::test]
async fn inspect_dir_default_json_structure_and_types() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"inspect-dir", true);
    image.write_dir(&tmp.path().join("img")).unwrap();
    let spec = format!("dir:{}", tmp.path().join("img").display());

    let out = run_async(&["inspect", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(stderr(&out).is_empty(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.starts_with("{\n    \"Digest\":"),
        "pretty 4-space JSON expected:\n{text}"
    );
    assert!(text.ends_with("}\n"));
    let v: Value = serde_json::from_str(&text).unwrap();

    // Name/Tag are omitted for local transports; keys have exact skopeo names.
    assert_eq!(
        inspect_output_fields(&v),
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
    assert_eq!(v["Digest"], image.manifest_digest);
    assert_eq!(v["RepoTags"], serde_json::json!([]));
    assert_eq!(v["Created"], "2024-01-01T00:00:00Z");
    assert_eq!(v["DockerVersion"], "");
    assert_eq!(
        v["Labels"]["org.opencontainers.image.title"],
        "scry-fixture"
    );
    assert_eq!(v["Architecture"], "amd64");
    assert_eq!(v["Os"], "linux");
    let layer = &image.layers[0];
    assert_eq!(v["Layers"], serde_json::json!([layer.0]));
    let layers_data = v["LayersData"].as_array().unwrap();
    assert_eq!(layers_data.len(), 1);
    assert_eq!(
        layers_data[0]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        vec!["MIMEType", "Digest", "Size", "Annotations"]
    );
    assert_eq!(layers_data[0]["MIMEType"], layer.2);
    assert_eq!(layers_data[0]["Digest"], layer.0);
    assert_eq!(layers_data[0]["Size"], layer.1.len() as i64);
    assert!(layers_data[0]["Annotations"].is_null());
    assert_eq!(
        v["Env"],
        serde_json::json!(["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"])
    );
}

#[tokio::test]
async fn inspect_oci_layout_same_structure_and_no_tags_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"inspect-oci", true);
    image
        .write_oci(&tmp.path().join("oci"), Some("tag"))
        .unwrap();
    let spec = format!("oci:{}:tag", tmp.path().join("oci").display());

    for extra in [vec![], vec!["--no-tags"]] {
        let mut args = vec!["inspect", "--insecure-policy"];
        args.extend(extra.iter());
        args.push(&spec);
        let out = run_async(&args).await;
        assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
        let v = json_stdout(&out);
        assert_eq!(v["Digest"], image.manifest_digest);
        assert_eq!(v["RepoTags"], serde_json::json!([]));
        assert_eq!(v["Layers"], serde_json::json!([image.layers[0].0]));
        assert!(v.get("Name").is_none());
        assert!(v.get("Tag").is_none());
    }
}

#[tokio::test]
async fn inspect_raw_config_and_raw_config() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"inspect-bytes", true);
    image
        .write_oci(&tmp.path().join("oci"), Some("tag"))
        .unwrap();
    let spec = format!("oci:{}:tag", tmp.path().join("oci").display());

    let out = run_async(&["inspect", "--raw", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0);
    assert_eq!(
        out.stdout, image.manifest,
        "raw manifest must match byte-for-byte"
    );

    let out = run_async(&["inspect", "--config", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.ends_with("\n"));
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v, value(&image.config));
    assert_eq!(v["created"], "2024-01-01T00:00:00Z");
    assert_eq!(
        v["config"]["Env"][0],
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    );
    assert!(
        text.contains("\n    \"config\":"),
        "4-space pretty config:\n{text}"
    );

    let out = run_async(&["inspect", "--raw", "--config", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0);
    assert_eq!(
        out.stdout, image.config,
        "raw config must match byte-for-byte"
    );
}

#[tokio::test]
async fn inspect_raw_with_format_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"raw-format", true);
    image
        .write_oci(&tmp.path().join("oci"), Some("tag"))
        .unwrap();
    let spec = format!("oci:{}:tag", tmp.path().join("oci").display());
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--raw",
        "--format",
        "{{.Architecture}}",
        &spec,
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(stdout(&out).is_empty());
    assert!(
        stderr(&out).contains("raw output does not support format option"),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn inspect_go_template_formats() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"inspect-format", true);
    image
        .write_oci(&tmp.path().join("oci"), Some("tag"))
        .unwrap();
    let spec = format!("oci:{}:tag", tmp.path().join("oci").display());

    let cases: [(&str, String); 4] = [
        ("{{.Architecture}}", "amd64\n".to_string()),
        ("{{json .RepoTags}}", "[]\n".to_string()),
        ("{{.Os}}/{{.Architecture}}", "linux/amd64\n".to_string()),
        (
            "Name: {{.Name}} Digest: {{.Digest}}",
            format!("Name:  Digest: {}\n", image.manifest_digest),
        ),
    ];
    for (format, expected) in cases {
        let out = run_async(&["inspect", "--insecure-policy", "--format", format, &spec]).await;
        assert_eq!(code(&out), 0, "format={format} stderr: {}", stderr(&out));
        assert_eq!(stdout(&out), expected, "format={format}");
    }
}

#[tokio::test]
async fn inspect_docker_archive_name_repo_tags_and_formats() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"inspect-archive", false);
    let archive = tmp.path().join("image.tar");
    image
        .write_docker_archive(&archive, &["repo/img:v1"])
        .unwrap();
    let spec = format!("docker-archive:{}:repo/img:v1", archive.display());

    let out = run_async(&["inspect", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = json_stdout(&out);
    assert_eq!(v["Name"], "docker.io/repo/img");
    assert!(v.get("Tag").is_none());
    assert_eq!(v["RepoTags"], serde_json::json!([]));
    let raw = run_async(&["inspect", "--raw", "--insecure-policy", &spec]).await;
    assert_eq!(code(&raw), 0);
    let raw_manifest: Value = serde_json::from_slice(&raw.stdout).unwrap();
    assert_eq!(
        raw_manifest["mediaType"],
        "application/vnd.docker.distribution.manifest.v2+json"
    );
    assert_eq!(v["Digest"], sha256_digest(&raw.stdout));
    assert_eq!(
        raw_manifest["layers"][0]["mediaType"],
        "application/vnd.docker.image.rootfs.diff.tar.gzip"
    );
    let uncompressed = image.uncompressed_layers();
    assert_eq!(raw_manifest["layers"][0]["digest"], uncompressed[0].0);
    assert_eq!(
        raw_manifest["layers"][0]["size"],
        uncompressed[0].1.len() as i64
    );

    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--format",
        "Name: {{.Name}} Digest: {{.Digest}}",
        &spec,
    ])
    .await;
    assert_eq!(code(&out), 0);
    assert_eq!(
        stdout(&out),
        format!(
            "Name: docker.io/repo/img Digest: {}\n",
            sha256_digest(&raw.stdout)
        )
    );
}

#[tokio::test]
async fn inspect_manifest_digest_algorithm_override() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"inspect-sha512", true);
    image
        .write_oci(&tmp.path().join("oci"), Some("tag"))
        .unwrap();
    let spec = format!("oci:{}:tag", tmp.path().join("oci").display());

    let out = run_async(&["inspect", "--insecure-policy", &spec]).await;
    let v = json_stdout(&out);
    assert_eq!(v["Digest"], image.manifest_digest);

    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--manifest-digest",
        "sha512",
        &spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = json_stdout(&out);
    assert_eq!(v["Digest"], sha512_digest(&image.manifest));

    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--manifest-digest",
        "bogus",
        &spec,
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("computing manifest digest"),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn inspect_registry_lists_tags_and_no_tags_and_raw() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let image = FixtureImage::single("latest", b"inspect-registry", true);
    reg.state.seed(&image, "demo", "latest");
    reg.state.put_manifest(
        "demo",
        "v1",
        &image.manifest_media_type,
        image.manifest.clone(),
    );
    reg.state.put_manifest(
        "demo",
        "alpha",
        &image.manifest_media_type,
        image.manifest.clone(),
    );
    let url = reg.docker_ref("demo", "latest");

    let out = run_async(&["inspect", "--insecure-policy", "--tls-verify=false", &url]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = json_stdout(&out);
    assert_eq!(v["Name"], format!("{}/demo", reg.addr));
    assert_eq!(v["Digest"], image.manifest_digest);
    assert_eq!(
        v["RepoTags"],
        serde_json::json!(["alpha", "latest", "v1"]),
        "registry tags should be sorted"
    );

    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--no-tags",
        "--tls-verify=false",
        &url,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = json_stdout(&out);
    assert_eq!(v["RepoTags"], serde_json::json!([]));

    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--raw",
        "--tls-verify=false",
        &url,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(out.stdout, image.manifest);
}

#[tokio::test]
async fn inspect_unknown_images_exit_two() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"inspect-missing", true);
    image
        .write_oci(&tmp.path().join("oci"), Some("tag"))
        .unwrap();
    let spec = format!("oci:{}:missing", tmp.path().join("oci").display());
    let out = run_async(&["inspect", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 2, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("no descriptor found for reference"),
        "stderr: {}",
        stderr(&out)
    );

    let reg = FakeRegistry::start(AuthMode::None).await;
    let image = FixtureImage::single("latest", b"inspect-404", true);
    reg.state.seed(&image, "demo", "latest");
    let url = reg.docker_ref("demo", "missing");
    let out = run_async(&["inspect", "--insecure-policy", "--tls-verify=false", &url]).await;
    assert_eq!(code(&out), 2, "stderr: {}", stderr(&out));
    let err = stderr(&out).to_ascii_lowercase();
    assert!(
        err.contains("manifest") || err.contains("not found") || err.contains("unknown"),
        "stderr: {err}"
    );
}

#[tokio::test]
async fn inspect_missing_local_dir_is_generic_error() {
    let tmp = tempfile::tempdir().unwrap();
    let spec = format!("dir:{}", tmp.path().join("missing").display());
    let out = run_async(&["inspect", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    assert!(stderr(&out).starts_with("Error: "));
}

#[tokio::test]
async fn inspect_manifest_list_selects_platform_and_raw_returns_index() {
    let tmp = tempfile::tempdir().unwrap();
    let amd = FixtureImage::single("latest", b"multi-amd64", true);
    let arm = FixtureImage::single("arm", b"multi-arm64", true);
    let dir = tmp.path().join("oci-index");
    amd.write_oci_index(&dir, Some(&arm), Some("multi"))
        .unwrap();
    let (index_bytes, index_digest) = amd.index(Some(&arm));
    let spec = format!("oci:{}:multi", dir.display());

    let out = run_async(&["inspect", "--raw", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(out.stdout, index_bytes);

    let out = run_async(&["inspect", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = json_stdout(&out);
    assert_eq!(v["Digest"], index_digest);
    assert_eq!(v["Layers"], serde_json::json!([amd.layers[0].0]));

    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--override-arch",
        "arm64",
        &spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = json_stdout(&out);
    assert_eq!(v["Layers"], serde_json::json!([arm.layers[0].0]));

    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--override-os",
        "darwin",
        &spec,
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("no image found in manifest list"));
}
