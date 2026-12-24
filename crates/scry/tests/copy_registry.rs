#![allow(clippy::unwrap_used)]

mod common;
use std::fs;

use common::{assert_success, code, run_async, stderr, stdout};
use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::FixtureImage;

fn progress(layer_digest: &str, config_digest: &str) -> String {
    format!(
        "Getting image source signatures\nCopying blob {layer_digest}\nCopying config {config_digest}\nWriting manifest to image destination\n"
    )
}

#[tokio::test]
async fn push_dir_to_fake_registry_and_list_tags() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"push-registry", true);
    let src_dir = tmp.path().join("src");
    image.write_dir(&src_dir).unwrap();
    let src = format!("dir:{}", src_dir.display());
    let dst = reg.docker_ref("repo/img", "tagged");

    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--dest-tls-verify=false",
        &src,
        &dst,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(stderr(&out).is_empty());
    assert_eq!(
        stdout(&out),
        progress(&image.layers[0].0, &image.config_digest)
    );

    let (media_type, stored) = reg
        .state
        .manifest("repo/img", "tagged")
        .expect("tagged manifest in registry");
    assert_eq!(media_type, image.manifest_media_type);
    assert_eq!(stored, image.manifest);
    assert!(
        reg.state
            .manifest("repo/img", &image.manifest_digest)
            .is_some(),
        "digest manifest reference should be stored"
    );
    assert_eq!(reg.state.blob(&image.config_digest).unwrap(), image.config);
    assert_eq!(
        reg.state.blob(&image.layers[0].0).unwrap(),
        image.layers[0].1
    );
    assert_eq!(reg.state.tags("repo/img"), vec!["tagged".to_string()]);

    let requests = reg.state.requests();
    assert!(
        requests
            .iter()
            .any(|r| r.method == "POST" && r.path == "/v2/repo/img/blobs/uploads/"),
        "expected blob upload POST: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|r| r.method == "PATCH" && r.path.starts_with("/v2/repo/img/blobs/uploads/")),
        "expected blob upload PATCH: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|r| r.method == "PUT" && r.path == "/v2/repo/img/manifests/tagged"),
        "expected manifest PUT: {requests:?}"
    );

    // list-tags sees the pushed tag.
    let out = run_async(&[
        "list-tags",
        "--tls-verify=false",
        &format!("docker://{}/repo/img", reg.addr),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let body: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(body["Repository"], format!("{}/repo/img", reg.addr));
    assert_eq!(body["Tags"], serde_json::json!(["tagged"]));
}

#[tokio::test]
async fn push_digestfile_and_quiet() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"push-digestfile", true);
    let src_dir = tmp.path().join("src");
    image.write_dir(&src_dir).unwrap();
    let digest_file = tmp.path().join("digest");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--digestfile",
        digest_file.to_str().unwrap(),
        "--dest-tls-verify=false",
        &format!("dir:{}", src_dir.display()),
        &reg.docker_ref("repo", "digest"),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "");
    assert_eq!(
        fs::read_to_string(&digest_file).unwrap(),
        image.manifest_digest
    );
    assert_eq!(
        reg.state.manifest("repo", "digest").unwrap().1,
        image.manifest
    );

    reg.state.fail_next(500, "UNKNOWN");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--dest-tls-verify=false",
        &format!("dir:{}", src_dir.display()),
        &reg.docker_ref("repo", "failure"),
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).starts_with("Error: "),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn pull_fake_registry_to_dir_and_oci() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"pull-registry", true);
    reg.state.seed(&image, "demo", "latest");
    let src = reg.docker_ref("demo", "latest");

    let out_dir = tmp.path().join("dir-out");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--src-tls-verify=false",
        &src,
        &format!("dir:{}", out_dir.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        progress(&image.layers[0].0, &image.config_digest)
    );
    assert_eq!(
        fs::read(out_dir.join("manifest.json")).unwrap(),
        image.manifest
    );
    assert_eq!(
        fs::read(out_dir.join(image.layers[0].0.trim_start_matches("sha256:"))).unwrap(),
        image.layers[0].1
    );
    assert_eq!(
        fs::read(out_dir.join(image.config_digest.trim_start_matches("sha256:"))).unwrap(),
        image.config
    );

    let oci_dir = tmp.path().join("oci-out");
    let oci_spec = format!("oci:{}:pulled", oci_dir.display());
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--src-tls-verify=false",
        &src,
        &oci_spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "");
    let index: serde_json::Value =
        serde_json::from_slice(&fs::read(oci_dir.join("index.json")).unwrap()).unwrap();
    assert_eq!(index["manifests"][0]["digest"], image.manifest_digest);
    assert_eq!(
        index["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"],
        "pulled"
    );
    assert_eq!(
        fs::read(
            oci_dir
                .join("blobs/sha256")
                .join(image.manifest_digest.trim_start_matches("sha256:"))
        )
        .unwrap(),
        image.manifest
    );
    let inspect = run_async(&["inspect", "--raw", "--insecure-policy", &oci_spec]).await;
    assert_eq!(code(&inspect), 0);
    assert_eq!(inspect.stdout, image.manifest);
}

#[tokio::test]
async fn push_and_pull_with_basic_auth_creds() {
    let reg = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"basic-auth-copy", true);
    let src_dir = tmp.path().join("src");
    image.write_dir(&src_dir).unwrap();
    let dst = reg.docker_ref("private/img", "v1");

    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--dest-creds",
        "alice:secret",
        "--dest-tls-verify=false",
        &format!("dir:{}", src_dir.display()),
        &dst,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        reg.state.manifest("private/img", "v1").unwrap().1,
        image.manifest
    );
    let requests = reg.state.requests();
    assert!(
        requests.iter().any(|r| r
            .authorization
            .as_deref()
            .is_some_and(|a| a.starts_with("Basic "))),
        "expected Basic Authorization headers: {requests:?}"
    );

    let pull_dir = tmp.path().join("pulled");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--src-creds",
        "alice:secret",
        "--src-tls-verify=false",
        &dst,
        &format!("dir:{}", pull_dir.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(pull_dir.join("manifest.json")).unwrap(),
        image.manifest
    );

    // Using an authfile populated by `login` also works.
    let authfile = tmp.path().join("auth.json");
    let login = run_async(&[
        "login",
        "--tls-verify=false",
        "--authfile",
        authfile.to_str().unwrap(),
        "-u",
        "alice",
        "-p",
        "secret",
        &reg.addr,
    ])
    .await;
    assert_eq!(code(&login), 0, "stderr: {}", stderr(&login));
    let pull_dir2 = tmp.path().join("pulled-authfile");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--src-authfile",
        authfile.to_str().unwrap(),
        "--src-tls-verify=false",
        &dst,
        &format!("dir:{}", pull_dir2.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(pull_dir2.join("manifest.json")).unwrap(),
        image.manifest
    );
}

#[tokio::test]
async fn copy_basic_auth_failures() {
    let reg = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"basic-fail", true);
    reg.state.seed(&image, "repo", "latest");
    let src = reg.docker_ref("repo", "latest");

    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--src-creds",
        "alice:wrong",
        "--src-tls-verify=false",
        &src,
        &format!("dir:{}", tmp.path().join("bad-creds").display()),
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    assert!(stderr(&out).starts_with("Error: "));

    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--src-no-creds",
        "--src-tls-verify=false",
        &src,
        &format!("dir:{}", tmp.path().join("anon").display()),
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    assert!(stderr(&out).starts_with("Error: "));
}

#[tokio::test]
async fn push_and_pull_with_bearer_auth_creds() {
    let reg = FakeRegistry::start(AuthMode::Bearer {
        username: "alice".into(),
        password: "secret".into(),
        token: "copy-bearer-token".into(),
    })
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"bearer-copy", true);
    let src_dir = tmp.path().join("src");
    image.write_dir(&src_dir).unwrap();
    let dst = reg.docker_ref("bearer/repo", "v1");

    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--dest-creds",
        "alice:secret",
        "--dest-tls-verify=false",
        &format!("dir:{}", src_dir.display()),
        &dst,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        reg.state.manifest("bearer/repo", "v1").unwrap().1,
        image.manifest
    );
    let requests = reg.state.requests();
    assert!(
        requests.iter().any(|r| r.path == "/token"),
        "expected token endpoint request: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|r| r.authorization.as_deref() == Some("Bearer copy-bearer-token")),
        "expected Bearer Authorization header: {requests:?}"
    );

    let pull_dir = tmp.path().join("pulled");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--src-creds",
        "alice:secret",
        "--src-tls-verify=false",
        &dst,
        &format!("dir:{}", pull_dir.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(pull_dir.join("manifest.json")).unwrap(),
        image.manifest
    );
}

#[tokio::test]
async fn copy_registry_404_is_image_not_found() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let src = reg.docker_ref("missing/repo", "latest");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--src-tls-verify=false",
        &src,
        &format!("dir:{}", tmp.path().join("out").display()),
    ])
    .await;
    assert_eq!(code(&out), 2, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).starts_with("Error: "),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn local_to_local_requires_known_transport_and_does_not_need_auth() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"local-terminal", true);
    let src_dir = tmp.path().join("src");
    image.write_dir(&src_dir).unwrap();
    let out_dir = tmp.path().join("dst");
    // Local copies still load the configured trust policy (permissive in tests).
    let out = run_async(&[
        "copy",
        &format!("dir:{}", src_dir.display()),
        &format!("dir:{}", out_dir.display()),
    ])
    .await;
    assert_success(&out);
    assert_eq!(
        fs::read(out_dir.join("manifest.json")).unwrap(),
        image.manifest
    );
}
