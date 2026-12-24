#![allow(clippy::unwrap_used)]

mod common;
use common::{code, json_stdout, run_async, stderr, stdout};
use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::FixtureImage;

#[tokio::test]
async fn list_tags_docker_registry_sorted_after_seeding() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let image = FixtureImage::single("latest", b"list-tags", true);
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
    let url = format!("docker://{}/demo", reg.addr);

    let out = run_async(&["list-tags", "--tls-verify=false", &url]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(stderr(&out).is_empty());
    let text = stdout(&out);
    assert!(
        text.starts_with(&format!("{{\n    \"Repository\": \"{}/demo\",", reg.addr)),
        "stdout: {text}"
    );
    assert!(text.ends_with("\n"));
    let v = json_stdout(&out);
    assert_eq!(
        v,
        serde_json::json!({
            "Repository": format!("{}/demo", reg.addr),
            "Tags": ["alpha", "latest", "v1"]
        })
    );
}

#[tokio::test]
async fn list_tags_docker_nested_repository() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let image = FixtureImage::single("latest", b"nested-repo", true);
    reg.state.seed(&image, "team/app", "latest");
    reg.state.put_manifest(
        "team/app",
        "v2",
        &image.manifest_media_type,
        image.manifest.clone(),
    );
    let url = format!("docker://{}/team/app", reg.addr);
    let out = run_async(&["list-tags", "--tls-verify=false", &url]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = json_stdout(&out);
    assert_eq!(v["Repository"], format!("{}/team/app", reg.addr));
    assert_eq!(v["Tags"], serde_json::json!(["latest", "v2"]));
}

#[tokio::test]
async fn list_tags_docker_requires_repository_only_reference() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    for spec in [
        format!("docker://{}/demo:latest", reg.addr),
        format!(
            "docker://{}/demo@sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            reg.addr
        ),
    ] {
        let out = run_async(&["list-tags", "--tls-verify=false", &spec]).await;
        assert_eq!(code(&out), 1, "spec={spec}");
        assert!(
            stderr(&out).contains("no tag or digest allowed in reference"),
            "spec={spec} stderr: {}",
            stderr(&out)
        );
    }
}

#[tokio::test]
async fn list_tags_docker_basic_and_bearer_auth() {
    let basic = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let image = FixtureImage::single("latest", b"list-auth-basic", true);
    basic.state.seed(&image, "demo", "latest");
    let url = format!("docker://{}/demo", basic.addr);
    let out = run_async(&[
        "list-tags",
        "--tls-verify=false",
        "--creds",
        "alice:secret",
        &url,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(json_stdout(&out)["Tags"], serde_json::json!(["latest"]));

    let out = run_async(&[
        "list-tags",
        "--tls-verify=false",
        "--creds",
        "alice:wrong",
        &url,
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).starts_with("Error: "),
        "stderr: {}",
        stderr(&out)
    );

    let bearer = FakeRegistry::start(AuthMode::Bearer {
        username: "alice".into(),
        password: "secret".into(),
        token: "list-token".into(),
    })
    .await;
    let image = FixtureImage::single("latest", b"list-auth-bearer", true);
    bearer.state.seed(&image, "demo", "latest");
    let url = format!("docker://{}/demo", bearer.addr);
    let out = run_async(&[
        "list-tags",
        "--tls-verify=false",
        "--creds",
        "alice:secret",
        &url,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(json_stdout(&out)["Tags"], serde_json::json!(["latest"]));
    let requests = bearer.state.requests();
    assert!(
        requests.iter().any(|r| r.path == "/token"),
        "expected Bearer token request: {requests:?}"
    );
}

#[tokio::test]
async fn list_tags_docker_archive_tags_and_untagged() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"list-archive", false);
    let archive = tmp.path().join("tagged.tar");
    image
        .write_docker_archive(&archive, &["docker.io/repo/img:v1", "extra/tag:v2"])
        .unwrap();
    let spec = format!("docker-archive:{}", archive.display());
    let out = run_async(&["list-tags", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = json_stdout(&out);
    assert!(v.get("Repository").is_none());
    assert_eq!(
        v["Tags"],
        serde_json::json!(["docker.io/repo/img:v1", "extra/tag:v2"])
    );

    let untagged = tmp.path().join("untagged.tar");
    image.write_docker_archive(&untagged, &[]).unwrap();
    let out = run_async(&[
        "list-tags",
        &format!("docker-archive:{}", untagged.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = json_stdout(&out);
    assert_eq!(v["Tags"], serde_json::json!(["@0"]));
}

#[tokio::test]
async fn list_tags_unsupported_transports() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"list-unsupported", true);
    let dir = tmp.path().join("dir");
    let oci = tmp.path().join("oci");
    image.write_dir(&dir).unwrap();
    image.write_oci(&oci, Some("tag")).unwrap();
    for spec in [
        format!("dir:{}", dir.display()),
        format!("oci:{}:tag", oci.display()),
        format!("oci-archive:{}:tag", tmp.path().join("x.tar").display()),
    ] {
        let out = run_async(&["list-tags", &spec]).await;
        assert_eq!(code(&out), 1, "spec={spec}");
        let err = stderr(&out);
        assert!(
            err.contains("unsupported transport")
                && err.contains("for tag listing. Only supported: docker, docker-archive"),
            "spec={spec} stderr: {err}"
        );
    }
}
