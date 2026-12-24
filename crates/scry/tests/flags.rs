//! Coverage for less-tested global and image/copy flags.
#![allow(clippy::unwrap_used)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};

use common::{code, json_stdout, run_async, stderr};
use scry_core::manifest::OCI_INDEX_MEDIA_TYPE;
use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::{
    FixtureImage, read_tar_files, sha256_digest, sha512_digest, value,
};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

fn hex(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

async fn run_process_with_deadline(
    args: &[String],
    deadline: Duration,
) -> std::result::Result<(Output, Duration), ()> {
    let home = tempfile::tempdir().unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_scry"));
    command
        .env("HOME", home.path())
        .env("XDG_RUNTIME_DIR", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env_remove("REGISTRY_AUTH_FILE")
        .env_remove("DOCKER_CONFIG")
        .env(
            "CONTAINERS_POLICY_JSON",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/insecure-policy.json"
            ),
        )
        .arg0("scry")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let start = Instant::now();
    let child = command.spawn().expect("spawn scry");
    match tokio::time::timeout(deadline, child.wait_with_output()).await {
        Ok(output) => Ok((output.expect("wait scry"), start.elapsed())),
        Err(_) => Err(()),
    }
}

/// A TCP server that accepts connections (including TLS probes) and never
/// sends a response, for exercising `--command-timeout`.
async fn start_silent_server() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut socket = socket;
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                // Keep the connection open without replying.
                tokio::time::sleep(Duration::from_secs(60)).await;
            });
        }
    });
    (addr, handle)
}

fn fixture_dir(tmp: &tempfile::TempDir, name: &str, content: &[u8]) -> (FixtureImage, PathBuf) {
    let image = FixtureImage::single("latest", content, true);
    let dir = tmp.path().join(name);
    image.write_dir(&dir).unwrap();
    (image, dir)
}

fn find_manifest_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().and_then(|n| n.to_str()) == Some("manifest.json") {
                out.push(path);
            }
        }
    }
    out
}

#[tokio::test]
async fn command_timeout_accepts_go_durations_for_inspect_copy_list_tags_delete() {
    let tmp = tempfile::tempdir().unwrap();
    let (image, src_dir) = fixture_dir(&tmp, "src", b"timeout-durations");
    let archive = tmp.path().join("image.tar");
    image
        .write_docker_archive(&archive, &["repo/img:v1"])
        .unwrap();
    let oci = tmp.path().join("oci");
    image.write_oci(&oci, Some("tag")).unwrap();
    let src_spec = format!("dir:{}", src_dir.display());

    // inspect with 1h30m
    let out = run_async(&[
        "inspect",
        "--command-timeout",
        "1h30m",
        "--insecure-policy",
        &src_spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(json_stdout(&out)["Digest"], image.manifest_digest);

    // copy with 10m
    let out = run_async(&[
        "copy",
        "--command-timeout",
        "10m",
        "--insecure-policy",
        "--quiet",
        &src_spec,
        &format!("dir:{}", tmp.path().join("copied").display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));

    // list-tags with 30s
    let out = run_async(&[
        "list-tags",
        "--command-timeout",
        "30s",
        &format!("docker-archive:{}", archive.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(json_stdout(&out)["Tags"], json!(["repo/img:v1"]));

    // delete with 500ms
    let out = run_async(&[
        "delete",
        "--command-timeout",
        "500ms",
        "--insecure-policy",
        &format!("oci:{}:tag", oci.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
}

#[tokio::test]
async fn command_timeout_invalid_duration_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let (_image, src_dir) = fixture_dir(&tmp, "src", b"bad-duration");
    for bad in ["abc", "5x"] {
        let out = run_async(&[
            "inspect",
            "--command-timeout",
            bad,
            "--insecure-policy",
            &format!("dir:{}", src_dir.display()),
        ])
        .await;
        assert_eq!(code(&out), 1, "bad duration {bad:?}");
        let err = stderr(&out).to_lowercase();
        assert!(
            err.contains("duration") || err.contains("invalid value"),
            "bad={bad:?} stderr: {err}"
        );
    }
    // Negative durations reach the parser via the `=` form and are rejected.
    let out = run_async(&[
        "inspect",
        "--command-timeout=-1s",
        "--insecure-policy",
        &format!("dir:{}", src_dir.display()),
    ])
    .await;
    assert_eq!(code(&out), 1);
    let err = stderr(&out).to_lowercase();
    assert!(
        err.contains("negative duration") || err.contains("invalid value"),
        "stderr: {err}"
    );
}

#[tokio::test]
async fn command_timeout_bounds_slow_registry_request() {
    let (addr, handle) = start_silent_server().await;
    let url = format!("docker://{addr}/demo:latest");
    let args: Vec<String> = [
        "inspect",
        "--command-timeout",
        "200ms",
        "--insecure-policy",
        "--tls-verify=false",
        url.as_str(),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();

    let started = Instant::now();
    let result = run_process_with_deadline(&args, Duration::from_secs(8)).await;
    let elapsed = started.elapsed();
    handle.abort();
    let (out, _) = result.expect("scry did not exit within deadline despite --command-timeout");
    assert!(!out.status.success(), "slow request unexpectedly succeeded");
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    let err = stderr(&out).to_lowercase();
    assert!(
        err.contains("timed out") || err.contains("timeout") || err.contains("pinging container"),
        "timeout error should be visible, stderr: {err}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "command-timeout took too long: {elapsed:?}"
    );
}

#[tokio::test]
async fn user_agent_default_and_prefix_are_sent_to_registry() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let image = FixtureImage::single("latest", b"user-agent", true);
    reg.state.seed(&image, "demo", "latest");
    let url = reg.docker_ref("demo", "latest");
    let version = env!("CARGO_PKG_VERSION");

    let out = run_async(&["inspect", "--insecure-policy", "--tls-verify=false", &url]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let requests = reg.state.requests();
    assert!(!requests.is_empty());
    let expected_default = format!("scry/{version}");
    for request in &requests {
        assert_eq!(
            request.user_agent.as_deref(),
            Some(expected_default.as_str()),
            "request: {request:?}"
        );
    }

    let before = requests.len();
    let out = run_async(&[
        "--user-agent-prefix",
        "my-tool",
        "inspect",
        "--insecure-policy",
        "--tls-verify=false",
        &url,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let requests = reg.state.requests();
    let new_requests = &requests[before..];
    assert!(!new_requests.is_empty());
    let expected_prefix = format!("my-tool scry/{version}");
    for request in new_requests {
        assert_eq!(
            request.user_agent.as_deref(),
            Some(expected_prefix.as_str()),
            "request: {request:?}"
        );
    }
}

fn seed_variant_registry(reg: &FakeRegistry) -> BTreeMap<&'static str, FixtureImage> {
    let amd = FixtureImage::single("latest", b"variant-amd64", true);
    let arm7 = FixtureImage::single("latest", b"variant-armv7", true);
    let arm8 = FixtureImage::single("latest", b"variant-armv8", true);
    let win = FixtureImage::single("latest", b"variant-windows", true);
    for image in [&amd, &arm7, &arm8, &win] {
        reg.state.seed(image, "multi", &image.manifest_digest);
    }
    let descriptor = |image: &FixtureImage, platform: Value| {
        json!({
            "mediaType": image.manifest_media_type,
            "size": image.manifest.len(),
            "digest": image.manifest_digest,
            "platform": platform
        })
    };
    let index = json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX_MEDIA_TYPE,
        "manifests": [
            descriptor(&amd, json!({"architecture": "amd64", "os": "linux"})),
            descriptor(&arm7, json!({"architecture": "arm64", "os": "linux", "variant": "v7"})),
            descriptor(&arm8, json!({"architecture": "arm64", "os": "linux", "variant": "v8"})),
            descriptor(&win, json!({"architecture": "amd64", "os": "windows"})),
        ]
    });
    let bytes = serde_json::to_vec(&index).unwrap();
    let digest = sha256_digest(&bytes);
    reg.state
        .put_manifest("multi", "variants", OCI_INDEX_MEDIA_TYPE, bytes.clone());
    reg.state
        .put_manifest("multi", &digest, OCI_INDEX_MEDIA_TYPE, bytes);
    BTreeMap::from([("amd", amd), ("arm7", arm7), ("arm8", arm8), ("win", win)])
}

#[tokio::test]
async fn override_arch_os_variant_select_platform_in_inspect_copy_and_sync() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let images = seed_variant_registry(&reg);
    let url = reg.docker_ref("multi", "variants");

    let inspect_with = |overrides: Vec<&'static str>| {
        let url = url.clone();
        async move {
            let mut args = vec!["inspect", "--insecure-policy", "--tls-verify=false"];
            args.extend(overrides);
            args.push(&url);
            let out = run_async(&args).await;
            assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
            json_stdout(&out)
        }
    };

    let v = inspect_with(vec!["--override-os", "linux", "--override-arch", "amd64"]).await;
    assert_eq!(v["Layers"], json!([images["amd"].layers[0].0]));
    let v = inspect_with(vec![
        "--override-os",
        "linux",
        "--override-arch",
        "arm64",
        "--override-variant",
        "v7",
    ])
    .await;
    assert_eq!(v["Layers"], json!([images["arm7"].layers[0].0]));
    let v = inspect_with(vec![
        "--override-os",
        "linux",
        "--override-arch",
        "arm64",
        "--override-variant",
        "v8",
    ])
    .await;
    assert_eq!(v["Layers"], json!([images["arm8"].layers[0].0]));
    let v = inspect_with(vec!["--override-os", "windows", "--override-arch", "amd64"]).await;
    assert_eq!(v["Layers"], json!([images["win"].layers[0].0]));

    // No matching variant -> generic error exit 1.
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--tls-verify=false",
        "--override-os",
        "linux",
        "--override-arch",
        "arm64",
        "--override-variant",
        "v9",
        &url,
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("no image found in manifest list"),
        "stderr: {}",
        stderr(&out)
    );

    // Copy selects the requested platform instance.
    let tmp = tempfile::tempdir().unwrap();
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--src-tls-verify=false",
        "--override-os",
        "windows",
        "--override-arch",
        "amd64",
        &url,
        &format!("dir:{}", tmp.path().join("win").display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(tmp.path().join("win/manifest.json")).unwrap(),
        images["win"].manifest
    );

    // Sync uses the same override platform selection.
    let sync_out = tmp.path().join("sync-out");
    let sync_source = url.strip_prefix("docker://").unwrap();
    let out = run_async(&[
        "sync",
        "--append-suffix",
        "",
        "--src",
        "docker",
        "--dest",
        "dir",
        "--src-tls-verify=false",
        "--override-os",
        "linux",
        "--override-arch",
        "arm64",
        "--override-variant",
        "v7",
        "--scoped",
        sync_source,
        sync_out.to_str().unwrap(),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let manifests = find_manifest_files(&sync_out);
    assert_eq!(manifests.len(), 1, "manifests: {manifests:?}");
    assert_eq!(
        fs::read(&manifests[0]).unwrap(),
        images["arm7"].manifest,
        "sync should copy the arm64/v7 instance"
    );
}

#[tokio::test]
async fn shared_blob_dir_oci_copy_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let (image, src_dir) = fixture_dir(&tmp, "src", b"shared-blob-dir");
    let layout = tmp.path().join("layout");
    let shared = tmp.path().join("shared");
    let dest_spec = format!("oci:{}:tag", layout.display());

    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--dest-shared-blob-dir",
        shared.to_str().unwrap(),
        &format!("dir:{}", src_dir.display()),
        &dest_spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));

    // Layout blobs directory exists but is empty; blobs live in shared dir.
    let layout_blobs = layout.join("blobs");
    assert!(layout_blobs.is_dir(), "layout blobs dir missing");
    assert_eq!(
        fs::read_dir(&layout_blobs).unwrap().count(),
        0,
        "layout blobs dir should be empty when using --dest-shared-blob-dir"
    );
    let shared_blobs = shared.join("blobs/sha256");
    for (digest, bytes) in [
        (&image.manifest_digest, &image.manifest),
        (&image.config_digest, &image.config),
        (&image.layers[0].0, &image.layers[0].1),
    ] {
        let path = shared_blobs.join(hex(digest));
        assert_eq!(&fs::read(&path).unwrap(), bytes);
    }
    assert!(layout.join("index.json").exists());
    assert!(layout.join("oci-layout").exists());

    // Reading with --src-shared-blob-dir copies back to a normal dir layout.
    let out_dir = tmp.path().join("out");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--src-shared-blob-dir",
        shared.to_str().unwrap(),
        &dest_spec,
        &format!("dir:{}", out_dir.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(out_dir.join("manifest.json")).unwrap(),
        image.manifest
    );
    assert_eq!(
        fs::read(out_dir.join(hex(&image.layers[0].0))).unwrap(),
        image.layers[0].1
    );
    assert_eq!(
        fs::read(out_dir.join(hex(&image.config_digest))).unwrap(),
        image.config
    );

    // Inspect can also resolve blobs from the shared dir.
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--shared-blob-dir",
        shared.to_str().unwrap(),
        &dest_spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(json_stdout(&out)["Digest"], image.manifest_digest);
}

#[tokio::test]
async fn registries_conf_marks_registry_insecure_for_tls_fallback() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"registries-conf", true);
    reg.state.seed(&image, "demo", "latest");
    let url = reg.docker_ref("demo", "latest");

    // Default tls_verify=true against a plain HTTP registry fails.
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        &url,
        &format!("dir:{}", tmp.path().join("no-conf").display()),
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).starts_with("Error: "),
        "stderr: {}",
        stderr(&out)
    );

    let conf = tmp.path().join("registries.conf");
    fs::write(
        &conf,
        format!(
            "[[registry]]\nlocation = \"{}\"\ninsecure = true\n",
            reg.addr
        ),
    )
    .unwrap();
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--registries-conf",
        conf.to_str().unwrap(),
        &url,
        &format!("dir:{}", tmp.path().join("with-conf").display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(tmp.path().join("with-conf/manifest.json")).unwrap(),
        image.manifest
    );
}

#[tokio::test]
async fn tls_details_error_and_valid_minimal_yaml() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"tls-details", true);
    reg.state.seed(&image, "demo", "latest");
    let url = reg.docker_ref("demo", "latest");

    let missing = tmp.path().join("missing-tls-details.yaml");
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--tls-verify=false",
        "--tls-details",
        missing.to_str().unwrap(),
        &url,
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.to_lowercase().contains("tls") || err.contains("reading"),
        "stderr: {err}"
    );
    assert!(
        err.contains("missing-tls-details.yaml"),
        "stderr should mention missing tls-details file: {err}"
    );

    let invalid = tmp.path().join("invalid-tls-details.yaml");
    fs::write(&invalid, "minVersion: [unterminated\n").unwrap();
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--tls-verify=false",
        "--tls-details",
        invalid.to_str().unwrap(),
        &url,
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.to_lowercase().contains("parsing") || err.to_lowercase().contains("yaml"),
        "stderr: {err}"
    );

    let valid = tmp.path().join("tls-details.yaml");
    fs::write(&valid, "minVersion: \"1.2\"\n").unwrap();
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--tls-verify=false",
        "--tls-details",
        valid.to_str().unwrap(),
        &url,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(json_stdout(&out)["Digest"], image.manifest_digest);
}

#[tokio::test]
async fn retry_times_and_retry_delay_retry_manifest_failure() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"retry-flag", true);
    reg.state.seed(&image, "demo", "latest");
    let url = reg.docker_ref("demo", "latest");

    // Without retries, the injected 500 fails the copy.
    reg.state
        .fail_next_path("/v2/demo/manifests/latest", 500, "UNKNOWN");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--src-tls-verify=false",
        &url,
        &format!("dir:{}", tmp.path().join("no-retry").display()),
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).starts_with("Error: "),
        "stderr: {}",
        stderr(&out)
    );

    // With --retry-times 1 and a short --retry-delay the copy succeeds.
    reg.state
        .fail_next_path("/v2/demo/manifests/latest", 500, "UNKNOWN");
    let before = reg.state.requests().len();
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--src-tls-verify=false",
        "--retry-times",
        "1",
        "--retry-delay",
        "1ms",
        &url,
        &format!("dir:{}", tmp.path().join("with-retry").display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(tmp.path().join("with-retry/manifest.json")).unwrap(),
        image.manifest
    );
    let manifest_gets = reg
        .state
        .requests()
        .into_iter()
        .skip(before)
        .filter(|r| r.method == "GET" && r.path == "/v2/demo/manifests/latest")
        .count();
    assert!(
        manifest_gets >= 2,
        "expected a failed manifest GET and a retry, got {manifest_gets}"
    );
}

#[tokio::test]
async fn manifest_digest_sha512_and_invalid_algorithm() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"sha512-inspect", true);
    let oci = tmp.path().join("oci");
    image.write_oci(&oci, Some("tag")).unwrap();
    let spec = format!("oci:{}:tag", oci.display());

    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--manifest-digest",
        "sha512",
        &spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(json_stdout(&out)["Digest"], sha512_digest(&image.manifest));

    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--manifest-digest",
        "md5",
        &spec,
    ])
    .await;
    assert_eq!(code(&out), 1);
    let err = stderr(&out).to_lowercase();
    assert!(
        err.contains("computing manifest digest") || err.contains("digest algorithm"),
        "stderr: {err}"
    );
}

#[tokio::test]
async fn additional_tag_validation_and_accepted_copy_flags() {
    let tmp = tempfile::tempdir().unwrap();
    let (image, src_dir) = fixture_dir(&tmp, "src", b"additional-flags");
    let src_spec = format!("dir:{}", src_dir.display());

    // Untagged additional-tag is rejected.
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--additional-tag",
        "repo/img",
        &src_spec,
        &format!("docker-archive:{}", tmp.path().join("bad.tar").display()),
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("must be a tagged reference"),
        "stderr: {}",
        stderr(&out)
    );

    // Comma-separated additional tags are accepted and stored in RepoTags.
    let archive = tmp.path().join("tags.tar");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--additional-tag",
        "extra/one:v1,extra/two:v2",
        &src_spec,
        &format!("docker-archive:{}:main/img:latest", archive.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let files = read_tar_files(&archive).unwrap();
    let manifest_items = value(&files["manifest.json"]);
    assert_eq!(
        manifest_items[0]["RepoTags"],
        json!([
            "docker.io/main/img:latest",
            "docker.io/extra/one:v1",
            "docker.io/extra/two:v2"
        ])
    );

    // --dest-precompute-digests is accepted for registry pushes.
    let reg = FakeRegistry::start(AuthMode::None).await;
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--dest-tls-verify=false",
        "--dest-precompute-digests",
        &src_spec,
        &reg.docker_ref("precompute/img", "v1"),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        reg.state.manifest("precompute/img", "v1").unwrap().1,
        image.manifest
    );

    // --image-parallel-copies is accepted (local copy still succeeds).
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        "--image-parallel-copies",
        "2",
        &src_spec,
        &format!("dir:{}", tmp.path().join("parallel").display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(tmp.path().join("parallel/manifest.json")).unwrap(),
        image.manifest
    );
}

#[tokio::test]
async fn hidden_global_tls_verify_warns_and_debug_is_accepted() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"tls-verify-warning", true);
    let dir = tmp.path().join("src");
    image.write_dir(&dir).unwrap();
    let spec = format!("dir:{}", dir.display());

    let out = run_async(&["--tls-verify=false", "inspect", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains(
            "WARN[0000] '--tls-verify' is deprecated, please set this on the specific subcommand"
        ),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(json_stdout(&out)["Digest"], image.manifest_digest);

    let out = run_async(&["--debug", "inspect", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(json_stdout(&out)["Digest"], image.manifest_digest);
    let _: Value = value(&fs::read(dir.join("manifest.json")).unwrap());
}
