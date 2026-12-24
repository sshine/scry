#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Output;

use assert_cmd::Command;
use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::FixtureImage;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(first >> 2) as usize] as char);
        out.push(TABLE[(((first & 0x03) << 4) | (second >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((second & 0x0f) << 2) | (third >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(third & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

async fn run_scry(home: &Path, command_args: Vec<String>) -> Output {
    let home = home.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut command = Command::cargo_bin("scry").expect("scry binary");
        command
            .env_remove("REGISTRY_AUTH_FILE")
            .env_remove("DOCKER_CONFIG")
            .env(
                "CONTAINERS_POLICY_JSON",
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/insecure-policy.json"
                ),
            )
            .env("HOME", &home)
            .env("XDG_RUNTIME_DIR", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .args(command_args)
            .output()
            .expect("run scry")
    })
    .await
    .expect("join scry invocation")
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The test registry serves plain HTTP. Our registry client probes HTTPS first
/// when TLS verification is disabled; this tiny proxy immediately closes TLS
/// connections (like a real plain-HTTP server would) and forwards HTTP to the
/// test registry.
async fn start_tls_rejecting_proxy(upstream: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let address = listener.local_addr().expect("proxy addr").to_string();
    let upstream = upstream.to_string();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let upstream = upstream.clone();
            tokio::spawn(async move {
                let mut first = [0u8; 4096];
                let read = match client.read(&mut first).await {
                    Ok(0) | Err(_) => return,
                    Ok(read) => read,
                };
                if !first[0].is_ascii_alphabetic() {
                    // TLS ClientHello: close so the client falls back to HTTP.
                    return;
                }
                let Ok(mut server) = tokio::net::TcpStream::connect(&upstream).await else {
                    return;
                };
                if server.write_all(&first[..read]).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    address
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "command failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        stdout_text(output),
        stderr_text(output)
    );
}

#[tokio::test]
async fn docker_to_dir_scoped_digestfile_and_creds() {
    let registry = FakeRegistry::start(AuthMode::Basic {
        username: "user".to_string(),
        password: "pass".to_string(),
    })
    .await;
    let proxy = start_tls_rejecting_proxy(&registry.addr).await;
    let image = FixtureImage::single("good", b"docker-content", true);
    registry.state.seed(&image, "org/img", "good");

    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let destination = temp.path().join("out");
    let digestfile = temp.path().join("digests.txt");

    let output = run_scry(
        home.path(),
        args(&[
            "sync",
            "--append-suffix",
            "",
            "--src",
            "docker",
            "--dest",
            "dir",
            "--src-creds",
            "user:pass",
            "--src-tls-verify=false",
            "--scoped",
            "--digestfile",
            digestfile.to_str().unwrap(),
            &format!("{proxy}/org/img:good"),
            destination.to_str().unwrap(),
        ]),
    )
    .await;
    assert_success(&output);
    assert!(stdout_text(&output).is_empty(), "sync logs go to stderr");

    let stderr = stderr_text(&output);
    let image_dir = destination.join(&proxy).join("org").join("img:good");
    assert!(
        stderr.contains(&format!(
            "Copying image ref 1/1 from=docker://{proxy}/org/img:good to=dir:{}",
            image_dir.display()
        )),
        "stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("Synced 1 images from 1 sources"),
        "stderr:\n{stderr}"
    );

    assert_eq!(
        std::fs::read(image_dir.join("manifest.json")).unwrap(),
        image.manifest
    );
    assert!(image_dir.join("version").is_file());
    assert!(
        image_dir
            .join(image.config_digest.trim_start_matches("sha256:"))
            .is_file()
    );
    for (digest, _) in image.blobs() {
        assert!(
            image_dir
                .join(digest.trim_start_matches("sha256:"))
                .is_file(),
            "missing blob {digest}"
        );
    }

    let digest_contents = std::fs::read_to_string(&digestfile).unwrap();
    assert_eq!(
        digest_contents,
        format!("{} dir:{}\n", image.manifest_digest, image_dir.display())
    );
}

#[tokio::test]
async fn authfile_precedence_uses_src_authfile() {
    let registry = FakeRegistry::start(AuthMode::Basic {
        username: "user".to_string(),
        password: "pass".to_string(),
    })
    .await;
    let proxy = start_tls_rejecting_proxy(&registry.addr).await;
    let image = FixtureImage::single("good", b"authfile-content", true);
    registry.state.seed(&image, "org/img", "good");

    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let destination = temp.path().join("out");
    let shared_auth = temp.path().join("shared-auth.json");
    let src_auth = temp.path().join("src-auth.json");
    let wrong = base64_encode(b"wrong:wrong");
    let right = base64_encode(b"user:pass");
    std::fs::write(
        &shared_auth,
        serde_json::to_vec(&serde_json::json!({
            "auths": { proxy.as_str(): { "auth": wrong } }
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        &src_auth,
        serde_json::to_vec(&serde_json::json!({
            "auths": { proxy.as_str(): { "auth": right } }
        }))
        .unwrap(),
    )
    .unwrap();

    let output = run_scry(
        home.path(),
        args(&[
            "sync",
            "--append-suffix",
            "",
            "--src",
            "docker",
            "--dest",
            "dir",
            "--authfile",
            shared_auth.to_str().unwrap(),
            "--src-authfile",
            src_auth.to_str().unwrap(),
            "--src-tls-verify=false",
            &format!("{proxy}/org/img:good"),
            destination.to_str().unwrap(),
        ]),
    )
    .await;
    assert_success(&output);
    assert!(destination.join("img:good").join("manifest.json").is_file());
    assert!(
        stderr_text(&output).contains("Synced 1 images from 1 sources"),
        "stderr:\n{}",
        stderr_text(&output)
    );
}

#[tokio::test]
async fn dir_to_docker_scoped_append_suffix_and_dest_creds() {
    let registry = FakeRegistry::start(AuthMode::Basic {
        username: "destuser".to_string(),
        password: "destpass".to_string(),
    })
    .await;
    let proxy = start_tls_rejecting_proxy(&registry.addr).await;
    let image = FixtureImage::single("latest", b"dir-content", false);
    // Pre-seed blobs so the destination HEAD check succeeds; the test then
    // exercises manifest upload and auth wiring without relying on the fake
    // registry's HEAD error response framing.
    for (digest, bytes) in image.blobs() {
        registry.state.put_blob(&digest, bytes);
    }

    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let source_root = temp.path().join("source");
    image
        .write_dir(&source_root.join("busybox:latest"))
        .unwrap();

    let output = run_scry(
        home.path(),
        args(&[
            "sync",
            "--src",
            "dir",
            "--dest",
            "docker",
            "--dest-creds",
            "destuser:destpass",
            "--dest-tls-verify=false",
            "--scoped",
            "--append-suffix=-mirror",
            source_root.to_str().unwrap(),
            &format!("{proxy}/mirror"),
        ]),
    )
    .await;
    assert_success(&output);
    let stderr = stderr_text(&output);
    assert!(
        stderr.contains("Copying image ref 1/1"),
        "stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("Synced 1 images from 1 sources"),
        "stderr:\n{stderr}"
    );

    let (media_type, manifest) = registry
        .state
        .manifest("mirror/busybox", "latest-mirror")
        .expect("pushed manifest");
    assert_eq!(media_type, image.manifest_media_type);
    assert_eq!(manifest, image.manifest);
    assert_eq!(
        registry.state.blob(&image.config_digest),
        Some(image.config.clone())
    );
    for (digest, bytes, _) in &image.layers {
        assert_eq!(registry.state.blob(digest), Some(bytes.clone()));
    }
}

#[tokio::test]
async fn yaml_source_regex_semver_explicit_to_dir() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let proxy = start_tls_rejecting_proxy(&registry.addr).await;
    let fixture = FixtureImage::single("tag", b"yaml-content", true);
    for tag in ["v1", "v2", "latest"] {
        registry.state.seed(&fixture, "org/regex", tag);
    }
    for tag in ["1.1.0", "1.2.0", "2.0.0"] {
        registry.state.seed(&fixture, "org/semver", tag);
    }
    registry.state.seed(&fixture, "org/explicit", "one");

    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let yaml_path = temp.path().join("sync.yaml");
    let destination = temp.path().join("out");
    let yaml = format!(
        r#"
"{proxy}":
  tls-verify: false
  images:
    org/explicit:
      - one
  images-by-tag-regex:
    org/regex: "^v[0-9]+$"
  images-by-semver:
    org/semver: ">= 2.0.0"
"#
    );
    std::fs::write(&yaml_path, yaml).unwrap();

    let output = run_scry(
        home.path(),
        args(&[
            "sync",
            "--append-suffix",
            "",
            "--src",
            "yaml",
            "--dest",
            "dir",
            yaml_path.to_str().unwrap(),
            destination.to_str().unwrap(),
        ]),
    )
    .await;
    assert_success(&output);
    let stderr = stderr_text(&output);
    assert!(
        stderr.contains("Synced 4 images from 3 sources"),
        "stderr:\n{stderr}"
    );

    for dir in ["explicit:one", "regex:v1", "regex:v2", "semver:2.0.0"] {
        assert!(
            destination.join(dir).join("manifest.json").is_file(),
            "missing destination {dir}\ndirs: {:#?}",
            std::fs::read_dir(&destination)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>()
        );
    }
    assert!(!destination.join("regex:latest").exists());
    assert!(!destination.join("semver:1.2.0").exists());
}

#[tokio::test]
async fn dry_run_prints_plan_and_skips_digestfile() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let destination = temp.path().join("out");
    let digestfile = temp.path().join("digests.txt");

    let output = run_scry(
        home.path(),
        args(&[
            "sync",
            "--append-suffix",
            "",
            "--dry-run",
            "--src",
            "docker",
            "--dest",
            "dir",
            "--scoped",
            "--digestfile",
            digestfile.to_str().unwrap(),
            "quay.io/libpod/busybox:latest",
            destination.to_str().unwrap(),
        ]),
    )
    .await;
    assert_success(&output);
    assert!(stdout_text(&output).is_empty());
    let stderr = stderr_text(&output);
    assert!(
        stderr.contains(&format!(
            "Would have copied image ref 1/1 from=docker://quay.io/libpod/busybox:latest to=dir:{}/quay.io/libpod/busybox:latest",
            destination.display()
        )),
        "stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("Would have synced 1 images from 1 sources"),
        "stderr:\n{stderr}"
    );
    assert!(!digestfile.exists());
    assert!(
        !destination
            .join("quay.io/libpod/busybox:latest/manifest.json")
            .exists()
    );
}

#[tokio::test]
async fn keep_going_prints_errors_and_returns_aggregate_failure() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let proxy = start_tls_rejecting_proxy(&registry.addr).await;
    let fixture = FixtureImage::single("good", b"keep-going", true);
    registry.state.seed(&fixture, "org/img", "good");

    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let yaml_path = temp.path().join("sync.yaml");
    let destination = temp.path().join("out");
    std::fs::write(
        &yaml_path,
        format!(
            "\"{proxy}\":\n  tls-verify: false\n  images:\n    org/img:\n      - good\n      - bad\n"
        ),
    )
    .unwrap();

    let output = run_scry(
        home.path(),
        args(&[
            "sync",
            "--append-suffix",
            "",
            "--keep-going",
            "--src",
            "yaml",
            "--dest",
            "dir",
            yaml_path.to_str().unwrap(),
            destination.to_str().unwrap(),
        ]),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout_text(&output).is_empty());
    let stderr = stderr_text(&output);
    assert!(
        stderr.contains("Synced 1 images from 1 sources"),
        "stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("Error copying ref=") && stderr.contains("bad"),
        "stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("sync failed due to previous reported error(s) for one or more images"),
        "stderr:\n{stderr}"
    );
    assert!(destination.join("img:good").join("manifest.json").is_file());
    assert!(!destination.join("img:bad").join("manifest.json").exists());
}

#[tokio::test]
async fn missing_image_exits_with_code_two_without_keep_going() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let proxy = start_tls_rejecting_proxy(&registry.addr).await;
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let yaml_path = temp.path().join("sync.yaml");
    let destination = temp.path().join("out");
    std::fs::write(
        &yaml_path,
        format!("\"{proxy}\":\n  tls-verify: false\n  images:\n    org/img:\n      - missing\n"),
    )
    .unwrap();

    let output = run_scry(
        home.path(),
        args(&[
            "sync",
            "--append-suffix",
            "",
            "--src",
            "yaml",
            "--dest",
            "dir",
            yaml_path.to_str().unwrap(),
            destination.to_str().unwrap(),
        ]),
    )
    .await;
    assert_eq!(output.status.code(), Some(2));
    let stderr = stderr_text(&output);
    assert!(stderr.contains("manifest unknown"), "stderr:\n{stderr}");
    assert!(stderr.contains("Error:"), "stderr:\n{stderr}");
}

#[tokio::test]
async fn rejects_dir_to_dir_missing_args_and_invalid_transports() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let source = temp.path().join("src");
    let destination = temp.path().join("dst");

    let output = run_scry(home.path(), args(&["sync", "--append-suffix", ""])).await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).contains("exactly two arguments expected"),
        "stderr:\n{}",
        stderr_text(&output)
    );

    let output = run_scry(
        home.path(),
        args(&[
            "sync",
            "--append-suffix",
            "",
            "--src",
            "dir",
            "--dest",
            "dir",
            source.to_str().unwrap(),
            destination.to_str().unwrap(),
        ]),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output)
            .contains("sync from 'dir' to 'dir' not implemented, consider using rsync instead"),
        "stderr:\n{}",
        stderr_text(&output)
    );

    let output = run_scry(
        home.path(),
        args(&[
            "sync",
            "--append-suffix",
            "",
            "--src",
            "bogus",
            "--dest",
            "dir",
            "a",
            "b",
        ]),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).contains("\"bogus\" is not a valid source transport"),
        "stderr:\n{}",
        stderr_text(&output)
    );

    let output = run_scry(
        home.path(),
        args(&["sync", "--append-suffix", "", "a", "b"]),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).contains("a source transport must be specified"),
        "stderr:\n{}",
        stderr_text(&output)
    );

    let output = run_scry(
        home.path(),
        args(&["sync", "--append-suffix", "", "--src", "dir", "a", "b"]),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).contains("a destination transport must be specified"),
        "stderr:\n{}",
        stderr_text(&output)
    );

    let output = run_scry(
        home.path(),
        args(&[
            "sync",
            "--append-suffix",
            "",
            "--src",
            "dir",
            "--dest",
            "docker",
            "--format",
            "bogus",
            "a",
            "b",
        ]),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr_text(&output).contains("unknown format \"bogus\""),
        "stderr:\n{}",
        stderr_text(&output)
    );
}
