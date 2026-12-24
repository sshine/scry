#![allow(clippy::unwrap_used)]

mod common;

use common::{assert_success, code, json_stdout, run_async, stderr, stdout};
use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::FixtureImage;

fn seed_blobs(registry: &FakeRegistry, image: &FixtureImage) {
    for (digest, bytes) in image.blobs() {
        registry.state.put_blob(&digest, bytes);
    }
}

async fn assert_help_flags(command: &str, flags: &[&str]) {
    let args = if command == "--root" {
        vec!["--help"]
    } else if command == "--help-command" {
        vec!["help"]
    } else {
        vec![command, "--help"]
    };
    let out = run_async(&args).await;
    assert_success(&out);
    let help = stdout(&out);
    for flag in flags {
        assert!(
            help.contains(flag),
            "{command} --help missing {flag}:\n{help}"
        );
    }
}

#[tokio::test]
async fn root_help_and_help_subcommand_cover_public_commands() {
    for command in [
        "copy",
        "delete",
        "generate-sigstore-key",
        "help",
        "inspect",
        "list-tags",
        "login",
        "logout",
        "manifest-digest",
        "standalone-sign",
        "standalone-verify",
        "sync",
    ] {
        assert_help_flags("--root", &[command]).await;
    }
    assert_help_flags(
        "--root",
        &[
            "-v, --version",
            "-h, --help",
            "--command-timeout",
            "--debug",
            "--insecure-policy",
            "--override-arch",
            "--override-os",
            "--override-variant",
            "--policy",
            "--registries.d",
            "--require-signed",
            "--tls-details",
            "--tmpdir",
            "--user-agent-prefix",
        ],
    )
    .await;

    let root_help = run_async(&["--help"]).await;
    let help_command = run_async(&["help"]).await;
    assert_success(&help_command);
    assert_eq!(stdout(&help_command), stdout(&root_help));

    let help_copy = run_async(&["help", "copy"]).await;
    let copy_help = run_async(&["copy", "--help"]).await;
    assert_success(&help_copy);
    assert_eq!(stdout(&help_copy), stdout(&copy_help));

    for hidden in [
        "layers",
        "untrusted-signature-dump-without-verification",
        "experimental-image-proxy",
    ] {
        assert_help_flags(hidden, &["-h, --help"]).await;
    }
}

#[tokio::test]
async fn public_command_help_keeps_skopeo_flag_surface() {
    let copy_flags = [
        "-a, --all",
        "-f, --format",
        "-q, --quiet",
        "--additional-tag",
        "--authfile",
        "--decryption-key",
        "--dest-authfile",
        "--dest-cert-dir",
        "--dest-compress",
        "--dest-compress-format",
        "--dest-compress-level",
        "--dest-creds",
        "--dest-daemon-host",
        "--dest-decompress",
        "--dest-force-compress-format",
        "--dest-no-creds",
        "--dest-oci-accept-uncompressed-layers",
        "--dest-password",
        "--dest-precompute-digests",
        "--dest-registry-token",
        "--dest-shared-blob-dir",
        "--dest-tls-verify",
        "--dest-username",
        "--digestfile",
        "--download-foreign-layers",
        "--encrypt-layer",
        "--encryption-key",
        "--image-parallel-copies",
        "--multi-arch",
        "--preserve-digests",
        "--remove-list-signatures",
        "--remove-signatures",
        "--retry-delay",
        "--retry-times",
        "--sign-by",
        "--sign-by-sigstore",
        "--sign-by-sigstore-private-key",
        "--sign-by-sq-fingerprint",
        "--sign-identity",
        "--sign-passphrase-file",
        "--src-authfile",
        "--src-cert-dir",
        "--src-creds",
        "--src-daemon-host",
        "--src-no-creds",
        "--src-password",
        "--src-registry-token",
        "--src-shared-blob-dir",
        "--src-tls-verify",
        "--src-username",
        "--strip-removed-platforms",
    ];
    assert_help_flags("copy", &copy_flags).await;

    let image_flags = [
        "--authfile",
        "--cert-dir",
        "--creds",
        "--daemon-host",
        "--no-creds",
        "--password",
        "--registry-token",
        "--shared-blob-dir",
        "--tls-verify",
        "--username",
    ];
    assert_help_flags("delete", &image_flags).await;
    assert_help_flags("delete", &["--retry-delay", "--retry-times"]).await;
    assert_help_flags("layers", &image_flags).await;
    assert_help_flags("layers", &["--retry-delay", "--retry-times"]).await;
    assert_help_flags("experimental-image-proxy", &image_flags).await;

    assert_help_flags(
        "inspect",
        &[
            "--config",
            "-f, --format",
            "--manifest-digest",
            "-n, --no-tags",
            "--raw",
        ],
    )
    .await;
    assert_help_flags(
        "list-tags",
        &[
            "--authfile",
            "--cert-dir",
            "--creds",
            "--no-creds",
            "--tls-verify",
        ],
    )
    .await;
    assert_help_flags(
        "login",
        &[
            "--authfile",
            "--cert-dir",
            "--compat-auth-file",
            "--get-login",
            "-p, --password",
            "--password-stdin",
            "--tls-verify",
            "-u, --username",
            "-v, --verbose",
        ],
    )
    .await;
    assert_help_flags(
        "logout",
        &[
            "-a, --all",
            "--authfile",
            "--compat-auth-file",
            "--tls-verify",
        ],
    )
    .await;
    assert_help_flags("manifest-digest", &["-h, --help"]).await;
    assert_help_flags("standalone-sign", &["-o, --output", "--passphrase-file"]).await;
    assert_help_flags("standalone-verify", &["--public-key-file"]).await;
    assert_help_flags(
        "generate-sigstore-key",
        &["--output-prefix", "--passphrase-file"],
    )
    .await;
    assert_help_flags(
        "sync",
        &[
            "-a, --all",
            "--append-suffix",
            "-d, --dest",
            "--dest-authfile",
            "--dest-cert-dir",
            "--dest-creds",
            "--dest-no-creds",
            "--dest-password",
            "--dest-registry-token",
            "--dest-tls-verify",
            "--dest-username",
            "--digestfile",
            "--download-foreign-layers",
            "--dry-run",
            "-f, --format",
            "--keep-going",
            "--preserve-digests",
            "--remove-list-signatures",
            "--remove-signatures",
            "--retry-delay",
            "--retry-times",
            "--scoped",
            "--sign-by",
            "--sign-by-sigstore",
            "--sign-by-sigstore-private-key",
            "--sign-by-sq-fingerprint",
            "--sign-passphrase-file",
            "-s, --src",
            "--src-authfile",
            "--src-cert-dir",
            "--src-creds",
            "--src-no-creds",
            "--src-password",
            "--src-registry-token",
            "--src-tls-verify",
            "--src-username",
        ],
    )
    .await;
}

#[tokio::test]
async fn hidden_compatibility_flags_parse_and_apply_tls_verify() {
    // Root hidden --tls-verify must affect subcommand TLS defaults.
    let registry = FakeRegistry::start(AuthMode::None).await;
    let image = FixtureImage::single("latest", b"hidden-root-tls", false);
    registry.state.seed(&image, "demo", "latest");
    let url = registry.docker_ref("demo", "latest");
    let out = run_async(&["--insecure-policy", "--tls-verify=false", "inspect", &url]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out)
            .contains("'--tls-verify' is deprecated, please set this on the specific subcommand"),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(json_stdout(&out)["Digest"], image.manifest_digest);

    // Hidden root --registries-conf is accepted.
    let out = run_async(&["--registries-conf=/dev/null", "inspect", "--help"]).await;
    assert_success(&out);

    // Copy accepts hidden --screds/--dcreds and hidden --tls-verify; the
    // latter applies to the destination when no --dest-tls-verify is set.
    let registry = FakeRegistry::start(AuthMode::Basic {
        username: "user".to_string(),
        password: "pass".to_string(),
    })
    .await;
    let image = FixtureImage::single("latest", b"hidden-copy-flags", false);
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("src");
    image.write_dir(&source).unwrap();
    seed_blobs(&registry, &image);
    let destination = registry.docker_ref("mirror", "latest");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--tls-verify=false",
        "--screds=user:pass",
        "--dcreds=user:pass",
        &format!("dir:{}", source.display()),
        &destination,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains(
            "'--tls-verify' is deprecated, instead use: --src-tls-verify, --dest-tls-verify"
        ),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(
        registry.state.manifest("mirror", "latest").unwrap().1,
        image.manifest
    );

    // Hidden --screds authenticates a Docker source as well.
    let download_dir = tmp.path().join("pulled");
    let source_url = registry.docker_ref("mirror", "latest");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--tls-verify=false",
        "--screds=user:pass",
        &source_url,
        &format!("dir:{}", download_dir.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        std::fs::read(download_dir.join("manifest.json")).unwrap(),
        image.manifest
    );

    // Sync accepts the same hidden compatibility flags and applies TLS
    // verification fallback to its Docker destination.
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"hidden-sync-flags", false);
    let source_root = tmp.path().join("images");
    image.write_dir(&source_root.join("app:latest")).unwrap();
    seed_blobs(&registry, &image);
    let sync_destination = format!("{}/synced", registry.addr);
    let out = run_async(&[
        "sync",
        "--insecure-policy",
        "--tls-verify=false",
        "--screds=user:pass",
        "--dcreds=user:pass",
        "--src",
        "dir",
        "--dest",
        "docker",
        source_root.to_str().unwrap(),
        &sync_destination,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains(
            "'--tls-verify' is deprecated, instead use: --src-tls-verify, --dest-tls-verify"
        ),
        "stderr: {}",
        stderr(&out)
    );
    assert_eq!(
        registry.state.manifest("synced/app", "latest").unwrap().1,
        image.manifest
    );
}
