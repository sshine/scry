#![allow(clippy::unwrap_used)]

//! End-to-end CLI tests for `scry sync` trust-policy enforcement.

mod common;

use std::fs;
use std::path::Path;

use common::{code, run_async, stderr};
use scry_core::signing::ImageSignature;
use scry_core::signing::gpg::{KeyRing, generate_gpg_keypair, sign_manifest_with_keyring};
use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::FixtureImage;
use serde_json::{Value, json};

fn write_policy(path: &Path, value: Value) {
    fs::write(path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
}

struct TestKey {
    public_path: std::path::PathBuf,
    ring: KeyRing,
    uid: String,
}

fn make_key(dir: &Path) -> TestKey {
    let uid = "Sync Policy Signer <sync-policy@example.com>";
    let (secret, public) = generate_gpg_keypair(uid, None).unwrap();
    let mut ring = KeyRing::from_bytes(&secret).unwrap();
    ring.merge(KeyRing::from_bytes(&public).unwrap());
    let public_path = dir.join("public.gpg");
    fs::write(&public_path, &public).unwrap();
    TestKey {
        public_path,
        ring,
        uid: uid.to_string(),
    }
}

fn sign_dir_image(image_dir: &Path, image: &FixtureImage, key: &TestKey, reference: &str) {
    let signature =
        sign_manifest_with_keyring(&key.ring, &image.manifest, reference, &key.uid, None).unwrap();
    let blob = ImageSignature::SimpleSigning(signature).to_blob().unwrap();
    fs::write(image_dir.join("signature-1"), blob).unwrap();
}

fn signed_dir_policy(image_dir: &Path, key: &TestKey, reference: &str) -> Value {
    let canonical = fs::canonicalize(image_dir).unwrap();
    json!({
        "default": [{"type": "reject"}],
        "transports": {
            "dir": {
                canonical.to_string_lossy().to_string(): [{
                    "type": "signedBy",
                    "keyType": "GPGKeys",
                    "keyPath": key.public_path.to_string_lossy(),
                    "signedIdentity": {
                        "type": "exactReference",
                        "dockerReference": reference
                    }
                }]
            }
        }
    })
}

fn seed_blobs(registry: &FakeRegistry, image: &FixtureImage) {
    for (digest, bytes) in image.blobs() {
        registry.state.put_blob(&digest, bytes);
    }
}

#[tokio::test]
async fn reject_policy_blocks_unsigned_dir_sync_without_pushing() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"sync-policy-unsigned", false);
    let source_root = tmp.path().join("images");
    image.write_dir(&source_root.join("app:latest")).unwrap();

    let policy_path = tmp.path().join("reject.json");
    write_policy(&policy_path, json!({"default": [{"type": "reject"}]}));

    let destination = format!("{}/mirror", registry.addr);
    let out = run_async(&[
        "sync",
        "--policy",
        policy_path.to_str().unwrap(),
        "--src",
        "dir",
        "--dest",
        "docker",
        "--dest-tls-verify=false",
        source_root.to_str().unwrap(),
        &destination,
    ])
    .await;

    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("Error: "), "stderr: {err}");
    assert!(
        err.contains("Source image rejected"),
        "stderr should mention policy rejection: {err}"
    );
    assert!(
        err.contains("is rejected by policy"),
        "stderr should mention rejected by policy: {err}"
    );
    assert!(
        registry.state.manifest("mirror/app", "latest").is_none(),
        "rejected image must not be pushed"
    );
    assert!(
        registry.state.requests().is_empty(),
        "policy rejection must not contact the destination registry: {:?}",
        registry.state.requests()
    );
}

#[tokio::test]
async fn signed_dir_sync_passes_signed_by_policy_and_require_signed() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"sync-policy-signed", false);
    let source_root = tmp.path().join("images");
    let image_dir = source_root.join("app:latest");
    image.write_dir(&image_dir).unwrap();

    let reference = "testing/sync:latest";
    let key = make_key(tmp.path());
    sign_dir_image(&image_dir, &image, &key, reference);

    let policy_path = tmp.path().join("policy.json");
    write_policy(&policy_path, signed_dir_policy(&image_dir, &key, reference));
    seed_blobs(&registry, &image);

    // A signature-verifying policy configured by keyPath accepts the image.
    let destination = format!("{}/signed", registry.addr);
    let out = run_async(&[
        "sync",
        "--policy",
        policy_path.to_str().unwrap(),
        "--src",
        "dir",
        "--dest",
        "docker",
        "--dest-tls-verify=false",
        source_root.to_str().unwrap(),
        &destination,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("Synced 1 images from 1 sources"),
        "stderr: {}",
        stderr(&out)
    );
    let (media_type, manifest) = registry
        .state
        .manifest("signed/app", "latest")
        .expect("signed copy should push the manifest");
    assert_eq!(media_type, image.manifest_media_type);
    assert_eq!(manifest, image.manifest);

    // --require-signed succeeds because the policy requirement verifies the
    // OpenPGP signature.
    let required_destination = format!("{}/required", registry.addr);
    let out = run_async(&[
        "sync",
        "--policy",
        policy_path.to_str().unwrap(),
        "--require-signed",
        "--src",
        "dir",
        "--dest",
        "docker",
        "--dest-tls-verify=false",
        source_root.to_str().unwrap(),
        &required_destination,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let (_, required_manifest) = registry
        .state
        .manifest("required/app", "latest")
        .expect("--require-signed copy should push the manifest");
    assert_eq!(required_manifest, image.manifest);
}

#[tokio::test]
async fn insecure_policy_bypasses_reject_policy_and_missing_policy_path_is_reported() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"sync-policy-insecure", false);
    let source_root = tmp.path().join("images");
    image.write_dir(&source_root.join("app:latest")).unwrap();
    seed_blobs(&registry, &image);

    let reject_policy = tmp.path().join("reject.json");
    write_policy(&reject_policy, json!({"default": [{"type": "reject"}]}));
    let missing_policy = tmp.path().join("missing-policy.json");

    // Without --insecure-policy, a missing policy file fails before syncing.
    let destination = format!("{}/missing", registry.addr);
    let out = run_async(&[
        "sync",
        "--policy",
        missing_policy.to_str().unwrap(),
        "--src",
        "dir",
        "--dest",
        "docker",
        "--dest-tls-verify=false",
        source_root.to_str().unwrap(),
        &destination,
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("loading trust policy"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(registry.state.requests().is_empty());

    // --insecure-policy bypasses an explicit reject policy.
    let destination = format!("{}/bypass", registry.addr);
    let out = run_async(&[
        "sync",
        "--insecure-policy",
        "--policy",
        reject_policy.to_str().unwrap(),
        "--src",
        "dir",
        "--dest",
        "docker",
        "--dest-tls-verify=false",
        source_root.to_str().unwrap(),
        &destination,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        registry.state.manifest("bypass/app", "latest").unwrap().1,
        image.manifest
    );

    // --insecure-policy does not even load the policy path.
    let out = run_async(&[
        "sync",
        "--insecure-policy",
        "--policy",
        missing_policy.to_str().unwrap(),
        "--dry-run",
        "--src",
        "dir",
        "--dest",
        "docker",
        "--dest-tls-verify=false",
        source_root.to_str().unwrap(),
        &format!("{}/ignored", registry.addr),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("Would have copied image ref 1/1"),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn keep_going_copies_accepted_image_and_reports_policy_rejection() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let accepted = FixtureImage::single("latest", b"sync-policy-accepted", false);
    let rejected = FixtureImage::single("latest", b"sync-policy-rejected", false);
    let source_root = tmp.path().join("images");
    let accepted_dir = source_root.join("accepted:latest");
    accepted.write_dir(&accepted_dir).unwrap();
    rejected
        .write_dir(&source_root.join("rejected:latest"))
        .unwrap();

    let reference = "testing/sync:latest";
    let key = make_key(tmp.path());
    sign_dir_image(&accepted_dir, &accepted, &key, reference);

    let policy_path = tmp.path().join("policy.json");
    write_policy(
        &policy_path,
        signed_dir_policy(&accepted_dir, &key, reference),
    );
    seed_blobs(&registry, &accepted);
    seed_blobs(&registry, &rejected);

    let destination = format!("{}/mirror", registry.addr);
    let out = run_async(&[
        "sync",
        "--policy",
        policy_path.to_str().unwrap(),
        "--keep-going",
        "--src",
        "dir",
        "--dest",
        "docker",
        "--dest-tls-verify=false",
        source_root.to_str().unwrap(),
        &destination,
    ])
    .await;

    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("Synced 1 images from 1 sources"),
        "stderr: {err}"
    );
    assert!(
        err.contains("Error copying ref=") && err.contains("Source image rejected"),
        "stderr should contain the rejected image error: {err}"
    );
    assert!(
        err.contains("rejected:latest"),
        "stderr should identify the rejected source: {err}"
    );
    assert!(
        err.contains("sync failed due to previous reported error(s) for one or more images"),
        "stderr should contain the aggregate failure: {err}"
    );

    let (media_type, manifest) = registry
        .state
        .manifest("mirror/accepted", "latest")
        .expect("accepted image should be copied");
    assert_eq!(media_type, accepted.manifest_media_type);
    assert_eq!(manifest, accepted.manifest);
    assert!(
        registry
            .state
            .manifest("mirror/rejected", "latest")
            .is_none(),
        "rejected image must not be pushed"
    );
}

#[tokio::test]
async fn dry_run_enforces_reject_policy_and_insecure_dry_run_skips_network() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"sync-policy-dry-run", false);
    let source_root = tmp.path().join("images");
    image.write_dir(&source_root.join("app:latest")).unwrap();

    let reject_policy = tmp.path().join("reject.json");
    write_policy(&reject_policy, json!({"default": [{"type": "reject"}]}));

    // Policy enforcement still runs for --dry-run.
    let destination = format!("{}/dry", registry.addr);
    let out = run_async(&[
        "sync",
        "--dry-run",
        "--policy",
        reject_policy.to_str().unwrap(),
        "--src",
        "dir",
        "--dest",
        "docker",
        "--dest-tls-verify=false",
        source_root.to_str().unwrap(),
        &destination,
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("Source image rejected"), "stderr: {err}");
    assert!(err.contains("is rejected by policy"), "stderr: {err}");
    assert!(
        registry.state.requests().is_empty(),
        "rejected dry-run must not contact the destination registry: {:?}",
        registry.state.requests()
    );

    // With an allowing policy, dry-run plans the image without opening the
    // destination network connection or writing anything.
    let out = run_async(&[
        "sync",
        "--dry-run",
        "--insecure-policy",
        "--src",
        "dir",
        "--dest",
        "docker",
        "--dest-tls-verify=false",
        source_root.to_str().unwrap(),
        &destination,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("Would have copied image ref 1/1"),
        "stderr: {err}"
    );
    assert!(
        err.contains("Would have synced 1 images from 1 sources"),
        "stderr: {err}"
    );
    assert!(
        registry.state.requests().is_empty(),
        "insecure dry-run must not contact the destination registry: {:?}",
        registry.state.requests()
    );
    assert!(registry.state.manifest("dry/app", "latest").is_none());
}
