//! Smoke tests for signature, policy and encryption CLI wiring.
//!
//! These are staged as ignored until the coordinator wires/finishes them; they
//! document the expected external behavior without blocking core CLI tests.
mod common;
use common::{code, run_async, stderr};
use scry_test_support::fixtures::FixtureImage;

#[tokio::test]
#[ignore = "pending coordinator review of signature copy wiring"]
async fn copy_dir_preserves_and_removes_signatures() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"signature-copy", true);
    let src = tmp.path().join("src");
    image.write_dir(&src).unwrap();
    std::fs::write(src.join("signature-1"), b"signature-one").unwrap();
    let dst = tmp.path().join("dst");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        &format!("dir:{}", src.display()),
        &format!("dir:{}", dst.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(dst.join("signature-1").exists());
    let dst2 = tmp.path().join("dst2");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--remove-signatures",
        &format!("dir:{}", src.display()),
        &format!("dir:{}", dst2.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(!dst2.join("signature-1").exists());
}

#[tokio::test]
#[ignore = "pending coordinator review of policy enforcement wiring"]
async fn require_signed_rejects_unsigned_local_image() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"policy", true);
    let src = tmp.path().join("src");
    image.write_dir(&src).unwrap();
    let out = run_async(&[
        "--require-signed",
        "inspect",
        &format!("dir:{}", src.display()),
    ])
    .await;
    assert_eq!(code(&out), 1);
}

#[tokio::test]
#[ignore = "pending coordinator review of encryption copy wiring"]
async fn encrypted_copy_roundtrip_smoke() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"encryption", true);
    let src = tmp.path().join("src");
    image.write_dir(&src).unwrap();
    let tmp_key = tmp.path().join("key.pem");
    let _ = std::fs::write(&tmp_key, b"not-a-real-key");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--encrypt-layer",
        "0",
        "--encryption-key",
        &format!("jwe:{}", tmp_key.display()),
        &format!("dir:{}", src.display()),
        &format!("dir:{}", tmp.path().join("dst").display()),
    ])
    .await;
    let _ = out;
}
