#![allow(clippy::unwrap_used)]

//! End-to-end CLI tests for signing, verification, policy enforcement and
//! layer encryption/decryption.
mod common;

use std::fs;
use std::path::PathBuf;

use common::{code, json_stdout, run_async, run_async_env, stderr, stdout};
use scry_core::signing::gpg::{KeyRing, generate_gpg_keypair, sign_manifest_with_keyring};
use scry_test_support::fixtures::{FixtureImage, value};
use serde_json::{Value, json};

struct KeyEnv {
    home: tempfile::TempDir,
    public_path: PathBuf,
    secret_path: PathBuf,
    fingerprint: String,
    ring: KeyRing,
}

fn make_key_env(uid: &str, passphrase: Option<&str>) -> KeyEnv {
    let (secret, public) = generate_gpg_keypair(uid, passphrase).expect("generate keypair");
    let home = tempfile::tempdir().expect("temp gnupg home");
    fs::write(home.path().join("pubring.gpg"), &public).unwrap();
    fs::write(home.path().join("secring.gpg"), &secret).unwrap();
    let public_path = home.path().join("public.gpg");
    let secret_path = home.path().join("secret.gpg");
    fs::write(&public_path, &public).unwrap();
    fs::write(&secret_path, &secret).unwrap();
    let ring = KeyRing::from_bytes(&secret).expect("parse secret keyring");
    let fingerprint = ring
        .public_fingerprints()
        .into_iter()
        .next()
        .expect("fingerprint");
    KeyEnv {
        home,
        public_path,
        secret_path,
        fingerprint,
        ring,
    }
}

#[tokio::test]
async fn standalone_sign_verify_untrusted_dump_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"standalone-signing", true);
    let manifest_path = tmp.path().join("manifest.json");
    fs::write(&manifest_path, &image.manifest).unwrap();
    let signature_path = tmp.path().join("signature");
    let keys = make_key_env("Scry Test <scry@example.com>", None);
    let home = keys.home.path().to_string_lossy().to_string();
    let manifest_s = manifest_path.to_str().unwrap();
    let sig_s = signature_path.to_str().unwrap();
    let public_s = keys.public_path.to_str().unwrap();
    let reference = "docker.io/library/demo:latest";

    let out = run_async_env(
        &[
            "standalone-sign",
            "-o",
            sig_s,
            manifest_s,
            reference,
            &keys.fingerprint,
        ],
        &[("GNUPGHOME", &home)],
    )
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(signature_path.exists());
    let signature = fs::read(&signature_path).unwrap();
    assert!(!signature.is_empty());
    assert!(stderr(&out).is_empty());

    // Untrusted inspection reports payload metadata without verification.
    let out = run_async(&["untrusted-signature-dump-without-verification", sig_s]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let info = json_stdout(&out);
    assert_eq!(info["UntrustedDockerManifestDigest"], image.manifest_digest);
    assert_eq!(info["UntrustedDockerReference"], reference);
    assert!(
        info["UntrustedShortKeyIdentifier"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(
        info["UntrustedCreatorID"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "creator: {}",
        info["UntrustedCreatorID"]
    );
    assert!(
        info["UntrustedTimestamp"].is_string(),
        "timestamp: {}",
        info["UntrustedTimestamp"]
    );

    // Verify using an explicit public-key file.
    let out = run_async(&[
        "standalone-verify",
        "--public-key-file",
        public_s,
        manifest_s,
        reference,
        &keys.fingerprint,
        sig_s,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.starts_with(&format!(
            "Signature verified using fingerprint {}, digest {}",
            keys.fingerprint, image.manifest_digest
        )),
        "stdout: {text}"
    );

    // Verify using the GNUPGHOME keyring instead of --public-key-file.
    let out = run_async_env(
        &[
            "standalone-verify",
            manifest_s,
            reference,
            &keys.fingerprint,
            sig_s,
        ],
        &[("GNUPGHOME", &home)],
    )
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains(&keys.fingerprint));

    // Wrong fingerprint is rejected.
    let wrong = "0000000000000000000000000000000000000000";
    let out = run_async(&[
        "standalone-verify",
        "--public-key-file",
        public_s,
        manifest_s,
        reference,
        wrong,
        sig_s,
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).starts_with("Error: "),
        "stderr: {}",
        stderr(&out)
    );

    // Wrong Docker reference is rejected.
    let out = run_async(&[
        "standalone-verify",
        "--public-key-file",
        public_s,
        manifest_s,
        "docker.io/library/other:latest",
        &keys.fingerprint,
        sig_s,
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("does not match") || stderr(&out).contains("verifying signature"),
        "stderr: {}",
        stderr(&out)
    );

    // Tampered manifest is rejected.
    let tampered = tmp.path().join("tampered.json");
    let mut bad_manifest = image.manifest.clone();
    bad_manifest.extend_from_slice(b" ");
    fs::write(&tampered, bad_manifest).unwrap();
    let out = run_async(&[
        "standalone-verify",
        "--public-key-file",
        public_s,
        tampered.to_str().unwrap(),
        reference,
        &keys.fingerprint,
        sig_s,
    ])
    .await;
    assert_eq!(code(&out), 1);
}

#[tokio::test]
async fn standalone_sign_verify_errors_and_arity() {
    let tmp = tempfile::tempdir().unwrap();
    let keys = make_key_env("Scry Errors <scry-errors@example.com>", None);
    let manifest_path = tmp.path().join("manifest.json");
    fs::write(&manifest_path, b"{\"schemaVersion\":2}").unwrap();
    let home = keys.home.path().to_string_lossy().to_string();

    let out = run_async_env(
        &[
            "standalone-sign",
            "-o",
            tmp.path().join("sig").to_str().unwrap(),
            manifest_path.to_str().unwrap(),
            "docker.io/library/demo:latest",
            "0000000000000000000000000000000000000000",
        ],
        &[("GNUPGHOME", &home)],
    )
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("creating signature"),
        "stderr: {}",
        stderr(&out)
    );

    for (args, expected) in [
        (vec!["standalone-sign"], "exactly three arguments expected"),
        (
            vec!["standalone-sign", "a", "b", "c", "d"],
            "exactly three arguments expected",
        ),
        (vec!["standalone-verify"], "exactly four arguments expected"),
        (
            vec!["untrusted-signature-dump-without-verification", "a", "b"],
            "exactly one argument expected",
        ),
    ] {
        let out = run_async(&args).await;
        assert_eq!(code(&out), 1, "args={args:?}");
        let err = stderr(&out);
        assert!(err.contains(expected), "args={args:?} stderr: {err}");
        assert!(
            err.contains("Usage:") && err.contains("Options:"),
            "args={args:?} should print help on stderr: {err}"
        );
    }

    let invalid = tmp.path().join("not-a-signature");
    fs::write(&invalid, b"definitely not pgp").unwrap();
    let out = run_async(&[
        "untrusted-signature-dump-without-verification",
        invalid.to_str().unwrap(),
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("decoding untrusted signature"),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn copy_sign_by_writes_verifiable_signature() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"copy-signing", true);
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    image.write_dir(&src).unwrap();
    let keys = make_key_env("Scry Copy <scry-copy@example.com>", None);
    let home = keys.home.path().to_string_lossy().to_string();
    let identity = "docker.io/library/signed-demo:latest";

    let out = run_async_env(
        &[
            "copy",
            "--insecure-policy",
            "--sign-by",
            &keys.fingerprint,
            "--sign-identity",
            identity,
            &format!("dir:{}", src.display()),
            &format!("dir:{}", dst.display()),
        ],
        &[("GNUPGHOME", &home)],
    )
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("Copying blob"), "stdout: {text}");
    assert!(text.contains("Storing signatures"), "stdout: {text}");
    let sig_path = dst.join("signature-1");
    assert!(
        sig_path.exists(),
        "signature-1 should be written by copy --sign-by"
    );
    let signature = fs::read(&sig_path).unwrap();
    assert!(!signature.is_empty());
    let manifest_bytes = fs::read(dst.join("manifest.json")).unwrap();
    assert_eq!(manifest_bytes, image.manifest);

    // The copied signature verifies against the destination manifest.
    let out = run_async(&[
        "standalone-verify",
        "--public-key-file",
        keys.public_path.to_str().unwrap(),
        dst.join("manifest.json").to_str().unwrap(),
        identity,
        &keys.fingerprint,
        sig_path.to_str().unwrap(),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));

    // Copying a signed source preserves the signature; --remove-signatures drops it.
    let dst_preserve = tmp.path().join("dst-preserve");
    let out = run_async_env(
        &[
            "copy",
            "--insecure-policy",
            &format!("dir:{}", dst.display()),
            &format!("dir:{}", dst_preserve.display()),
        ],
        &[("GNUPGHOME", &home)],
    )
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(dst_preserve.join("signature-1")).unwrap(),
        signature
    );
    assert!(stdout(&out).contains("Storing signatures"));

    let dst_removed = tmp.path().join("dst-removed");
    let out = run_async_env(
        &[
            "copy",
            "--insecure-policy",
            "--remove-signatures",
            &format!("dir:{}", dst.display()),
            &format!("dir:{}", dst_removed.display()),
        ],
        &[("GNUPGHOME", &home)],
    )
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(!dst_removed.join("signature-1").exists());
    assert!(!stdout(&out).contains("Storing signatures"));
}

#[tokio::test]
async fn copy_policy_dir_reject_accept_and_require_signed() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"policy-dir", true);
    let src = tmp.path().join("src");
    image.write_dir(&src).unwrap();
    let src_spec = format!("dir:{}", src.display());

    let reject_policy = tmp.path().join("reject.json");
    fs::write(&reject_policy, r#"{"default":[{"type":"reject"}]}"#).unwrap();
    let out = run_async(&[
        "copy",
        "--policy",
        reject_policy.to_str().unwrap(),
        &src_spec,
        &format!("dir:{}", tmp.path().join("rejected").display()),
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("Source image rejected"), "stderr: {err}");
    assert!(err.contains("rejected by policy"), "stderr: {err}");
    assert!(!tmp.path().join("rejected").exists());

    let accept_policy = tmp.path().join("accept.json");
    fs::write(
        &accept_policy,
        r#"{"default":[{"type":"insecureAcceptAnything"}]}"#,
    )
    .unwrap();
    let out = run_async(&[
        "copy",
        "--policy",
        accept_policy.to_str().unwrap(),
        &src_spec,
        &format!("dir:{}", tmp.path().join("accepted").display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(tmp.path().join("accepted").join("manifest.json")).unwrap(),
        image.manifest
    );

    // --require-signed requires a signature-verifying policy requirement.
    let out = run_async(&[
        "copy",
        "--require-signed",
        "--policy",
        accept_policy.to_str().unwrap(),
        &src_spec,
        &format!("dir:{}", tmp.path().join("require-signed").display()),
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("Source image rejected")
            && stderr(&out).to_ascii_lowercase().contains("signature"),
        "stderr: {}",
        stderr(&out)
    );

    let out = run_async(&[
        "copy",
        "--policy",
        tmp.path().join("missing-policy.json").to_str().unwrap(),
        &src_spec,
        &format!("dir:{}", tmp.path().join("missing-policy-out").display()),
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("loading trust policy"),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn copy_policy_signed_by_docker_registry_lookaside() {
    let reg = scry_test_support::fake_registry::FakeRegistry::start(
        scry_test_support::fake_registry::AuthMode::None,
    )
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"policy-docker", true);
    reg.state.seed(&image, "demo", "latest");
    let keys = make_key_env("Scry Policy <scry-policy@example.com>", None);
    let other_keys = make_key_env("Other <other@example.com>", None);
    let reference = format!("{}/demo:latest", reg.addr);
    let manifest_ref = format!("{}/demo:latest", reg.addr);
    let signature = sign_manifest_with_keyring(
        &keys.ring,
        &image.manifest,
        &manifest_ref,
        &keys.fingerprint,
        None,
    )
    .unwrap();

    let sig_root = tmp.path().join("sigstore");
    let registries_d = tmp.path().join("registries.d");
    fs::create_dir_all(&registries_d).unwrap();
    let yaml = format!(
        "default-docker:\n  lookaside: file://{}\n",
        sig_root.display()
    );
    fs::write(registries_d.join("default.yaml"), &yaml).unwrap();
    let config = scry_core::config::RegistriesDConfig::parse_yaml(&yaml).unwrap();
    let url = config
        .signature_storage_url(&reference, &image.manifest_digest, 0, false)
        .unwrap();
    let sig_path = PathBuf::from(url.strip_prefix("file://").unwrap());
    fs::create_dir_all(sig_path.parent().unwrap()).unwrap();
    fs::write(&sig_path, &signature).unwrap();

    let policy_path = tmp.path().join("policy.json");
    let policy = json!({
        "default": [{"type": "reject"}],
        "transports": {
            "docker": {
                reference.clone(): [{
                    "type": "signedBy",
                    "keyType": "GPGKeys",
                    "keyPath": keys.public_path.to_string_lossy(),
                    "signedIdentity": {"type": "matchRepoDigestOrExact"}
                }]
            }
        }
    });
    fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();

    let src = format!("docker://{}", reference);
    let dst_dir = tmp.path().join("accepted");
    let out = run_async(&[
        "copy",
        "--policy",
        policy_path.to_str().unwrap(),
        "--registries.d",
        registries_d.to_str().unwrap(),
        "--src-tls-verify=false",
        &src,
        &format!("dir:{}", dst_dir.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(dst_dir.join("manifest.json")).unwrap(),
        image.manifest
    );

    // The same policy also satisfies --require-signed.
    let out = run_async(&[
        "copy",
        "--policy",
        policy_path.to_str().unwrap(),
        "--require-signed",
        "--registries.d",
        registries_d.to_str().unwrap(),
        "--src-tls-verify=false",
        &src,
        &format!("dir:{}", tmp.path().join("required").display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));

    // A different trusted key rejects the signature.
    let wrong_policy_path = tmp.path().join("wrong-policy.json");
    let wrong_policy = json!({
        "default": [{"type": "reject"}],
        "transports": {
            "docker": {
                reference.clone(): [{
                    "type": "signedBy",
                    "keyType": "GPGKeys",
                    "keyPath": other_keys.public_path.to_string_lossy(),
                    "signedIdentity": {"type": "matchRepoDigestOrExact"}
                }]
            }
        }
    });
    fs::write(
        &wrong_policy_path,
        serde_json::to_vec_pretty(&wrong_policy).unwrap(),
    )
    .unwrap();
    let out = run_async(&[
        "copy",
        "--policy",
        wrong_policy_path.to_str().unwrap(),
        "--registries.d",
        registries_d.to_str().unwrap(),
        "--src-tls-verify=false",
        &src,
        &format!("dir:{}", tmp.path().join("wrong-key").display()),
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("Source image rejected"),
        "stderr: {}",
        stderr(&out)
    );

    // Missing lookaside signatures are rejected with a clear message.
    let empty_registries_d = tmp.path().join("empty-registries.d");
    let empty_sig_root = tmp.path().join("empty-sigstore");
    fs::create_dir_all(&empty_registries_d).unwrap();
    fs::write(
        empty_registries_d.join("default.yaml"),
        format!(
            "default-docker:\n  lookaside: file://{}\n",
            empty_sig_root.display()
        ),
    )
    .unwrap();
    let out = run_async(&[
        "copy",
        "--policy",
        policy_path.to_str().unwrap(),
        "--registries.d",
        empty_registries_d.to_str().unwrap(),
        "--src-tls-verify=false",
        &src,
        &format!("dir:{}", tmp.path().join("no-sig").display()),
    ])
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("Source image rejected"),
        "stderr: {}",
        stderr(&out)
    );
    let _ = other_keys.secret_path.as_path();
}

#[tokio::test]
async fn copy_pgp_encrypt_and_decrypt_layer_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"pgp-encryption", true);
    let src = tmp.path().join("src");
    let enc = tmp.path().join("enc");
    let dec = tmp.path().join("dec");
    image.write_dir(&src).unwrap();
    let keys = make_key_env("Scry Encrypt <scry-encrypt@example.com>", None);
    let home = keys.home.path().to_string_lossy().to_string();

    let out = run_async_env(
        &[
            "copy",
            "--insecure-policy",
            "--encryption-key",
            "pgp:scry-encrypt@example.com",
            "--encrypt-layer",
            "-1",
            &format!("dir:{}", src.display()),
            &format!("dir:{}", enc.display()),
        ],
        &[("GNUPGHOME", &home)],
    )
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let enc_manifest: Value = value(&fs::read(enc.join("manifest.json")).unwrap());
    let enc_layer = &enc_manifest["layers"][0];
    let enc_media_type = enc_layer["mediaType"].as_str().unwrap();
    assert!(
        enc_media_type.ends_with("+encrypted"),
        "encrypted layer mediaType: {enc_media_type}"
    );
    assert_ne!(enc_layer["digest"], image.layers[0].0);
    let enc_digest = enc_layer["digest"].as_str().unwrap();
    let enc_hex = enc_digest.strip_prefix("sha256:").unwrap();
    let enc_blob = fs::read(enc.join(enc_hex)).unwrap();
    assert_eq!(enc_blob.len() as i64, enc_layer["size"].as_i64().unwrap());
    assert_eq!(
        scry_test_support::fixtures::sha256_digest(&enc_blob),
        enc_digest
    );
    let annotations = enc_layer["annotations"].as_object().unwrap();
    assert!(
        annotations
            .get("org.opencontainers.image.enc.keys.pgp")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty()),
        "expected PGP key annotations: {annotations:?}"
    );
    // The config rootfs diff_ids remain the original uncompressed digest.
    let cfg_bytes = fs::read(
        enc.join(
            enc_manifest["config"]["digest"]
                .as_str()
                .unwrap()
                .strip_prefix("sha256:")
                .unwrap(),
        ),
    )
    .unwrap();
    let cfg = value(&cfg_bytes);
    assert_eq!(
        cfg["rootfs"]["diff_ids"][0],
        image.uncompressed_layers()[0].0
    );

    // Decrypt the encrypted image back to a plain dir layout.
    let out = run_async_env(
        &[
            "copy",
            "--insecure-policy",
            "--decryption-key",
            keys.secret_path.to_str().unwrap(),
            &format!("dir:{}", enc.display()),
            &format!("dir:{}", dec.display()),
        ],
        &[("GNUPGHOME", &home)],
    )
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let dec_manifest: Value = value(&fs::read(dec.join("manifest.json")).unwrap());
    let dec_layer = &dec_manifest["layers"][0];
    assert_eq!(dec_layer["mediaType"], image.layers[0].2);
    assert_eq!(dec_layer["digest"], image.layers[0].0);
    assert_eq!(dec_layer["size"], image.layers[0].1.len() as i64);
    let dec_hex = image.layers[0].0.strip_prefix("sha256:").unwrap();
    assert_eq!(fs::read(dec.join(dec_hex)).unwrap(), image.layers[0].1);
    assert!(
        dec_layer.get("annotations").is_none_or(Value::is_null),
        "encryption annotations should be removed after decryption: {dec_layer}"
    );

    // Unknown PGP recipient fails clearly.
    let out = run_async_env(
        &[
            "copy",
            "--insecure-policy",
            "--encryption-key",
            "pgp:nobody@example.invalid",
            "--encrypt-layer",
            "0",
            &format!("dir:{}", src.display()),
            &format!("dir:{}", tmp.path().join("bad-enc").display()),
        ],
        &[("GNUPGHOME", &home)],
    )
    .await;
    assert_eq!(code(&out), 1, "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("No key found") || err.contains("encrypt"),
        "stderr: {err}"
    );
}

#[tokio::test]
async fn copy_encryption_flag_conflicts() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"encrypt-conflict", true);
    let src = tmp.path().join("src");
    image.write_dir(&src).unwrap();
    let src_spec = format!("dir:{}", src.display());
    let dst_spec = format!("dir:{}", tmp.path().join("dst").display());

    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--encryption-key",
        "pgp:a@example.com",
        "--decryption-key",
        "/tmp/key",
        &src_spec,
        &dst_spec,
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("--encryption-key and --decryption-key cannot be specified together"),
        "stderr: {}",
        stderr(&out)
    );

    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--encrypt-layer",
        "0",
        &src_spec,
        &dst_spec,
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("--encrypt-layer can only be used with --encryption-key"),
        "stderr: {}",
        stderr(&out)
    );
}
