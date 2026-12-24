#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use base64::Engine as _;
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::x509::{X509, X509NameBuilder};
use scry_core::signing::ImageSignature;
use scry_core::signing::gpg::{KeyRing, generate_gpg_keypair};
use scry_core::signing::sigstore::{SigstoreSigner, SigstoreVerifier};
use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::{FixtureImage, sha256_digest, sha256_hex, value};
use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// CLI helpers
// ---------------------------------------------------------------------------

async fn cli(home: &Path, args: &[String], envs: &[(&str, &str)]) -> Output {
    let home = home.to_path_buf();
    let args = args.to_vec();
    let envs: Vec<(String, String)> = envs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    tokio::task::spawn_blocking(move || {
        let _ = std::fs::create_dir_all(&home);
        let _ = std::fs::create_dir_all(home.join("run"));
        let _ = std::fs::create_dir_all(home.join(".config"));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_scry"));
        cmd.env("HOME", &home)
            .env("XDG_RUNTIME_DIR", home.join("run"))
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env_remove("REGISTRY_AUTH_FILE")
            .env_remove("DOCKER_CONFIG")
            .env(
                "CONTAINERS_POLICY_JSON",
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/insecure-policy.json"
                ),
            )
            .env_remove("CONTAINERS_REGISTRIES_CONF")
            .env_remove("CONTAINERS_REGISTRIES_CONF_OVERRIDE")
            .env_remove("GNUPGHOME");
        for (key, value) in envs {
            cmd.env(key, value);
        }
        cmd.args(&args);
        cmd.output().expect("run scry")
    })
    .await
    .expect("join scry invocation")
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn assert_ok(out: &Output) {
    assert!(
        out.status.success(),
        "command failed with {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        stdout(out),
        stderr(out)
    );
}

fn assert_fail_contains(out: &Output, needle: &str) {
    assert!(
        !out.status.success(),
        "command unexpectedly succeeded\nstdout:\n{}\nstderr:\n{}",
        stdout(out),
        stderr(out)
    );
    let err = stderr(out);
    assert!(
        err.contains(needle),
        "expected stderr to contain {needle:?}, got:\n{err}\nstdout:\n{}",
        stdout(out)
    );
}

fn hex_digest(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

fn read_json(path: &Path) -> Value {
    value(&std::fs::read(path).unwrap())
}

fn write_json(path: &Path, value: &Value) {
    std::fs::write(path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
}

// ---------------------------------------------------------------------------
// Key generation helpers
// ---------------------------------------------------------------------------

fn write_gnupg_home(
    base: &Path,
    uid: &str,
    passphrase: Option<&str>,
) -> (PathBuf, String, Vec<u8>) {
    let home = base.join("gnupg-home");
    std::fs::create_dir_all(&home).unwrap();
    let (secret, public) = generate_gpg_keypair(uid, passphrase).unwrap();
    std::fs::write(home.join("pubring.gpg"), &public).unwrap();
    std::fs::write(home.join("secring.gpg"), &secret).unwrap();
    let ring = KeyRing::from_bytes(&public).unwrap();
    let fingerprint = ring.public_fingerprints()[0].clone();
    (home, fingerprint, public)
}

fn generate_ec_key() -> (Vec<u8>, Vec<u8>) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    let pkey = PKey::from_ec_key(ec).unwrap();
    (
        pkey.private_key_to_pem_pkcs8().unwrap(),
        pkey.public_key_to_pem().unwrap(),
    )
}

fn generate_rsa_key_and_cert() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let rsa = Rsa::generate(2048).unwrap();
    let pkey = PKey::from_rsa(rsa).unwrap();
    let private_pem = pkey.private_key_to_pem_pkcs8().unwrap();
    let public_pem = pkey.public_key_to_pem().unwrap();

    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "scry-test").unwrap();
    let name = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    let not_before = Asn1Time::days_from_now(0).unwrap();
    let not_after = Asn1Time::days_from_now(30).unwrap();
    builder.set_not_before(&not_before).unwrap();
    builder.set_not_after(&not_after).unwrap();
    builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert = builder.build();
    (private_pem, public_pem, cert.to_pem().unwrap())
}

fn write_file(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, data).unwrap();
}

// ---------------------------------------------------------------------------
// 1. generate-sigstore-key
// ---------------------------------------------------------------------------

#[tokio::test]
async fn generate_sigstore_key_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let prefix = work.join("my-key");
    let pass_file = work.join("passphrase");
    write_file(&pass_file, b"correct horse\nignored second line\n");

    let mut args = strings(&["generate-sigstore-key", "--output-prefix"]);
    args.push(prefix.display().to_string());
    args.push("--passphrase-file".into());
    args.push(pass_file.display().to_string());
    let out = cli(&home, &args, &[]).await;
    assert_ok(&out);
    let text = stdout(&out);
    assert!(text.contains("Key written to"), "stdout: {text}");
    assert!(text.contains(&format!("{:?}", format!("{}.private", prefix.display()))));
    assert!(text.contains(&format!("{:?}", format!("{}.pub", prefix.display()))));

    let priv_path = PathBuf::from(format!("{}.private", prefix.display()));
    let pub_path = PathBuf::from(format!("{}.pub", prefix.display()));
    assert!(priv_path.is_file());
    assert!(pub_path.is_file());
    let private_bytes = std::fs::read(&priv_path).unwrap();
    let public_bytes = std::fs::read(&pub_path).unwrap();
    assert!(
        private_bytes.starts_with(b"-----BEGIN ENCRYPTED COSIGN PRIVATE KEY-----"),
        "private key: {}",
        String::from_utf8_lossy(&private_bytes)
    );
    assert!(public_bytes.starts_with(b"-----BEGIN PUBLIC KEY-----"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let private_mode = std::fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
        let public_mode = std::fs::metadata(&pub_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(private_mode, 0o600, "private key mode");
        assert_eq!(public_mode & 0o111, 0, "public key must not be executable");
    }

    // Generated key loads and works in our core signer/verifier.
    let signer = SigstoreSigner::from_private_key_file(&priv_path, b"correct horse").unwrap();
    let sig = signer
        .sign_manifest(b"manifest-bytes", "testing/manifest:latest")
        .unwrap();
    let verifier = SigstoreVerifier::from_public_key_pem(&public_bytes).unwrap();
    verifier
        .verify_signature(&sig, b"manifest-bytes", "testing/manifest:latest")
        .unwrap();

    // Refuses to overwrite either output file.
    for suffix in [".pub", ".private"] {
        let existing_prefix = work.join(format!("existing-{}", suffix.trim_start_matches('.')));
        let existing_path = PathBuf::from(format!("{}{}", existing_prefix.display(), suffix));
        write_file(&existing_path, b"keep-me");
        let mut args = strings(&["generate-sigstore-key", "--output-prefix"]);
        args.push(existing_prefix.display().to_string());
        args.push("--passphrase-file".into());
        args.push(pass_file.display().to_string());
        let out = cli(&home, &args, &[]).await;
        assert_fail_contains(&out, "refusing to overwrite");
        assert_eq!(std::fs::read(&existing_path).unwrap(), b"keep-me");
    }

    // Missing passphrase file errors with the path.
    let missing_prefix = work.join("missing-pass");
    let missing_pass = work.join("does-not-exist-passphrase");
    let mut args = strings(&["generate-sigstore-key", "--output-prefix"]);
    args.push(missing_prefix.display().to_string());
    args.push("--passphrase-file".into());
    args.push(missing_pass.display().to_string());
    let out = cli(&home, &args, &[]).await;
    assert_fail_contains(&out, "does-not-exist-passphrase");
    assert!(!PathBuf::from(format!("{}.private", missing_prefix.display())).exists());
}

// ---------------------------------------------------------------------------
// 2. standalone-sign / standalone-verify / untrusted dump
// ---------------------------------------------------------------------------

#[tokio::test]
async fn standalone_signing_cli_and_dump() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let (gnupg, fingerprint, public) = write_gnupg_home(&work, "Signer <signer@example.com>", None);
    let gnupg_str = gnupg.to_str().unwrap().to_string();
    let pubfile = work.join("pubring.pub");
    write_file(&pubfile, &public);

    let manifest_bytes =
        br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}"#;
    let manifest_path = work.join("manifest.json");
    write_file(&manifest_path, manifest_bytes);
    let sig_path = work.join("signature");

    let mut args = strings(&["standalone-sign", "-o"]);
    args.push(sig_path.display().to_string());
    args.push(manifest_path.display().to_string());
    args.push("testing/manifest".into());
    args.push(fingerprint.clone());
    let out = cli(&home, &args, &[("GNUPGHOME", &gnupg_str)]).await;
    assert_ok(&out);
    assert!(stdout(&out).is_empty());
    assert!(sig_path.is_file());

    let expected_digest = sha256_digest(manifest_bytes);
    let verify_args = |extra: &mut Vec<String>| {
        extra.push(manifest_path.display().to_string());
        extra.push("testing/manifest".into());
        extra.push(fingerprint.clone());
        extra.push(sig_path.display().to_string());
    };

    // Verify with local GNUPGHOME.
    let mut args = strings(&["standalone-verify"]);
    verify_args(&mut args);
    let out = cli(&home, &args, &[("GNUPGHOME", &gnupg_str)]).await;
    assert_ok(&out);
    assert_eq!(
        stdout(&out),
        format!("Signature verified using fingerprint {fingerprint}, digest {expected_digest}\n")
    );

    // Verify with --public-key-file and "any".
    let mut args = strings(&["standalone-verify", "--public-key-file"]);
    args.push(pubfile.display().to_string());
    args.push(manifest_path.display().to_string());
    args.push("testing/manifest".into());
    args.push("any".into());
    args.push(sig_path.display().to_string());
    let out = cli(&home, &args, &[]).await;
    assert_ok(&out);
    assert_eq!(
        stdout(&out),
        format!("Signature verified using fingerprint {fingerprint}, digest {expected_digest}\n")
    );

    // "any" without a public key file is rejected.
    let mut args = strings(&["standalone-verify"]);
    args.push(manifest_path.display().to_string());
    args.push("testing/manifest".into());
    args.push("any".into());
    args.push(sig_path.display().to_string());
    let out = cli(&home, &args, &[("GNUPGHOME", &gnupg_str)]).await;
    assert_fail_contains(&out, "cannot use any fingerprint without a public key file");

    // Wrong reference / wrong manifest / wrong fingerprint.
    let mut args = strings(&["standalone-verify", "--public-key-file"]);
    args.push(pubfile.display().to_string());
    args.push(manifest_path.display().to_string());
    args.push("testing/other".into());
    args.push(fingerprint.clone());
    args.push(sig_path.display().to_string());
    let out = cli(&home, &args, &[]).await;
    assert_fail_contains(&out, "verifying signature");

    let wrong_manifest = work.join("other-manifest.json");
    write_file(&wrong_manifest, b"{\"schemaVersion\":2}");
    let mut args = strings(&["standalone-verify", "--public-key-file"]);
    args.push(pubfile.display().to_string());
    args.push(wrong_manifest.display().to_string());
    args.push("testing/manifest".into());
    args.push(fingerprint.clone());
    args.push(sig_path.display().to_string());
    let out = cli(&home, &args, &[]).await;
    assert_fail_contains(&out, "verifying signature");

    let mut args = strings(&["standalone-verify", "--public-key-file"]);
    args.push(pubfile.display().to_string());
    args.push(manifest_path.display().to_string());
    args.push("testing/manifest".into());
    args.push("0".repeat(40));
    args.push(sig_path.display().to_string());
    let out = cli(&home, &args, &[]).await;
    assert_fail_contains(&out, "not accepted");

    // Untrusted dump parses fields without verifying.
    let mut args = strings(&["untrusted-signature-dump-without-verification"]);
    args.push(sig_path.display().to_string());
    let out = cli(&home, &args, &[]).await;
    assert_ok(&out);
    let info: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(info["UntrustedDockerManifestDigest"], expected_digest);
    assert_eq!(info["UntrustedDockerReference"], "testing/manifest");
    assert!(
        info["UntrustedCreatorID"]
            .as_str()
            .unwrap()
            .starts_with("atomic")
    );
    assert!(info["UntrustedTimestamp"].is_string());
    assert_eq!(
        info["UntrustedShortKeyIdentifier"].as_str().unwrap().len(),
        16
    );

    // Corrupt the signature bytes (still parseable OpenPGP packet) and dump succeeds.
    let mut corrupt = std::fs::read(&sig_path).unwrap();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x01;
    let corrupt_path = work.join("corrupt.signature");
    write_file(&corrupt_path, &corrupt);
    let mut args = strings(&["untrusted-signature-dump-without-verification"]);
    args.push(corrupt_path.display().to_string());
    let out = cli(&home, &args, &[]).await;
    // Either the packet parse still succeeds or the signature is rejected as
    // malformed; both are handled without verifying contents.
    if out.status.success() {
        let info: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(info["UntrustedDockerReference"], "testing/manifest");
    }

    // Dumping a non-signature file fails in the dump layer.
    let mut args = strings(&["untrusted-signature-dump-without-verification"]);
    args.push(manifest_path.display().to_string());
    let out = cli(&home, &args, &[]).await;
    assert_fail_contains(&out, "decoding untrusted signature");

    // Passphrase-protected key: wrong passphrase fails, right passphrase works.
    let (gnupg_pw, fp_pw, public_pw) =
        write_gnupg_home(&work.join("pw"), "Pass <pass@example.com>", Some("secret"));
    let pubfile_pw = work.join("pubring-pw.pub");
    write_file(&pubfile_pw, &public_pw);
    let wrong_pass = work.join("wrong.pass");
    write_file(&wrong_pass, b"wrong\n");
    let right_pass = work.join("right.pass");
    write_file(&right_pass, b"secret\n");
    let sig_pw = work.join("sig-pw");
    let gnupg_pw_str = gnupg_pw.to_str().unwrap().to_string();

    let mut args = strings(&["standalone-sign", "-o"]);
    args.push(sig_pw.display().to_string());
    args.push("--passphrase-file".into());
    args.push(wrong_pass.display().to_string());
    args.push(manifest_path.display().to_string());
    args.push("testing/manifest".into());
    args.push(fp_pw.clone());
    let out = cli(&home, &args, &[("GNUPGHOME", &gnupg_pw_str)]).await;
    assert_fail_contains(&out, "creating signature");

    let mut args = strings(&["standalone-sign", "-o"]);
    args.push(sig_pw.display().to_string());
    args.push("--passphrase-file".into());
    args.push(right_pass.display().to_string());
    args.push(manifest_path.display().to_string());
    args.push("testing/manifest".into());
    args.push(fp_pw.clone());
    let out = cli(&home, &args, &[("GNUPGHOME", &gnupg_pw_str)]).await;
    assert_ok(&out);

    let mut args = strings(&["standalone-verify", "--public-key-file"]);
    args.push(pubfile_pw.display().to_string());
    args.push(manifest_path.display().to_string());
    args.push("testing/manifest".into());
    args.push(fp_pw);
    args.push(sig_pw.display().to_string());
    let out = cli(&home, &args, &[]).await;
    assert_ok(&out);
}

// ---------------------------------------------------------------------------
// 3. copy --sign-by / dir policy / --remove-signatures
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dir_copy_signing_and_policy() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let (gnupg, fingerprint, public) =
        write_gnupg_home(&work, "Dir Signer <dir@example.com>", None);
    let gnupg_str = gnupg.to_str().unwrap().to_string();
    let pubfile = work.join("pub.gpg");
    write_file(&pubfile, &public);

    let image = FixtureImage::single("latest", b"dir-signing", true);
    let src = work.join("src");
    image.write_dir(&src).unwrap();
    let signed = work.join("signed");
    let args = strings(&[
        "--insecure-policy",
        "copy",
        "--sign-by",
        &fingerprint,
        "--sign-identity",
        "testing/manifest:latest",
        &format!("dir:{}", src.display()),
        &format!("dir:{}", signed.display()),
    ]);
    let out = cli(&home, &args, &[("GNUPGHOME", &gnupg_str)]).await;
    assert_ok(&out);
    assert!(signed.join("signature-1").is_file());

    // Verify the produced signature with standalone-verify.
    let mut args = strings(&["standalone-verify", "--public-key-file"]);
    args.push(pubfile.display().to_string());
    args.push(signed.join("manifest.json").display().to_string());
    args.push("testing/manifest:latest".into());
    args.push(fingerprint.clone());
    args.push(signed.join("signature-1").display().to_string());
    let out = cli(&home, &args, &[]).await;
    assert_ok(&out);
    assert!(stdout(&out).contains("Signature verified using fingerprint"));

    let canonical_signed = std::fs::canonicalize(&signed).unwrap();
    let scope = canonical_signed.to_string_lossy().to_string();
    let policy_path = work.join("policy.json");
    write_json(
        &policy_path,
        &json!({
            "default": [{"type": "reject"}],
            "transports": {
                "dir": {
                    scope.clone(): [{
                        "type": "signedBy",
                        "keyType": "GPGKeys",
                        "keyPath": pubfile.display().to_string(),
                        "signedIdentity": {
                            "type": "exactReference",
                            "dockerReference": "testing/manifest:latest"
                        }
                    }]
                }
            }
        }),
    );

    // Accepted signed copy with keyPath policy.
    let accepted = work.join("accepted");
    let out = cli(
        &home,
        &strings(&[
            "--policy",
            policy_path.to_str().unwrap(),
            "copy",
            &format!("dir:{}", signed.display()),
            &format!("dir:{}", accepted.display()),
        ]),
        &[],
    )
    .await;
    assert_ok(&out);
    assert!(accepted.join("manifest.json").is_file());

    // keyData policy.
    let policy_data_path = work.join("policy-keydata.json");
    write_json(
        &policy_data_path,
        &json!({
            "default": [{"type": "reject"}],
            "transports": {
                "dir": {
                    scope.clone(): [{
                        "type": "signedBy",
                        "keyType": "GPGKeys",
                        "keyData": base64::engine::general_purpose::STANDARD.encode(&public),
                        "signedIdentity": {
                            "type": "exactRepository",
                            "dockerRepository": "testing/manifest"
                        }
                    }]
                }
            }
        }),
    );
    let accepted_data = work.join("accepted-keydata");
    let out = cli(
        &home,
        &strings(&[
            "--policy",
            policy_data_path.to_str().unwrap(),
            "copy",
            &format!("dir:{}", signed.display()),
            &format!("dir:{}", accepted_data.display()),
        ]),
        &[],
    )
    .await;
    assert_ok(&out);

    // Unsigned source rejected by signedBy policy (scope the unsigned dir so
    // policy evaluation reaches signature verification instead of fallback).
    let canonical_src = std::fs::canonicalize(&src).unwrap();
    let unsigned_policy = work.join("unsigned-policy.json");
    write_json(
        &unsigned_policy,
        &json!({
            "default": [{"type": "reject"}],
            "transports": {
                "dir": {
                    canonical_src.to_string_lossy().to_string(): [{
                        "type": "signedBy",
                        "keyType": "GPGKeys",
                        "keyPath": pubfile.display().to_string()
                    }]
                }
            }
        }),
    );
    let rejected = work.join("rejected");
    let out = cli(
        &home,
        &strings(&[
            "--policy",
            unsigned_policy.to_str().unwrap(),
            "copy",
            &format!("dir:{}", src.display()),
            &format!("dir:{}", rejected.display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "Source image rejected");
    assert_fail_contains(&out, "no signature exists");

    // Wrong trusted key rejected.
    let (_, _, other_public) =
        write_gnupg_home(&work.join("other"), "Other <other@example.com>", None);
    let other_pub = work.join("other.pub");
    write_file(&other_pub, &other_public);
    let wrong_policy = work.join("wrong-policy.json");
    write_json(
        &wrong_policy,
        &json!({
            "default": [{"type": "reject"}],
            "transports": {
                "dir": {
                    scope.clone(): [{
                        "type": "signedBy",
                        "keyType": "GPGKeys",
                        "keyPath": other_pub.display().to_string(),
                        "signedIdentity": {
                            "type": "exactReference",
                            "dockerReference": "testing/manifest:latest"
                        }
                    }]
                }
            }
        }),
    );
    let out = cli(
        &home,
        &strings(&[
            "--policy",
            wrong_policy.to_str().unwrap(),
            "copy",
            &format!("dir:{}", signed.display()),
            &format!("dir:{}", work.join("wrong-key-out").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "Source image rejected");
    assert_fail_contains(&out, "Invalid GPG signature");

    // --require-signed with a permissive policy rejects.
    let insecure_policy = work.join("insecure-policy.json");
    write_json(
        &insecure_policy,
        &json!({"default": [{"type": "insecureAcceptAnything"}]}),
    );
    let out = cli(
        &home,
        &strings(&[
            "--require-signed",
            "--policy",
            insecure_policy.to_str().unwrap(),
            "copy",
            &format!("dir:{}", signed.display()),
            &format!("dir:{}", work.join("require-signed-out").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "Source image rejected");
    assert_fail_contains(&out, "No signature verification policy found");

    // --remove-signatures omits signature-1.
    let unsigned_copy = work.join("unsigned-copy");
    let out = cli(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--remove-signatures",
            &format!("dir:{}", signed.display()),
            &format!("dir:{}", unsigned_copy.display()),
        ]),
        &[],
    )
    .await;
    assert_ok(&out);
    assert!(!unsigned_copy.join("signature-1").exists());
}

// ---------------------------------------------------------------------------
// 4. Registry simple-signing lookaside + policy
// ---------------------------------------------------------------------------

fn registries_d_yaml(addr: &str, repo: &str, lookaside: &Path, sigstore: bool) -> String {
    format!(
        "docker:\n  \"{addr}/{repo}\":\n    lookaside: file://{}\n    use-sigstore-attachments: {sigstore}\n",
        lookaside.display()
    )
}

#[tokio::test]
async fn registry_lookaside_signing_and_policy() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let (gnupg, fingerprint, public) =
        write_gnupg_home(&work, "Registry Signer <reg@example.com>", None);
    let gnupg_str = gnupg.to_str().unwrap().to_string();
    let pubfile = work.join("pub.gpg");
    write_file(&pubfile, &public);

    let image = FixtureImage::single("latest", b"registry-lookaside", true);
    let src = work.join("src");
    image.write_dir(&src).unwrap();

    let lookaside = work.join("lookaside");
    let regdir = work.join("registries.d");
    write_file(
        &regdir.join("default.yaml"),
        registries_d_yaml(&registry.addr, "repo", &lookaside, false).as_bytes(),
    );

    let push_target = format!("docker://{}/repo:latest", registry.addr);
    let sign_identity = format!("{}/repo:latest", registry.addr);
    let args = strings(&[
        "--registries.d",
        regdir.to_str().unwrap(),
        "--insecure-policy",
        "copy",
        "--dest-tls-verify=false",
        "--sign-by",
        &fingerprint,
        "--sign-identity",
        &sign_identity,
        &format!("dir:{}", src.display()),
        &push_target,
    ]);
    let out = cli(&home, &args, &[("GNUPGHOME", &gnupg_str)]).await;
    assert_ok(&out);

    let (_, stored_manifest) = registry.state.manifest("repo", "latest").unwrap();
    assert_eq!(stored_manifest, image.manifest);
    let digest_hex = sha256_hex(&stored_manifest);
    let lookaside_file = lookaside
        .join(format!("repo@sha256={digest_hex}"))
        .join("signature-1");
    assert!(
        lookaside_file.is_file(),
        "missing lookaside signature at {}",
        lookaside_file.display()
    );

    // Verify lookaside signature contents with standalone-verify.
    let manifest_file = work.join("registry-manifest.json");
    write_file(&manifest_file, &stored_manifest);
    let mut args = strings(&["standalone-verify", "--public-key-file"]);
    args.push(pubfile.display().to_string());
    args.push(manifest_file.display().to_string());
    args.push(sign_identity.clone());
    args.push(fingerprint.clone());
    args.push(lookaside_file.display().to_string());
    let out = cli(&home, &args, &[]).await;
    assert_ok(&out);

    // Pull through signedBy policy: lookaside signatures are fetched and accepted.
    let policy_path = work.join("policy.json");
    write_json(
        &policy_path,
        &json!({
            "default": [{"type": "reject"}],
            "transports": {
                "docker": {
                    format!("{}/repo", registry.addr): [{
                        "type": "signedBy",
                        "keyType": "GPGKeys",
                        "keyPath": pubfile.display().to_string()
                    }]
                }
            }
        }),
    );
    let pulled = work.join("pulled");
    let out = cli(
        &home,
        &strings(&[
            "--registries.d",
            regdir.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "copy",
            "--src-tls-verify=false",
            &push_target,
            &format!("dir:{}", pulled.display()),
        ]),
        &[],
    )
    .await;
    assert_ok(&out);
    assert_eq!(
        std::fs::read(pulled.join("manifest.json")).unwrap(),
        image.manifest
    );
    assert!(pulled.join("signature-1").is_file());

    // Wrong trusted key rejects.
    let (_, _, other_public) =
        write_gnupg_home(&work.join("other"), "Other <other@example.com>", None);
    let other_pub = work.join("other.pub");
    write_file(&other_pub, &other_public);
    let wrong_policy = work.join("wrong-policy.json");
    write_json(
        &wrong_policy,
        &json!({
            "default": [{"type": "reject"}],
            "transports": {
                "docker": {
                    format!("{}/repo", registry.addr): [{
                        "type": "signedBy",
                        "keyType": "GPGKeys",
                        "keyPath": other_pub.display().to_string()
                    }]
                }
            }
        }),
    );
    let out = cli(
        &home,
        &strings(&[
            "--registries.d",
            regdir.to_str().unwrap(),
            "--policy",
            wrong_policy.to_str().unwrap(),
            "copy",
            "--src-tls-verify=false",
            &push_target,
            &format!("dir:{}", work.join("wrong-key-out").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "Source image rejected");
    assert_fail_contains(&out, "Invalid GPG signature");

    // Unsigned image rejected by signedBy policy (scope "" for repo2).
    let unsigned_target = format!("docker://{}/repo2:latest", registry.addr);
    let out = cli(
        &home,
        &strings(&[
            "--registries.d",
            regdir.to_str().unwrap(),
            "--insecure-policy",
            "copy",
            "--dest-tls-verify=false",
            &format!("dir:{}", src.display()),
            &unsigned_target,
        ]),
        &[],
    )
    .await;
    assert_ok(&out);
    let unsigned_policy = work.join("unsigned-policy.json");
    write_json(
        &unsigned_policy,
        &json!({
            "default": [{"type": "reject"}],
            "transports": {
                "docker": {
                    "": [{
                        "type": "signedBy",
                        "keyType": "GPGKeys",
                        "keyPath": pubfile.display().to_string()
                    }]
                }
            }
        }),
    );
    let out = cli(
        &home,
        &strings(&[
            "--registries.d",
            regdir.to_str().unwrap(),
            "--policy",
            unsigned_policy.to_str().unwrap(),
            "copy",
            "--src-tls-verify=false",
            &unsigned_target,
            &format!("dir:{}", work.join("unsigned-out").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "Source image rejected");
    assert_fail_contains(&out, "no signature exists");

    // --remove-signatures on a registry pull does not write signature-1.
    let pulled_no_sig = work.join("pulled-no-sig");
    let out = cli(
        &home,
        &strings(&[
            "--registries.d",
            regdir.to_str().unwrap(),
            "--insecure-policy",
            "copy",
            "--remove-signatures",
            "--src-tls-verify=false",
            &push_target,
            &format!("dir:{}", pulled_no_sig.display()),
        ]),
        &[],
    )
    .await;
    assert_ok(&out);
    assert!(!pulled_no_sig.join("signature-1").exists());
}

// ---------------------------------------------------------------------------
// 5. Registry sigstore attachments + sigstoreSigned policy
// ---------------------------------------------------------------------------

fn sigstore_keypair(work: &Path, prefix: &str, passphrase: &str) -> (PathBuf, PathBuf, PathBuf) {
    let keys = scry_core::signing::sigstore::generate_key_pair(passphrase.as_bytes()).unwrap();
    let private = work.join(format!("{prefix}.private"));
    let public = work.join(format!("{prefix}.pub"));
    let pass = work.join(format!("{prefix}.pass"));
    write_file(&private, &keys.private_key);
    write_file(&public, &keys.public_key);
    write_file(&pass, format!("{passphrase}\n").as_bytes());
    (private, public, pass)
}

#[tokio::test]
async fn registry_sigstore_attachments_and_policy() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let image = FixtureImage::single("latest", b"registry-sigstore", true);
    let src = work.join("src");
    image.write_dir(&src).unwrap();
    let lookaside = work.join("lookaside");
    let regdir = work.join("registries.d");
    write_file(
        &regdir.join("default.yaml"),
        registries_d_yaml(&registry.addr, "sigrepo", &lookaside, true).as_bytes(),
    );
    let (private, public, passfile) = sigstore_keypair(&work, "cosign", "secret");

    let target = format!("docker://{}/sigrepo:latest", registry.addr);
    let sign_identity = format!("{}/sigrepo:latest", registry.addr);
    let out = cli(
        &home,
        &strings(&[
            "--registries.d",
            regdir.to_str().unwrap(),
            "--insecure-policy",
            "copy",
            "--dest-tls-verify=false",
            "--sign-by-sigstore-private-key",
            private.to_str().unwrap(),
            "--sign-passphrase-file",
            passfile.to_str().unwrap(),
            "--sign-identity",
            &sign_identity,
            &format!("dir:{}", src.display()),
            &target,
        ]),
        &[],
    )
    .await;
    assert_ok(&out);

    // Attachment manifest exists at sha256-<hex>.sig.
    let (_, stored_manifest) = registry.state.manifest("sigrepo", "latest").unwrap();
    let digest_hex = sha256_hex(&stored_manifest);
    let attachment_tag = format!("sha256-{digest_hex}.sig");
    let (media_type, attachment_bytes) = registry
        .state
        .manifest("sigrepo", &attachment_tag)
        .expect("sigstore attachment manifest");
    assert_eq!(media_type, "application/vnd.oci.image.manifest.v1+json");
    let attachment: Value = serde_json::from_slice(&attachment_bytes).unwrap();
    assert_eq!(attachment["schemaVersion"], 2);
    let layers = attachment["layers"].as_array().unwrap();
    assert_eq!(layers.len(), 1);
    assert_eq!(
        layers[0]["mediaType"],
        "application/vnd.dev.cosign.simplesigning.v1+json"
    );
    assert!(layers[0]["annotations"]["dev.cosignproject.cosign/signature"].is_string());
    let config_digest = attachment["config"]["digest"].as_str().unwrap();
    let config_bytes = registry.state.blob(config_digest).unwrap();
    let config: Value = serde_json::from_slice(&config_bytes).unwrap();
    assert_eq!(config["rootfs"]["type"], "layers");
    assert_eq!(config["rootfs"]["diff_ids"].as_array().unwrap().len(), 1);

    // Pull with sigstoreSigned policy.
    let policy_path = work.join("sigstore-policy.json");
    write_json(
        &policy_path,
        &json!({
            "default": [{"type": "reject"}],
            "transports": {
                "docker": {
                    format!("{}/sigrepo", registry.addr): [{
                        "type": "sigstoreSigned",
                        "keyPath": public.display().to_string()
                    }]
                }
            }
        }),
    );
    let pulled = work.join("pulled");
    let out = cli(
        &home,
        &strings(&[
            "--registries.d",
            regdir.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "copy",
            "--src-tls-verify=false",
            &target,
            &format!("dir:{}", pulled.display()),
        ]),
        &[],
    )
    .await;
    assert_ok(&out);
    assert!(pulled.join("signature-1").is_file());
    let sig_blob = std::fs::read(pulled.join("signature-1")).unwrap();
    let ImageSignature::Sigstore(parsed) = ImageSignature::from_blob(&sig_blob).unwrap() else {
        panic!("expected sigstore signature blob");
    };
    assert_eq!(
        parsed.untrusted_mime_type,
        "application/vnd.dev.cosign.simplesigning.v1+json"
    );

    // Wrong sigstore key rejects.
    let (_, other_public, _) = sigstore_keypair(&work, "other", "secret");
    let wrong_policy = work.join("wrong-sigstore-policy.json");
    write_json(
        &wrong_policy,
        &json!({
            "default": [{"type": "reject"}],
            "transports": {
                "docker": {
                    format!("{}/sigrepo", registry.addr): [{
                        "type": "sigstoreSigned",
                        "keyPath": other_public.display().to_string()
                    }]
                }
            }
        }),
    );
    let out = cli(
        &home,
        &strings(&[
            "--registries.d",
            regdir.to_str().unwrap(),
            "--policy",
            wrong_policy.to_str().unwrap(),
            "copy",
            "--src-tls-verify=false",
            &target,
            &format!("dir:{}", work.join("wrong-sigstore-out").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "Source image rejected");

    // Writing sigstore attachments when disabled is an error.
    let disabled_regdir = work.join("registries-disabled.d");
    let disabled_lookaside = work.join("lookaside-disabled");
    write_file(
        &disabled_regdir.join("default.yaml"),
        registries_d_yaml(&registry.addr, "disabled", &disabled_lookaside, false).as_bytes(),
    );
    let out = cli(
        &home,
        &strings(&[
            "--registries.d",
            disabled_regdir.to_str().unwrap(),
            "--insecure-policy",
            "copy",
            "--dest-tls-verify=false",
            "--sign-by-sigstore-private-key",
            private.to_str().unwrap(),
            "--sign-passphrase-file",
            passfile.to_str().unwrap(),
            "--sign-identity",
            &format!("{}/disabled:latest", registry.addr),
            &format!("dir:{}", src.display()),
            &format!("docker://{}/disabled:latest", registry.addr),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(
        &out,
        "writing sigstore attachments is disabled by configuration",
    );
}

#[tokio::test]
async fn dir_sigstore_policy() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let image = FixtureImage::single("latest", b"dir-sigstore", true);
    let src = work.join("src");
    image.write_dir(&src).unwrap();
    let (private, public, passfile) = sigstore_keypair(&work, "dir-cosign", "secret");
    let signed = work.join("signed");
    let out = cli(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--sign-by-sigstore-private-key",
            private.to_str().unwrap(),
            "--sign-passphrase-file",
            passfile.to_str().unwrap(),
            "--sign-identity",
            "testing/dir-sigstore:latest",
            &format!("dir:{}", src.display()),
            &format!("dir:{}", signed.display()),
        ]),
        &[],
    )
    .await;
    assert_ok(&out);
    assert!(signed.join("signature-1").is_file());

    let canonical = std::fs::canonicalize(&signed).unwrap();
    let policy_path = work.join("policy.json");
    write_json(
        &policy_path,
        &json!({
            "default": [{"type": "reject"}],
            "transports": {
                "dir": {
                    canonical.to_string_lossy().to_string(): [{
                        "type": "sigstoreSigned",
                        "keyPath": public.display().to_string(),
                        "signedIdentity": {
                            "type": "exactReference",
                            "dockerReference": "testing/dir-sigstore:latest"
                        }
                    }]
                }
            }
        }),
    );
    let out = cli(
        &home,
        &strings(&[
            "--policy",
            policy_path.to_str().unwrap(),
            "copy",
            &format!("dir:{}", signed.display()),
            &format!("dir:{}", work.join("accepted").display()),
        ]),
        &[],
    )
    .await;
    assert_ok(&out);

    // Unsigned source rejected when its own scope requires a signature.
    let canonical_src = std::fs::canonicalize(&src).unwrap();
    let unsigned_policy = work.join("unsigned-policy.json");
    write_json(
        &unsigned_policy,
        &json!({
            "default": [{"type": "reject"}],
            "transports": {
                "dir": {
                    canonical_src.to_string_lossy().to_string(): [{
                        "type": "sigstoreSigned",
                        "keyPath": public.display().to_string(),
                        "signedIdentity": {
                            "type": "exactReference",
                            "dockerReference": "testing/dir-sigstore:latest"
                        }
                    }]
                }
            }
        }),
    );
    let out = cli(
        &home,
        &strings(&[
            "--policy",
            unsigned_policy.to_str().unwrap(),
            "copy",
            &format!("dir:{}", src.display()),
            &format!("dir:{}", work.join("rejected").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "Source image rejected");
    assert_fail_contains(&out, "no signature exists");

    // Wrong public key rejected.
    let (_, other_public, _) = sigstore_keypair(&work, "dir-other", "secret");
    let wrong_policy = work.join("wrong-policy.json");
    write_json(
        &wrong_policy,
        &json!({
            "default": [{"type": "reject"}],
            "transports": {
                "dir": {
                    canonical.to_string_lossy().to_string(): [{
                        "type": "sigstoreSigned",
                        "keyPath": other_public.display().to_string(),
                        "signedIdentity": {
                            "type": "exactReference",
                            "dockerReference": "testing/dir-sigstore:latest"
                        }
                    }]
                }
            }
        }),
    );
    let out = cli(
        &home,
        &strings(&[
            "--policy",
            wrong_policy.to_str().unwrap(),
            "copy",
            &format!("dir:{}", signed.display()),
            &format!("dir:{}", work.join("wrong-out").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "Source image rejected");
}

// ---------------------------------------------------------------------------
// 6. Encryption CLI
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn assert_encryption_roundtrip(
    home: &Path,
    work: &Path,
    src: &Path,
    image: &FixtureImage,
    name: &str,
    encryption_spec: &str,
    decryption_keys: &[String],
    expected_annotation: &str,
    encrypt_env: &[(&str, &str)],
) {
    let enc = work.join(format!("enc-{name}"));
    let enc_args = vec![
        "--insecure-policy".to_string(),
        "copy".to_string(),
        "--encryption-key".to_string(),
        encryption_spec.to_string(),
        format!("dir:{}", src.display()),
        format!("dir:{}", enc.display()),
    ];
    let out = cli(home, &enc_args, encrypt_env).await;
    assert_ok(&out);

    let manifest_path = enc.join("manifest.json");
    let manifest = read_json(&manifest_path);
    let layer = &manifest["layers"][0];
    let media_type = layer["mediaType"].as_str().unwrap();
    assert!(
        media_type.ends_with("+encrypted"),
        "{name}: expected encrypted mediaType, got {media_type}"
    );
    let annotations = layer["annotations"].as_object().unwrap();
    assert!(
        annotations.contains_key(expected_annotation),
        "{name}: missing {expected_annotation} in {annotations:?}"
    );
    assert!(annotations.contains_key("org.opencontainers.image.enc.pubopts"));
    let encrypted_digest = layer["digest"].as_str().unwrap();
    let encrypted_blob = enc.join(hex_digest(encrypted_digest));
    assert!(encrypted_blob.is_file(), "{name}: missing encrypted blob");
    assert_ne!(
        std::fs::read(&encrypted_blob).unwrap(),
        image.layers[0].1,
        "{name}: encrypted blob matches plaintext"
    );

    let dec = work.join(format!("dec-{name}"));
    let mut dec_args = strings(&["--insecure-policy", "copy"]);
    for key in decryption_keys {
        dec_args.push("--decryption-key".into());
        dec_args.push(key.clone());
    }
    dec_args.push(format!("dir:{}", enc.display()));
    dec_args.push(format!("dir:{}", dec.display()));
    let out = cli(home, &dec_args, &[]).await;
    assert_ok(&out);

    let dec_manifest = read_json(&dec.join("manifest.json"));
    let expected_manifest: Value = serde_json::from_slice(&image.manifest).unwrap();
    assert_eq!(
        dec_manifest, expected_manifest,
        "{name}: decrypted manifest differs from original"
    );
    assert_eq!(
        std::fs::read(dec.join(hex_digest(&image.layers[0].0))).unwrap(),
        image.layers[0].1,
        "{name}: decrypted layer differs from original"
    );
    assert_eq!(
        std::fs::read(dec.join(hex_digest(&image.config_digest))).unwrap(),
        image.config,
        "{name}: config differs from original"
    );
}

#[tokio::test]
async fn encryption_cli_roundtrips_and_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let image = FixtureImage::single("latest", b"encryption-cli", true);
    let src = work.join("src");
    image.write_dir(&src).unwrap();

    // EC key for JWE.
    let (ec_priv, ec_pub) = generate_ec_key();
    let ec_priv_path = work.join("ec.key");
    let ec_pub_path = work.join("ec.pub");
    write_file(&ec_priv_path, &ec_priv);
    write_file(&ec_pub_path, &ec_pub);

    // RSA key + self-signed cert for JWE-RSA and PKCS7.
    let (rsa_priv, rsa_pub, rsa_cert) = generate_rsa_key_and_cert();
    let rsa_priv_path = work.join("rsa.key");
    let rsa_pub_path = work.join("rsa.pub");
    let rsa_cert_path = work.join("rsa-cert.pem");
    write_file(&rsa_priv_path, &rsa_priv);
    write_file(&rsa_pub_path, &rsa_pub);
    write_file(&rsa_cert_path, &rsa_cert);

    assert_encryption_roundtrip(
        &home,
        &work,
        &src,
        &image,
        "jwe-ec",
        &format!("jwe:{}", ec_pub_path.display()),
        &[ec_priv_path.display().to_string()],
        "org.opencontainers.image.enc.keys.jwe",
        &[],
    )
    .await;
    assert_encryption_roundtrip(
        &home,
        &work,
        &src,
        &image,
        "jwe-rsa",
        &format!("jwe:{}", rsa_pub_path.display()),
        &[rsa_priv_path.display().to_string()],
        "org.opencontainers.image.enc.keys.jwe",
        &[],
    )
    .await;
    assert_encryption_roundtrip(
        &home,
        &work,
        &src,
        &image,
        "pkcs7",
        &format!("pkcs7:{}", rsa_cert_path.display()),
        &[rsa_priv_path.display().to_string()],
        "org.opencontainers.image.enc.keys.pkcs7",
        &[],
    )
    .await;

    // PGP recipient using GNUPGHOME with rPGP-generated encryption-capable key.
    let (pgp_home, _fp, _pub) =
        write_gnupg_home(&work.join("pgp"), "Layer <layer@example.com>", None);
    let pgp_home_str = pgp_home.to_str().unwrap().to_string();
    let secring_path = pgp_home.join("secring.gpg");
    assert_encryption_roundtrip(
        &home,
        &work,
        &src,
        &image,
        "pgp",
        "pgp:layer@example.com",
        &[secring_path.display().to_string()],
        "org.opencontainers.image.enc.keys.pgp",
        &[("GNUPGHOME", &pgp_home_str)],
    )
    .await;

    // --encrypt-layer 0 and -1 both work for a one-layer image.
    for index in ["0", "-1"] {
        let enc = work.join(format!("enc-layer-{index}"));
        // Negative values must be passed with `=` because clap treats a bare
        // `-1` as an option unless `allow_negative_numbers` is enabled.
        let layer_arg = if index.starts_with('-') {
            format!("--encrypt-layer={index}")
        } else {
            format!("--encrypt-layer {index}")
        };
        let mut args = strings(&[
            "--insecure-policy",
            "copy",
            "--encryption-key",
            &format!("jwe:{}", ec_pub_path.display()),
        ]);
        args.extend(layer_arg.split_whitespace().map(str::to_string));
        args.push(format!("dir:{}", src.display()));
        args.push(format!("dir:{}", enc.display()));
        let out = cli(&home, &args, &[]).await;
        assert_ok(&out);
        let manifest = read_json(&enc.join("manifest.json"));
        assert!(
            manifest["layers"][0]["mediaType"]
                .as_str()
                .unwrap()
                .ends_with("+encrypted")
        );
    }

    // Invalid layer index.
    let out = cli(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--encryption-key",
            &format!("jwe:{}", ec_pub_path.display()),
            "--encrypt-layer",
            "5",
            &format!("dir:{}", src.display()),
            &format!("dir:{}", work.join("bad-index").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "out of range");

    // --encrypt-layer requires --encryption-key; encrypt+decrypt together rejected.
    let out = cli(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--encrypt-layer",
            "0",
            &format!("dir:{}", src.display()),
            &format!("dir:{}", work.join("bad-layer-flag").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(
        &out,
        "--encrypt-layer can only be used with --encryption-key",
    );

    let out = cli(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--encryption-key",
            &format!("jwe:{}", ec_pub_path.display()),
            "--decryption-key",
            ec_priv_path.to_str().unwrap(),
            &format!("dir:{}", src.display()),
            &format!("dir:{}", work.join("both-flags").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(
        &out,
        "--encryption-key and --decryption-key cannot be specified together",
    );

    // Missing encryption key file.
    let out = cli(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--encryption-key",
            "jwe:/this/path/does/not/exist.pem",
            &format!("dir:{}", src.display()),
            &format!("dir:{}", work.join("missing-key").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "invalid encryption keys");

    // Missing decryption key file.
    let enc_ec = work.join("enc-jwe-ec");
    let out = cli(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--decryption-key",
            "/this/path/does/not/exist.key",
            &format!("dir:{}", enc_ec.display()),
            &format!("dir:{}", work.join("missing-dec-key").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "invalid decryption keys");

    // Wrong decryption key.
    let (other_ec_priv, _) = generate_ec_key();
    let other_ec_path = work.join("other-ec.key");
    write_file(&other_ec_path, &other_ec_priv);
    let out = cli(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--decryption-key",
            other_ec_path.to_str().unwrap(),
            &format!("dir:{}", enc_ec.display()),
            &format!("dir:{}", work.join("wrong-key").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "decrypting blob");

    // Malformed annotations fail cleanly.
    let corrupt = work.join("corrupt-annotations");
    copy_dir_tree(&enc_ec, &corrupt);
    let corrupt_manifest_path = corrupt.join("manifest.json");
    let mut corrupt_manifest = read_json(&corrupt_manifest_path);
    corrupt_manifest["layers"][0]["annotations"]["org.opencontainers.image.enc.keys.jwe"] =
        Value::String("!!!not-base64!!!".into());
    write_json(&corrupt_manifest_path, &corrupt_manifest);
    let out = cli(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--decryption-key",
            ec_priv_path.to_str().unwrap(),
            &format!("dir:{}", corrupt.display()),
            &format!("dir:{}", work.join("corrupt-out").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "decrypting blob");
}

fn copy_dir_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_tree(&entry.path(), &dest);
        } else {
            std::fs::copy(entry.path(), dest).unwrap();
        }
    }
}

// ---------------------------------------------------------------------------
// 7. --sign-by-sigstore parameter file, --sign-by-sq-fingerprint and
//    --sign-identity override
// ---------------------------------------------------------------------------

#[tokio::test]
async fn sign_by_sigstore_param_file_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let image = FixtureImage::single("latest", b"param-file-signing", true);
    let src = work.join("src");
    image.write_dir(&src).unwrap();
    let (private, public, passfile) = sigstore_keypair(&work, "param-signer", "secret");

    let identity = "testing/param-file:latest";
    let signed = work.join("signed");
    let param_yaml = work.join("sigstore-params.yaml");
    write_file(
        &param_yaml,
        format!(
            "keyPath: {}\nkeyPassphraseFile: {}\n",
            private.display(),
            passfile.display()
        )
        .as_bytes(),
    );
    let out = cli(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--sign-by-sigstore",
            param_yaml.to_str().unwrap(),
            "--sign-identity",
            identity,
            &format!("dir:{}", src.display()),
            &format!("dir:{}", signed.display()),
        ]),
        &[],
    )
    .await;
    assert_ok(&out);
    assert!(signed.join("signature-1").is_file());

    // A sigstoreSigned keyPath policy accepts the resulting signature.
    let canonical_signed = std::fs::canonicalize(&signed).unwrap();
    let policy_path = work.join("param-policy.json");
    write_json(
        &policy_path,
        &json!({
            "default": [{"type": "reject"}],
            "transports": {
                "dir": {
                    canonical_signed.to_string_lossy().to_string(): [{
                        "type": "sigstoreSigned",
                        "keyPath": public.display().to_string(),
                        "signedIdentity": {
                            "type": "exactReference",
                            "dockerReference": identity
                        }
                    }]
                }
            }
        }),
    );
    let accepted = work.join("accepted");
    let out = cli(
        &home,
        &strings(&[
            "--policy",
            policy_path.to_str().unwrap(),
            "copy",
            &format!("dir:{}", signed.display()),
            &format!("dir:{}", accepted.display()),
        ]),
        &[],
    )
    .await;
    assert_ok(&out);
    assert_eq!(
        std::fs::read(accepted.join("manifest.json")).unwrap(),
        image.manifest
    );
    assert!(accepted.join("signature-1").is_file());

    // JSON parameter files are accepted as well.
    let param_json = work.join("sigstore-params.json");
    write_json(
        &param_json,
        &json!({
            "keyPath": private.display().to_string(),
            "keyPassphraseFile": passfile.display().to_string(),
        }),
    );
    let signed_json = work.join("signed-json");
    let out = cli(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--sign-by-sigstore",
            param_json.to_str().unwrap(),
            "--sign-identity",
            identity,
            &format!("dir:{}", src.display()),
            &format!("dir:{}", signed_json.display()),
        ]),
        &[],
    )
    .await;
    assert_ok(&out);
    assert!(signed_json.join("signature-1").is_file());

    // Missing keyPath gives a clear error.
    let missing_key = work.join("missing-key.yaml");
    write_file(
        &missing_key,
        format!("keyPassphraseFile: {}\n", passfile.display()).as_bytes(),
    );
    let out = cli(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--sign-by-sigstore",
            missing_key.to_str().unwrap(),
            "--sign-identity",
            identity,
            &format!("dir:{}", src.display()),
            &format!("dir:{}", work.join("missing-key-out").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "using --sign-by-sigstore");
    assert_fail_contains(&out, "only keyPath-based local signing is supported");

    // Unsupported online fields are rejected rather than silently ignored.
    let online_param = work.join("online-params.yaml");
    write_file(
        &online_param,
        format!(
            "keyPath: {}\nkeyPassphraseFile: {}\nrekorURL: https://rekor.example.com\n",
            private.display(),
            passfile.display()
        )
        .as_bytes(),
    );
    let out = cli(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--sign-by-sigstore",
            online_param.to_str().unwrap(),
            "--sign-identity",
            identity,
            &format!("dir:{}", src.display()),
            &format!("dir:{}", work.join("online-out").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "using --sign-by-sigstore");
    assert_fail_contains(&out, "unsupported online field \"rekorURL\"");
    assert_fail_contains(&out, "only keyPath-based local signing is supported");
    assert!(!work.join("online-out").join("signature-1").exists());
}

#[tokio::test]
async fn copy_sign_by_sq_fingerprint_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let (gnupg, fingerprint, public) = write_gnupg_home(&work, "SQ Signer <sq@example.com>", None);
    let gnupg_str = gnupg.to_str().unwrap().to_string();
    let pubfile = work.join("sq-pub.gpg");
    write_file(&pubfile, &public);

    let image = FixtureImage::single("latest", b"sq-fingerprint-signing", true);
    let src = work.join("src");
    image.write_dir(&src).unwrap();
    let identity = "testing/sq-signer:latest";
    let signed = work.join("signed");
    let out = cli(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--sign-by-sq-fingerprint",
            &fingerprint,
            "--sign-identity",
            identity,
            &format!("dir:{}", src.display()),
            &format!("dir:{}", signed.display()),
        ]),
        &[("GNUPGHOME", &gnupg_str)],
    )
    .await;
    assert_ok(&out);
    let signature_path = signed.join("signature-1");
    assert!(signature_path.is_file());

    let manifest_path = signed.join("manifest.json");
    let out = cli(
        &home,
        &strings(&[
            "standalone-verify",
            "--public-key-file",
            pubfile.to_str().unwrap(),
            manifest_path.to_str().unwrap(),
            identity,
            &fingerprint,
            signature_path.to_str().unwrap(),
        ]),
        &[],
    )
    .await;
    assert_ok(&out);
    assert!(
        stdout(&out).contains(&format!(
            "Signature verified using fingerprint {fingerprint}"
        )),
        "stdout: {}",
        stdout(&out)
    );

    // A fingerprint which does not exist in GNUPGHOME fails clearly.
    let wrong_fingerprint = "0".repeat(40);
    let out = cli(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--sign-by-sq-fingerprint",
            &wrong_fingerprint,
            "--sign-identity",
            identity,
            &format!("dir:{}", src.display()),
            &format!("dir:{}", work.join("wrong-sq-out").display()),
        ]),
        &[("GNUPGHOME", &gnupg_str)],
    )
    .await;
    assert_fail_contains(&out, "creating signature");
    assert_fail_contains(&out, "not found");
    assert!(!work.join("wrong-sq-out").join("signature-1").exists());
}

#[tokio::test]
async fn sign_identity_override_and_policy_matching_cli() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let image = FixtureImage::single("latest", b"identity-override", true);
    let src = work.join("src");
    image.write_dir(&src).unwrap();
    let lookaside = work.join("lookaside");
    let regdir = work.join("registries.d");
    write_file(
        &regdir.join("default.yaml"),
        registries_d_yaml(&registry.addr, "idrepo", &lookaside, true).as_bytes(),
    );
    let (private, public, passfile) = sigstore_keypair(&work, "identity-signer", "secret");

    let target = format!("docker://{}/idrepo:latest", registry.addr);
    let destination_reference = format!("{}/idrepo:latest", registry.addr);
    let override_identity = "override.example.com/ns/signed:latest";
    assert_ne!(override_identity, destination_reference);

    let out = cli(
        &home,
        &strings(&[
            "--registries.d",
            regdir.to_str().unwrap(),
            "--insecure-policy",
            "copy",
            "--dest-tls-verify=false",
            "--sign-by-sigstore-private-key",
            private.to_str().unwrap(),
            "--sign-passphrase-file",
            passfile.to_str().unwrap(),
            "--sign-identity",
            override_identity,
            &format!("dir:{}", src.display()),
            &target,
        ]),
        &[],
    )
    .await;
    assert_ok(&out);

    // The signature payload records the override identity, not the target ref.
    let (_, stored_manifest) = registry.state.manifest("idrepo", "latest").unwrap();
    let digest_hex = sha256_hex(&stored_manifest);
    let attachment_tag = format!("sha256-{digest_hex}.sig");
    let (_, attachment_bytes) = registry
        .state
        .manifest("idrepo", &attachment_tag)
        .expect("sigstore attachment manifest");
    let attachment: Value = serde_json::from_slice(&attachment_bytes).unwrap();
    let payload_digest = attachment["layers"][0]["digest"].as_str().unwrap();
    let payload_bytes = registry.state.blob(payload_digest).unwrap();
    let payload: Value = serde_json::from_slice(&payload_bytes).unwrap();
    assert_eq!(
        payload["critical"]["identity"]["docker-reference"],
        override_identity
    );
    assert_ne!(
        payload["critical"]["identity"]["docker-reference"],
        destination_reference
    );

    // Pull policy matching the override identity accepts the image.
    let accepted_policy = work.join("override-policy.json");
    write_json(
        &accepted_policy,
        &json!({
            "default": [{"type": "reject"}],
            "transports": {
                "docker": {
                    format!("{}/idrepo", registry.addr): [{
                        "type": "sigstoreSigned",
                        "keyPath": public.display().to_string(),
                        "signedIdentity": {
                            "type": "exactReference",
                            "dockerReference": override_identity
                        }
                    }]
                }
            }
        }),
    );
    let pulled = work.join("pulled");
    let out = cli(
        &home,
        &strings(&[
            "--registries.d",
            regdir.to_str().unwrap(),
            "--policy",
            accepted_policy.to_str().unwrap(),
            "copy",
            "--src-tls-verify=false",
            &target,
            &format!("dir:{}", pulled.display()),
        ]),
        &[],
    )
    .await;
    assert_ok(&out);
    assert_eq!(
        std::fs::read(pulled.join("manifest.json")).unwrap(),
        image.manifest
    );
    assert!(pulled.join("signature-1").is_file());

    // A policy expecting the destination reference rejects the override.
    let destination_policy = work.join("destination-policy.json");
    write_json(
        &destination_policy,
        &json!({
            "default": [{"type": "reject"}],
            "transports": {
                "docker": {
                    format!("{}/idrepo", registry.addr): [{
                        "type": "sigstoreSigned",
                        "keyPath": public.display().to_string(),
                        "signedIdentity": {
                            "type": "exactReference",
                            "dockerReference": destination_reference
                        }
                    }]
                }
            }
        }),
    );
    let out = cli(
        &home,
        &strings(&[
            "--registries.d",
            regdir.to_str().unwrap(),
            "--policy",
            destination_policy.to_str().unwrap(),
            "copy",
            "--src-tls-verify=false",
            &target,
            &format!("dir:{}", work.join("rejected-out").display()),
        ]),
        &[],
    )
    .await;
    assert_fail_contains(&out, "Source image rejected");
    assert_fail_contains(&out, "not accepted");
}
