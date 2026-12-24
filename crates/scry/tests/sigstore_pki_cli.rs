#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use openssl::asn1::{Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509, X509Extension, X509NameBuilder};
use scry_core::signing::ImageSignature;
use scry_core::signing::sigstore::{
    COSIGN_CERTIFICATE_ANNOTATION_KEY, COSIGN_CHAIN_ANNOTATION_KEY, COSIGN_SET_ANNOTATION_KEY,
    COSIGN_SIGNATURE_ANNOTATION_KEY, SigstoreSignature,
};
use scry_test_support::fixtures::{FixtureImage, sha256_digest, sha256_hex};
use serde_json::{Value, json};

const PKI_REFERENCE: &str = "testing/sigstore-pki:latest";
const FULCIO_REFERENCE: &str = "testing/sigstore-fulcio:latest";
const KEY_REFERENCE: &str = "testing/sigstore-key:latest";

// ---------------------------------------------------------------------------
// CLI helpers
// ---------------------------------------------------------------------------

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).to_string()).collect()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn run_scry(home: &Path, args: &[String], envs: &[(&str, &str)]) -> Output {
    std::fs::create_dir_all(home).unwrap();
    std::fs::create_dir_all(home.join("run")).unwrap();
    std::fs::create_dir_all(home.join(".config")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_scry"));
    cmd.env("HOME", home)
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
    cmd.args(args);
    cmd.output().expect("run scry")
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

fn assert_source_rejected(out: &Output, needle: &str) {
    assert_eq!(
        out.status.code(),
        Some(1),
        "unexpected exit status\nstdout:\n{}\nstderr:\n{}",
        stdout(out),
        stderr(out)
    );
    let err = stderr(out);
    assert!(
        err.starts_with("Error: Source image rejected:"),
        "unexpected rejection framing:\n{err}\nstdout:\n{}",
        stdout(out)
    );
    assert!(
        err.contains(needle),
        "expected rejection to contain {needle:?}, got:\n{err}"
    );
}

fn assert_policy_error(out: &Output, needle: &str) {
    assert_eq!(
        out.status.code(),
        Some(1),
        "unexpected exit status\nstdout:\n{}\nstderr:\n{}",
        stdout(out),
        stderr(out)
    );
    let err = stderr(out);
    assert!(
        err.starts_with("Error: loading trust policy:"),
        "unexpected policy error framing:\n{err}"
    );
    assert!(
        err.contains(needle),
        "expected policy error to contain {needle:?}, got:\n{err}"
    );
}

fn write_file(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, data).unwrap();
}

fn write_policy_for_dir(policy_path: &Path, source_dir: &Path, requirement: Value) {
    let canonical = std::fs::canonicalize(source_dir).unwrap();
    let policy = json!({
        "default": [{"type": "reject"}],
        "transports": {
            "dir": {
                canonical.to_string_lossy().to_string(): [requirement],
            },
        },
    });
    write_file(policy_path, &serde_json::to_vec_pretty(&policy).unwrap());
}

fn copy_with_policy(
    home: &Path,
    policy_path: &Path,
    source_dir: &Path,
    destination_dir: &Path,
) -> Output {
    run_scry(
        home,
        &strings(&[
            "--policy",
            policy_path.to_str().unwrap(),
            "copy",
            &format!("dir:{}", source_dir.display()),
            &format!("dir:{}", destination_dir.display()),
        ]),
        &[],
    )
}

// ---------------------------------------------------------------------------
// Certificate and signature helpers
// ---------------------------------------------------------------------------

struct TestCert {
    cert: X509,
    key: PKey<Private>,
}

#[derive(Clone, Copy)]
enum FulcioExtension {
    V2,
}

fn generate_ec_key() -> (PKey<Private>, Vec<u8>) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    let key = PKey::from_ec_key(ec).unwrap();
    let public_pem = key.public_key_to_pem().unwrap();
    (key, public_pem)
}

fn der_utf8_string(value: &str) -> Vec<u8> {
    let bytes = value.as_bytes();
    let mut out = vec![0x0c];
    if bytes.len() < 0x80 {
        out.push(bytes.len() as u8);
    } else {
        let mut len = Vec::new();
        let mut remaining = bytes.len();
        while remaining > 0 {
            len.push((remaining & 0xff) as u8);
            remaining >>= 8;
        }
        len.reverse();
        out.push(0x80 | len.len() as u8);
        out.extend(len);
    }
    out.extend_from_slice(bytes);
    out
}

fn make_ca(serial: u32, common_name: &str) -> TestCert {
    let (key, _) = generate_ec_key();
    let mut name_builder = X509NameBuilder::new().unwrap();
    name_builder
        .append_entry_by_text("CN", common_name)
        .unwrap();
    let name = name_builder.build();

    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let serial_number = BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial_number).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let not_before = Asn1Time::from_unix(now - 3600).unwrap();
    let not_after = Asn1Time::from_unix(now + 24 * 3600).unwrap();
    builder.set_not_before(&not_before).unwrap();
    builder.set_not_after(&not_after).unwrap();
    let basic_constraints = BasicConstraints::new().critical().ca().build().unwrap();
    builder.append_extension(basic_constraints).unwrap();
    let key_usage = KeyUsage::new()
        .critical()
        .digital_signature()
        .key_cert_sign()
        .crl_sign()
        .build()
        .unwrap();
    builder.append_extension(key_usage).unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    TestCert {
        cert: builder.build(),
        key,
    }
}

fn make_leaf(
    issuer: &TestCert,
    serial: u32,
    common_name: &str,
    email: &str,
    hostname: &str,
    fulcio_issuer: Option<(FulcioExtension, &str)>,
) -> TestCert {
    let (key, _) = generate_ec_key();
    let mut name_builder = X509NameBuilder::new().unwrap();
    name_builder
        .append_entry_by_text("CN", common_name)
        .unwrap();
    let name = name_builder.build();

    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let serial_number = BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial_number).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(issuer.cert.subject_name()).unwrap();
    builder.set_pubkey(&key).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let not_before = Asn1Time::from_unix(now - 3600).unwrap();
    let not_after = Asn1Time::from_unix(now + 24 * 3600).unwrap();
    builder.set_not_before(&not_before).unwrap();
    builder.set_not_after(&not_after).unwrap();
    let basic_constraints = BasicConstraints::new().critical().build().unwrap();
    builder.append_extension(basic_constraints).unwrap();
    let key_usage = KeyUsage::new()
        .critical()
        .digital_signature()
        .build()
        .unwrap();
    builder.append_extension(key_usage).unwrap();
    let extended_key_usage = ExtendedKeyUsage::new().code_signing().build().unwrap();
    builder.append_extension(extended_key_usage).unwrap();
    let subject_alt_name = {
        let context = builder.x509v3_context(Some(&issuer.cert), None);
        SubjectAlternativeName::new()
            .email(email)
            .dns(hostname)
            .build(&context)
            .unwrap()
    };
    builder.append_extension(subject_alt_name).unwrap();
    if let Some((version, issuer_uri)) = fulcio_issuer {
        let (oid, der) = match version {
            FulcioExtension::V2 => ("1.3.6.1.4.1.57264.1.8", der_utf8_string(issuer_uri)),
        };
        let oid = Asn1Object::from_str(oid).unwrap();
        let value = Asn1OctetString::new_from_bytes(&der).unwrap();
        let extension = X509Extension::new_from_der(&oid, false, &value).unwrap();
        builder.append_extension(extension).unwrap();
    }
    builder.sign(&issuer.key, MessageDigest::sha256()).unwrap();
    TestCert {
        cert: builder.build(),
        key,
    }
}

fn sign_bytes(key: &PKey<Private>, data: &[u8]) -> Vec<u8> {
    let mut signer = Signer::new(MessageDigest::sha256(), key).unwrap();
    signer.update(data).unwrap();
    signer.sign_to_vec().unwrap()
}

fn payload_for(manifest: &[u8], reference: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "critical": {
            "identity": {"docker-reference": reference},
            "image": {"docker-manifest-digest": sha256_digest(manifest)},
            "type": "cosign container image signature",
        },
        "optional": {"creator": "scry-cli-test", "timestamp": 1_700_000_000},
    }))
    .unwrap()
}

fn sigstore_signature(
    payload: Vec<u8>,
    signature: &[u8],
    annotations: &[(&str, &str)],
) -> SigstoreSignature {
    let mut map = BTreeMap::new();
    map.insert(
        COSIGN_SIGNATURE_ANNOTATION_KEY.to_string(),
        base64::engine::general_purpose::STANDARD.encode(signature),
    );
    for (key, value) in annotations {
        map.insert((*key).to_string(), (*value).to_string());
    }
    SigstoreSignature::new(payload, map)
}

fn write_signed_dir(image: &FixtureImage, dir: &Path, signature: &SigstoreSignature) {
    image.write_dir(dir).unwrap();
    let blob = ImageSignature::Sigstore(signature.clone())
        .to_blob()
        .unwrap();
    write_file(&dir.join("signature-1"), &blob);
}

fn make_rekor_bundle(
    rekor_key: &PKey<Private>,
    cert_or_key_pem: &[u8],
    signature: &[u8],
    payload: &[u8],
    integrated_time: i64,
) -> String {
    let body = json!({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {
                "hash": {
                    "algorithm": "sha256",
                    "value": sha256_hex(payload),
                }
            },
            "signature": {
                "content": base64::engine::general_purpose::STANDARD.encode(signature),
                "publicKey": {
                    "content": base64::engine::general_purpose::STANDARD.encode(cert_or_key_pem),
                }
            }
        }
    });
    let body_bytes = serde_json::to_vec(&body).unwrap();
    let body_b64 = base64::engine::general_purpose::STANDARD.encode(&body_bytes);
    let canonical_payload = format!(
        "{{\"body\":\"{body_b64}\",\"integratedTime\":{integrated_time},\"logID\":\"deadbeef\",\"logIndex\":42}}"
    );
    let set_signature = sign_bytes(rekor_key, canonical_payload.as_bytes());
    // Deliberately put Payload fields in non-canonical order so the CLI path
    // exercises JCS canonicalization.
    let bundle = json!({
        "SignedEntryTimestamp": base64::engine::general_purpose::STANDARD.encode(&set_signature),
        "Payload": {
            "logIndex": 42,
            "logID": "deadbeef",
            "integratedTime": integrated_time,
            "body": body_b64,
        }
    });
    serde_json::to_string(&bundle).unwrap()
}

// ---------------------------------------------------------------------------
// 1. PKI sigstoreSigned policy
// ---------------------------------------------------------------------------

#[test]
fn pki_policy_cli_accepts_and_rejects() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let image = FixtureImage::single("latest", b"sigstore-pki-cli", true);
    let root = make_ca(1, "CLI PKI Root CA");
    let leaf = make_leaf(
        &root,
        2,
        "CLI PKI Leaf",
        "pki-cli@example.com",
        "pki-cli.example.com",
        None,
    );
    let root_pem = root.cert.to_pem().unwrap();
    let root_path = work.join("pki-root.pem");
    write_file(&root_path, &root_pem);

    let payload = payload_for(&image.manifest, PKI_REFERENCE);
    let signature = sign_bytes(&leaf.key, &payload);
    let cert_pem = String::from_utf8(leaf.cert.to_pem().unwrap()).unwrap();
    let chain_pem = String::from_utf8(root_pem.clone()).unwrap();
    let good_signature = sigstore_signature(
        payload.clone(),
        &signature,
        &[
            (COSIGN_CERTIFICATE_ANNOTATION_KEY, cert_pem.as_str()),
            (COSIGN_CHAIN_ANNOTATION_KEY, chain_pem.as_str()),
        ],
    );
    let source = work.join("pki-src");
    write_signed_dir(&image, &source, &good_signature);

    // caRootsPath + subjectEmail + subjectHostname accepted.
    let accepted_policy = work.join("pki-accepted.json");
    let requirement = json!({
        "type": "sigstoreSigned",
        "pki": {
            "caRootsPath": root_path.to_string_lossy().to_string(),
            "subjectEmail": "pki-cli@example.com",
            "subjectHostname": "pki-cli.example.com",
        },
        "signedIdentity": {
            "type": "exactReference",
            "dockerReference": PKI_REFERENCE,
        }
    });
    write_policy_for_dir(&accepted_policy, &source, requirement.clone());
    let output = work.join("pki-accepted-out");
    let out = copy_with_policy(&home, &accepted_policy, &source, &output);
    assert_ok(&out);
    assert_eq!(
        std::fs::read(output.join("manifest.json")).unwrap(),
        image.manifest
    );
    assert!(output.join("signature-1").is_file());

    // Wrong subject email.
    let wrong_email_policy = work.join("pki-wrong-email.json");
    let mut wrong_email = requirement.clone();
    wrong_email["pki"]["subjectEmail"] = Value::String("other@example.com".into());
    write_policy_for_dir(&wrong_email_policy, &source, wrong_email);
    let out = copy_with_policy(
        &home,
        &wrong_email_policy,
        &source,
        &work.join("pki-wrong-email-out"),
    );
    assert_source_rejected(&out, "Required email");

    // Wrong subject hostname.
    let wrong_hostname_policy = work.join("pki-wrong-hostname.json");
    let mut wrong_hostname = requirement.clone();
    wrong_hostname["pki"]["subjectHostname"] = Value::String("other.example.com".into());
    write_policy_for_dir(&wrong_hostname_policy, &source, wrong_hostname);
    let out = copy_with_policy(
        &home,
        &wrong_hostname_policy,
        &source,
        &work.join("pki-wrong-hostname-out"),
    );
    assert_source_rejected(&out, "Unexpected subject hostname");

    // Untrusted CA root.
    let other_root = make_ca(10, "Other Root CA");
    let other_root_path = work.join("pki-other-root.pem");
    write_file(&other_root_path, &other_root.cert.to_pem().unwrap());
    let untrusted_policy = work.join("pki-untrusted-ca.json");
    let mut untrusted_requirement = requirement.clone();
    untrusted_requirement["pki"]["caRootsPath"] =
        Value::String(other_root_path.to_string_lossy().to_string());
    untrusted_requirement["pki"]
        .as_object_mut()
        .unwrap()
        .remove("subjectHostname");
    write_policy_for_dir(&untrusted_policy, &source, untrusted_requirement);
    let out = copy_with_policy(
        &home,
        &untrusted_policy,
        &source,
        &work.join("pki-untrusted-ca-out"),
    );
    assert_source_rejected(&out, "verifying leaf certificate failed");

    // Wrong signature bytes.
    let mut bad_signature_bytes = signature.clone();
    let last = bad_signature_bytes.len() - 1;
    bad_signature_bytes[last] ^= 0x01;
    let bad_signature = sigstore_signature(
        payload.clone(),
        &bad_signature_bytes,
        &[
            (COSIGN_CERTIFICATE_ANNOTATION_KEY, cert_pem.as_str()),
            (COSIGN_CHAIN_ANNOTATION_KEY, chain_pem.as_str()),
        ],
    );
    let bad_sig_source = work.join("pki-bad-signature-src");
    write_signed_dir(&image, &bad_sig_source, &bad_signature);
    let bad_sig_policy = work.join("pki-bad-signature.json");
    write_policy_for_dir(&bad_sig_policy, &bad_sig_source, requirement.clone());
    let out = copy_with_policy(
        &home,
        &bad_sig_policy,
        &bad_sig_source,
        &work.join("pki-bad-signature-out"),
    );
    assert_source_rejected(&out, "cryptographic signature verification failed");

    // Wrong manifest digest (same signed payload, different source image).
    let other_image = FixtureImage::single("latest", b"different-manifest", true);
    let wrong_digest_source = work.join("pki-wrong-digest-src");
    write_signed_dir(&other_image, &wrong_digest_source, &good_signature);
    let wrong_digest_policy = work.join("pki-wrong-digest.json");
    write_policy_for_dir(&wrong_digest_policy, &wrong_digest_source, requirement);
    let out = copy_with_policy(
        &home,
        &wrong_digest_policy,
        &wrong_digest_source,
        &work.join("pki-wrong-digest-out"),
    );
    assert_source_rejected(&out, "Signature for digest");

    // caRootsData + subjectHostname accepted.
    let data_requirement = json!({
        "type": "sigstoreSigned",
        "pki": {
            "caRootsData": base64::engine::general_purpose::STANDARD.encode(&root_pem),
            "subjectHostname": "pki-cli.example.com",
        },
        "signedIdentity": {
            "type": "exactReference",
            "dockerReference": PKI_REFERENCE,
        }
    });
    let data_policy = work.join("pki-root-data.json");
    write_policy_for_dir(&data_policy, &source, data_requirement.clone());
    let data_output = work.join("pki-root-data-out");
    let out = copy_with_policy(&home, &data_policy, &source, &data_output);
    assert_ok(&out);
    assert_eq!(
        std::fs::read(data_output.join("manifest.json")).unwrap(),
        image.manifest
    );

    // caRootsData + wrong subjectHostname rejected.
    let mut data_wrong_hostname = data_requirement;
    data_wrong_hostname["pki"]["subjectHostname"] = Value::String("wrong.example.com".into());
    let data_wrong_policy = work.join("pki-root-data-wrong-hostname.json");
    write_policy_for_dir(&data_wrong_policy, &source, data_wrong_hostname);
    let out = copy_with_policy(
        &home,
        &data_wrong_policy,
        &source,
        &work.join("pki-root-data-wrong-hostname-out"),
    );
    assert_source_rejected(&out, "Unexpected subject hostname");

    // Policy parsing errors are reported and exit 1.
    let bad_policy = work.join("pki-invalid-policy.json");
    write_file(
        &bad_policy,
        br#"{"default":[{"type":"sigstoreSigned","pki":{"subjectEmail":"x@example.com"}}],"transports":{}}"#,
    );
    let out = copy_with_policy(&home, &bad_policy, &source, &work.join("pki-invalid-out"));
    assert_policy_error(&out, "caRootsPath");
}

// ---------------------------------------------------------------------------
// 2. Fulcio sigstoreSigned policy with Rekor SET
// ---------------------------------------------------------------------------

#[test]
fn fulcio_policy_cli_with_rekor_and_constraints() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let image = FixtureImage::single("latest", b"sigstore-fulcio-cli", true);
    let root = make_ca(30, "CLI Fulcio Root CA");
    let issuer = "https://issuer.cli.example.com";
    let leaf = make_leaf(
        &root,
        31,
        "CLI Fulcio Leaf",
        "fulcio-cli@example.com",
        "fulcio-cli.example.com",
        Some((FulcioExtension::V2, issuer)),
    );
    let root_pem = root.cert.to_pem().unwrap();
    let root_path = work.join("fulcio-root.pem");
    write_file(&root_path, &root_pem);

    let (rekor_key, rekor_public_pem) = generate_ec_key();
    let rekor_public_path = work.join("rekor.pub");
    write_file(&rekor_public_path, &rekor_public_pem);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let payload = payload_for(&image.manifest, FULCIO_REFERENCE);
    let signature = sign_bytes(&leaf.key, &payload);
    let cert_pem_bytes = leaf.cert.to_pem().unwrap();
    let cert_pem = String::from_utf8(cert_pem_bytes.clone()).unwrap();
    let bundle = make_rekor_bundle(&rekor_key, &cert_pem_bytes, &signature, &payload, now);
    let good_signature = sigstore_signature(
        payload.clone(),
        &signature,
        &[
            (COSIGN_CERTIFICATE_ANNOTATION_KEY, cert_pem.as_str()),
            (COSIGN_SET_ANNOTATION_KEY, bundle.as_str()),
        ],
    );
    let source = work.join("fulcio-src");
    write_signed_dir(&image, &source, &good_signature);

    let requirement = json!({
        "type": "sigstoreSigned",
        "fulcio": {
            "caPath": root_path.to_string_lossy().to_string(),
            "oidcIssuer": issuer,
            "subjectEmail": "fulcio-cli@example.com",
        },
        "rekorPublicKeyPath": rekor_public_path.to_string_lossy().to_string(),
        "signedIdentity": {
            "type": "exactReference",
            "dockerReference": FULCIO_REFERENCE,
        }
    });
    let accepted_policy = work.join("fulcio-accepted.json");
    write_policy_for_dir(&accepted_policy, &source, requirement.clone());
    let output = work.join("fulcio-accepted-out");
    let out = copy_with_policy(&home, &accepted_policy, &source, &output);
    assert_ok(&out);
    assert_eq!(
        std::fs::read(output.join("manifest.json")).unwrap(),
        image.manifest
    );
    assert!(output.join("signature-1").is_file());

    // Wrong OIDC issuer.
    let wrong_issuer_policy = work.join("fulcio-wrong-issuer.json");
    let mut wrong_issuer = requirement.clone();
    wrong_issuer["fulcio"]["oidcIssuer"] = Value::String("https://wrong.example.com".into());
    write_policy_for_dir(&wrong_issuer_policy, &source, wrong_issuer);
    let out = copy_with_policy(
        &home,
        &wrong_issuer_policy,
        &source,
        &work.join("fulcio-wrong-issuer-out"),
    );
    assert_source_rejected(&out, "Unexpected Fulcio OIDC issuer");

    // Wrong subject email.
    let wrong_email_policy = work.join("fulcio-wrong-email.json");
    let mut wrong_email = requirement.clone();
    wrong_email["fulcio"]["subjectEmail"] = Value::String("other@example.com".into());
    write_policy_for_dir(&wrong_email_policy, &source, wrong_email);
    let out = copy_with_policy(
        &home,
        &wrong_email_policy,
        &source,
        &work.join("fulcio-wrong-email-out"),
    );
    assert_source_rejected(&out, "Required email");

    // Wrong Rekor public key.
    let (_, other_rekor_public_pem) = generate_ec_key();
    let other_rekor_path = work.join("other-rekor.pub");
    write_file(&other_rekor_path, &other_rekor_public_pem);
    let wrong_rekor_policy = work.join("fulcio-wrong-rekor.json");
    let mut wrong_rekor = requirement.clone();
    wrong_rekor["rekorPublicKeyPath"] =
        Value::String(other_rekor_path.to_string_lossy().to_string());
    write_policy_for_dir(&wrong_rekor_policy, &source, wrong_rekor);
    let out = copy_with_policy(
        &home,
        &wrong_rekor_policy,
        &source,
        &work.join("fulcio-wrong-rekor-out"),
    );
    assert_source_rejected(&out, "Rekor SET");

    // Tampered Rekor SET signature.
    let mut bundle_value: Value = serde_json::from_str(&bundle).unwrap();
    let timestamp = bundle_value["SignedEntryTimestamp"]
        .as_str()
        .unwrap()
        .to_string();
    let mut set_signature = base64::engine::general_purpose::STANDARD
        .decode(timestamp)
        .unwrap();
    let last = set_signature.len() - 1;
    set_signature[last] ^= 0x01;
    bundle_value["SignedEntryTimestamp"] =
        Value::String(base64::engine::general_purpose::STANDARD.encode(set_signature));
    let bad_bundle = serde_json::to_string(&bundle_value).unwrap();
    let tampered_signature = sigstore_signature(
        payload.clone(),
        &signature,
        &[
            (COSIGN_CERTIFICATE_ANNOTATION_KEY, cert_pem.as_str()),
            (COSIGN_SET_ANNOTATION_KEY, bad_bundle.as_str()),
        ],
    );
    let tampered_source = work.join("fulcio-tampered-src");
    write_signed_dir(&image, &tampered_source, &tampered_signature);
    let tampered_policy = work.join("fulcio-tampered.json");
    write_policy_for_dir(&tampered_policy, &tampered_source, requirement.clone());
    let out = copy_with_policy(
        &home,
        &tampered_policy,
        &tampered_source,
        &work.join("fulcio-tampered-out"),
    );
    assert_source_rejected(&out, "Rekor SET");

    // Missing bundle annotation.
    let missing_bundle_signature = sigstore_signature(
        payload.clone(),
        &signature,
        &[(COSIGN_CERTIFICATE_ANNOTATION_KEY, cert_pem.as_str())],
    );
    let missing_bundle_source = work.join("fulcio-missing-bundle-src");
    write_signed_dir(&image, &missing_bundle_source, &missing_bundle_signature);
    let missing_bundle_policy = work.join("fulcio-missing-bundle.json");
    write_policy_for_dir(&missing_bundle_policy, &missing_bundle_source, requirement);
    let out = copy_with_policy(
        &home,
        &missing_bundle_policy,
        &missing_bundle_source,
        &work.join("fulcio-missing-bundle-out"),
    );
    assert_source_rejected(&out, COSIGN_SET_ANNOTATION_KEY);

    // Untrusted Fulcio CA.
    let other_root = make_ca(40, "Other Fulcio CA");
    let other_root_path = work.join("other-fulcio-root.pem");
    write_file(&other_root_path, &other_root.cert.to_pem().unwrap());
    let untrusted_policy = work.join("fulcio-untrusted-ca.json");
    let untrusted = json!({
        "type": "sigstoreSigned",
        "fulcio": {
            "caPath": other_root_path.to_string_lossy().to_string(),
            "oidcIssuer": issuer,
            "subjectEmail": "fulcio-cli@example.com",
        },
        "rekorPublicKeyPath": rekor_public_path.to_string_lossy().to_string(),
        "signedIdentity": {
            "type": "exactReference",
            "dockerReference": FULCIO_REFERENCE,
        }
    });
    write_policy_for_dir(&untrusted_policy, &source, untrusted);
    let out = copy_with_policy(
        &home,
        &untrusted_policy,
        &source,
        &work.join("fulcio-untrusted-ca-out"),
    );
    assert_source_rejected(&out, "verifying leaf certificate failed");

    // Malformed policy exits 1 with policy error framing.
    let bad_policy = work.join("fulcio-invalid-policy.json");
    write_file(
        &bad_policy,
        br#"{"default":[{"type":"sigstoreSigned","fulcio":{"caData":"AA==","subjectEmail":"x@example.com"}}],"transports":{}}"#,
    );
    let out = copy_with_policy(
        &home,
        &bad_policy,
        &source,
        &work.join("fulcio-invalid-out"),
    );
    assert_policy_error(&out, "oidcIssuer");
}

// ---------------------------------------------------------------------------
// 3. generate-sigstore-key + keyPath sigstoreSigned policy
// ---------------------------------------------------------------------------

#[test]
fn generate_sigstore_key_and_key_policy_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let prefix = work.join("cli-key");
    let private_path = work.join("cli-key.private");
    let public_path = work.join("cli-key.pub");
    let passphrase_path = work.join("passphrase");
    write_file(&passphrase_path, b"secret-passphrase\n");

    let out = run_scry(
        &home,
        &strings(&[
            "generate-sigstore-key",
            "--output-prefix",
            prefix.to_str().unwrap(),
            "--passphrase-file",
            passphrase_path.to_str().unwrap(),
        ]),
        &[],
    );
    assert_ok(&out);
    assert!(private_path.is_file());
    assert!(public_path.is_file());

    let image = FixtureImage::single("latest", b"sigstore-key-cli", true);
    let source = work.join("key-src");
    image.write_dir(&source).unwrap();
    let signed = work.join("key-signed");
    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--sign-by-sigstore-private-key",
            private_path.to_str().unwrap(),
            "--sign-passphrase-file",
            passphrase_path.to_str().unwrap(),
            "--sign-identity",
            KEY_REFERENCE,
            &format!("dir:{}", source.display()),
            &format!("dir:{}", signed.display()),
        ]),
        &[],
    );
    assert_ok(&out);
    assert!(signed.join("signature-1").is_file());

    let requirement = json!({
        "type": "sigstoreSigned",
        "keyPath": public_path.to_string_lossy().to_string(),
        "signedIdentity": {
            "type": "exactReference",
            "dockerReference": KEY_REFERENCE,
        }
    });
    let policy_path = work.join("key-policy.json");
    write_policy_for_dir(&policy_path, &signed, requirement);
    let output = work.join("key-policy-out");
    let out = copy_with_policy(&home, &policy_path, &signed, &output);
    assert_ok(&out);
    assert_eq!(
        std::fs::read(output.join("manifest.json")).unwrap(),
        image.manifest
    );
    assert!(output.join("signature-1").is_file());

    // A different public key is rejected.
    let (_, other_public_pem) = generate_ec_key();
    let other_public_path = work.join("other-key.pub");
    write_file(&other_public_path, &other_public_pem);
    let wrong_requirement = json!({
        "type": "sigstoreSigned",
        "keyPath": other_public_path.to_string_lossy().to_string(),
        "signedIdentity": {
            "type": "exactReference",
            "dockerReference": KEY_REFERENCE,
        }
    });
    let wrong_policy = work.join("key-wrong-policy.json");
    write_policy_for_dir(&wrong_policy, &signed, wrong_requirement);
    let out = copy_with_policy(&home, &wrong_policy, &signed, &work.join("key-wrong-out"));
    assert_source_rejected(&out, "cryptographic signature verification failed");
}
