#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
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
use scry_core::policy::{ImageInfo, Policy, PolicyContext};
use scry_core::signing::sigstore::{
    COSIGN_CERTIFICATE_ANNOTATION_KEY, COSIGN_CHAIN_ANNOTATION_KEY, COSIGN_SET_ANNOTATION_KEY,
    COSIGN_SIGNATURE_ANNOTATION_KEY, SigstoreSignature, SigstoreSigner, generate_key_pair,
};
use scry_core::signing::{ImageSignature, compute_digest};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const MANIFEST: &[u8] =
    b"{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\"}";
const REFERENCE: &str = "testing/manifest:latest";

struct TestCert {
    cert: X509,
    key: PKey<Private>,
}

#[derive(Clone, Copy)]
enum FulcioExtension {
    V1,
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

fn make_ca(issuer: Option<&TestCert>, serial: u32, common_name: &str) -> TestCert {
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
    match issuer {
        Some(issuer) => builder.set_issuer_name(issuer.cert.subject_name()).unwrap(),
        None => builder.set_issuer_name(&name).unwrap(),
    }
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
    let signing_key = issuer.map(|issuer| &issuer.key).unwrap_or(&key);
    builder.sign(signing_key, MessageDigest::sha256()).unwrap();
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
            FulcioExtension::V1 => ("1.3.6.1.4.1.57264.1.1", issuer_uri.as_bytes().to_vec()),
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

fn wrapped_base64(bytes: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut out = String::new();
    for (index, chunk) in encoded.as_bytes().chunks(64).enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str(std::str::from_utf8(chunk).unwrap());
    }
    out
}

fn payload_for(manifest: &[u8], reference: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "critical": {
            "identity": {"docker-reference": reference},
            "image": {"docker-manifest-digest": compute_digest(manifest)},
            "type": "cosign container image signature",
        },
        "optional": {"creator": "scry-test", "timestamp": 1_700_000_000},
    }))
    .unwrap()
}

fn sigstore_signature(
    payload: Vec<u8>,
    signature: &[u8],
    annotations: &[(&str, &str)],
) -> ImageSignature {
    let mut map = BTreeMap::new();
    map.insert(
        COSIGN_SIGNATURE_ANNOTATION_KEY.to_string(),
        wrapped_base64(signature),
    );
    for (key, value) in annotations {
        map.insert((*key).to_string(), (*value).to_string());
    }
    ImageSignature::Sigstore(SigstoreSignature::new(payload, map))
}

fn policy_for(requirement: Value) -> Policy {
    let policy_json = json!({
        "default": [{"type": "reject"}],
        "transports": {
            "docker": {
                "docker.io/testing": [requirement]
            }
        }
    });
    Policy::from_bytes(&serde_json::to_vec(&policy_json).unwrap()).unwrap()
}

fn evaluate(
    policy: Policy,
    signatures: Vec<ImageSignature>,
    manifest: &[u8],
) -> Result<(), String> {
    let mut image = ImageInfo::docker(REFERENCE, manifest.to_vec()).unwrap();
    image.signatures = signatures;
    PolicyContext::new(policy)
        .verify_image(&image)
        .map(|_| ())
        .map_err(|err| err.to_string())
}

fn pki_requirement(ca_roots_path: &std::path::Path, required_claim: Value) -> Value {
    let mut pki = json!({
        "caRootsPath": ca_roots_path.to_string_lossy().to_string(),
    });
    if let Value::Object(claims) = required_claim {
        for (key, value) in claims {
            pki[key] = value;
        }
    }
    json!({
        "type": "sigstoreSigned",
        "pki": pki,
        "signedIdentity": {
            "type": "exactReference",
            "dockerReference": REFERENCE,
        }
    })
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
                    "value": hex::encode(Sha256::digest(payload)),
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
    // Deliberately place the Payload fields in non-canonical order: verification
    // must canonicalize before checking the SET signature.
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

#[test]
fn pki_policy_accepts_and_rejects_certificate_claims() {
    let dir = tempfile::tempdir().unwrap();
    let root = make_ca(None, 1, "PKI Root CA");
    let root_path = dir.path().join("root.pem");
    std::fs::write(&root_path, root.cert.to_pem().unwrap()).unwrap();
    let leaf = make_leaf(
        &root,
        2,
        "PKI Leaf",
        "pki@example.com",
        "signer.example.com",
        None,
    );

    let payload = payload_for(MANIFEST, REFERENCE);
    let signature = sign_bytes(&leaf.key, &payload);
    let cert_pem = String::from_utf8(leaf.cert.to_pem().unwrap()).unwrap();
    let valid_signature = sigstore_signature(
        payload.clone(),
        &signature,
        &[(COSIGN_CERTIFICATE_ANNOTATION_KEY, cert_pem.as_str())],
    );
    let requirement = pki_requirement(
        &root_path,
        json!({"subjectEmail": "pki@example.com", "subjectHostname": "signer.example.com"}),
    );

    assert!(
        evaluate(
            policy_for(requirement.clone()),
            vec![valid_signature.clone()],
            MANIFEST
        )
        .is_ok()
    );

    // Email constraint mismatch.
    let wrong_email = pki_requirement(&root_path, json!({"subjectEmail": "other@example.com"}));
    let err = evaluate(
        policy_for(wrong_email),
        vec![valid_signature.clone()],
        MANIFEST,
    )
    .unwrap_err();
    assert!(err.contains("Required email"), "{err}");

    // Hostname constraint mismatch.
    let wrong_hostname =
        pki_requirement(&root_path, json!({"subjectHostname": "other.example.com"}));
    let err = evaluate(
        policy_for(wrong_hostname),
        vec![valid_signature.clone()],
        MANIFEST,
    )
    .unwrap_err();
    assert!(err.contains("Unexpected subject hostname"), "{err}");

    // A certificate issued by an untrusted CA must not be accepted.
    let other_root = make_ca(None, 10, "Other Root CA");
    let other_leaf = make_leaf(
        &other_root,
        11,
        "Other Leaf",
        "pki@example.com",
        "signer.example.com",
        None,
    );
    let other_signature = sign_bytes(&other_leaf.key, &payload);
    let other_cert_pem = String::from_utf8(other_leaf.cert.to_pem().unwrap()).unwrap();
    let untrusted_signature = sigstore_signature(
        payload.clone(),
        &other_signature,
        &[(COSIGN_CERTIFICATE_ANNOTATION_KEY, other_cert_pem.as_str())],
    );
    let err = evaluate(
        policy_for(requirement.clone()),
        vec![untrusted_signature],
        MANIFEST,
    )
    .unwrap_err();
    assert!(
        err.contains("verifying leaf certificate failed")
            || err.contains("unable to get local issuer"),
        "{err}"
    );

    // Wrong manifest digest.
    let err = evaluate(
        policy_for(requirement.clone()),
        vec![valid_signature.clone()],
        b"different manifest",
    )
    .unwrap_err();
    assert!(err.contains("Signature for digest"), "{err}");

    // Wrong signature bytes.
    let mut bad_signature = signature.clone();
    let last = bad_signature.len() - 1;
    bad_signature[last] ^= 0x01;
    let bad_annotations_sig = sigstore_signature(
        payload.clone(),
        &bad_signature,
        &[(COSIGN_CERTIFICATE_ANNOTATION_KEY, cert_pem.as_str())],
    );
    let err = evaluate(
        policy_for(requirement.clone()),
        vec![bad_annotations_sig],
        MANIFEST,
    )
    .unwrap_err();
    assert!(
        err.contains("cryptographic signature verification failed"),
        "{err}"
    );

    // Missing certificate annotation.
    let missing_cert = sigstore_signature(payload.clone(), &signature, &[]);
    let err = evaluate(
        policy_for(requirement.clone()),
        vec![missing_cert],
        MANIFEST,
    )
    .unwrap_err();
    assert!(err.contains(COSIGN_CERTIFICATE_ANNOTATION_KEY), "{err}");

    // caRootsData instead of caRootsPath.
    let data_requirement = json!({
        "type": "sigstoreSigned",
        "pki": {
            "caRootsData": base64::engine::general_purpose::STANDARD
                .encode(root.cert.to_pem().unwrap()),
            "subjectEmail": "pki@example.com",
        },
        "signedIdentity": {
            "type": "exactReference",
            "dockerReference": REFERENCE,
        }
    });
    assert!(
        evaluate(
            policy_for(data_requirement),
            vec![valid_signature],
            MANIFEST
        )
        .is_ok()
    );
}

#[test]
fn pki_policy_uses_intermediates_and_chain_annotation() {
    let dir = tempfile::tempdir().unwrap();
    let root = make_ca(None, 20, "Root CA");
    let intermediate = make_ca(Some(&root), 21, "Intermediate CA");
    let leaf = make_leaf(
        &intermediate,
        22,
        "Leaf",
        "chain@example.com",
        "chain.example.com",
        None,
    );
    let root_path = dir.path().join("root.pem");
    let intermediate_path = dir.path().join("intermediate.pem");
    std::fs::write(&root_path, root.cert.to_pem().unwrap()).unwrap();
    std::fs::write(&intermediate_path, intermediate.cert.to_pem().unwrap()).unwrap();

    let payload = payload_for(MANIFEST, REFERENCE);
    let signature = sign_bytes(&leaf.key, &payload);
    let cert_pem = String::from_utf8(leaf.cert.to_pem().unwrap()).unwrap();

    // Without a trusted intermediate or chain annotation, verification fails.
    let no_chain = sigstore_signature(
        payload.clone(),
        &signature,
        &[(COSIGN_CERTIFICATE_ANNOTATION_KEY, cert_pem.as_str())],
    );
    let requirement_no_intermediate = json!({
        "type": "sigstoreSigned",
        "pki": {
            "caRootsPath": root_path.to_string_lossy().to_string(),
            "subjectEmail": "chain@example.com",
        },
        "signedIdentity": {"type": "exactReference", "dockerReference": REFERENCE}
    });
    let err = evaluate(
        policy_for(requirement_no_intermediate.clone()),
        vec![no_chain.clone()],
        MANIFEST,
    )
    .unwrap_err();
    assert!(err.contains("verifying leaf certificate failed"), "{err}");

    // With the intermediate configured in policy, no chain annotation is needed.
    let requirement_with_intermediate = json!({
        "type": "sigstoreSigned",
        "pki": {
            "caRootsPath": root_path.to_string_lossy().to_string(),
            "caIntermediatesPath": intermediate_path.to_string_lossy().to_string(),
            "subjectEmail": "chain@example.com",
        },
        "signedIdentity": {"type": "exactReference", "dockerReference": REFERENCE}
    });
    assert!(
        evaluate(
            policy_for(requirement_with_intermediate),
            vec![no_chain],
            MANIFEST
        )
        .is_ok()
    );

    // A chain annotation containing intermediate + root also supplies the
    // intermediate (the final root is not trusted from the annotation).
    let mut chain_pem = String::from_utf8(intermediate.cert.to_pem().unwrap()).unwrap();
    chain_pem.push_str(&String::from_utf8(root.cert.to_pem().unwrap()).unwrap());
    let chain_signature = sigstore_signature(
        payload,
        &signature,
        &[
            (COSIGN_CERTIFICATE_ANNOTATION_KEY, cert_pem.as_str()),
            (COSIGN_CHAIN_ANNOTATION_KEY, chain_pem.as_str()),
        ],
    );
    assert!(
        evaluate(
            policy_for(requirement_no_intermediate),
            vec![chain_signature],
            MANIFEST
        )
        .is_ok()
    );
}

#[test]
fn fulcio_policy_with_rekor_and_oidc_constraints() {
    let root = make_ca(None, 30, "Fulcio Root CA");
    let (rekor_key, rekor_public_pem) = generate_ec_key();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let issuer = "https://issuer.example.com";

    for (version, serial) in [(FulcioExtension::V1, 31), (FulcioExtension::V2, 32)] {
        let leaf = make_leaf(
            &root,
            serial,
            "Fulcio Leaf",
            "fulcio@example.com",
            "fulcio.example.com",
            Some((version, issuer)),
        );
        let payload = payload_for(MANIFEST, REFERENCE);
        let signature = sign_bytes(&leaf.key, &payload);
        let cert_pem_bytes = leaf.cert.to_pem().unwrap();
        let cert_pem = String::from_utf8(cert_pem_bytes.clone()).unwrap();
        let bundle = make_rekor_bundle(&rekor_key, &cert_pem_bytes, &signature, &payload, now);
        let good = sigstore_signature(
            payload.clone(),
            &signature,
            &[
                (COSIGN_CERTIFICATE_ANNOTATION_KEY, cert_pem.as_str()),
                (COSIGN_SET_ANNOTATION_KEY, bundle.as_str()),
            ],
        );
        let requirement = json!({
            "type": "sigstoreSigned",
            "fulcio": {
                "caData": base64::engine::general_purpose::STANDARD
                    .encode(root.cert.to_pem().unwrap()),
                "oidcIssuer": issuer,
                "subjectEmail": "fulcio@example.com",
            },
            "rekorPublicKeyData": base64::engine::general_purpose::STANDARD
                .encode(&rekor_public_pem),
            "signedIdentity": {"type": "exactReference", "dockerReference": REFERENCE}
        });
        assert!(
            evaluate(
                policy_for(requirement.clone()),
                vec![good.clone()],
                MANIFEST
            )
            .is_ok(),
            "Fulcio issuer extension version failed"
        );

        // Wrong OIDC issuer.
        let wrong_issuer = json!({
            "type": "sigstoreSigned",
            "fulcio": {
                "caData": base64::engine::general_purpose::STANDARD
                    .encode(root.cert.to_pem().unwrap()),
                "oidcIssuer": "https://wrong.example.com",
                "subjectEmail": "fulcio@example.com",
            },
            "rekorPublicKeyData": base64::engine::general_purpose::STANDARD
                .encode(&rekor_public_pem),
            "signedIdentity": {"type": "exactReference", "dockerReference": REFERENCE}
        });
        let err = evaluate(policy_for(wrong_issuer), vec![good.clone()], MANIFEST).unwrap_err();
        assert!(err.contains("Unexpected Fulcio OIDC issuer"), "{err}");

        // Wrong subject email.
        let wrong_email = json!({
            "type": "sigstoreSigned",
            "fulcio": {
                "caData": base64::engine::general_purpose::STANDARD
                    .encode(root.cert.to_pem().unwrap()),
                "oidcIssuer": issuer,
                "subjectEmail": "other@example.com",
            },
            "rekorPublicKeyData": base64::engine::general_purpose::STANDARD
                .encode(&rekor_public_pem),
            "signedIdentity": {"type": "exactReference", "dockerReference": REFERENCE}
        });
        let err = evaluate(policy_for(wrong_email), vec![good.clone()], MANIFEST).unwrap_err();
        assert!(err.contains("Required email"), "{err}");

        // Missing bundle annotation.
        let missing_bundle = sigstore_signature(
            payload.clone(),
            &signature,
            &[(COSIGN_CERTIFICATE_ANNOTATION_KEY, cert_pem.as_str())],
        );
        let err = evaluate(
            policy_for(requirement.clone()),
            vec![missing_bundle],
            MANIFEST,
        )
        .unwrap_err();
        assert!(err.contains(COSIGN_SET_ANNOTATION_KEY), "{err}");

        // Tampered Rekor SET signature.
        let mut bundle_value: Value = serde_json::from_str(&bundle).unwrap();
        let timestamp = bundle_value["SignedEntryTimestamp"]
            .as_str()
            .unwrap()
            .to_string();
        let mut set_sig = base64::engine::general_purpose::STANDARD
            .decode(timestamp)
            .unwrap();
        let last = set_sig.len() - 1;
        set_sig[last] ^= 0x01;
        bundle_value["SignedEntryTimestamp"] =
            Value::String(base64::engine::general_purpose::STANDARD.encode(set_sig));
        let bad_bundle = serde_json::to_string(&bundle_value).unwrap();
        let tampered = sigstore_signature(
            payload.clone(),
            &signature,
            &[
                (COSIGN_CERTIFICATE_ANNOTATION_KEY, cert_pem.as_str()),
                (COSIGN_SET_ANNOTATION_KEY, bad_bundle.as_str()),
            ],
        );
        let err = evaluate(policy_for(requirement.clone()), vec![tampered], MANIFEST).unwrap_err();
        assert!(err.contains("Rekor SET"), "{err}");

        // Wrong Rekor public key.
        let (_, other_rekor_public_pem) = generate_ec_key();
        let wrong_rekor = json!({
            "type": "sigstoreSigned",
            "fulcio": {
                "caData": base64::engine::general_purpose::STANDARD
                    .encode(root.cert.to_pem().unwrap()),
                "oidcIssuer": issuer,
                "subjectEmail": "fulcio@example.com",
            },
            "rekorPublicKeyData": base64::engine::general_purpose::STANDARD
                .encode(&other_rekor_public_pem),
            "signedIdentity": {"type": "exactReference", "dockerReference": REFERENCE}
        });
        let err = evaluate(policy_for(wrong_rekor), vec![good], MANIFEST).unwrap_err();
        assert!(err.contains("Rekor SET"), "{err}");

        // Wrong manifest digest.
        let err = evaluate(
            policy_for(requirement),
            vec![sigstore_signature(
                payload,
                &signature,
                &[
                    (COSIGN_CERTIFICATE_ANNOTATION_KEY, cert_pem.as_str()),
                    (COSIGN_SET_ANNOTATION_KEY, bundle.as_str()),
                ],
            )],
            b"different manifest",
        )
        .unwrap_err();
        assert!(err.contains("does not match"), "{err}");
    }
}

#[test]
fn key_policy_with_rekor_requires_matching_set() {
    let keys = generate_key_pair(b"pw").unwrap();
    let signer = SigstoreSigner::from_private_key_bytes(&keys.private_key, b"pw").unwrap();
    let sig = signer.sign_manifest(MANIFEST, REFERENCE).unwrap();
    let payload = sig.untrusted_payload.clone();
    let signature_b64 = sig
        .untrusted_annotations
        .get(COSIGN_SIGNATURE_ANNOTATION_KEY)
        .unwrap();
    let signature = base64::engine::general_purpose::STANDARD
        .decode(signature_b64)
        .unwrap();
    let (rekor_key, rekor_public_pem) = generate_ec_key();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let bundle = make_rekor_bundle(&rekor_key, &keys.public_key, &signature, &payload, now);
    let mut annotations = sig.untrusted_annotations.clone();
    annotations.insert(COSIGN_SET_ANNOTATION_KEY.to_string(), bundle.clone());
    let with_bundle = ImageSignature::Sigstore(SigstoreSignature {
        untrusted_mime_type: sig.untrusted_mime_type.clone(),
        untrusted_payload: payload.clone(),
        untrusted_annotations: annotations,
    });
    let requirement = json!({
        "type": "sigstoreSigned",
        "keyData": base64::engine::general_purpose::STANDARD.encode(&keys.public_key),
        "rekorPublicKeyData": base64::engine::general_purpose::STANDARD
            .encode(&rekor_public_pem),
        "signedIdentity": {"type": "exactReference", "dockerReference": REFERENCE}
    });
    assert!(evaluate(policy_for(requirement.clone()), vec![with_bundle], MANIFEST).is_ok());

    // Without a bundle annotation, key+Rekor must reject.
    let no_bundle = ImageSignature::Sigstore(sig);
    let err = evaluate(policy_for(requirement), vec![no_bundle], MANIFEST).unwrap_err();
    assert!(err.contains(COSIGN_SET_ANNOTATION_KEY), "{err}");
}
