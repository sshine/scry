#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;

use base64::Engine as _;
use scry_core::policy::{
    ImageInfo, Policy, PolicyContext, PolicyError, PolicyRequirement, ReferenceMatch,
};
use scry_core::signing::gpg::{KeyRing, generate_gpg_keypair, sign_manifest_with_keyring};
use scry_core::signing::sigstore::{SigstoreSigner, generate_key_pair};
use scry_core::signing::{ImageSignature, manifest_digest};

const MANIFEST: &[u8] =
    b"{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\"}";

fn sign_key_and_manifest(uid: &str, reference: &str) -> (Vec<u8>, Vec<u8>, String) {
    let (secret, public) = generate_gpg_keypair(uid, None).unwrap();
    let mut ring = KeyRing::from_bytes(&secret).unwrap();
    ring.merge(KeyRing::from_bytes(&public).unwrap());
    let sig = sign_manifest_with_keyring(&ring, MANIFEST, reference, uid, None).unwrap();
    (
        secret,
        public,
        base64::engine::general_purpose::STANDARD.encode(sig),
    )
}

#[test]
fn policy_insecure_and_reject() {
    let policy = Policy::insecure();
    let image = ImageInfo::docker("testing/manifest:latest", MANIFEST.to_vec()).unwrap();
    let ctx = PolicyContext::new(policy);
    ctx.verify_image(&image).unwrap();

    let policy = Policy::from_bytes(br#"{"default":[{"type":"reject"}],"transports":{}}"#).unwrap();
    let ctx = PolicyContext::new(policy);
    let err = ctx.verify_image(&image).unwrap_err();
    assert!(err.to_string().contains("is rejected by policy"));
}

#[test]
fn policy_signed_by_key_path_and_key_data() {
    let dir = tempfile::tempdir().unwrap();
    let reference = "testing/manifest:latest";
    let (_, public, sig_b64) = sign_key_and_manifest("Signer <signer@example.com>", reference);
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(&sig_b64)
        .unwrap();
    let key_path = dir.path().join("pub.gpg");
    std::fs::write(&key_path, &public).unwrap();

    let policy_json = serde_json::json!({
        "default": [{"type": "reject"}],
        "transports": {"docker": {"docker.io/testing": [
            {"type": "signedBy", "keyType": "GPGKeys", "keyPath": key_path.to_str().unwrap()}
        ]}}
    });
    let policy = Policy::from_bytes(&serde_json::to_vec(&policy_json).unwrap()).unwrap();
    let mut image = ImageInfo::docker(reference, MANIFEST.to_vec()).unwrap();
    image.signatures = vec![ImageSignature::SimpleSigning(sig_bytes.clone())];
    let ctx = PolicyContext::new(policy.clone());
    let eval = ctx.verify_image(&image).unwrap();
    assert!(eval.signature_verified);
    assert_eq!(eval.accepted_signatures.len(), 1);

    // keyData base64
    let policy_json2 = serde_json::json!({
        "default": [{"type": "reject"}],
        "transports": {"docker": {"": [
            {"type": "signedBy", "keyType": "GPGKeys",
             "keyData": base64::engine::general_purpose::STANDARD.encode(&public),
             "signedIdentity": {"type": "matchExact"}}
        ]}}
    });
    let policy2 = Policy::from_bytes(&serde_json::to_vec(&policy_json2).unwrap()).unwrap();
    assert!(PolicyContext::new(policy2).verify_image(&image).is_ok());

    // Wrong signed identity -> rejection mentioning identity.
    let policy_json3 = serde_json::json!({
        "default": [{"type": "signedBy", "keyType": "GPGKeys",
                     "keyPath": key_path.to_str().unwrap(),
                     "signedIdentity": {"type": "matchRepository"}}]
    });
    let policy3 = Policy::from_bytes(&serde_json::to_vec(&policy_json3).unwrap()).unwrap();
    let mut wrong_ref_image = ImageInfo::docker("other/repo:latest", MANIFEST.to_vec()).unwrap();
    wrong_ref_image.signatures = vec![ImageSignature::SimpleSigning(sig_bytes)];
    let err = PolicyContext::new(policy3)
        .verify_image(&wrong_ref_image)
        .unwrap_err();
    assert!(err.to_string().contains("not accepted"));

    // No signature exists.
    let mut unsigned = ImageInfo::docker(reference, MANIFEST.to_vec()).unwrap();
    unsigned.signatures = vec![];
    let err = PolicyContext::new(policy)
        .verify_image(&unsigned)
        .unwrap_err();
    assert!(err.to_string().contains("no signature exists"));
}

#[test]
fn policy_require_signed_and_reference_matches() {
    let policy = Policy::insecure();
    let image = ImageInfo::docker("testing/manifest:latest", MANIFEST.to_vec()).unwrap();
    let mut ctx = PolicyContext::new(policy);
    ctx.require_signature_verification(true);
    let err = ctx.verify_image(&image).unwrap_err();
    assert!(
        err.to_string()
            .contains("No signature verification policy found")
    );

    // exactReference ignores image identity and checks the signed reference.
    let (_, public, sig_b64) =
        sign_key_and_manifest("Signer <signer@example.com>", "localhost:5000/ns/name:tag");
    let sig = base64::engine::general_purpose::STANDARD
        .decode(sig_b64)
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("pub.gpg");
    std::fs::write(&key_path, &public).unwrap();
    let exact = ReferenceMatch::ExactReference {
        docker_reference: "localhost:5000/ns/name:tag".to_string(),
    };
    let policy = Policy {
        default: vec![PolicyRequirement::SignedBy(
            scry_core::policy::SignedBy::gpg_key_path(key_path.to_str().unwrap(), exact),
        )],
        transports: BTreeMap::new(),
    };
    let mut image = ImageInfo::docker("anything/else:latest", MANIFEST.to_vec()).unwrap();
    image.signatures = vec![ImageSignature::SimpleSigning(sig.clone())];
    assert!(PolicyContext::new(policy).verify_image(&image).is_ok());

    // exactRepository
    let exact_repo = ReferenceMatch::ExactRepository {
        docker_repository: "localhost:5000/ns/name".to_string(),
    };
    let policy = Policy {
        default: vec![PolicyRequirement::SignedBy(
            scry_core::policy::SignedBy::gpg_key_path(key_path.to_str().unwrap(), exact_repo),
        )],
        transports: BTreeMap::new(),
    };
    assert!(PolicyContext::new(policy).verify_image(&image).is_ok());

    // remapIdentity: image under localhost:5006/... signed as localhost:5005/...
    let (_, public2, sig2_b64) =
        sign_key_and_manifest("Remap <remap@example.com>", "localhost:5005/ns/name:tag");
    let sig2 = base64::engine::general_purpose::STANDARD
        .decode(sig2_b64)
        .unwrap();
    let key2 = dir.path().join("remap.pub");
    std::fs::write(&key2, &public2).unwrap();
    let remap = ReferenceMatch::RemapIdentity {
        prefix: "localhost:5006/ns".to_string(),
        signed_prefix: "localhost:5005/ns".to_string(),
    };
    let policy = Policy {
        default: vec![PolicyRequirement::SignedBy(
            scry_core::policy::SignedBy::gpg_key_path(key2.to_str().unwrap(), remap),
        )],
        transports: BTreeMap::new(),
    };
    let mut image = ImageInfo::docker("localhost:5006/ns/name:tag", MANIFEST.to_vec()).unwrap();
    image.signatures = vec![ImageSignature::SimpleSigning(sig2)];
    assert!(PolicyContext::new(policy).verify_image(&image).is_ok());
}

#[test]
fn policy_sigstore_signed() {
    let dir = tempfile::tempdir().unwrap();
    let keys = generate_key_pair(b"pw").unwrap();
    let pub_path = dir.path().join("cosign.pub");
    std::fs::write(&pub_path, &keys.public_key).unwrap();
    let signer = SigstoreSigner::from_private_key_bytes(&keys.private_key, b"pw").unwrap();
    let reference = "testing/manifest:latest";
    let sig = signer.sign_manifest(MANIFEST, reference).unwrap();

    let policy_json = serde_json::json!({
        "default": [{"type": "reject"}],
        "transports": {"docker": {"docker.io/testing": [
            {"type": "sigstoreSigned", "keyPath": pub_path.to_str().unwrap()}
        ]}}
    });
    let policy = Policy::from_bytes(&serde_json::to_vec(&policy_json).unwrap()).unwrap();
    let mut image = ImageInfo::docker(reference, MANIFEST.to_vec()).unwrap();
    image.signatures = vec![ImageSignature::Sigstore(sig)];
    let eval = PolicyContext::new(policy).verify_image(&image).unwrap();
    assert!(eval.signature_verified);

    let mut unsigned = ImageInfo::docker(reference, MANIFEST.to_vec()).unwrap();
    unsigned.signatures = vec![];
    let policy = Policy::from_bytes(&serde_json::to_vec(&policy_json).unwrap()).unwrap();
    let err = PolicyContext::new(policy)
        .verify_image(&unsigned)
        .unwrap_err();
    assert!(err.to_string().contains("no signature exists"));
}

#[test]
fn policy_parse_rejects_unknown_keys_and_bad_requirements() {
    assert!(matches!(
        Policy::from_bytes(br#"{"transports":{}}"#),
        Err(PolicyError::InvalidPolicyFormatError(_))
    ));
    assert!(Policy::from_bytes(br#"{"default":[{"type":"reject"}],"bogus":1}"#).is_err());
    assert!(Policy::from_bytes(br#"{"default":[{"type":"bogus"}]}"#).is_err());
    assert!(Policy::from_bytes(br#"{"default":[]}"#).is_err());
    assert!(Policy::from_bytes(
        br#"{"default":[{"type":"signedBy","keyType":"GPGKeys","keyPath":"a","keyData":"YQ=="}]}"#
    )
    .is_err());
    assert!(
        Policy::from_bytes(br#"{"default":[{"type":"signedBy","keyType":"Bogus","keyPath":"a"}]}"#)
            .is_err()
    );
}

#[test]
fn manifest_digest_matches_policy_digest() {
    let img = ImageInfo::docker("testing/manifest:latest", MANIFEST.to_vec()).unwrap();
    assert_eq!(img.manifest_digest, manifest_digest(MANIFEST));
}
