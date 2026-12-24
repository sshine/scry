#![allow(clippy::unwrap_used)]

use std::path::Path;

use scry_core::signing::gpg::{
    KeyRing, generate_gpg_keypair, sign_manifest_with_keyring, untrusted_signature_info,
    verify_manifest_signature_with_keyring,
};
use scry_core::signing::sigstore::{SigstoreSigner, SigstoreVerifier, generate_key_pair};
use scry_core::signing::storage::{
    fetch_lookaside_http_signatures, read_dir_signatures, read_lookaside_file_signatures,
    sigstore_attachment_tag, write_dir_signatures, write_lookaside_file_signatures,
};
use scry_core::signing::{ImageSignature, SigningError};

const MANIFEST: &[u8] =
    b"{\"schemaVersion\":2,\"mediaType\":\"application/vnd.docker.distribution.manifest.v2+json\"}";
const REF: &str = "testing/manifest";

#[test]
fn simple_signing_roundtrip_and_untrusted_dump() {
    let (secret, public) = generate_gpg_keypair("Test User <test@example.com>", None).unwrap();
    let public_ring = KeyRing::from_bytes(&public).unwrap();
    let fingerprints = public_ring.public_fingerprints();
    assert_eq!(fingerprints.len(), 1);
    let fp = fingerprints[0].clone();

    let mut secret_ring = KeyRing::from_bytes(&secret).unwrap();
    secret_ring.merge(KeyRing::from_bytes(&public).unwrap());

    let sig =
        sign_manifest_with_keyring(&secret_ring, MANIFEST, REF, "test@example.com", None).unwrap();
    assert_eq!(sig.first().map(|b| b & 0x80 != 0), Some(true));

    let (verified, used_fp) = verify_manifest_signature_with_keyring(
        &sig,
        MANIFEST,
        REF,
        &public_ring,
        std::slice::from_ref(&fp),
    )
    .unwrap();
    assert_eq!(used_fp, fp);
    assert_eq!(verified.docker_reference, REF);
    assert_eq!(
        verified.docker_manifest_digest,
        scry_core::signing::manifest_digest(MANIFEST)
    );

    // Wrong manifest, wrong reference, wrong trusted key.
    assert!(
        verify_manifest_signature_with_keyring(
            &sig,
            b"other manifest",
            REF,
            &public_ring,
            std::slice::from_ref(&fp)
        )
        .is_err()
    );
    assert!(
        verify_manifest_signature_with_keyring(
            &sig,
            MANIFEST,
            "other/manifest",
            &public_ring,
            std::slice::from_ref(&fp)
        )
        .is_err()
    );
    let (_, other_pub) = generate_gpg_keypair("Other <other@example.com>", None).unwrap();
    let other_ring = KeyRing::from_bytes(&other_pub).unwrap();
    assert!(
        verify_manifest_signature_with_keyring(
            &sig,
            MANIFEST,
            REF,
            &other_ring,
            std::slice::from_ref(&fp)
        )
        .is_err()
    );

    let info = untrusted_signature_info(&sig).unwrap();
    assert_eq!(info.untrusted_docker_reference, REF);
    assert_eq!(
        info.untrusted_docker_manifest_digest,
        scry_core::signing::manifest_digest(MANIFEST)
    );
    assert!(
        info.untrusted_creator_id
            .as_deref()
            .unwrap()
            .starts_with("atomic")
    );
    assert!(info.untrusted_timestamp.is_some());
    assert_eq!(info.untrusted_short_key_identifier.len(), 16);
    let json = info.to_json_string_pretty().unwrap();
    assert!(json.contains("UntrustedDockerManifestDigest"));
    assert!(json.contains("UntrustedShortKeyIdentifier"));

    // Any fingerprint accepts a key present in the ring.
    let (_, used_any) = verify_manifest_signature_with_keyring(
        &sig,
        MANIFEST,
        REF,
        &public_ring,
        &["any".to_string()],
    )
    .unwrap();
    assert_eq!(used_any, fp);
}

#[test]
fn simple_signing_with_passphrase() {
    let (secret, public) =
        generate_gpg_keypair("Pass User <pass@example.com>", Some("secret")).unwrap();
    let public_ring = KeyRing::from_bytes(&public).unwrap();
    let fp = public_ring.public_fingerprints()[0].clone();
    let secret_ring = KeyRing::from_bytes(&secret).unwrap();

    let sig = sign_manifest_with_keyring(&secret_ring, MANIFEST, REF, &fp, Some("secret")).unwrap();
    // Wrong passphrase fails.
    assert!(sign_manifest_with_keyring(&secret_ring, MANIFEST, REF, &fp, Some("wrong")).is_err());
    // Passphrase with newline is rejected like skopeo.
    assert!(
        sign_manifest_with_keyring(&secret_ring, MANIFEST, REF, &fp, Some("secret\n")).is_err()
    );
    verify_manifest_signature_with_keyring(&sig, MANIFEST, REF, &public_ring, &[fp]).unwrap();
}

#[test]
fn gnupg_home_pubring_and_keybox() {
    let dir = tempfile::tempdir().unwrap();
    let (secret, public) = generate_gpg_keypair("Home <home@example.com>", None).unwrap();
    std::fs::write(dir.path().join("pubring.gpg"), &public).unwrap();
    std::fs::write(dir.path().join("secring.gpg"), &secret).unwrap();
    let ring = KeyRing::from_gnupg_home_dir(dir.path()).unwrap();
    assert_eq!(ring.public_fingerprints().len(), 1);
    let fp = ring.public_fingerprints()[0].clone();
    let sig = sign_manifest_with_keyring(&ring, MANIFEST, REF, &fp, None).unwrap();
    verify_manifest_signature_with_keyring(
        &sig,
        MANIFEST,
        REF,
        &KeyRing::from_bytes(&public).unwrap(),
        &[fp],
    )
    .unwrap();

    // Wrap the public key in a minimal GnuPG keybox blob and load via pubring.kbx.
    let dir2 = tempfile::tempdir().unwrap();
    let key_len = public.len();
    let total = 21 + key_len;
    let mut kbx = vec![0u8; 32];
    kbx[0..4].copy_from_slice(&32u32.to_be_bytes());
    kbx[8..12].copy_from_slice(b"KBXf");
    let blob_start = kbx.len();
    let mut blob = vec![0u8; 21];
    blob[0..4].copy_from_slice(&(total as u32).to_be_bytes());
    blob[4] = 2;
    blob[5..8].copy_from_slice(&[1, 0, 0]);
    blob[8..12].copy_from_slice(&21u32.to_be_bytes());
    blob[12..16].copy_from_slice(&(key_len as u32).to_be_bytes());
    blob.extend_from_slice(&public);
    assert_eq!(blob.len(), total);
    kbx.extend_from_slice(&blob);
    assert!(kbx.len() > blob_start);
    std::fs::write(dir2.path().join("pubring.kbx"), &kbx).unwrap();
    let ring2 = KeyRing::from_gnupg_home_dir(dir2.path()).unwrap();
    assert_eq!(ring2.public_fingerprints().len(), 1);
    // Signing without a secret keyring fails with KeyNotFound.
    assert!(matches!(
        sign_manifest_with_keyring(&ring2, MANIFEST, REF, "home@example.com", None),
        Err(SigningError::KeyNotFound(_))
    ));
}

#[test]
fn bundled_skopeo_fixture_if_available() {
    let fixtures = Path::new("/home/sshine/Projects/nursery/skopeo/cmd/skopeo/fixtures");
    if !fixtures.join("image.signature").exists() {
        return;
    }
    let manifest = std::fs::read(fixtures.join("image.manifest.json")).unwrap();
    let signature = std::fs::read(fixtures.join("image.signature")).unwrap();
    let pubring = std::fs::read(fixtures.join("pubring.gpg")).unwrap();
    let ring = KeyRing::from_bytes(&pubring).unwrap();
    let info = untrusted_signature_info(&signature).unwrap();
    assert_eq!(info.untrusted_docker_reference, "testing/manifest");
    assert_eq!(info.untrusted_short_key_identifier, "E932F44B23E8DD43");
    assert_eq!(info.untrusted_timestamp, Some(1458239713));
    // Corrupt signature contents can still be dumped without verification.
    let corrupt = std::fs::read(fixtures.join("corrupt.signature")).unwrap();
    let corrupt_info = untrusted_signature_info(&corrupt).unwrap();
    assert_eq!(corrupt_info.untrusted_docker_reference, "testing/manifest");
    let (verified, fp) = verify_manifest_signature_with_keyring(
        &signature,
        &manifest,
        "testing/manifest",
        &ring,
        &["08CD26E446E2E95249B7A405E932F44B23E8DD43".to_string()],
    )
    .unwrap();
    assert_eq!(fp, "08CD26E446E2E95249B7A405E932F44B23E8DD43");
    assert_eq!(
        verified.docker_manifest_digest,
        "sha256:20bf21ed457b390829cdbeec8795a7bea1626991fda603e0d01b4e7f60427e55"
    );

    // Also verify our rPGP signing output with the fixture secret keyring.
    let secring = std::fs::read(fixtures.join("secring.gpg")).unwrap();
    let ring_with_secret = KeyRing::from_bytes(&secring).unwrap();
    let sig = sign_manifest_with_keyring(
        &ring_with_secret,
        &manifest,
        "testing/manifest",
        "08CD26E446E2E95249B7A405E932F44B23E8DD43",
        None,
    )
    .unwrap();
    let (_, fp2) = verify_manifest_signature_with_keyring(
        &sig,
        &manifest,
        "testing/manifest",
        &ring,
        &["any".to_string()],
    )
    .unwrap();
    assert_eq!(fp2, "08CD26E446E2E95249B7A405E932F44B23E8DD43");
}

#[test]
fn sigstore_keygen_sign_verify_and_blob() {
    let keys = generate_key_pair(b"pw").unwrap();
    assert!(
        keys.private_key
            .starts_with(b"-----BEGIN ENCRYPTED COSIGN PRIVATE KEY-----")
    );
    let signer = SigstoreSigner::from_private_key_bytes(&keys.private_key, b"pw").unwrap();
    let sig = signer
        .sign_manifest(MANIFEST, "testing/manifest:latest")
        .unwrap();
    assert_eq!(
        sig.untrusted_mime_type,
        "application/vnd.dev.cosign.simplesigning.v1+json"
    );
    let verifier = SigstoreVerifier::from_public_key_pem(&keys.public_key).unwrap();
    verifier
        .verify_signature(&sig, MANIFEST, "testing/manifest:latest")
        .unwrap();
    assert!(
        verifier
            .verify_signature(&sig, MANIFEST, "other/manifest:latest")
            .is_err()
    );

    let blob = ImageSignature::Sigstore(sig.clone()).to_blob().unwrap();
    assert_eq!(blob[0], 0);
    let parsed = ImageSignature::from_blob(&blob).unwrap();
    assert_eq!(parsed, ImageSignature::Sigstore(sig));
}

#[test]
fn signature_storage_helpers() {
    let dir = tempfile::tempdir().unwrap();
    let (secret, public) = generate_gpg_keypair("Store <store@example.com>", None).unwrap();
    let mut ring = KeyRing::from_bytes(&secret).unwrap();
    ring.merge(KeyRing::from_bytes(&public).unwrap());
    let sig = sign_manifest_with_keyring(&ring, MANIFEST, REF, "store@example.com", None).unwrap();
    let image_sigs = vec![ImageSignature::SimpleSigning(sig)];

    write_dir_signatures(dir.path(), None, &image_sigs).unwrap();
    assert!(dir.path().join("signature-1").is_file());
    assert_eq!(read_dir_signatures(dir.path(), None).unwrap(), image_sigs);

    let digest = scry_core::signing::manifest_digest(MANIFEST);
    write_lookaside_file_signatures(dir.path(), "repo/name", &digest, &image_sigs).unwrap();
    let lookaside = read_lookaside_file_signatures(dir.path(), "repo/name", &digest).unwrap();
    assert_eq!(lookaside, image_sigs);
    assert!(sigstore_attachment_tag(&digest).unwrap().ends_with(".sig"));

    // HTTP fetch against an unavailable port returns an IO error.
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let client = reqwest::Client::new();
        let headers = reqwest::header::HeaderMap::new();
        // Use an invalid URL to avoid depending on network.
        let res =
            fetch_lookaside_http_signatures(&client, "not-a-url", "repo/name", &digest, &headers)
                .await;
        assert!(res.is_err());
    });
}
