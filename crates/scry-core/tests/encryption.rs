#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;

use base64::Engine as _;
use scry_core::encryption::{
    ANNOTATION_KEYS_JWE, ANNOTATION_KEYS_PGP, ANNOTATION_KEYS_PKCS7, ANNOTATION_PUBOPTS,
    DecryptConfig, EncryptConfig, LayerDescriptor, decrypt_layer, decrypt_media_type,
    decrypted_descriptor, encrypt_layer, encrypt_media_type, encrypted_descriptor,
    filter_encryption_annotations, is_encrypted_media_type, manifest_layer_descriptor,
    set_manifest_layer_descriptor,
};
use scry_core::signing::gpg::{KeyRing, generate_gpg_keypair};

const EC_PRIVATE: &str = "-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIGow9BQV9S3x4g90NN1uqstiA0RkJ+9W2422XtEX8L18oAoGCCqGSM49
AwEHoUQDQgAEEiQHXYboI0RjXrainLBbVomZYBuAA8NalAVk2hruSwX2YuX3P0by
xgEBTCryU9eSLaHIYh7J8U2LO+DVq1nnAg==
-----END EC PRIVATE KEY-----
";
const EC_PUBLIC: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEiQHXYboI0RjXrainLBbVomZYBuA
A8NalAVk2hruSwX2YuX3P0byxgEBTCryU9eSLaHIYh7J8U2LO+DVq1nnAg==
-----END PUBLIC KEY-----
";
const EC_ENCRYPTED_PRIVATE: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBCMF5SUBqSW9cj4Tgfi
JofsAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQQj1WFpumv6ZdscvX
Paa+3ASBkLCyn1ehujjxiMvvCvmZJiGPjb/vGNL0m4291UP1WcpY/MPr0uz9DeRP
plmT5DeD4hEjc3PUiL0zYKvHGD+y6dZTkuJY69WSapZILrsEnncQ6SBvIIcFdjf2
IwuN0LGd937zbohkElYB4Qh3/8NzZuu8MHjyq79igDDQPH6dcdhOxILX5dvJ5eQQ
mdmyMEzPSA==
-----END ENCRYPTED PRIVATE KEY-----
";
const EC2_PRIVATE: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgGHbqGlYyyy+Ewtaf
qU463h59EgN7CVlfvxtmfDqeR42hRANCAARJgJtHq8VOVBgZwoHwBc+SCBB2jdfl
9/lBnrZmuo/Gc0AUP9oEvn7dxZf1OsC758rRC0biQxglTgkbG4QWFV49
-----END PRIVATE KEY-----
";
const EC2_PUBLIC: &str = "-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAESYCbR6vFTlQYGcKB8AXPkggQdo3X
5ff5QZ62ZrqPxnNAFD/aBL5+3cWX9TrAu+fK0QtG4kMYJU4JGxuEFhVePQ==
-----END PUBLIC KEY-----
";
const RSA_PRIVATE: &str = "-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCyL9UZEd4yG/md
Ht+0ZP8RgON+uLgdTVaDGS9hjDi8qAfKAgzTKJzGxf2G7FbyLq6R7ffHrr8oHApL
ymu95ybU9oGDK06odZwDwfEetcUhFsEaPfZgRNE696KXwjsiTwM0uqSY2qyOnUr+
GxPJIuKl3xnP69gnYIC+mh/xq8ctv7G2UocySW7iACCQ+vvj0IkyCHNCa9/3KwZF
ZwtunWfoZEAT67qPz8sPW6Cq7eHWTEkTqLd0WL7D3srgApmwIQtC2JymKUIeryF+
WeqWvhjlS1U4uGRPcBssj6AppRe0MbnwfjSbmMYGU3kqn4+8CwRg22/Rs1gXZOix
3OhymvhXAgMBAAECggEAT7rIatXMavaKi+vvJCxW13GpGaA0vePHlJSV11ujXYMA
LTsamvdeozCfXxpsUyRhN2nYB5Dg9uUJFF2oNQpznTIJxHQB1638V9AVgGzMHqCs
Wf4kunHAf1aj+azOwezB3fuvv7eFI7EtB6N9CHBkIt0/kwIQL5pmMSMMrRn0XzrY
5BHrh+Bonjdb3pcLYUAcNLGGu9LI7HrxZFLrN1YAc/aGaOVZM1PuvikNB6oi+0GW
815H94sTJEpS4Y1gndVN2WTNKZpVmNwQiKeLWhSYo69xfNW0fg2ha9uBFJx5rk0R
SbwwO92RTq4Bj0EbLh/Eunm/Aftx/tLGQoVgpABmkQKBgQDy9SS/ozc6T2d1Ci4d
EAchKlrzBY2RucHtjeP0TQjNSIasKGj3uU1mhqCuzERiRu6NGuQ8TsnfTBOcwwH3
3EI0KapzcDqDow8/iLH8mfi53LOnD78CZHQB8iBnIsYKWuX2cJSVjX8Ja2AC+0tT
onk49BtfGyP/PQyiUtYvjnnlsQKBgQC7wJLhL/EguEHipKueVSNFuSMcXVkKoPwm
A7ePovJuMsSldYLE23v2Z9Q877Jx9bOpL3Q2Bl7CxQKMTAK/ZxZ949/NBzJ0r/aX
5Kh+Hw//MtgxWcA0AU5Y+ED0b1vnlu5mpVIG3t+drE7FHS/WBOXF8LdOEtgaLtbU
4CLM8L5YhwKBgCg6947UE/0P0O3Mdb5SPRv8y3qaXMrYm4geirSVXPPBIqu3NUpv
4KUtfcX0BQ7Q+AddgJWL5lmXW1gF4nmMe1nv3E2pM8dAZPH8TJyrUkhUh1sOfG6E
+8Cmuz7YvzpPuuyHz9LDz1lb8lYMDnkW2kPYCABDmj5VeZYXaWgOi5jBAoGAFJ+3
wrLAewaifiH2lCLoB/2pRLFgWZGLgSWBYW7V0JMVFNPOtI8jk9Kd9r+hy3Dg9mG3
E0Qp3p1DhWPIHXxWdSe16tCykyzNGqxMceY5nJ/aLbmdKllGYPGMOQ2Oe+cRcwcP
9p8+0xQdZvuoyIqrLs4dZJ8fS+j/Qk0IpZiAYDsCgYAzIx6uabUnXr/DW6gGc/Ze
dWQVxV04xgG5GqaqUAnkwrNRcYHATt2Y6NOR2IE4cXVlnLOwmC+ARcHluVmgnNHb
bTbvjvfk5zTPdoKWYzkis81gxmkikjLN6PaPUjeZfXxEmPUb+1NjpTEH2C13bqW7
vdX/gkOLCtGeWIKihJnNww==
-----END PRIVATE KEY-----
";
const RSA_PUBLIC: &str = "-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsi/VGRHeMhv5nR7ftGT/
EYDjfri4HU1WgxkvYYw4vKgHygIM0yicxsX9huxW8i6uke33x66/KBwKS8prvecm
1PaBgytOqHWcA8HxHrXFIRbBGj32YETROveil8I7Ik8DNLqkmNqsjp1K/hsTySLi
pd8Zz+vYJ2CAvpof8avHLb+xtlKHMklu4gAgkPr749CJMghzQmvf9ysGRWcLbp1n
6GRAE+u6j8/LD1ugqu3h1kxJE6i3dFi+w97K4AKZsCELQticpilCHq8hflnqlr4Y
5UtVOLhkT3AbLI+gKaUXtDG58H40m5jGBlN5Kp+PvAsEYNtv0bNYF2Tosdzocpr4
VwIDAQAB
-----END PUBLIC KEY-----
";
const RSA_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIC/zCCAeegAwIBAgIUZDSHNYSPRLTG51mYjHLvYv1qDbUwDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjEyMjQyMTU5MTNaFw0zNjEyMjEyMTU5
MTNaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQCyL9UZEd4yG/mdHt+0ZP8RgON+uLgdTVaDGS9hjDi8qAfKAgzTKJzGxf2G
7FbyLq6R7ffHrr8oHApLymu95ybU9oGDK06odZwDwfEetcUhFsEaPfZgRNE696KX
wjsiTwM0uqSY2qyOnUr+GxPJIuKl3xnP69gnYIC+mh/xq8ctv7G2UocySW7iACCQ
+vvj0IkyCHNCa9/3KwZFZwtunWfoZEAT67qPz8sPW6Cq7eHWTEkTqLd0WL7D3srg
ApmwIQtC2JymKUIeryF+WeqWvhjlS1U4uGRPcBssj6AppRe0MbnwfjSbmMYGU3kq
n4+8CwRg22/Rs1gXZOix3OhymvhXAgMBAAGjUzBRMB0GA1UdDgQWBBRkAu1xEcxc
PLUchneB0Of1+tABeTAfBgNVHSMEGDAWgBRkAu1xEcxcPLUchneB0Of1+tABeTAP
BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQCRQ+GxWb8FhSMeMrt6
2bL0xXmHCvBpAnYc0EYIcd2kIsMvxObedZH6Mg3NABDgoLfpUfILS2myHw49/h8g
QEeNRrhRJMqf/inwPTUjUNZoG3FDa5iC7s2XQJT7LpkaEy5VzFmLt4UFoEz2ukyN
83+zfO8e5o8/8dyCrbcEoFi+mx1s5lIadtzbPhUay0MB0wktlPk4WcDssdB7C0we
378Q4JZbPqD1r7FKS8IZK0MjQO6Tswd2UU0Rcpf1zPAi0dqKW+zNGo2cLjYoFh2j
KLfI9JJq0Inx6F9D9Tt2AVAbo+oOS4KS/ONNYVdGng/NfRy850JwfR7TK57DPbrx
7ktF
-----END CERTIFICATE-----
";

const PLAINTEXT: &[u8] = b"this is a compressed layer blob \x00\x01\x02";
const MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

fn descriptor() -> LayerDescriptor {
    LayerDescriptor::new(
        MEDIA_TYPE,
        scry_core::signing::compute_digest(PLAINTEXT),
        PLAINTEXT.len() as i64,
    )
}

#[test]
fn jwe_ec_roundtrip() {
    let mut enc = EncryptConfig::default();
    enc.add_jwe_public_key_pem(EC_PUBLIC.as_bytes()).unwrap();
    let encrypted = encrypt_layer(&enc, PLAINTEXT, &descriptor()).unwrap();
    assert!(encrypted.annotations.contains_key(ANNOTATION_KEYS_JWE));
    assert!(encrypted.annotations.contains_key(ANNOTATION_PUBOPTS));
    assert_ne!(encrypted.data, PLAINTEXT);

    let mut dec = DecryptConfig::default();
    dec.add_private_key_pem(EC_PRIVATE.as_bytes().to_vec(), None)
        .unwrap();
    let decrypted = decrypt_layer(&dec, &encrypted.data, &encrypted.annotations).unwrap();
    assert_eq!(decrypted.data, PLAINTEXT);
    assert_eq!(
        decrypted.digest.as_deref(),
        Some(scry_core::signing::compute_digest(PLAINTEXT).as_str())
    );

    // Tampering must fail HMAC verification.
    let mut tampered = encrypted.data.clone();
    tampered[0] ^= 1;
    assert!(decrypt_layer(&dec, &tampered, &encrypted.annotations).is_err());

    // Wrong key must fail.
    let mut dec_wrong = DecryptConfig::default();
    dec_wrong
        .add_private_key_pem(RSA_PRIVATE.as_bytes().to_vec(), None)
        .unwrap();
    assert!(decrypt_layer(&dec_wrong, &encrypted.data, &encrypted.annotations).is_err());
}

#[test]
fn jwe_two_ec_recipients_and_encrypted_private_key_passwords() {
    let mut enc = EncryptConfig::default();
    enc.add_jwe_public_key_pem(EC_PUBLIC.as_bytes()).unwrap();
    enc.add_jwe_public_key_pem(EC2_PUBLIC.as_bytes()).unwrap();
    let encrypted = encrypt_layer(&enc, PLAINTEXT, &descriptor()).unwrap();

    // Decrypt with the second recipient only (exercises trying all recipients).
    let mut dec2 = DecryptConfig::default();
    dec2.add_private_key_pem(EC2_PRIVATE.as_bytes().to_vec(), None)
        .unwrap();
    assert_eq!(
        decrypt_layer(&dec2, &encrypted.data, &encrypted.annotations)
            .unwrap()
            .data,
        PLAINTEXT
    );

    // Password-protected private key via key spec password forms.
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("ec-enc.key");
    std::fs::write(&key_path, EC_ENCRYPTED_PRIVATE).unwrap();
    let secret_file = dir.path().join("password");
    std::fs::write(&secret_file, "secret").unwrap();

    let enc = {
        let mut e = EncryptConfig::default();
        e.add_jwe_public_key_pem(EC_PUBLIC.as_bytes()).unwrap();
        e
    };
    let encrypted = encrypt_layer(&enc, PLAINTEXT, &descriptor()).unwrap();

    for suffix in [
        ":pass=secret".to_string(),
        format!(":file={}", secret_file.display()),
        ":secret".to_string(),
    ] {
        let spec = format!("{}{}", key_path.display(), suffix);
        let dec = DecryptConfig::from_key_specs(&[spec]).unwrap();
        assert_eq!(
            decrypt_layer(&dec, &encrypted.data, &encrypted.annotations)
                .unwrap()
                .data,
            PLAINTEXT
        );
    }

    // Missing and wrong passwords produce the Go-compatible errors.
    let err = DecryptConfig::from_key_specs(&[key_path.display().to_string()])
        .err()
        .unwrap();
    assert!(err.to_string().contains("Missing password"));
    let err = DecryptConfig::from_key_specs(&[format!("{}:pass=wrong", key_path.display())])
        .err()
        .unwrap();
    assert!(err.to_string().contains("Wrong password"));
}

#[test]
fn jwe_rsa_and_multiple_recipients() {
    let mut enc = EncryptConfig::default();
    enc.add_jwe_public_key_pem(EC_PUBLIC.as_bytes()).unwrap();
    enc.add_jwe_public_key_pem(RSA_PUBLIC.as_bytes()).unwrap();
    let encrypted = encrypt_layer(&enc, PLAINTEXT, &descriptor()).unwrap();

    let mut ec_dec = DecryptConfig::default();
    ec_dec
        .add_private_key_pem(EC_PRIVATE.as_bytes().to_vec(), None)
        .unwrap();
    assert_eq!(
        decrypt_layer(&ec_dec, &encrypted.data, &encrypted.annotations)
            .unwrap()
            .data,
        PLAINTEXT
    );

    let mut rsa_dec = DecryptConfig::default();
    rsa_dec
        .add_private_key_pem(RSA_PRIVATE.as_bytes().to_vec(), None)
        .unwrap();
    assert_eq!(
        decrypt_layer(&rsa_dec, &encrypted.data, &encrypted.annotations)
            .unwrap()
            .data,
        PLAINTEXT
    );
}

#[test]
fn pkcs7_roundtrip() {
    let mut enc = EncryptConfig::default();
    enc.add_pkcs7_certificate_pem(RSA_CERT.as_bytes()).unwrap();
    let encrypted = encrypt_layer(&enc, PLAINTEXT, &descriptor()).unwrap();
    assert!(encrypted.annotations.contains_key(ANNOTATION_KEYS_PKCS7));

    let mut dec = DecryptConfig::default();
    dec.add_private_key_pem(RSA_PRIVATE.as_bytes().to_vec(), None)
        .unwrap();
    dec.add_pkcs7_certificate_pem(RSA_CERT.as_bytes().to_vec())
        .unwrap();
    let decrypted = decrypt_layer(&dec, &encrypted.data, &encrypted.annotations).unwrap();
    assert_eq!(decrypted.data, PLAINTEXT);
}

#[test]
fn pgp_roundtrip() {
    let (secret, public) = generate_gpg_keypair("Lay <layer@example.com>", None).unwrap();
    let ring = KeyRing::from_bytes(&public).unwrap();
    let mut enc = EncryptConfig::default();
    enc.add_pgp_recipient("layer@example.com");
    enc.set_pgp_keyring(ring);
    let encrypted = encrypt_layer(&enc, PLAINTEXT, &descriptor()).unwrap();
    assert!(encrypted.annotations.contains_key(ANNOTATION_KEYS_PGP));

    let mut dec = DecryptConfig::default();
    dec.add_gpg_private_key(secret, None).unwrap();
    let decrypted = decrypt_layer(&dec, &encrypted.data, &encrypted.annotations).unwrap();
    assert_eq!(decrypted.data, PLAINTEXT);
}

#[test]
fn combined_wrappers_decrypt_with_any_key() {
    let (secret, public) = generate_gpg_keypair("Both <both@example.com>", None).unwrap();
    let ring = KeyRing::from_bytes(&public).unwrap();
    let mut enc = EncryptConfig::default();
    enc.add_jwe_public_key_pem(EC_PUBLIC.as_bytes()).unwrap();
    enc.add_pkcs7_certificate_pem(RSA_CERT.as_bytes()).unwrap();
    enc.add_pgp_recipient("both@example.com");
    enc.set_pgp_keyring(ring);
    let encrypted = encrypt_layer(&enc, PLAINTEXT, &descriptor()).unwrap();
    assert!(encrypted.annotations.contains_key(ANNOTATION_KEYS_JWE));
    assert!(encrypted.annotations.contains_key(ANNOTATION_KEYS_PKCS7));
    assert!(encrypted.annotations.contains_key(ANNOTATION_KEYS_PGP));

    let mut pgp_dec = DecryptConfig::default();
    pgp_dec.add_gpg_private_key(secret, None).unwrap();
    assert_eq!(
        decrypt_layer(&pgp_dec, &encrypted.data, &encrypted.annotations)
            .unwrap()
            .data,
        PLAINTEXT
    );

    let mut ec_dec = DecryptConfig::default();
    ec_dec
        .add_private_key_pem(EC_PRIVATE.as_bytes().to_vec(), None)
        .unwrap();
    assert_eq!(
        decrypt_layer(&ec_dec, &encrypted.data, &encrypted.annotations)
            .unwrap()
            .data,
        PLAINTEXT
    );
}

#[test]
fn descriptor_and_manifest_helpers() {
    let mut enc = EncryptConfig::default();
    enc.add_jwe_public_key_pem(EC_PUBLIC.as_bytes()).unwrap();
    let plain_desc = descriptor();
    let encrypted = encrypt_layer(&enc, PLAINTEXT, &plain_desc).unwrap();
    let enc_desc = encrypted_descriptor(&plain_desc, &encrypted).unwrap();
    assert!(is_encrypted_media_type(&enc_desc.media_type));
    assert_eq!(enc_desc.media_type, encrypt_media_type(MEDIA_TYPE).unwrap());
    assert_eq!(
        decrypt_media_type(&enc_desc.media_type).unwrap(),
        MEDIA_TYPE
    );
    assert!(enc_desc.annotations.contains_key(ANNOTATION_KEYS_JWE));

    let mut manifest = serde_json::json!({
        "schemaVersion": 2,
        "layers": [{
            "mediaType": MEDIA_TYPE,
            "digest": plain_desc.digest,
            "size": plain_desc.size
        }]
    });
    set_manifest_layer_descriptor(&mut manifest, 0, &enc_desc).unwrap();
    let read_back = manifest_layer_descriptor(&manifest, 0).unwrap();
    assert_eq!(read_back.media_type, enc_desc.media_type);
    assert_eq!(read_back.digest, enc_desc.digest);
    assert_eq!(read_back.annotations, enc_desc.annotations);

    let dec_desc = decrypted_descriptor(&enc_desc, PLAINTEXT).unwrap();
    assert_eq!(dec_desc.media_type, MEDIA_TYPE);
    assert!(
        !dec_desc
            .annotations
            .keys()
            .any(|k| k.starts_with("org.opencontainers.image.enc."))
    );
    let mut annotations = BTreeMap::new();
    annotations.insert("org.opencontainers.image.enc.keys.jwe".into(), "x".into());
    annotations.insert("other".into(), "y".into());
    filter_encryption_annotations(&mut annotations);
    assert_eq!(annotations.len(), 1);
    assert!(annotations.contains_key("other"));
}

#[test]
fn config_from_specs_errors() {
    assert!(EncryptConfig::from_key_specs(&["bogus:x".to_string()]).is_err());
    assert!(EncryptConfig::from_key_specs(&["jwe:/does/not/exist".to_string()]).is_err());
    let dec = DecryptConfig::from_key_specs(&["/does/not/exist".to_string()]);
    assert!(dec.is_err());
    // Base64 helpers keep public annotation shape intact.
    let _ = base64::engine::general_purpose::STANDARD.encode("x");
}
