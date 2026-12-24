#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use scry_core::config::{ConfigOptions, RegistriesDConfig, load_registries_d};
use scry_core::digest::Digest;
use scry_core::manifest::{
    OCI_CONFIG_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPE, RawManifest, detect_media_type,
};
use scry_core::reference::ImageReference;
use scry_core::registry::{ClientConfig, RegistryClient};
use scry_core::remote::{RemoteDestination, RemoteSource};
use scry_core::signing::sigstore::{
    COSIGN_SIGNATURE_ANNOTATION_KEY, COSIGN_SIMPLE_SIGNING_MEDIA_TYPE, SigstoreSignature,
};
use scry_core::signing::storage::{lookaside_signature_path, lookaside_signature_url};
use scry_core::signing::{ImageSignature, manifest_digest};
use scry_core::transport::{ImageDestination, ImageSource};
use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::FixtureImage;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn parse_yaml(yaml: &str) -> RegistriesDConfig {
    RegistriesDConfig::parse_yaml(yaml).unwrap()
}

fn client_for(registry: &FakeRegistry) -> RegistryClient {
    RegistryClient::new(
        &registry.addr,
        ClientConfig {
            tls_verify: false,
            ..Default::default()
        },
    )
    .unwrap()
}

fn reference_for(registry: &FakeRegistry, repo: &str) -> ImageReference {
    ImageReference::parse(&registry.docker_ref(repo, "latest")).unwrap()
}

fn raw_manifest(image: &FixtureImage) -> RawManifest {
    RawManifest::new(image.manifest.clone(), Some(&image.manifest_media_type)).unwrap()
}

fn map_with_signature(signature: &str) -> BTreeMap<String, String> {
    let mut annotations = BTreeMap::new();
    annotations.insert(
        COSIGN_SIGNATURE_ANNOTATION_KEY.to_string(),
        signature.to_string(),
    );
    annotations
}

fn sigstore_signature(payload: &[u8], signature: &str) -> SigstoreSignature {
    SigstoreSignature {
        untrusted_mime_type: COSIGN_SIMPLE_SIGNING_MEDIA_TYPE.to_string(),
        untrusted_payload: payload.to_vec(),
        untrusted_annotations: map_with_signature(signature),
    }
}

fn blob_of(sig: &SigstoreSignature) -> Vec<u8> {
    ImageSignature::Sigstore(sig.clone()).to_blob().unwrap()
}

#[tokio::test]
async fn lookaside_uses_at_layout_staging_and_removes_stale_signatures() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let image = FixtureImage::single("latest", b"hello", true);
    registry.state.seed(&image, "repo", "latest");

    let dir = tempfile::tempdir().unwrap();
    let lookaside_root = dir.path().join("lookaside");
    let staging_root = dir.path().join("staging");
    let registries_dir = dir.path().join("registries.d");
    std::fs::create_dir_all(&registries_dir).unwrap();
    std::fs::write(
        registries_dir.join("default.yaml"),
        format!(
            "docker:\n  \"{}/repo\":\n    lookaside: file://{}\n    lookaside-staging: file://{}\n    use-sigstore-attachments: false\n",
            registry.addr,
            lookaside_root.display(),
            staging_root.display()
        ),
    )
    .unwrap();
    let config = load_registries_d(&ConfigOptions {
        registries_dir: Some(registries_dir),
        ..Default::default()
    })
    .unwrap();

    // Write two simple signing signatures to the staging location.
    let sig1 = ImageSignature::SimpleSigning(b"simple-signature-one".to_vec())
        .to_blob()
        .unwrap();
    let sig2 = ImageSignature::SimpleSigning(b"simple-signature-two".to_vec())
        .to_blob()
        .unwrap();
    let mut dest = RemoteDestination::new(reference_for(&registry, "repo"), client_for(&registry))
        .unwrap()
        .with_registries_d(config.clone());
    dest.put_manifest(&raw_manifest(&image)).await.unwrap();
    dest.put_signatures(None, &[sig1.clone(), sig2.clone()])
        .await
        .unwrap();

    let digest = image.manifest_digest.clone();
    let algo_hex = digest.strip_prefix("sha256:").unwrap();
    let expected_dir = staging_root.join(format!("repo@sha256={algo_hex}"));
    assert_eq!(
        std::fs::read(expected_dir.join("signature-1")).unwrap(),
        sig1
    );
    assert_eq!(
        std::fs::read(expected_dir.join("signature-2")).unwrap(),
        sig2
    );
    assert!(
        !lookaside_root.exists(),
        "writes must go to lookaside-staging"
    );

    // Rewriting with one signature removes the stale trailing signature-2.
    let sig3 = ImageSignature::SimpleSigning(b"simple-signature-three".to_vec())
        .to_blob()
        .unwrap();
    dest.put_signatures(None, std::slice::from_ref(&sig3))
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(expected_dir.join("signature-1")).unwrap(),
        sig3
    );
    assert!(!expected_dir.join("signature-2").exists());

    // Source reads from the non-staging `lookaside` location.
    let read_dir = lookaside_root.join(format!("repo@sha256={algo_hex}"));
    std::fs::create_dir_all(&read_dir).unwrap();
    std::fs::write(read_dir.join("signature-1"), &sig1).unwrap();
    std::fs::write(read_dir.join("signature-2"), &sig2).unwrap();
    let source = RemoteSource::new(reference_for(&registry, "repo"), client_for(&registry))
        .unwrap()
        .with_registries_d(config.clone());
    source.manifest().await.unwrap();
    let got = source.signatures(None).await.unwrap();
    assert_eq!(got, vec![sig1.clone(), sig2.clone()]);

    // Without lookaside-staging, writes go directly to lookaside.
    let direct_yaml = format!(
        "docker:\n  \"{}/repo\":\n    lookaside: file://{}\n",
        registry.addr,
        lookaside_root.display()
    );
    let direct_config = parse_yaml(&direct_yaml);
    let mut direct_dest =
        RemoteDestination::new(reference_for(&registry, "repo"), client_for(&registry))
            .unwrap()
            .with_registries_d(direct_config);
    direct_dest
        .put_manifest(&raw_manifest(&image))
        .await
        .unwrap();
    let sig4 = ImageSignature::SimpleSigning(b"simple-signature-four".to_vec())
        .to_blob()
        .unwrap();
    direct_dest
        .put_signatures(None, std::slice::from_ref(&sig4))
        .await
        .unwrap();
    assert_eq!(std::fs::read(read_dir.join("signature-1")).unwrap(), sig4);
    assert!(!read_dir.join("signature-2").exists());

    // Empty signature list is a no-op (matching containers/image).
    direct_dest.put_signatures(None, &[]).await.unwrap();
    assert!(read_dir.join("signature-1").exists());

    // Direct path helper matches the expected layout.
    let expected_path = lookaside_signature_path(&staging_root, "repo", &digest, 0).unwrap();
    assert_eq!(expected_path, expected_dir.join("signature-1"));
}

#[tokio::test]
async fn sigstore_attachments_push_pull_append_and_disable() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let image = FixtureImage::single("latest", b"hello", true);
    registry.state.seed(&image, "repo", "latest");

    let dir = tempfile::tempdir().unwrap();
    let lookaside_root = dir.path().join("lookaside");
    let yaml = format!(
        "docker:\n  \"{}/repo\":\n    lookaside: file://{}\n    use-sigstore-attachments: true\n",
        registry.addr,
        lookaside_root.display()
    );
    let config = parse_yaml(&yaml);
    let disabled_lookaside = dir.path().join("lookaside-disabled");
    let disabled_config = parse_yaml(&format!(
        "docker:\n  \"{}/repo\":\n    lookaside: file://{}\n    use-sigstore-attachments: false\n",
        registry.addr,
        disabled_lookaside.display()
    ));

    let payload1 = b"{\"critical\":{\"type\":\"cosign container image signature\"}}".to_vec();
    let sig1 = sigstore_signature(&payload1, "c2lnbmF0dXJlMQ==");
    let blob1 = blob_of(&sig1);
    let simple = ImageSignature::SimpleSigning(b"simple-signature".to_vec())
        .to_blob()
        .unwrap();

    let mut dest = RemoteDestination::new(reference_for(&registry, "repo"), client_for(&registry))
        .unwrap()
        .with_registries_d(config.clone());
    dest.put_manifest(&raw_manifest(&image)).await.unwrap();
    dest.put_signatures(None, &[simple.clone(), blob1.clone()])
        .await
        .unwrap();

    // Simple signing went to lookaside.
    let lookaside_path = lookaside_root.join(format!(
        "repo@sha256={}",
        image.manifest_digest.strip_prefix("sha256:").unwrap()
    ));
    assert_eq!(
        std::fs::read(lookaside_path.join("signature-1")).unwrap(),
        simple
    );

    // Sigstore signature went to the OCI attachment manifest at <digest>.sig.
    let attachment_tag = format!(
        "sha256-{}.sig",
        image.manifest_digest.strip_prefix("sha256:").unwrap()
    );
    let (media_type, manifest_body) = registry
        .state
        .manifest("repo", &attachment_tag)
        .expect("attachment manifest exists");
    assert_eq!(media_type, OCI_MANIFEST_MEDIA_TYPE);
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_body).unwrap();
    assert_eq!(manifest["schemaVersion"], 2);
    assert_eq!(manifest["mediaType"], OCI_MANIFEST_MEDIA_TYPE);
    assert_eq!(manifest["config"]["mediaType"], OCI_CONFIG_MEDIA_TYPE);
    let layers = manifest["layers"].as_array().unwrap();
    assert_eq!(layers.len(), 1);
    let payload_digest = Digest::from_bytes(&payload1).to_string();
    assert_eq!(layers[0]["mediaType"], COSIGN_SIMPLE_SIGNING_MEDIA_TYPE);
    assert_eq!(layers[0]["digest"], payload_digest);
    assert_eq!(layers[0]["size"], payload1.len() as i64);
    assert_eq!(
        layers[0]["annotations"][COSIGN_SIGNATURE_ANNOTATION_KEY],
        "c2lnbmF0dXJlMQ=="
    );
    let config_digest = manifest["config"]["digest"].as_str().unwrap();
    let config_blob = registry.state.blob(config_digest).unwrap();
    let config_json: serde_json::Value = serde_json::from_slice(&config_blob).unwrap();
    assert_eq!(config_json["rootfs"]["type"], "layers");
    assert_eq!(
        config_json["rootfs"]["diff_ids"],
        serde_json::json!([payload_digest])
    );

    // Pulling from the registry returns both lookaside and sigstore signatures.
    let source = RemoteSource::new(reference_for(&registry, "repo"), client_for(&registry))
        .unwrap()
        .with_registries_d(config.clone());
    source.manifest().await.unwrap();
    let pulled = source.signatures(None).await.unwrap();
    assert_eq!(pulled.len(), 2);
    assert_eq!(pulled[0], simple);
    assert_eq!(
        ImageSignature::from_blob(&pulled[1]).unwrap(),
        ImageSignature::Sigstore(sig1.clone())
    );

    // Appending a second signature keeps the first layer and updates config.
    let payload2 =
        b"{\"critical\":{\"type\":\"cosign container image signature\"},\"n\":2}".to_vec();
    let sig2 = sigstore_signature(&payload2, "c2lnbmF0dXJlMg==");
    let blob2 = blob_of(&sig2);
    let manifest_digest = Digest::parse(&image.manifest_digest).unwrap();
    dest.put_signatures(Some(&manifest_digest), std::slice::from_ref(&blob2))
        .await
        .unwrap();

    let (_, manifest_body2) = registry.state.manifest("repo", &attachment_tag).unwrap();
    let manifest2: serde_json::Value = serde_json::from_slice(&manifest_body2).unwrap();
    let layers2 = manifest2["layers"].as_array().unwrap();
    assert_eq!(layers2.len(), 2);
    assert_eq!(layers2[0], layers[0]);
    assert_eq!(
        layers2[1]["digest"],
        Digest::from_bytes(&payload2).to_string()
    );
    let config_digest2 = manifest2["config"]["digest"].as_str().unwrap();
    let config_blob2 = registry.state.blob(config_digest2).unwrap();
    let config_json2: serde_json::Value = serde_json::from_slice(&config_blob2).unwrap();
    assert_eq!(
        config_json2["rootfs"]["diff_ids"].as_array().unwrap().len(),
        2
    );

    // Duplicate signature does not add another layer.
    dest.put_signatures(Some(&manifest_digest), std::slice::from_ref(&blob2))
        .await
        .unwrap();
    let (_, manifest_body3) = registry.state.manifest("repo", &attachment_tag).unwrap();
    let manifest3: serde_json::Value = serde_json::from_slice(&manifest_body3).unwrap();
    assert_eq!(manifest3["layers"].as_array().unwrap().len(), 2);

    let pulled2 = source.signatures(None).await.unwrap();
    assert_eq!(pulled2.len(), 3);

    // Disabled configuration: writes fail, reads ignore attachments.
    let mut disabled_dest =
        RemoteDestination::new(reference_for(&registry, "repo"), client_for(&registry))
            .unwrap()
            .with_registries_d(disabled_config.clone());
    disabled_dest
        .put_manifest(&raw_manifest(&image))
        .await
        .unwrap();
    let err = disabled_dest
        .put_signatures(None, std::slice::from_ref(&blob1))
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("writing sigstore attachments is disabled by configuration"),
        "unexpected error: {err}"
    );

    let disabled_source =
        RemoteSource::new(reference_for(&registry, "repo"), client_for(&registry))
            .unwrap()
            .with_registries_d(disabled_config);
    disabled_source.manifest().await.unwrap();
    assert!(disabled_source.signatures(None).await.unwrap().is_empty());
}

#[tokio::test]
async fn lookaside_http_read_and_write_rejection() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let image = FixtureImage::single("latest", b"hello", true);
    registry.state.seed(&image, "repo", "latest");

    // Tiny HTTP lookaside server.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let digest = image.manifest_digest.clone();
    let hex = digest.strip_prefix("sha256:").unwrap().to_string();
    let expected_path = format!("/repo@sha256={hex}/signature-1");
    let served = Arc::new(Mutex::new(vec![b"http-lookaside-sig".to_vec()]));
    let served_clone = served.clone();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let body = served_clone.lock().unwrap().clone();
            let expected_path = expected_path.clone();
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buffer.extend_from_slice(&chunk[..n]);
                            if buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let request = String::from_utf8_lossy(&buffer);
                let first_line = request.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("");
                let response = if path == expected_path && !body.is_empty() {
                    let mut resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body[0].len()
                    )
                    .into_bytes();
                    resp.extend_from_slice(&body[0]);
                    resp
                } else {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec()
                };
                let _ = stream.write_all(&response).await;
            });
        }
    });

    let config = parse_yaml(&format!(
        "docker:\n  \"{}/repo\":\n    lookaside: http://{addr}\n",
        registry.addr
    ));
    let source = RemoteSource::new(reference_for(&registry, "repo"), client_for(&registry))
        .unwrap()
        .with_registries_d(config);
    source.manifest().await.unwrap();
    assert_eq!(
        source.signatures(None).await.unwrap(),
        vec![b"http-lookaside-sig".to_vec()]
    );

    // Writing directly to an HTTP lookaside is rejected like skopeo.
    let http_write_config = parse_yaml(&format!(
        "docker:\n  \"{}/repo\":\n    lookaside-staging: http://{addr}\n",
        registry.addr
    ));
    let mut dest = RemoteDestination::new(reference_for(&registry, "repo"), client_for(&registry))
        .unwrap()
        .with_registries_d(http_write_config);
    dest.put_manifest(&raw_manifest(&image)).await.unwrap();
    let err = dest
        .put_signatures(
            None,
            &[ImageSignature::SimpleSigning(b"sig".to_vec())
                .to_blob()
                .unwrap()],
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("Writing directly to a http lookaside"),
        "unexpected error: {err}"
    );
    server.abort();
}

#[test]
fn storage_path_and_url_helpers_include_at_sign() {
    let digest = format!("sha256:{}", "a".repeat(64));
    let hex = "a".repeat(64);
    let path =
        lookaside_signature_path(PathBuf::from("/var/lib").as_path(), "org/repo", &digest, 2)
            .unwrap();
    assert_eq!(
        path,
        PathBuf::from(format!("/var/lib/org/repo@sha256={hex}/signature-3"))
    );
    assert_eq!(
        lookaside_signature_url("http://host/lookaside", "org/repo", &digest, 0).unwrap(),
        format!("http://host/lookaside/org/repo@sha256={hex}/signature-1")
    );
    assert_eq!(
        scry_core::signing::storage::sigstore_attachment_tag(&digest).unwrap(),
        format!("sha256-{hex}.sig")
    );
}

// Keep imports used even if signature helpers are adjusted.
#[test]
fn helper_sanity() {
    assert_eq!(
        manifest_digest(b"x"),
        format!("sha256:{}", scry_test_support::fixtures::sha256_hex(b"x"))
    );
    assert_eq!(
        detect_media_type(
            b"{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\"}"
        ),
        Some(OCI_MANIFEST_MEDIA_TYPE.to_string())
    );
    let _ = base64::engine::general_purpose::STANDARD.encode("x");
}
