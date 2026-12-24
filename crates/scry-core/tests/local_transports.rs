#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::fs;

use scry_core::compression::{self, CompressionAlgorithm};
use scry_core::digest::Algorithm;
use scry_core::manifest::{
    ANNOTATION_REF_NAME, ContainerConfig, DOCKER_V2_CONFIG_MEDIA_TYPE,
    DOCKER_V2_LAYER_GZIP_MEDIA_TYPE, DOCKER_V2_MANIFEST_MEDIA_TYPE, Descriptor, ImageConfig,
    ImageIndex, ImageManifest, ManifestKind, OCI_CONFIG_MEDIA_TYPE, OCI_LAYER_GZIP_MEDIA_TYPE,
    OCI_LAYER_TAR_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPE, RawManifest, RootFs,
};
use scry_core::reference::{DockerReference, ImageReference};
use scry_core::transport::dir::{DIR_VERSION_NON_SHA256, DIR_VERSION_SHA256};
use scry_core::transport::docker_archive::DockerArchive;
use scry_core::transport::{self, DesiredCompression, SystemContext};
use scry_core::{Digest, Error};

fn expect_err<T>(result: std::result::Result<T, Error>) -> Error {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(e) => e,
    }
}

struct Synthetic {
    layer: Vec<u8>,
    layer_digest: Digest,
    config: Vec<u8>,
    config_digest: Digest,
    manifest: RawManifest,
}

fn make_layer_tar() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let data = b"hello from scry\n";
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_size(data.len() as u64);
    builder
        .append_data(&mut header, "hello.txt", &data[..])
        .unwrap();
    builder.into_inner().unwrap()
}

fn make_image() -> Synthetic {
    let layer = make_layer_tar();
    let layer_digest = Digest::from_bytes(&layer);
    let config = ImageConfig {
        created: Some("2024-01-01T00:00:00Z".to_string()),
        architecture: "amd64".to_string(),
        os: "linux".to_string(),
        config: Some(ContainerConfig {
            env: Some(vec!["PATH=/usr/bin".to_string()]),
            labels: Some(BTreeMap::from([(
                "org.example.test".to_string(),
                "yes".to_string(),
            )])),
            ..ContainerConfig::default()
        }),
        rootfs: Some(RootFs {
            fs_type: "layers".to_string(),
            diff_ids: vec![layer_digest.clone()],
        }),
        ..ImageConfig::default()
    };
    let config = config.to_bytes().unwrap();
    let config_digest = Digest::from_bytes(&config);
    let manifest = ImageManifest::new_oci(
        Descriptor::new(
            OCI_CONFIG_MEDIA_TYPE,
            config_digest.clone(),
            config.len() as i64,
        ),
        vec![Descriptor::new(
            OCI_LAYER_TAR_MEDIA_TYPE,
            layer_digest.clone(),
            layer.len() as i64,
        )],
    )
    .to_raw()
    .unwrap();
    Synthetic {
        layer,
        layer_digest,
        config,
        config_digest,
        manifest,
    }
}

async fn push_image(spec: &str, sys: &SystemContext, img: &Synthetic, manifest: &RawManifest) {
    let mut dest = transport::open_destination_from_str(spec, sys).unwrap();
    dest.put_blob(&img.config_digest, &img.config, Some(OCI_CONFIG_MEDIA_TYPE))
        .await
        .unwrap();
    dest.put_blob(
        &img.layer_digest,
        &img.layer,
        Some(OCI_LAYER_TAR_MEDIA_TYPE),
    )
    .await
    .unwrap();
    dest.put_manifest(manifest).await.unwrap();
    dest.commit().await.unwrap();
    dest.close().await.unwrap();
}

fn oci_uncompressed_ctx() -> SystemContext {
    SystemContext {
        oci_accept_uncompressed_layers: true,
        ..SystemContext::default()
    }
}

#[tokio::test]
async fn dir_layout_roundtrip_and_version() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("dir-image");
    let spec = format!("dir:{}", dir.display());
    let img = make_image();
    let sys = SystemContext::default();

    push_image(&spec, &sys, &img, &img.manifest).await;

    // Layout: manifest.json, version, blobs named by hex.
    assert_eq!(
        fs::read(dir.join("manifest.json")).unwrap(),
        img.manifest.bytes
    );
    assert_eq!(
        fs::read_to_string(dir.join("version")).unwrap(),
        DIR_VERSION_SHA256
    );
    let blob = fs::read(dir.join(img.layer_digest.hex())).unwrap();
    assert_eq!(blob, img.layer);
    img.layer_digest.verify(&blob).unwrap();
    let config_blob = fs::read(dir.join(img.config_digest.hex())).unwrap();
    assert_eq!(config_blob, img.config);
    img.config_digest.verify(&config_blob).unwrap();

    let src = transport::open_source_from_str(&spec, &sys).unwrap();
    let manifest = src.manifest().await.unwrap();
    assert_eq!(manifest.bytes(), img.manifest.bytes());
    assert_eq!(manifest.media_type(), OCI_MANIFEST_MEDIA_TYPE);
    assert_eq!(
        manifest.digest().unwrap(),
        Digest::from_bytes(&img.manifest.bytes)
    );
    assert_eq!(src.blob(&img.config_digest).await.unwrap(), img.config);
    assert_eq!(src.blob(&img.layer_digest).await.unwrap(), img.layer);
    assert!(src.signatures(None).await.unwrap().is_empty());
    assert!(src.list_tags().await.is_err());
}

#[tokio::test]
async fn dir_writes_version_1_2_for_non_sha256_digest() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("dir-512");
    let spec = format!("dir:{}", dir.display());
    let img = make_image();
    let sys = SystemContext::default();
    let extra = b"extra blob".to_vec();
    let extra_digest = Digest::compute(Algorithm::Sha512, &extra);

    let mut dest = transport::open_destination_from_str(&spec, &sys).unwrap();
    dest.put_blob(&img.config_digest, &img.config, Some(OCI_CONFIG_MEDIA_TYPE))
        .await
        .unwrap();
    dest.put_blob(&extra_digest, &extra, None).await.unwrap();
    dest.put_manifest(&img.manifest).await.unwrap();
    dest.commit().await.unwrap();

    let expected_name = format!("sha512-{}", extra_digest.hex());
    assert_eq!(fs::read(dir.join(&expected_name)).unwrap(), extra);
    assert_eq!(
        fs::read_to_string(dir.join("version")).unwrap(),
        DIR_VERSION_NON_SHA256
    );
    let src = transport::open_source_from_str(&spec, &sys).unwrap();
    assert_eq!(src.blob(&extra_digest).await.unwrap(), extra);
}

#[tokio::test]
async fn dir_destination_refuses_foreign_nonempty_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("foreign");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("important.txt"), b"keep me").unwrap();
    let spec = format!("dir:{}", dir.display());
    let err = transport::open_destination_from_str(&spec, &SystemContext::default());
    assert!(err.is_err());
    assert!(dir.join("important.txt").exists());
}

#[tokio::test]
async fn dir_overwrites_existing_dir_transport_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("reuse");
    let spec = format!("dir:{}", dir.display());
    let img = make_image();
    let sys = SystemContext::default();
    push_image(&spec, &sys, &img, &img.manifest).await;
    // Second write replaces the contents cleanly.
    push_image(&spec, &sys, &img, &img.manifest).await;
    assert_eq!(
        fs::read(dir.join("manifest.json")).unwrap(),
        img.manifest.bytes
    );
    assert_eq!(
        fs::read_to_string(dir.join("version")).unwrap(),
        DIR_VERSION_SHA256
    );
}

#[tokio::test]
async fn dir_signatures_primary_and_instance() {
    let tmp = tempfile::tempdir().unwrap();
    let img = make_image();
    let sys = SystemContext::default();

    // Primary signatures -> signature-1, signature-2, version 1.1.
    let dir1 = tmp.path().join("dir-sigs");
    let spec1 = format!("dir:{}", dir1.display());
    let mut dest = transport::open_destination_from_str(&spec1, &sys).unwrap();
    dest.put_blob(&img.config_digest, &img.config, Some(OCI_CONFIG_MEDIA_TYPE))
        .await
        .unwrap();
    dest.put_blob(
        &img.layer_digest,
        &img.layer,
        Some(OCI_LAYER_TAR_MEDIA_TYPE),
    )
    .await
    .unwrap();
    dest.put_manifest(&img.manifest).await.unwrap();
    dest.put_signatures(None, &[b"sig-one".to_vec(), b"sig-two".to_vec()])
        .await
        .unwrap();
    dest.commit().await.unwrap();
    assert_eq!(fs::read(dir1.join("signature-1")).unwrap(), b"sig-one");
    assert_eq!(fs::read(dir1.join("signature-2")).unwrap(), b"sig-two");
    assert_eq!(
        fs::read_to_string(dir1.join("version")).unwrap(),
        DIR_VERSION_SHA256
    );
    let src = transport::open_source_from_str(&spec1, &sys).unwrap();
    assert_eq!(
        src.signatures(None).await.unwrap(),
        vec![b"sig-one".to_vec(), b"sig-two".to_vec()]
    );

    // Instance signatures (sha256) -> <hex>.signature-1.
    let dir2 = tmp.path().join("dir-inst-sigs");
    let spec2 = format!("dir:{}", dir2.display());
    let instance = Digest::from_bytes(b"instance manifest");
    let mut dest = transport::open_destination_from_str(&spec2, &sys).unwrap();
    dest.put_blob(&img.config_digest, &img.config, Some(OCI_CONFIG_MEDIA_TYPE))
        .await
        .unwrap();
    dest.put_blob(
        &img.layer_digest,
        &img.layer,
        Some(OCI_LAYER_TAR_MEDIA_TYPE),
    )
    .await
    .unwrap();
    dest.put_manifest(&img.manifest).await.unwrap();
    dest.put_signatures(Some(&instance), &[b"instance-sig".to_vec()])
        .await
        .unwrap();
    dest.commit().await.unwrap();
    let sig_path = dir2.join(format!("{}.signature-1", instance.hex()));
    assert_eq!(fs::read(&sig_path).unwrap(), b"instance-sig");
    let src = transport::open_source_from_str(&spec2, &sys).unwrap();
    assert_eq!(
        src.signatures(Some(&instance)).await.unwrap(),
        vec![b"instance-sig".to_vec()]
    );

    // Non-sha256 instance digest bumps version to 1.2 and uses algo-hex prefix.
    let dir3 = tmp.path().join("dir-inst-512-sigs");
    let spec3 = format!("dir:{}", dir3.display());
    let instance512 = Digest::compute(Algorithm::Sha512, b"instance manifest");
    let mut dest = transport::open_destination_from_str(&spec3, &sys).unwrap();
    dest.put_blob(&img.config_digest, &img.config, Some(OCI_CONFIG_MEDIA_TYPE))
        .await
        .unwrap();
    dest.put_blob(
        &img.layer_digest,
        &img.layer,
        Some(OCI_LAYER_TAR_MEDIA_TYPE),
    )
    .await
    .unwrap();
    dest.put_manifest(&img.manifest).await.unwrap();
    dest.put_signatures(Some(&instance512), &[b"sig512".to_vec()])
        .await
        .unwrap();
    dest.commit().await.unwrap();
    let sig512_path = dir3.join(format!("sha512-{}.signature-1", instance512.hex()));
    assert_eq!(fs::read(&sig512_path).unwrap(), b"sig512");
    assert_eq!(
        fs::read_to_string(dir3.join("version")).unwrap(),
        DIR_VERSION_NON_SHA256
    );
    let src = transport::open_source_from_str(&spec3, &sys).unwrap();
    assert_eq!(
        src.signatures(Some(&instance512)).await.unwrap(),
        vec![b"sig512".to_vec()]
    );
}

#[tokio::test]
async fn oci_layout_roundtrip_tagged_and_untagged() {
    let tmp = tempfile::tempdir().unwrap();
    let img = make_image();
    let sys = oci_uncompressed_ctx();

    // Tagged OCI layout.
    let oci_dir = tmp.path().join("oci-tagged");
    let spec = format!("oci:{}:mytag", oci_dir.display());
    push_image(&spec, &sys, &img, &img.manifest).await;

    assert_eq!(
        fs::read(oci_dir.join("oci-layout")).unwrap(),
        br#"{"imageLayoutVersion":"1.0.0"}"#
    );
    let index: ImageIndex =
        serde_json::from_slice(&fs::read(oci_dir.join("index.json")).unwrap()).unwrap();
    assert_eq!(index.manifests.len(), 1);
    let desc = &index.manifests[0];
    assert_eq!(desc.media_type, OCI_MANIFEST_MEDIA_TYPE);
    assert_eq!(desc.digest, Digest::from_bytes(&img.manifest.bytes));
    assert_eq!(desc.size, img.manifest.bytes.len() as i64);
    assert_eq!(
        desc.annotations
            .as_ref()
            .unwrap()
            .get(ANNOTATION_REF_NAME)
            .unwrap(),
        "mytag"
    );
    let manifest_digest = desc.digest.clone();
    for digest in [&img.config_digest, &img.layer_digest, &manifest_digest] {
        let path = oci_dir.join("blobs").join("sha256").join(digest.hex());
        assert!(path.exists(), "missing blob {}", path.display());
    }
    assert_eq!(
        fs::read(oci_dir.join("blobs/sha256").join(img.layer_digest.hex())).unwrap(),
        img.layer
    );

    let src = transport::open_source_from_str(&spec, &sys).unwrap();
    let manifest = src.manifest().await.unwrap();
    assert_eq!(manifest.bytes(), img.manifest.bytes());
    assert_eq!(manifest.digest().unwrap(), manifest_digest);
    assert_eq!(src.blob(&img.config_digest).await.unwrap(), img.config);
    assert_eq!(src.blob(&img.layer_digest).await.unwrap(), img.layer);
    // Reading without a tag when there is a single image works.
    let src_notag =
        transport::open_source_from_str(&format!("oci:{}", oci_dir.display()), &sys).unwrap();
    assert_eq!(
        src_notag.manifest().await.unwrap().bytes(),
        img.manifest.bytes()
    );
    // Missing tag is an image-not-found error (CLI exit code 2).
    let err = expect_err(transport::open_source_from_str(
        &format!("oci:{}:other", oci_dir.display()),
        &sys,
    ));
    assert!(err.is_not_found());
    assert_eq!(err.exit_code(), 2);

    // OCI layout with no tag writes no ref.name annotation.
    let oci_dir2 = tmp.path().join("oci-untagged");
    let spec2 = format!("oci:{}", oci_dir2.display());
    push_image(&spec2, &sys, &img, &img.manifest).await;
    let index2: ImageIndex =
        serde_json::from_slice(&fs::read(oci_dir2.join("index.json")).unwrap()).unwrap();
    assert_eq!(index2.manifests.len(), 1);
    assert!(index2.manifests[0].annotations.is_none());
    let src2 = transport::open_source_from_str(&spec2, &sys).unwrap();
    assert_eq!(src2.manifest().await.unwrap().bytes(), img.manifest.bytes());
}

#[tokio::test]
async fn oci_default_desired_compression_is_compress() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("oci-default");
    let dest = transport::open_destination_from_str(
        &format!("oci:{}", path.display()),
        &SystemContext::default(),
    )
    .unwrap();
    assert_eq!(
        dest.desired_layer_compression(),
        DesiredCompression::Compress
    );
    assert_eq!(
        dest.supported_manifest_types(),
        &[
            OCI_MANIFEST_MEDIA_TYPE,
            scry_core::manifest::OCI_INDEX_MEDIA_TYPE
        ]
    );
}

#[tokio::test]
async fn oci_and_oci_archive_accept_compressed_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let img = make_image();
    let compressed = compression::compress_gzip(&img.layer, None).unwrap();
    let compressed_digest = Digest::from_bytes(&compressed);
    let manifest = ImageManifest::new_oci(
        Descriptor::new(
            OCI_CONFIG_MEDIA_TYPE,
            img.config_digest.clone(),
            img.config.len() as i64,
        ),
        vec![Descriptor::new(
            OCI_LAYER_GZIP_MEDIA_TYPE,
            compressed_digest.clone(),
            compressed.len() as i64,
        )],
    )
    .to_raw()
    .unwrap();
    let sys = SystemContext::default();
    for spec in [
        format!("oci:{}:c", tmp.path().join("oci-gz").display()),
        format!("oci-archive:{}:c", tmp.path().join("oci-gz.tar").display()),
    ] {
        let mut dest = transport::open_destination_from_str(&spec, &sys).unwrap();
        dest.put_blob(&img.config_digest, &img.config, Some(OCI_CONFIG_MEDIA_TYPE))
            .await
            .unwrap();
        dest.put_blob(
            &compressed_digest,
            &compressed,
            Some(OCI_LAYER_GZIP_MEDIA_TYPE),
        )
        .await
        .unwrap();
        dest.put_manifest(&manifest).await.unwrap();
        dest.commit().await.unwrap();
        let src = transport::open_source_from_str(&spec, &sys).unwrap();
        let m = src.manifest().await.unwrap();
        let parsed = m.as_image_manifest().unwrap();
        assert_eq!(parsed.layers[0].media_type, OCI_LAYER_GZIP_MEDIA_TYPE);
        let blob = src.blob(&compressed_digest).await.unwrap();
        compressed_digest.verify(&blob).unwrap();
        assert_eq!(blob, compressed);
        assert_eq!(
            compression::detect_compression(&blob),
            Some(CompressionAlgorithm::Gzip)
        );
    }
}

#[tokio::test]
async fn oci_archive_layout_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let img = make_image();
    let sys = oci_uncompressed_ctx();
    let archive = tmp.path().join("image.tar");
    let spec = format!("oci-archive:{}:mytag", archive.display());
    push_image(&spec, &sys, &img, &img.manifest).await;

    // Verify the tar contains an OCI layout.
    let mut names = Vec::new();
    let file = fs::File::open(&archive).unwrap();
    let mut tar = tar::Archive::new(file);
    for entry in tar.entries().unwrap() {
        let entry = entry.unwrap();
        names.push(entry.path().unwrap().to_string_lossy().to_string());
    }
    assert!(names.iter().any(|n| n == "oci-layout"));
    assert!(names.iter().any(|n| n == "index.json"));
    assert!(
        names
            .iter()
            .any(|n| n == &format!("blobs/sha256/{}", img.layer_digest.hex()))
    );

    let src = transport::open_source_from_str(&spec, &sys).unwrap();
    assert_eq!(src.manifest().await.unwrap().bytes(), img.manifest.bytes());
    assert_eq!(src.blob(&img.config_digest).await.unwrap(), img.config);
    assert_eq!(src.blob(&img.layer_digest).await.unwrap(), img.layer);
    let err = expect_err(transport::open_source_from_str(
        &format!("oci-archive:{}:missing", archive.display()),
        &sys,
    ));
    assert!(err.is_not_found());
    assert_eq!(err.exit_code(), 2);

    // Destination refuses deleting, like skopeo.
    let reference = ImageReference::parse(&spec).unwrap();
    let err = transport::delete_image(&reference, &sys).unwrap_err();
    assert!(err.to_string().contains("Deleting images not implemented"));
}

#[tokio::test]
async fn oci_preserve_digests_keeps_v2s2_manifest_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let img = make_image();
    let v2s2 = img.manifest.to_docker_v2s2().unwrap();
    let v2s2_digest = Digest::from_bytes(&v2s2.bytes);
    assert_eq!(v2s2.media_type, DOCKER_V2_MANIFEST_MEDIA_TYPE);

    // preserve_digests = true: raw Docker v2s2 manifest stored unchanged.
    let path_keep = tmp.path().join("oci-keep");
    let sys_keep = SystemContext {
        oci_accept_uncompressed_layers: true,
        preserve_digests: true,
        ..SystemContext::default()
    };
    let spec_keep = format!("oci:{}:keep", path_keep.display());
    push_image(&spec_keep, &sys_keep, &img, &v2s2).await;
    let index: ImageIndex =
        serde_json::from_slice(&fs::read(path_keep.join("index.json")).unwrap()).unwrap();
    assert_eq!(index.manifests[0].media_type, DOCKER_V2_MANIFEST_MEDIA_TYPE);
    assert_eq!(index.manifests[0].digest, v2s2_digest);
    let blob_path = path_keep
        .join("blobs")
        .join(v2s2_digest.algorithm().as_str())
        .join(v2s2_digest.hex());
    assert_eq!(fs::read(&blob_path).unwrap(), v2s2.bytes);
    let src = transport::open_source_from_str(&spec_keep, &sys_keep).unwrap();
    let stored = src.manifest().await.unwrap();
    assert_eq!(stored.bytes(), v2s2.bytes);
    assert_eq!(stored.media_type(), DOCKER_V2_MANIFEST_MEDIA_TYPE);
    assert_eq!(stored.digest().unwrap(), v2s2_digest);

    // Default: Docker v2s2 manifest is converted to OCI.
    let path_convert = tmp.path().join("oci-convert");
    let sys_convert = oci_uncompressed_ctx();
    let spec_convert = format!("oci:{}:convert", path_convert.display());
    push_image(&spec_convert, &sys_convert, &img, &v2s2).await;
    let index2: ImageIndex =
        serde_json::from_slice(&fs::read(path_convert.join("index.json")).unwrap()).unwrap();
    assert_eq!(index2.manifests[0].media_type, OCI_MANIFEST_MEDIA_TYPE);
    let src2 = transport::open_source_from_str(&spec_convert, &sys_convert).unwrap();
    let stored2 = src2.manifest().await.unwrap();
    assert_eq!(stored2.media_type(), OCI_MANIFEST_MEDIA_TYPE);
    assert_ne!(stored2.bytes(), v2s2.bytes);
    let parsed2 = stored2.as_image_manifest().unwrap();
    assert_eq!(parsed2.config.media_type, OCI_CONFIG_MEDIA_TYPE);
}

#[tokio::test]
async fn oci_archive_preserve_digests() {
    let tmp = tempfile::tempdir().unwrap();
    let img = make_image();
    let v2s2 = img.manifest.to_docker_v2s2().unwrap();
    let v2s2_digest = Digest::from_bytes(&v2s2.bytes);
    let archive = tmp.path().join("preserve.tar");
    let spec = format!("oci-archive:{}:keep", archive.display());
    let sys = SystemContext {
        oci_accept_uncompressed_layers: true,
        preserve_digests: true,
        ..SystemContext::default()
    };
    push_image(&spec, &sys, &img, &v2s2).await;
    let src = transport::open_source_from_str(&spec, &sys).unwrap();
    let stored = src.manifest().await.unwrap();
    assert_eq!(stored.bytes(), v2s2.bytes);
    assert_eq!(stored.media_type(), DOCKER_V2_MANIFEST_MEDIA_TYPE);
    assert_eq!(stored.digest().unwrap(), v2s2_digest);
}

#[tokio::test]
async fn docker_archive_layout_and_source() {
    let tmp = tempfile::tempdir().unwrap();
    let img = make_image();
    let archive = tmp.path().join("docker.tar");
    let spec = format!("docker-archive:{}:myrepo/myimg:v1", archive.display());
    let sys = SystemContext::default();
    push_image(&spec, &sys, &img, &img.manifest).await;

    let parsed = DockerArchive::open(&archive).unwrap();
    assert_eq!(parsed.manifest.len(), 1);
    let item = &parsed.manifest[0];
    assert_eq!(
        item.repo_tags,
        vec!["docker.io/myrepo/myimg:v1".to_string()]
    );
    assert_eq!(item.config, format!("{}.json", img.config_digest.hex()));
    assert_eq!(item.layers, vec![format!("{}.tar", img.layer_digest.hex())]);
    assert_eq!(parsed.read_component(&item.config).unwrap(), img.config);
    assert_eq!(parsed.read_component(&item.layers[0]).unwrap(), img.layer);

    // Check legacy metadata exists in the tar.
    let mut names = Vec::new();
    let file = fs::File::open(&archive).unwrap();
    let mut tar = tar::Archive::new(file);
    for entry in tar.entries().unwrap() {
        let entry = entry.unwrap();
        names.push(entry.path().unwrap().to_string_lossy().to_string());
    }
    assert!(names.iter().any(|n| n == "manifest.json"));
    assert!(names.iter().any(|n| n == "repositories"));
    assert!(names.iter().any(|n| n.ends_with("/VERSION")));
    assert!(names.iter().any(|n| n.ends_with("/json")));
    assert!(names.iter().any(|n| n.ends_with("/layer.tar")));

    let src = transport::open_source_from_str(&spec, &sys).unwrap();
    let manifest = src.manifest().await.unwrap();
    assert_eq!(manifest.media_type(), DOCKER_V2_MANIFEST_MEDIA_TYPE);
    let parsed_manifest = manifest.as_image_manifest().unwrap();
    assert_eq!(
        parsed_manifest.config.media_type,
        DOCKER_V2_CONFIG_MEDIA_TYPE
    );
    assert_eq!(parsed_manifest.config.digest, img.config_digest);
    assert_eq!(
        parsed_manifest.layers[0].media_type,
        DOCKER_V2_LAYER_GZIP_MEDIA_TYPE
    );
    assert_eq!(parsed_manifest.layers[0].digest, img.layer_digest);
    assert_eq!(parsed_manifest.layers[0].size, img.layer.len() as i64);
    // Generated Docker v2s2 manifest digest.
    assert_eq!(
        manifest.digest().unwrap(),
        Digest::from_bytes(&manifest.bytes)
    );
    assert_eq!(src.blob(&img.config_digest).await.unwrap(), img.config);
    assert_eq!(src.blob(&img.layer_digest).await.unwrap(), img.layer);
    assert_eq!(
        src.list_tags().await.unwrap(),
        vec!["docker.io/myrepo/myimg:v1".to_string()]
    );

    // Source lookup by tag (normalized) and by @index.
    let src_index =
        transport::open_source_from_str(&format!("docker-archive:{}:@0", archive.display()), &sys)
            .unwrap();
    assert_eq!(
        src_index.manifest().await.unwrap().bytes(),
        manifest.bytes()
    );
    let err = expect_err(transport::open_source_from_str(
        &format!("docker-archive:{}:missing:v9", archive.display()),
        &sys,
    ));
    assert!(err.to_string().contains("not found"));
}

#[tokio::test]
async fn docker_archive_untagged_and_additional_tags() {
    let tmp = tempfile::tempdir().unwrap();
    let img = make_image();

    // Untagged archive.
    let untagged = tmp.path().join("untagged.tar");
    let spec = format!("docker-archive:{}", untagged.display());
    let sys = SystemContext::default();
    push_image(&spec, &sys, &img, &img.manifest).await;
    let parsed = DockerArchive::open(&untagged).unwrap();
    assert_eq!(parsed.manifest.len(), 1);
    assert!(parsed.manifest[0].repo_tags.is_empty());
    let src = transport::open_source_from_str(&spec, &sys).unwrap();
    assert_eq!(src.list_tags().await.unwrap(), vec!["@0".to_string()]);
    assert_eq!(
        src.manifest().await.unwrap().media_type(),
        DOCKER_V2_MANIFEST_MEDIA_TYPE
    );
    let src_index =
        transport::open_source_from_str(&format!("docker-archive:{}:@0", untagged.display()), &sys)
            .unwrap();
    assert_eq!(src_index.list_tags().await.unwrap(), vec!["@0".to_string()]);

    // Tagged archive plus additional tag.
    let tagged = tmp.path().join("tagged.tar");
    let spec2 = format!("docker-archive:{}:repo/name:tag", tagged.display());
    let sys2 = SystemContext {
        docker_archive_additional_tags: vec![DockerReference::parse("extra/other:v2").unwrap()],
        ..SystemContext::default()
    };
    push_image(&spec2, &sys2, &img, &img.manifest).await;
    let parsed2 = DockerArchive::open(&tagged).unwrap();
    assert_eq!(
        parsed2.manifest[0].repo_tags,
        vec![
            "docker.io/repo/name:tag".to_string(),
            "docker.io/extra/other:v2".to_string()
        ]
    );
    let src2 = transport::open_source_from_str(&spec2, &sys2).unwrap();
    assert_eq!(
        src2.list_tags().await.unwrap(),
        vec![
            "docker.io/repo/name:tag".to_string(),
            "docker.io/extra/other:v2".to_string()
        ]
    );

    // A Docker archive destination refuses to modify an existing non-empty archive.
    let err = transport::open_destination_from_str(&spec2, &sys2);
    assert!(err.is_err());
}

#[tokio::test]
async fn docker_archive_view_of_oci_preserves_config_and_layers() {
    let tmp = tempfile::tempdir().unwrap();
    let img = make_image();
    let archive = tmp.path().join("from-oci.tar");
    let spec = format!("docker-archive:{}:repo/img:latest", archive.display());
    let sys = SystemContext::default();
    push_image(&spec, &sys, &img, &img.manifest).await;

    // The config blob rootfs diff_ids must still match the layer digest, and
    // the layer stored in the archive is uncompressed.
    let src = transport::open_source_from_str(&spec, &sys).unwrap();
    let manifest = src.manifest().await.unwrap().as_image_manifest().unwrap();
    let config_bytes = src.blob(&manifest.config.digest).await.unwrap();
    let config = ImageConfig::parse(&config_bytes).unwrap();
    assert_eq!(config.diff_ids(), std::slice::from_ref(&img.layer_digest));
    let layer_bytes = src.blob(&img.layer_digest).await.unwrap();
    img.layer_digest.verify(&layer_bytes).unwrap();
    assert!(!compression::is_compressed(&layer_bytes));
}

#[tokio::test]
async fn signatures_unsupported_for_oci_and_docker_archive_destinations() {
    let tmp = tempfile::tempdir().unwrap();
    let sys = SystemContext::default();

    let mut oci_dest = transport::open_destination_from_str(
        &format!("oci:{}:tag", tmp.path().join("oci").display()),
        &sys,
    )
    .unwrap();
    assert!(oci_dest.put_signatures(None, &[]).await.is_ok());
    let err = oci_dest
        .put_signatures(None, &[b"sig".to_vec()])
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("Pushing signatures for OCI images is not supported")
    );

    let mut archive_dest = transport::open_destination_from_str(
        &format!("oci-archive:{}:tag", tmp.path().join("a.tar").display()),
        &sys,
    )
    .unwrap();
    assert!(archive_dest.put_signatures(None, &[]).await.is_ok());
    let err = archive_dest
        .put_signatures(None, &[b"sig".to_vec()])
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("Pushing signatures for OCI images is not supported")
    );

    let mut docker_dest = transport::open_destination_from_str(
        &format!("docker-archive:{}", tmp.path().join("d.tar").display()),
        &sys,
    )
    .unwrap();
    assert!(docker_dest.put_signatures(None, &[]).await.is_ok());
    let err = docker_dest
        .put_signatures(None, &[b"sig".to_vec()])
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("Storing signatures for docker tar files is not supported")
    );
}

#[tokio::test]
async fn oci_delete_removes_tag_and_unreferenced_blobs() {
    let tmp = tempfile::tempdir().unwrap();
    let img = make_image();
    let sys = oci_uncompressed_ctx();
    let dir = tmp.path().join("oci-delete");
    let spec_a = format!("oci:{}:a", dir.display());
    let spec_b = format!("oci:{}:b", dir.display());
    push_image(&spec_a, &sys, &img, &img.manifest).await;
    push_image(&spec_b, &sys, &img, &img.manifest).await;

    let index: ImageIndex =
        serde_json::from_slice(&fs::read(dir.join("index.json")).unwrap()).unwrap();
    assert_eq!(index.manifests.len(), 2);

    let ref_a = ImageReference::parse(&spec_a).unwrap();
    transport::delete_image(&ref_a, &sys).unwrap();
    let index: ImageIndex =
        serde_json::from_slice(&fs::read(dir.join("index.json")).unwrap()).unwrap();
    assert_eq!(index.manifests.len(), 1);
    assert_eq!(index.ref_names(), vec!["b".to_string()]);
    // Blobs are still referenced by tag b.
    let layer_path = dir.join("blobs/sha256").join(img.layer_digest.hex());
    assert!(layer_path.exists());
    let err = expect_err(transport::open_source_from_str(&spec_a, &sys));
    assert!(err.is_not_found());
    assert_eq!(err.exit_code(), 2);

    let ref_b = ImageReference::parse(&spec_b).unwrap();
    transport::delete_image(&ref_b, &sys).unwrap();
    let index: ImageIndex =
        serde_json::from_slice(&fs::read(dir.join("index.json")).unwrap()).unwrap();
    assert!(index.manifests.is_empty());
    assert!(!layer_path.exists());
    let config_path = dir.join("blobs/sha256").join(img.config_digest.hex());
    assert!(!config_path.exists());

    // dir and docker-archive deletion report clear unsupported errors.
    let dir_ref =
        ImageReference::parse(&format!("dir:{}", tmp.path().join("d").display())).unwrap();
    let err = transport::delete_image(&dir_ref, &sys).unwrap_err();
    assert!(
        err.to_string()
            .contains("Deleting images not implemented for dir: images")
    );
    let da_ref = ImageReference::parse(&format!(
        "docker-archive:{}",
        tmp.path().join("d.tar").display()
    ))
    .unwrap();
    let err = transport::delete_image(&da_ref, &sys).unwrap_err();
    assert!(
        err.to_string()
            .contains("Deleting images not implemented for docker-archive: images")
    );

    // Async wrapper produces the same result.
    let err = transport::delete_image_async(&dir_ref, &sys)
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("Deleting images not implemented for dir: images")
    );
}

#[tokio::test]
async fn tarball_source_synthetic_image() {
    let tmp = tempfile::tempdir().unwrap();
    let layer = make_layer_tar();
    let layer_digest = Digest::from_bytes(&layer);
    let raw_path = tmp.path().join("layer.tar");
    fs::write(&raw_path, &layer).unwrap();
    let gz_layer = compression::compress_gzip(&layer, None).unwrap();
    let gz_digest = Digest::from_bytes(&gz_layer);
    let gz_path = tmp.path().join("layer.tar.gz");
    fs::write(&gz_path, &gz_layer).unwrap();

    let sys = SystemContext::default();
    let raw_spec = format!("tarball:{}", raw_path.display());
    let src = transport::open_source_from_str(&raw_spec, &sys).unwrap();
    let manifest = src.manifest().await.unwrap();
    assert_eq!(manifest.media_type(), OCI_MANIFEST_MEDIA_TYPE);
    let parsed = manifest.as_image_manifest().unwrap();
    assert_eq!(parsed.layers.len(), 1);
    assert_eq!(parsed.layers[0].digest, layer_digest);
    assert_eq!(parsed.layers[0].media_type, OCI_LAYER_TAR_MEDIA_TYPE);
    assert_eq!(parsed.layers[0].size, layer.len() as i64);
    assert_eq!(parsed.config.media_type, OCI_CONFIG_MEDIA_TYPE);
    let config = ImageConfig::parse(&src.blob(&parsed.config.digest).await.unwrap()).unwrap();
    assert_eq!(config.architecture, scry_core::manifest::runtime_arch());
    assert_eq!(config.os, scry_core::manifest::runtime_os());
    assert_eq!(config.diff_ids(), std::slice::from_ref(&layer_digest));
    assert_eq!(config.history.len(), 1);
    assert_eq!(
        config.history[0].comment.as_deref(),
        Some("imported from tarball")
    );
    assert_eq!(src.blob(&layer_digest).await.unwrap(), layer);

    let gz_spec = format!("tarball:{}", gz_path.display());
    let gz_src = transport::open_source_from_str(&gz_spec, &sys).unwrap();
    let gz_manifest = gz_src.manifest().await.unwrap();
    let parsed_gz = gz_manifest.as_image_manifest().unwrap();
    assert_eq!(parsed_gz.layers[0].digest, gz_digest);
    assert_eq!(parsed_gz.layers[0].media_type, OCI_LAYER_GZIP_MEDIA_TYPE);
    assert_eq!(parsed_gz.layers[0].size, gz_layer.len() as i64);
    let out = gz_src.blob(&gz_digest).await.unwrap();
    assert_eq!(out, gz_layer);
    let gz_config =
        ImageConfig::parse(&gz_src.blob(&parsed_gz.config.digest).await.unwrap()).unwrap();
    assert_eq!(gz_config.diff_ids(), &[layer_digest]);
}

#[tokio::test]
async fn tarball_destination_and_unsupported_transports() {
    let sys = SystemContext::default();
    let tmp = tempfile::tempdir().unwrap();
    let err = transport::open_destination_from_str(
        &format!("tarball:{}", tmp.path().join("x.tar").display()),
        &sys,
    );
    assert!(matches!(err, Err(Error::Unsupported(_))));

    let err = transport::open_source_from_str("containers-storage:localhost/foo:latest", &sys);
    assert!(matches!(err, Err(Error::Unsupported(_))));
    // docker-daemon: and sif: are implemented; they now fail on missing
    // daemon/socket/file rather than reporting an unsupported transport.
    assert!(transport::open_source_from_str("sif:/tmp/foo.sif", &sys).is_err());
    // docker-daemon sources download lazily on the first manifest/blob call.
    assert!(transport::open_source_from_str("docker-daemon:alpine:latest", &sys).is_ok());
}

#[tokio::test]
async fn error_classification_for_local_sources() {
    let tmp = tempfile::tempdir().unwrap();
    let sys = SystemContext::default();

    // Missing dir source is an I/O/open error (exit code 1), like skopeo.
    let err = expect_err(transport::open_source_from_str(
        &format!("dir:{}", tmp.path().join("missing").display()),
        &sys,
    ));
    assert!(!err.is_not_found());
    assert_eq!(err.exit_code(), 1);

    // Missing OCI tag / empty index is an ImageNotFound (exit code 2).
    let empty_oci = tmp.path().join("empty-oci");
    fs::create_dir(&empty_oci).unwrap();
    let index = ImageIndex::new_oci(Vec::new());
    fs::write(
        empty_oci.join("index.json"),
        serde_json::to_vec(&index).unwrap(),
    )
    .unwrap();
    let err = expect_err(transport::open_source_from_str(
        &format!("oci:{}", empty_oci.display()),
        &sys,
    ));
    assert!(err.is_not_found());
    assert_eq!(err.exit_code(), 2);

    // Missing oci-archive file is an error (not a panic), and malformed
    // references are rejected.
    let err = expect_err(transport::open_source_from_str(
        &format!("oci-archive:{}", tmp.path().join("missing.tar").display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(ImageReference::parse("oci:/tmp/x:bad tag").is_err());
    assert!(ImageReference::parse("nope:/tmp/x").is_err());
}

#[tokio::test]
async fn oci_manifest_digest_helpers_match_bytes() {
    let img = make_image();
    assert_eq!(
        img.manifest.digest().unwrap(),
        Digest::from_bytes(img.manifest.bytes())
    );
    // Config digest is sha256, so default manifest digest algorithm is sha256.
    assert_eq!(
        img.manifest.manifest_digest(None).unwrap().algorithm(),
        Algorithm::Sha256
    );
    let sha512 = img
        .manifest
        .manifest_digest(Some(Algorithm::Sha512))
        .unwrap();
    assert_eq!(sha512.algorithm(), Algorithm::Sha512);
    assert_eq!(
        sha512,
        Digest::compute(Algorithm::Sha512, img.manifest.bytes())
    );
    assert_eq!(img.manifest.kind(), ManifestKind::OciManifest);
}
