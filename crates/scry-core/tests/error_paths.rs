#![allow(clippy::unwrap_used)]

//! Corrupted/invalid local inputs and registry error classification.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use scry_core::digest::Digest;
use scry_core::error::Error;
use scry_core::manifest::{
    DOCKER_V2_LAYER_GZIP_MEDIA_TYPE, Descriptor, ImageConfig, ManifestKind, RawManifest,
};
use scry_core::reference::ImageReference as TransportReference;
use scry_core::registry::{
    ClientConfig, RegistryClient, RegistryError, default_manifest_accepts, parse_registry_error,
};
use scry_core::remote::RemoteSource;
use scry_core::schema1::convert_to_schema1;
use scry_core::transport::{self, ImageSource, SystemContext};
use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::{FixtureImage, sha256_digest};
use serde_json::{Value, json};

fn expect_err<T>(result: std::result::Result<T, Error>) -> Error {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(error) => error,
    }
}

fn hex(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

fn write_tar(path: &Path, entries: &[(&str, Vec<u8>)]) {
    let file = fs::File::create(path).unwrap();
    let mut builder = tar::Builder::new(file);
    for (name, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_size(data.len() as u64);
        builder
            .append_data(&mut header, name, data.as_slice())
            .unwrap();
    }
    builder.finish().unwrap();
}

fn read_tar_map(path: &Path) -> BTreeMap<String, Vec<u8>> {
    let bytes = fs::read(path).unwrap();
    let mut archive = tar::Archive::new(Cursor::new(bytes));
    let mut out = BTreeMap::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let name = entry
            .path()
            .unwrap()
            .to_string_lossy()
            .trim_start_matches("./")
            .to_string();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        out.insert(name, data);
    }
    out
}

fn write_tar_map(path: &Path, entries: &BTreeMap<String, Vec<u8>>) {
    let files: Vec<(&str, Vec<u8>)> = entries
        .iter()
        .map(|(name, data)| (name.as_str(), data.clone()))
        .collect();
    write_tar(path, &files);
}

fn write_invalid_config_dir(dir: &Path, image: &FixtureImage) {
    image.write_dir(dir).unwrap();
    let config_path = dir.join(hex(&image.config_digest));
    fs::remove_file(&config_path).unwrap();
    let bad = b"{not-json";
    let bad_digest = Digest::from_bytes(bad);
    fs::write(dir.join(bad_digest.hex()), bad).unwrap();
    let mut manifest: Value = serde_json::from_slice(&image.manifest).unwrap();
    manifest["config"]["digest"] = json!(bad_digest.to_string());
    manifest["config"]["size"] = json!(bad.len());
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
}

#[tokio::test]
async fn dir_corruption_errors_are_classified_and_descriptive() {
    let tmp = tempfile::tempdir().unwrap();
    let sys = SystemContext::default();
    let image = FixtureImage::single("latest", b"dir-errors", true);
    let valid = tmp.path().join("valid");
    image.write_dir(&valid).unwrap();

    let err = expect_err(transport::open_source_from_str(
        &format!("dir:{}", tmp.path().join("missing").display()),
        &sys,
    ));
    assert!(!err.is_not_found());
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("manifest.json"), "{err}");

    let empty = tmp.path().join("empty");
    fs::create_dir(&empty).unwrap();
    let source =
        transport::open_source_from_str(&format!("dir:{}", empty.display()), &sys).unwrap();
    let err = expect_err(source.manifest().await);
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("manifest.json"), "{err}");

    let bad_version = tmp.path().join("bad-version");
    image.write_dir(&bad_version).unwrap();
    fs::write(bad_version.join("version"), "garbage\n").unwrap();
    let err = expect_err(transport::open_source_from_str(
        &format!("dir:{}", bad_version.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(
        err.to_string().contains("invalid version file content"),
        "{err}"
    );

    let bad_json = tmp.path().join("bad-json");
    image.write_dir(&bad_json).unwrap();
    fs::write(bad_json.join("manifest.json"), b"{bad").unwrap();
    let source =
        transport::open_source_from_str(&format!("dir:{}", bad_json.display()), &sys).unwrap();
    let err = expect_err(source.manifest().await);
    assert_eq!(err.exit_code(), 1);
    assert!(
        err.to_string().contains("manifest is not valid JSON"),
        "{err}"
    );

    let non_object = tmp.path().join("non-object");
    image.write_dir(&non_object).unwrap();
    fs::write(non_object.join("manifest.json"), b"[]").unwrap();
    let source =
        transport::open_source_from_str(&format!("dir:{}", non_object.display()), &sys).unwrap();
    let err = expect_err(source.manifest().await);
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("must be an object"), "{err}");

    let missing_layer = tmp.path().join("missing-layer");
    image.write_dir(&missing_layer).unwrap();
    fs::remove_file(missing_layer.join(hex(&image.layers[0].0))).unwrap();
    let source =
        transport::open_source_from_str(&format!("dir:{}", missing_layer.display()), &sys).unwrap();
    let err = expect_err(source.blob(&image.layers[0].0.parse().unwrap()).await);
    assert!(matches!(err, Error::BlobNotFound(_)), "{err:?}");
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains(&image.layers[0].0), "{err}");

    let corrupt_layer = tmp.path().join("corrupt-layer");
    image.write_dir(&corrupt_layer).unwrap();
    fs::write(
        corrupt_layer.join(hex(&image.layers[0].0)),
        b"corrupted layer bytes",
    )
    .unwrap();
    let source =
        transport::open_source_from_str(&format!("dir:{}", corrupt_layer.display()), &sys).unwrap();
    let err = expect_err(source.blob(&image.layers[0].0.parse().unwrap()).await);
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("digest mismatch"), "{err}");

    let corrupt_config = tmp.path().join("corrupt-config");
    image.write_dir(&corrupt_config).unwrap();
    fs::write(
        corrupt_config.join(hex(&image.config_digest)),
        b"corrupted config bytes",
    )
    .unwrap();
    let source =
        transport::open_source_from_str(&format!("dir:{}", corrupt_config.display()), &sys)
            .unwrap();
    let config_digest = Digest::parse(&image.config_digest).unwrap();
    let err = expect_err(source.blob(&config_digest).await);
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("digest mismatch"), "{err}");

    let invalid_config = tmp.path().join("invalid-config");
    write_invalid_config_dir(&invalid_config, &image);
    let source =
        transport::open_source_from_str(&format!("dir:{}", invalid_config.display()), &sys)
            .unwrap();
    let config_descriptor = source
        .manifest()
        .await
        .unwrap()
        .config_descriptor()
        .unwrap();
    let bytes = source.blob(&config_descriptor.digest).await.unwrap();
    let err = ImageConfig::parse(&bytes).unwrap_err();
    assert!(matches!(err, Error::InvalidConfig(_)), "{err:?}");
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("decoding image config"), "{err}");

    let unknown_media = tmp.path().join("unknown-media");
    image.write_dir(&unknown_media).unwrap();
    let mut manifest: Value = serde_json::from_slice(&image.manifest).unwrap();
    manifest["mediaType"] = json!("application/vnd.example.unknown+json");
    fs::write(
        unknown_media.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    let source =
        transport::open_source_from_str(&format!("dir:{}", unknown_media.display()), &sys).unwrap();
    let err = expect_err(source.manifest().await);
    assert!(matches!(err, Error::UnsupportedManifestType(_)), "{err:?}");
    assert_eq!(err.exit_code(), 1);
    assert!(
        err.to_string()
            .contains("application/vnd.example.unknown+json"),
        "{err}"
    );
}

#[tokio::test]
async fn oci_layout_errors_and_tolerated_layout_file() {
    let tmp = tempfile::tempdir().unwrap();
    let sys = SystemContext::default();
    let image = FixtureImage::single("latest", b"oci-errors", true);

    let valid = tmp.path().join("valid");
    image.write_oci(&valid, Some("tag")).unwrap();
    let err = expect_err(transport::open_source_from_str(
        &format!("oci:{}:missing", valid.display()),
        &sys,
    ));
    assert!(err.is_not_found());
    assert_eq!(err.exit_code(), 2);
    assert!(
        err.to_string()
            .contains("no descriptor found for reference \"missing\""),
        "{err}"
    );

    let empty = tmp.path().join("empty-index");
    fs::create_dir(&empty).unwrap();
    fs::write(
        empty.join("index.json"),
        br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#,
    )
    .unwrap();
    let err = expect_err(transport::open_source_from_str(
        &format!("oci:{}", empty.display()),
        &sys,
    ));
    assert!(err.is_not_found());
    assert_eq!(err.exit_code(), 2);

    let missing_index = tmp.path().join("missing-index");
    fs::create_dir(&missing_index).unwrap();
    let err = expect_err(transport::open_source_from_str(
        &format!("oci:{}", missing_index.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("index.json"), "{err}");

    let bad_index = tmp.path().join("bad-index");
    fs::create_dir(&bad_index).unwrap();
    fs::write(bad_index.join("index.json"), b"{bad").unwrap();
    let err = expect_err(transport::open_source_from_str(
        &format!("oci:{}", bad_index.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("decoding OCI index"), "{err}");

    // skopeo does not read/validate oci-layout when opening an existing layout;
    // a corrupt file is tolerated so long as index.json and blobs are valid.
    let bad_layout = tmp.path().join("bad-layout");
    image.write_oci(&bad_layout, Some("tag")).unwrap();
    fs::write(bad_layout.join("oci-layout"), b"not-json").unwrap();
    let source =
        transport::open_source_from_str(&format!("oci:{}:tag", bad_layout.display()), &sys)
            .unwrap();
    assert_eq!(source.manifest().await.unwrap().bytes, image.manifest);

    let missing_manifest_blob = tmp.path().join("missing-manifest-blob");
    image
        .write_oci(&missing_manifest_blob, Some("tag"))
        .unwrap();
    fs::remove_file(
        missing_manifest_blob
            .join("blobs/sha256")
            .join(hex(&image.manifest_digest)),
    )
    .unwrap();
    let source = transport::open_source_from_str(
        &format!("oci:{}:tag", missing_manifest_blob.display()),
        &sys,
    )
    .unwrap();
    let err = expect_err(source.manifest().await);
    assert!(matches!(err, Error::BlobNotFound(_)), "{err:?}");
    assert_eq!(err.exit_code(), 1);

    let corrupt_manifest_blob = tmp.path().join("corrupt-manifest-blob");
    image
        .write_oci(&corrupt_manifest_blob, Some("tag"))
        .unwrap();
    fs::write(
        corrupt_manifest_blob
            .join("blobs/sha256")
            .join(hex(&image.manifest_digest)),
        b"corrupted manifest",
    )
    .unwrap();
    let source = transport::open_source_from_str(
        &format!("oci:{}:tag", corrupt_manifest_blob.display()),
        &sys,
    )
    .unwrap();
    let err = expect_err(source.manifest().await);
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("digest mismatch"), "{err}");

    let corrupt_layer = tmp.path().join("corrupt-layer");
    image.write_oci(&corrupt_layer, Some("tag")).unwrap();
    fs::write(
        corrupt_layer
            .join("blobs/sha256")
            .join(hex(&image.layers[0].0)),
        b"corrupted layer",
    )
    .unwrap();
    let source =
        transport::open_source_from_str(&format!("oci:{}:tag", corrupt_layer.display()), &sys)
            .unwrap();
    let err = expect_err(source.blob(&image.layers[0].0.parse().unwrap()).await);
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("digest mismatch"), "{err}");
}

#[tokio::test]
async fn oci_archive_corruption_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let sys = SystemContext::default();
    let image = FixtureImage::single("latest", b"oci-archive-errors", true);
    let valid = tmp.path().join("valid.tar");
    image.write_oci_archive(&valid, Some("tag")).unwrap();

    let err = expect_err(transport::open_source_from_str(
        &format!("oci-archive:{}:missing", valid.display()),
        &sys,
    ));
    assert!(err.is_not_found());
    assert_eq!(err.exit_code(), 2);

    let missing = tmp.path().join("missing.tar");
    let err = expect_err(transport::open_source_from_str(
        &format!("oci-archive:{}:tag", missing.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("archive file not found"), "{err}");

    let truncated = tmp.path().join("truncated.tar");
    let raw = fs::read(&valid).unwrap();
    fs::write(&truncated, &raw[..raw.len().min(100)]).unwrap();
    let err = expect_err(transport::open_source_from_str(
        &format!("oci-archive:{}:tag", truncated.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("reading tar archive"), "{err}");

    let corrupt = tmp.path().join("corrupt.tar");
    fs::write(&corrupt, vec![0x5Au8; 700]).unwrap();
    let err = expect_err(transport::open_source_from_str(
        &format!("oci-archive:{}:tag", corrupt.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("tar"), "{err}");

    let no_index = tmp.path().join("no-index.tar");
    write_tar(
        &no_index,
        &[("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#.to_vec())],
    );
    let err = expect_err(transport::open_source_from_str(
        &format!("oci-archive:{}", no_index.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("index.json"), "{err}");

    let bad_index = tmp.path().join("bad-index.tar");
    write_tar(
        &bad_index,
        &[
            ("oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#.to_vec()),
            ("index.json", b"{bad".to_vec()),
        ],
    );
    let err = expect_err(transport::open_source_from_str(
        &format!("oci-archive:{}", bad_index.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("decoding OCI index"), "{err}");

    let entries = read_tar_map(&valid);
    let layer_key = format!("blobs/sha256/{}", hex(&image.layers[0].0));
    let manifest_key = format!("blobs/sha256/{}", hex(&image.manifest_digest));

    let mut missing_layer = entries.clone();
    missing_layer.remove(&layer_key);
    let missing_layer_path = tmp.path().join("missing-layer.tar");
    write_tar_map(&missing_layer_path, &missing_layer);
    let source = transport::open_source_from_str(
        &format!("oci-archive:{}:tag", missing_layer_path.display()),
        &sys,
    )
    .unwrap();
    let err = expect_err(source.blob(&image.layers[0].0.parse().unwrap()).await);
    assert!(matches!(err, Error::BlobNotFound(_)), "{err:?}");
    assert_eq!(err.exit_code(), 1);

    let mut corrupt_layer = entries.clone();
    corrupt_layer.insert(layer_key, b"corrupted layer".to_vec());
    let corrupt_layer_path = tmp.path().join("corrupt-layer.tar");
    write_tar_map(&corrupt_layer_path, &corrupt_layer);
    let source = transport::open_source_from_str(
        &format!("oci-archive:{}:tag", corrupt_layer_path.display()),
        &sys,
    )
    .unwrap();
    let err = expect_err(source.blob(&image.layers[0].0.parse().unwrap()).await);
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("digest mismatch"), "{err}");

    let mut corrupt_manifest = entries;
    corrupt_manifest.insert(manifest_key, b"corrupted manifest".to_vec());
    let corrupt_manifest_path = tmp.path().join("corrupt-manifest.tar");
    write_tar_map(&corrupt_manifest_path, &corrupt_manifest);
    let source = transport::open_source_from_str(
        &format!("oci-archive:{}:tag", corrupt_manifest_path.display()),
        &sys,
    )
    .unwrap();
    let err = expect_err(source.manifest().await);
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("digest mismatch"), "{err}");
}

#[tokio::test]
async fn docker_archive_corruption_and_missing_entry_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let sys = SystemContext::default();
    let image = FixtureImage::single("latest", b"docker-archive-errors", false);
    let valid = tmp.path().join("valid.tar");
    image
        .write_docker_archive(&valid, &["docker.io/repo/img:v1"])
        .unwrap();
    let valid_spec = format!("docker-archive:{}", valid.display());

    let missing = tmp.path().join("missing.tar");
    let err = expect_err(transport::open_source_from_str(
        &format!("docker-archive:{}", missing.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("opening file"), "{err}");

    let truncated = tmp.path().join("truncated.tar");
    let raw = fs::read(&valid).unwrap();
    fs::write(&truncated, &raw[..raw.len() / 4]).unwrap();
    let err = expect_err(transport::open_source_from_str(
        &format!("docker-archive:{}", truncated.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("tar"), "{err}");

    let entries = read_tar_map(&valid);
    let manifest: Value = serde_json::from_slice(&entries["manifest.json"]).unwrap();
    let config_name = manifest[0]["Config"].as_str().unwrap().to_string();
    let layer_name = manifest[0]["Layers"][0].as_str().unwrap().to_string();

    let mut no_manifest = entries.clone();
    no_manifest.remove("manifest.json");
    let no_manifest_path = tmp.path().join("no-manifest.tar");
    write_tar_map(&no_manifest_path, &no_manifest);
    let err = expect_err(transport::open_source_from_str(
        &format!("docker-archive:{}", no_manifest_path.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("manifest.json"), "{err}");

    let mut bad_manifest = entries.clone();
    bad_manifest.insert("manifest.json".to_string(), b"{bad".to_vec());
    let bad_manifest_path = tmp.path().join("bad-manifest.tar");
    write_tar_map(&bad_manifest_path, &bad_manifest);
    let err = expect_err(transport::open_source_from_str(
        &format!("docker-archive:{}", bad_manifest_path.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(
        err.to_string().contains("decoding tar manifest.json"),
        "{err}"
    );

    // A tag that exists in the archive but not in manifest.json matches
    // skopeo: generic error (exit code 1), not ExitCode 2.
    let err = expect_err(transport::open_source_from_str(
        &format!("docker-archive:{}:repo/img:missing", valid.display()),
        &sys,
    ));
    assert!(!err.is_not_found(), "{err:?}");
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("not found"), "{err}");

    let err = expect_err(transport::open_source_from_str(
        &format!("{valid_spec}:@99"),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("Invalid source index"), "{err}");

    let mut missing_config = entries.clone();
    missing_config.remove(&config_name);
    let missing_config_path = tmp.path().join("missing-config.tar");
    write_tar_map(&missing_config_path, &missing_config);
    let err = expect_err(transport::open_source_from_str(
        &format!("docker-archive:{}:@0", missing_config_path.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("not found"), "{err}");

    let mut missing_layer = entries.clone();
    missing_layer.remove(&layer_name);
    let missing_layer_path = tmp.path().join("missing-layer.tar");
    write_tar_map(&missing_layer_path, &missing_layer);
    let err = expect_err(transport::open_source_from_str(
        &format!("docker-archive:{}:@0", missing_layer_path.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("reading layer"), "{err}");

    let mut corrupt_layer = entries.clone();
    corrupt_layer.insert(layer_name.clone(), b"corrupted layer bytes".to_vec());
    let corrupt_layer_path = tmp.path().join("corrupt-layer.tar");
    write_tar_map(&corrupt_layer_path, &corrupt_layer);
    let err = expect_err(transport::open_source_from_str(
        &format!("docker-archive:{}:@0", corrupt_layer_path.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("digest mismatch"), "{err}");

    let bad_config_bytes = b"{not-json";
    let bad_config_name = format!("{}.json", sha256_digest(bad_config_bytes));
    let mut bad_config = entries;
    bad_config.remove(&config_name);
    bad_config.insert(bad_config_name.clone(), bad_config_bytes.to_vec());
    let mut manifest_value: Value = serde_json::from_slice(&bad_config["manifest.json"]).unwrap();
    manifest_value[0]["Config"] = json!(bad_config_name);
    bad_config.insert(
        "manifest.json".to_string(),
        serde_json::to_vec(&manifest_value).unwrap(),
    );
    let bad_config_path = tmp.path().join("bad-config.tar");
    write_tar_map(&bad_config_path, &bad_config);
    let err = expect_err(transport::open_source_from_str(
        &format!("docker-archive:{}:@0", bad_config_path.display()),
        &sys,
    ));
    assert!(matches!(err, Error::InvalidConfig(_)), "{err:?}");
    assert_eq!(err.exit_code(), 1);
}

#[tokio::test]
async fn tarball_missing_and_corrupt_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let sys = SystemContext::default();
    let err = expect_err(transport::open_source_from_str(
        &format!("tarball:{}", tmp.path().join("missing.tar").display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("error opening"), "{err}");

    let corrupt = tmp.path().join("corrupt.tar.gz");
    fs::write(&corrupt, b"\x1f\x8b\x08\x00garbage").unwrap();
    let err = expect_err(transport::open_source_from_str(
        &format!("tarball:{}", corrupt.display()),
        &sys,
    ));
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("error reading"), "{err}");
    assert!(err.to_string().contains("compression"), "{err}");
}

#[test]
fn schema1_manifest_digest_errors_for_malformed_signatures_and_payload() {
    let config = serde_json::to_vec(&json!({
        "created": "2024-01-01T00:00:00Z",
        "architecture": "amd64",
        "os": "linux",
        "config": {},
        "rootfs": {"type": "layers", "diff_ids": [sha256_digest(b"layer")]},
        "history": [{"created": "2024-01-01T00:00:00Z", "created_by": "layer"}]
    }))
    .unwrap();
    let layers = vec![Descriptor::new(
        DOCKER_V2_LAYER_GZIP_MEDIA_TYPE,
        Digest::from_bytes(b"layer"),
        5,
    )];
    let conversion = convert_to_schema1(&config, &layers, "repo", "tag").unwrap();
    let valid: Value = serde_json::from_slice(&conversion.manifest.bytes).unwrap();
    let raw = RawManifest::new(conversion.manifest.bytes.clone(), None).unwrap();
    assert_eq!(raw.kind(), ManifestKind::DockerV1Signed);
    assert!(raw.digest().is_ok());

    let mut bad_protected = valid.clone();
    bad_protected["signatures"][0]["protected"] = json!("!!!");
    let raw = RawManifest::new(serde_json::to_vec(&bad_protected).unwrap(), None).unwrap();
    let err = expect_err(raw.digest());
    assert!(matches!(err, Error::InvalidManifest(_)), "{err:?}");
    assert!(
        err.to_string()
            .contains("decoding schema 1 protected header"),
        "{err}"
    );
    assert_eq!(err.exit_code(), 1);

    let mut empty_signatures = valid.clone();
    empty_signatures["signatures"] = json!([]);
    let raw = RawManifest::new(serde_json::to_vec(&empty_signatures).unwrap(), None).unwrap();
    let err = expect_err(raw.digest());
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("has no signatures"), "{err}");

    // Point the JWS protected header at the original valid payload while the
    // outer manifest declares a different name: both parse as valid JSON but
    // disagree, which must be rejected.
    let marker = b",\"signatures\":[";
    let marker_pos = conversion
        .manifest
        .bytes
        .windows(marker.len())
        .position(|window| window == marker)
        .unwrap();
    let mut unsigned_payload = conversion.manifest.bytes[..marker_pos].to_vec();
    unsigned_payload.push(b'}');
    let protected = serde_json::to_vec(&json!({
        "formatLength": 0,
        "formatTail": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&unsigned_payload),
    }))
    .unwrap();
    let protected_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(protected);
    let mut mismatch_value: Value = serde_json::from_slice(&conversion.manifest.bytes).unwrap();
    mismatch_value["name"] = json!("different-name");
    mismatch_value["signatures"][0]["protected"] = json!(protected_b64);
    let raw = RawManifest::new(serde_json::to_vec(&mismatch_value).unwrap(), None).unwrap();
    let err = expect_err(raw.digest());
    assert_eq!(err.exit_code(), 1);
    assert!(
        err.to_string()
            .contains("does not match the manifest contents"),
        "{err}"
    );

    let err = expect_err(RawManifest::new(b"{bad".to_vec(), None));
    assert!(matches!(err, Error::InvalidManifest(_)), "{err:?}");
    assert_eq!(err.exit_code(), 1);
    assert!(
        err.to_string().contains("manifest is not valid JSON"),
        "{err}"
    );
}

#[tokio::test]
async fn registry_client_error_classification_and_corrupt_responses() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let image = FixtureImage::single("latest", b"registry-errors", true);
    registry.state.seed(&image, "repo", "latest");
    let client = RegistryClient::new(
        &registry.addr,
        ClientConfig {
            tls_verify: false,
            ..Default::default()
        },
    )
    .unwrap();
    let accepts = default_manifest_accepts();

    let err = client
        .get_manifest("repo", "missing", &accepts)
        .await
        .unwrap_err();
    assert!(err.is_not_found());
    assert_eq!(err.status_code(), Some(404));
    assert_eq!(err.status_code().unwrap(), 404);
    assert!(err.to_string().contains("MANIFEST_UNKNOWN"), "{err}");

    registry
        .state
        .fail_next_path("/manifests/latest", 500, "INTERNAL_ERROR");
    let err = client
        .get_manifest("repo", "latest", &accepts)
        .await
        .unwrap_err();
    assert!(!err.is_not_found());
    assert_eq!(err.status_code(), Some(500));
    assert!(err.to_string().contains("INTERNAL_ERROR"), "{err}");

    let layer_digest = image.layers[0].0.clone();
    registry
        .state
        .put_blob(&layer_digest, b"corrupted blob bytes".to_vec());
    let err = client
        .get_blob_verified("repo", &layer_digest)
        .await
        .unwrap_err();
    assert!(matches!(err, RegistryError::InvalidResponse(_)), "{err:?}");
    assert!(err.to_string().contains("digest mismatch"), "{err}");
    assert_eq!(
        client.get_blob("repo", &layer_digest).await.unwrap(),
        b"corrupted blob bytes"
    );

    let source = RemoteSource::new(
        TransportReference::parse(&registry.docker_ref("repo", "latest")).unwrap(),
        client.clone(),
    )
    .unwrap();
    let err = expect_err(source.blob(&layer_digest.parse().unwrap()).await);
    assert!(!err.is_not_found());
    assert_eq!(err.exit_code(), 1);
    assert!(err.to_string().contains("digest mismatch"), "{err}");

    // Basic auth failure is unauthorized, not not-found.
    let auth_registry = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let auth_registry_image = FixtureImage::single("latest", b"registry-auth", true);
    auth_registry
        .state
        .seed(&auth_registry_image, "repo", "latest");
    let anonymous = RegistryClient::new(
        &auth_registry.addr,
        ClientConfig {
            tls_verify: false,
            ..Default::default()
        },
    )
    .unwrap();
    let err = anonymous
        .get_manifest("repo", "latest", &accepts)
        .await
        .unwrap_err();
    assert!(err.is_unauthorized(), "{err:?}");
    assert!(!err.is_not_found());
    assert_eq!(err.status_code(), Some(401));

    // Malformed non-JSON registry error body is preserved as raw text.
    let parsed = parse_registry_error(502, b"<html>bad gateway</html>");
    assert_eq!(parsed.status, 502);
    assert!(parsed.errors.is_empty(), "{:?}", parsed.errors);
    assert_eq!(parsed.raw_body, "<html>bad gateway</html>");
    assert_eq!(
        parsed.message(),
        "unexpected HTTP status: 502: <html>bad gateway</html>"
    );
    assert!(!parsed.is_not_found());

    // Unknown Content-Type or header/body media-type mismatch is rejected.
    registry.state.put_manifest(
        "repo",
        "unknown-header",
        "application/vnd.example.unknown+json",
        image.manifest.clone(),
    );
    let source = RemoteSource::new(
        TransportReference::parse(&registry.docker_ref("repo", "unknown-header")).unwrap(),
        client.clone(),
    )
    .unwrap();
    let err = expect_err(source.manifest().await);
    assert!(matches!(err, Error::UnsupportedManifestType(_)), "{err:?}");
    assert_eq!(err.exit_code(), 1);
    assert!(
        err.to_string()
            .contains("application/vnd.example.unknown+json"),
        "{err}"
    );

    let docker_image = FixtureImage::single("latest", b"header-mismatch", false);
    registry.state.put_manifest(
        "repo",
        "mismatch",
        "application/vnd.oci.image.manifest.v1+json",
        docker_image.manifest.clone(),
    );
    let source = RemoteSource::new(
        TransportReference::parse(&registry.docker_ref("repo", "mismatch")).unwrap(),
        client.clone(),
    )
    .unwrap();
    let err = expect_err(source.manifest().await);
    assert!(matches!(err, Error::InvalidManifest(_)), "{err:?}");
    assert!(
        err.to_string().contains("manifest media type mismatch"),
        "{err}"
    );

    registry.state.put_manifest(
        "repo",
        "malformed-body",
        &image.manifest_media_type,
        b"{bad".to_vec(),
    );
    let source = RemoteSource::new(
        TransportReference::parse(&registry.docker_ref("repo", "malformed-body")).unwrap(),
        client.clone(),
    )
    .unwrap();
    let err = expect_err(source.manifest().await);
    assert_eq!(err.exit_code(), 1);
    assert!(
        err.to_string().contains("manifest is not valid JSON"),
        "{err}"
    );

    // Connection refused surfaces as a transport/ping error, not image-not-found.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    drop(listener);
    let refused = RegistryClient::new(
        &addr,
        ClientConfig {
            tls_verify: false,
            timeout: Some(Duration::from_secs(1)),
            ..Default::default()
        },
    )
    .unwrap();
    let err = refused
        .get_manifest("repo", "latest", &accepts)
        .await
        .unwrap_err();
    assert!(!err.is_not_found(), "{err:?}");
    assert!(matches!(
        err,
        RegistryError::Http(_) | RegistryError::Message(_)
    ));
    assert!(!err.to_string().is_empty());
}
