#![allow(clippy::unwrap_used)]

mod common;
use std::fs;
use std::path::Path;

use common::{code, json_stdout, run_async, stderr, stdout};
use scry_test_support::fixtures::{FixtureImage, sha256_digest, value};
use serde_json::Value;

fn hex(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

fn read_manifest(path: &Path) -> Value {
    value(&fs::read(path).expect("read manifest"))
}

fn copy_lines(layer_digest: &str, config_digest: &str) -> String {
    format!(
        "Getting image source signatures\nCopying blob {layer_digest}\nCopying config {config_digest}\nWriting manifest to image destination\n"
    )
}

#[tokio::test]
async fn copy_dir_to_oci_layout_and_inspect_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"copy-dir-oci", true);
    let src_dir = tmp.path().join("src-dir");
    image.write_dir(&src_dir).unwrap();
    let dst_oci = tmp.path().join("dst-oci");
    let src = format!("dir:{}", src_dir.display());
    let dst = format!("oci:{}:mytag", dst_oci.display());

    let out = run_async(&["copy", "--insecure-policy", &src, &dst]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(stderr(&out).is_empty(), "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        copy_lines(&image.layers[0].0, &image.config_digest)
    );

    assert_eq!(
        fs::read(dst_oci.join("oci-layout")).unwrap(),
        br#"{"imageLayoutVersion":"1.0.0"}"#
    );
    let index = read_manifest(&dst_oci.join("index.json"));
    let desc = &index["manifests"][0];
    assert_eq!(desc["mediaType"], image.manifest_media_type);
    assert_eq!(desc["digest"], image.manifest_digest);
    assert_eq!(desc["size"], image.manifest.len() as i64);
    assert_eq!(
        desc["annotations"]["org.opencontainers.image.ref.name"],
        "mytag"
    );
    for (digest, bytes) in [
        (&image.manifest_digest, &image.manifest),
        (&image.config_digest, &image.config),
        (&image.layers[0].0, &image.layers[0].1),
    ] {
        let path = dst_oci.join("blobs/sha256").join(hex(digest));
        assert!(path.exists(), "missing blob {}", path.display());
        assert_eq!(&fs::read(&path).unwrap(), bytes);
    }

    let inspect = run_async(&["inspect", "--raw", "--insecure-policy", &dst]).await;
    assert_eq!(code(&inspect), 0, "stderr: {}", stderr(&inspect));
    assert_eq!(inspect.stdout, image.manifest);
    let inspect_json = run_async(&["inspect", "--insecure-policy", &dst]).await;
    let v = json_stdout(&inspect_json);
    assert_eq!(v["Digest"], image.manifest_digest);
    assert_eq!(v["Layers"], serde_json::json!([image.layers[0].0]));
}

#[tokio::test]
async fn copy_oci_to_oci_archive_and_back_to_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"archive-chain", true);
    let oci_dir = tmp.path().join("src-oci");
    image.write_oci(&oci_dir, Some("tag")).unwrap();
    let archive = tmp.path().join("image.tar");
    let out_dir = tmp.path().join("out-dir");
    let src = format!("oci:{}:tag", oci_dir.display());
    let arc_spec = format!("oci-archive:{}:archtag", archive.display());

    let out = run_async(&["copy", "--insecure-policy", &src, &arc_spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        copy_lines(&image.layers[0].0, &image.config_digest)
    );

    // Inspect the OCI archive contents directly.
    let entries = scry_test_support::fixtures::read_tar_files(&archive).unwrap();
    assert_eq!(
        entries.get("oci-layout").map(Vec::as_slice),
        Some(&br#"{"imageLayoutVersion":"1.0.0"}"#[..])
    );
    let index = value(entries.get("index.json").unwrap());
    let desc = &index["manifests"][0];
    assert_eq!(desc["digest"], image.manifest_digest);
    assert_eq!(
        desc["annotations"]["org.opencontainers.image.ref.name"],
        "archtag"
    );
    assert_eq!(
        entries
            .get(&format!("blobs/sha256/{}", hex(&image.manifest_digest)))
            .unwrap(),
        &image.manifest
    );
    assert_eq!(
        entries
            .get(&format!("blobs/sha256/{}", hex(&image.layers[0].0)))
            .unwrap(),
        &image.layers[0].1
    );

    let inspect = run_async(&["inspect", "--raw", "--insecure-policy", &arc_spec]).await;
    assert_eq!(code(&inspect), 0, "stderr: {}", stderr(&inspect));
    assert_eq!(inspect.stdout, image.manifest);

    let out = run_async(&[
        "copy",
        "--insecure-policy",
        &arc_spec,
        &format!("dir:{}", out_dir.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        fs::read(out_dir.join("manifest.json")).unwrap(),
        image.manifest
    );
    assert_eq!(
        fs::read_to_string(out_dir.join("version")).unwrap(),
        "Directory Transport Version: 1.1\n"
    );
    assert_eq!(
        fs::read(out_dir.join(hex(&image.layers[0].0))).unwrap(),
        image.layers[0].1
    );
}

#[tokio::test]
async fn copy_dir_to_docker_archive_and_back() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"docker-archive", true);
    let src_dir = tmp.path().join("src-dir");
    image.write_dir(&src_dir).unwrap();
    let archive = tmp.path().join("docker.tar");
    let src = format!("dir:{}", src_dir.display());
    let dst = format!("docker-archive:{}:repo/img:v1", archive.display());

    let out = run_async(&["copy", "--insecure-policy", &src, &dst]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));

    // Read tar components from the docker-archive.
    let entries = scry_test_support::fixtures::read_tar_files(&archive).unwrap();
    let manifest_items = value(entries.get("manifest.json").unwrap());
    let item = &manifest_items[0];
    assert_eq!(
        item["RepoTags"],
        serde_json::json!(["docker.io/repo/img:v1"])
    );
    let config_name = item["Config"].as_str().unwrap().to_string();
    assert!(config_name.ends_with(".json"));
    let config_bytes = entries.get(&config_name).expect("config blob in archive");
    let config = value(config_bytes);
    let uncompressed = image.uncompressed_layers();
    assert_eq!(config["rootfs"]["diff_ids"][0], uncompressed[0].0);
    let layer_name = item["Layers"][0].as_str().unwrap().to_string();
    assert_eq!(layer_name, format!("{}.tar", hex(&uncompressed[0].0)));
    assert_eq!(entries.get(&layer_name).unwrap(), &uncompressed[0].1);

    // Inspect the archive through the CLI.
    let inspect = run_async(&["inspect", "--insecure-policy", &dst]).await;
    assert_eq!(code(&inspect), 0, "stderr: {}", stderr(&inspect));
    let v = json_stdout(&inspect);
    assert_eq!(v["Name"], "docker.io/repo/img");
    assert_eq!(v["RepoTags"], serde_json::json!([]));
    assert_eq!(v["Layers"], serde_json::json!([uncompressed[0].0]));

    // Copy docker-archive back to a dir: the synthesized manifest keeps the
    // Docker archive layer media type and diffID digest while storing the
    // uncompressed layer bytes, matching skopeo/containers/image.
    let out_dir = tmp.path().join("out-dir");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        &dst,
        &format!("dir:{}", out_dir.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let out_manifest = read_manifest(&out_dir.join("manifest.json"));
    assert_eq!(
        out_manifest["mediaType"],
        "application/vnd.docker.distribution.manifest.v2+json"
    );
    assert_eq!(
        out_manifest["layers"][0]["mediaType"],
        "application/vnd.docker.image.rootfs.diff.tar.gzip"
    );
    assert_eq!(out_manifest["layers"][0]["digest"], uncompressed[0].0);
    assert_eq!(
        fs::read(out_dir.join(hex(&uncompressed[0].0))).unwrap(),
        uncompressed[0].1
    );
}

#[tokio::test]
async fn copy_format_oci_and_v2s2_between_dir_transports() {
    let tmp = tempfile::tempdir().unwrap();
    let v2s2 = FixtureImage::single("latest", b"format-v2s2", false);
    let oci = FixtureImage::single("latest", b"format-oci", true);
    let v2src = tmp.path().join("v2s2-src");
    let ocisrc = tmp.path().join("oci-src");
    v2s2.write_dir(&v2src).unwrap();
    oci.write_dir(&ocisrc).unwrap();

    let out_oci = tmp.path().join("out-oci");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--format",
        "oci",
        &format!("dir:{}", v2src.display()),
        &format!("dir:{}", out_oci.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let manifest = read_manifest(&out_oci.join("manifest.json"));
    assert_eq!(
        manifest["mediaType"],
        "application/vnd.oci.image.manifest.v1+json"
    );
    assert_eq!(
        manifest["config"]["mediaType"],
        "application/vnd.oci.image.config.v1+json"
    );
    assert_eq!(
        manifest["layers"][0]["mediaType"],
        "application/vnd.oci.image.layer.v1.tar+gzip"
    );
    // Layer bytes are preserved; config rootfs is preserved.
    let config = value(
        &fs::read(out_oci.join(hex(manifest["config"]["digest"].as_str().unwrap()))).unwrap(),
    );
    assert_eq!(
        config["rootfs"]["diff_ids"][0],
        v2s2.uncompressed_layers()[0].0
    );
    assert_eq!(
        fs::read(out_oci.join(hex(manifest["layers"][0]["digest"].as_str().unwrap()))).unwrap(),
        v2s2.layers[0].1
    );

    let out_v2 = tmp.path().join("out-v2s2");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--format",
        "v2s2",
        &format!("dir:{}", ocisrc.display()),
        &format!("dir:{}", out_v2.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let manifest = read_manifest(&out_v2.join("manifest.json"));
    assert_eq!(
        manifest["mediaType"],
        "application/vnd.docker.distribution.manifest.v2+json"
    );
    assert_eq!(
        manifest["config"]["mediaType"],
        "application/vnd.docker.container.image.v1+json"
    );
    assert_eq!(
        manifest["layers"][0]["mediaType"],
        "application/vnd.docker.image.rootfs.diff.tar.gzip"
    );

    // Unknown format is rejected before copying.
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--format",
        "not-a-format",
        &format!("dir:{}", ocisrc.display()),
        &format!("dir:{}", tmp.path().join("nope").display()),
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("unknown format"),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn copy_preserve_digests_stores_raw_v2s2_manifest_in_oci_layout() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"preserve-digests", false);
    let src_dir = tmp.path().join("v2s2-src");
    image.write_dir(&src_dir).unwrap();
    let src = format!("dir:{}", src_dir.display());

    // With --preserve-digests the original v2s2 manifest bytes/digest survive.
    let keep_dir = tmp.path().join("oci-keep");
    let keep_spec = format!("oci:{}:keep", keep_dir.display());
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--preserve-digests",
        &src,
        &keep_spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let index = read_manifest(&keep_dir.join("index.json"));
    let desc = &index["manifests"][0];
    assert_eq!(
        desc["mediaType"],
        "application/vnd.docker.distribution.manifest.v2+json"
    );
    assert_eq!(desc["digest"], image.manifest_digest);
    assert_eq!(
        fs::read(
            keep_dir
                .join("blobs/sha256")
                .join(hex(&image.manifest_digest))
        )
        .unwrap(),
        image.manifest
    );
    let raw = run_async(&["inspect", "--raw", "--insecure-policy", &keep_spec]).await;
    assert_eq!(code(&raw), 0, "stderr: {}", stderr(&raw));
    assert_eq!(raw.stdout, image.manifest);

    // Without --preserve-digests the manifest is converted to OCI.
    let convert_dir = tmp.path().join("oci-convert");
    let convert_spec = format!("oci:{}:convert", convert_dir.display());
    let out = run_async(&["copy", "--insecure-policy", &src, &convert_spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let index = read_manifest(&convert_dir.join("index.json"));
    let desc = &index["manifests"][0];
    assert_eq!(
        desc["mediaType"],
        "application/vnd.oci.image.manifest.v1+json"
    );
    assert_ne!(desc["digest"], image.manifest_digest);
    let raw = run_async(&["inspect", "--raw", "--insecure-policy", &convert_spec]).await;
    assert_eq!(code(&raw), 0, "stderr: {}", stderr(&raw));
    let converted: Value = serde_json::from_slice(&raw.stdout).unwrap();
    assert_eq!(
        converted["mediaType"],
        "application/vnd.oci.image.manifest.v1+json"
    );
    assert_eq!(sha256_digest(&raw.stdout), desc["digest"].as_str().unwrap());
}

#[tokio::test]
async fn copy_quiet_suppresses_progress_output() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"quiet", true);
    let src_dir = tmp.path().join("src");
    image.write_dir(&src_dir).unwrap();
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        &format!("dir:{}", src_dir.display()),
        &format!("dir:{}", tmp.path().join("dst").display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "");
    assert_eq!(stderr(&out), "");
}

#[tokio::test]
async fn copy_digestfile_contains_manifest_digest_without_newline() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"digestfile", true);
    let src_dir = tmp.path().join("src");
    image.write_dir(&src_dir).unwrap();
    let oci_dir = tmp.path().join("oci");
    let digest_file = tmp.path().join("digest.txt");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--digestfile",
        digest_file.to_str().unwrap(),
        &format!("dir:{}", src_dir.display()),
        &format!("oci:{}:tag", oci_dir.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let digest = fs::read_to_string(&digest_file).unwrap();
    assert_eq!(digest, image.manifest_digest);
    assert!(!digest.ends_with('\n'));
    let index = read_manifest(&oci_dir.join("index.json"));
    assert_eq!(index["manifests"][0]["digest"], digest);
    assert_eq!(
        sha256_digest(&fs::read(oci_dir.join("blobs/sha256").join(hex(&digest))).unwrap()),
        digest
    );
}

#[tokio::test]
async fn copy_dest_compress_format_zstd() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"zstd-compress", true);
    let src_dir = tmp.path().join("src");
    image.write_dir(&src_dir).unwrap();
    let out_dir = tmp.path().join("out");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--dest-compress-format=zstd",
        "--dest-force-compress-format",
        &format!("dir:{}", src_dir.display()),
        &format!("dir:{}", out_dir.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let manifest = read_manifest(&out_dir.join("manifest.json"));
    let layer = &manifest["layers"][0];
    assert_eq!(
        layer["mediaType"],
        "application/vnd.oci.image.layer.v1.tar+zstd"
    );
    let digest = layer["digest"].as_str().unwrap();
    let bytes = fs::read(out_dir.join(hex(digest))).unwrap();
    assert_eq!(sha256_digest(&bytes), digest);
    assert_eq!(layer["size"], bytes.len() as i64);
    assert_eq!(&bytes[..4], &[0x28, 0xb5, 0x2f, 0xfd], "zstd magic");
    assert_ne!(digest, image.layers[0].0);
    // Config rootfs diff_id remains the uncompressed digest.
    let config = value(
        &fs::read(out_dir.join(hex(manifest["config"]["digest"].as_str().unwrap()))).unwrap(),
    );
    assert_eq!(
        config["rootfs"]["diff_ids"][0],
        image.uncompressed_layers()[0].0
    );
}

#[tokio::test]
async fn copy_dest_decompress_to_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"decompress", true);
    let src_dir = tmp.path().join("src");
    image.write_dir(&src_dir).unwrap();
    let out_dir = tmp.path().join("out");
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--dest-decompress",
        &format!("dir:{}", src_dir.display()),
        &format!("dir:{}", out_dir.display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let manifest = read_manifest(&out_dir.join("manifest.json"));
    let layer = &manifest["layers"][0];
    assert_eq!(layer["mediaType"], "application/vnd.oci.image.layer.v1.tar");
    let uncompressed = image.uncompressed_layers();
    assert_eq!(layer["digest"], uncompressed[0].0);
    assert_eq!(layer["size"], uncompressed[0].1.len() as i64);
    assert_eq!(
        fs::read(out_dir.join(hex(&uncompressed[0].0))).unwrap(),
        uncompressed[0].1
    );
    assert_eq!(
        fs::read_to_string(out_dir.join("version")).unwrap(),
        "Directory Transport Version: 1.1\n"
    );
}

#[tokio::test]
async fn copy_additional_tag_for_docker_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"additional-tag", true);
    let src_dir = tmp.path().join("src");
    image.write_dir(&src_dir).unwrap();
    let archive = tmp.path().join("docker.tar");
    let dst = format!("docker-archive:{}:repo/img:v1", archive.display());
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--additional-tag",
        "extra/tag:v2",
        &format!("dir:{}", src_dir.display()),
        &dst,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let entries = scry_test_support::fixtures::read_tar_files(&archive).unwrap();
    let manifest_bytes = entries.get("manifest.json").expect("manifest.json").clone();
    let items = value(&manifest_bytes);
    assert_eq!(
        items[0]["RepoTags"],
        serde_json::json!(["docker.io/repo/img:v1", "docker.io/extra/tag:v2"])
    );

    let list = run_async(&["list-tags", &dst]).await;
    assert_eq!(code(&list), 0, "stderr: {}", stderr(&list));
    let listed = json_stdout(&list);
    assert_eq!(listed["Tags"], items[0]["RepoTags"]);
    assert!(listed.get("Repository").is_none());

    // Additional tag must be tagged; digest references are rejected as tags.
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--additional-tag",
        "notatag",
        &format!("dir:{}", src_dir.display()),
        &format!("docker-archive:{}", tmp.path().join("x.tar").display()),
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("must be a tagged reference"),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn copy_dir_accepts_oci_archive_docker_archive_fixture_sources() {
    // Sanity check fixture writers against the CLI source implementations.
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"fixture-sources", false);
    let archive = tmp.path().join("image.tar");
    image
        .write_docker_archive(&archive, &["repo/img:v1"])
        .unwrap();
    let spec = format!("docker-archive:{}:repo/img:v1", archive.display());
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        &spec,
        &format!("dir:{}", tmp.path().join("from-docker").display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));

    let oci_archive = tmp.path().join("image-oci.tar");
    image.write_oci_archive(&oci_archive, Some("tag")).unwrap();
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        "--quiet",
        &format!("oci-archive:{}:tag", oci_archive.display()),
        &format!("dir:{}", tmp.path().join("from-oci-archive").display()),
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
}

#[tokio::test]
async fn copy_directory_destination_refuses_foreign_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let image = FixtureImage::single("latest", b"foreign-dir", true);
    let src = tmp.path().join("src");
    image.write_dir(&src).unwrap();
    let foreign = tmp.path().join("foreign");
    fs::create_dir(&foreign).unwrap();
    fs::write(foreign.join("keep.txt"), b"do not delete").unwrap();
    let out = run_async(&[
        "copy",
        "--insecure-policy",
        &format!("dir:{}", src.display()),
        &format!("dir:{}", foreign.display()),
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(foreign.join("keep.txt").exists());
    assert!(
        stderr(&out).contains("not a containers image directory")
            || stderr(&out).to_lowercase().contains("overwrite"),
        "stderr: {}",
        stderr(&out)
    );
}
