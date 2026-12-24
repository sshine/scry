#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::{Command, Output};

use scry_test_support::fixtures::{FixtureImage, gzip, sha256_digest, tar_layer};
use serde_json::{Value, json};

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

fn run_scry(home: &Path, args: &[String]) -> Output {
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
        .env_remove("GNUPGHOME")
        .args(args);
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

fn assert_fail(out: &Output, code: i32, needle: &str) {
    assert_eq!(
        out.status.code(),
        Some(code),
        "unexpected exit status\nstdout:\n{}\nstderr:\n{}",
        stdout(out),
        stderr(out)
    );
    let err = stderr(out);
    assert!(
        err.starts_with("Error: "),
        "unexpected error framing:\n{err}\nstdout:\n{}",
        stdout(out)
    );
    assert!(
        err.contains(needle),
        "expected stderr to contain {needle:?}, got:\n{err}\nstdout:\n{}",
        stdout(out)
    );
}

fn write_file(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, data).unwrap();
}

// ---------------------------------------------------------------------------
// Unsupported transports
// ---------------------------------------------------------------------------

#[test]
fn containers_storage_is_reported_unsupported() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let image = FixtureImage::single("latest", b"unsupported-storage", true);
    let source_dir = work.join("source");
    image.write_dir(&source_dir).unwrap();

    let storage = "containers-storage:localhost/foo:latest";
    let expected = "transport 'containers-storage' is not supported";

    let out = run_scry(&home, &strings(&["--insecure-policy", "inspect", storage]));
    assert_fail(&out, 1, expected);

    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            storage,
            &format!("dir:{}", work.join("out-src").display()),
        ]),
    );
    assert_fail(&out, 1, expected);

    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            &format!("dir:{}", source_dir.display()),
            storage,
        ]),
    );
    assert_fail(&out, 1, expected);

    let out = run_scry(&home, &strings(&["--insecure-policy", "delete", storage]));
    assert_fail(&out, 1, expected);
}

#[test]
fn experimental_image_proxy_is_reported_unsupported() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let out = run_scry(
        &home,
        &strings(&["experimental-image-proxy", "--sockfd", "0"]),
    );
    assert_fail(
        &out,
        1,
        "experimental-image-proxy is not supported in this build",
    );
}

#[test]
fn sif_destination_write_and_delete_are_unsupported() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let image = FixtureImage::single("latest", b"sif-destination", true);
    let source_dir = work.join("source");
    image.write_dir(&source_dir).unwrap();

    let sif_path = work.join("out.sif");
    let sif_spec = format!("sif:{}", sif_path.display());
    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            &format!("dir:{}", source_dir.display()),
            &sif_spec,
        ]),
    );
    assert_fail(&out, 1, "only be read from, not written to");
    assert!(!sif_path.exists());

    let out = run_scry(&home, &strings(&["--insecure-policy", "delete", &sif_spec]));
    assert_fail(&out, 1, "Deleting images not implemented for sif: images");
}

// ---------------------------------------------------------------------------
// tarball: source
// ---------------------------------------------------------------------------

#[test]
fn tarball_source_inspect_copy_and_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let layer_tar = tar_layer("hello.txt", b"tar-content");
    let raw_tar = work.join("layer.tar");
    write_file(&raw_tar, &layer_tar);
    let gz_tar = work.join("layer.tar.gz");
    write_file(&gz_tar, &gzip(&layer_tar));

    // inspect --raw on a raw tar yields a synthetic OCI manifest.
    let raw_spec = format!("tarball:{}", raw_tar.display());
    let out = run_scry(
        &home,
        &strings(&["--insecure-policy", "inspect", "--raw", &raw_spec]),
    );
    assert_ok(&out);
    let raw_manifest_bytes = out.stdout.clone();
    let manifest: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(manifest["schemaVersion"], 2);
    assert_eq!(
        manifest["mediaType"],
        "application/vnd.oci.image.manifest.v1+json"
    );
    assert_eq!(
        manifest["layers"][0]["mediaType"],
        "application/vnd.oci.image.layer.v1.tar"
    );
    let expected_layer_digest = sha256_digest(&layer_tar);
    assert_eq!(manifest["layers"][0]["digest"], expected_layer_digest);

    // copy tarball -> dir.
    let out_dir = work.join("tarball-copy");
    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            &raw_spec,
            &format!("dir:{}", out_dir.display()),
        ]),
    );
    assert_ok(&out);
    assert_eq!(
        std::fs::read(out_dir.join("manifest.json")).unwrap(),
        raw_manifest_bytes
    );

    // Gzip-compressed tarball and multiple layer paths.
    let gz_spec = format!("tarball:{}", gz_tar.display());
    let out = run_scry(
        &home,
        &strings(&["--insecure-policy", "inspect", "--raw", &gz_spec]),
    );
    assert_ok(&out);
    let gz_manifest: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        gz_manifest["layers"][0]["mediaType"],
        "application/vnd.oci.image.layer.v1.tar+gzip"
    );
    assert_eq!(
        gz_manifest["layers"][0]["digest"],
        sha256_digest(&std::fs::read(&gz_tar).unwrap())
    );

    let multi_spec = format!("tarball:{}:{}", raw_tar.display(), gz_tar.display());
    let out = run_scry(
        &home,
        &strings(&["--insecure-policy", "inspect", "--raw", &multi_spec]),
    );
    assert_ok(&out);
    let multi_manifest: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(multi_manifest["layers"].as_array().unwrap().len(), 2);

    // Missing file, corrupt gzip, and empty path are clear errors.
    let missing = work.join("missing.tar");
    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "inspect",
            &format!("tarball:{}", missing.display()),
        ]),
    );
    assert_fail(&out, 1, "error opening");
    assert!(stderr(&out).contains(&missing.display().to_string()));

    let corrupt_gz = work.join("corrupt.tar.gz");
    write_file(
        &corrupt_gz,
        &[0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef],
    );
    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "inspect",
            &format!("tarball:{}", corrupt_gz.display()),
        ]),
    );
    assert_fail(&out, 1, "error reading");

    let out = run_scry(
        &home,
        &strings(&["--insecure-policy", "inspect", "tarball:"]),
    );
    assert_fail(
        &out,
        1,
        "tarball: reference requires one or more file paths",
    );
}

// ---------------------------------------------------------------------------
// docker-daemon: reference syntax
// ---------------------------------------------------------------------------

#[test]
fn docker_daemon_invalid_references_report_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let digest = "a".repeat(64);
    let sha512 = "b".repeat(128);

    let cases = [
        ("docker-daemon:alpine", "has neither a tag nor a digest"),
        (
            &format!("docker-daemon:alpine:latest@sha256:{digest}"),
            "references with both a tag and digest are currently not supported",
        ),
        (
            "docker-daemon:sha256:bad",
            "The sha256 repository name is reserved for (non-shortened) digest references",
        ),
        ("docker-daemon:sha256:", "empty tag"),
        (
            &format!("docker-daemon:sha512:{sha512}"),
            "only digest algorithm sha256 accepted",
        ),
        (
            &format!("docker-daemon:{digest}"),
            "cannot specify 64-byte hexadecimal strings",
        ),
        (
            "docker-daemon:",
            "docker-daemon: reference requires a value",
        ),
    ];

    for (spec, expected) in cases {
        let out = run_scry(&home, &strings(&["--insecure-policy", "inspect", spec]));
        assert_fail(&out, 1, expected);
        assert!(
            stderr(&out).contains("invalid source name")
                || stderr(&out).contains("invalid reference"),
            "spec={spec} stderr={}",
            stderr(&out)
        );
    }
}

// ---------------------------------------------------------------------------
// docker-archive: untagged @index and missing path
// ---------------------------------------------------------------------------

#[test]
fn docker_archive_untagged_index_and_missing_path() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let image = FixtureImage::single("latest", b"untagged-docker-archive", false);
    let archive = work.join("untagged.tar");
    image.write_docker_archive(&archive, &[]).unwrap();

    // list-tags reports the synthetic @0 tag for an untagged archive.
    let archive_spec = format!("docker-archive:{}", archive.display());
    let out = run_scry(&home, &strings(&["list-tags", &archive_spec]));
    assert_ok(&out);
    let tags: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(tags["Tags"], json!(["@0"]));

    // inspect by implicit index and explicit @0.
    let out = run_scry(
        &home,
        &strings(&["--insecure-policy", "inspect", "--raw", &archive_spec]),
    );
    assert_ok(&out);
    let implicit_manifest = out.stdout.clone();
    let out_index = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "inspect",
            "--raw",
            &format!("{archive_spec}:@0"),
        ]),
    );
    assert_ok(&out_index);
    assert_eq!(out_index.stdout, implicit_manifest);
    let manifest: Value = serde_json::from_slice(&implicit_manifest).unwrap();
    assert_eq!(
        manifest["mediaType"],
        "application/vnd.docker.distribution.manifest.v2+json"
    );

    // Out-of-range and malformed indices are errors.
    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "inspect",
            "--raw",
            &format!("{archive_spec}:@1"),
        ]),
    );
    assert_fail(
        &out,
        1,
        "Invalid source index @1, only 1 manifest items available",
    );

    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "inspect",
            "--raw",
            &format!("{archive_spec}:@not-an-int"),
        ]),
    );
    assert_fail(&out, 1, "Invalid source index @not-an-int: not an integer");

    // Missing archive path is a regular error (exit 1; same as skopeo).
    let missing = work.join("missing.tar");
    let missing_spec = format!("docker-archive:{}", missing.display());
    let out = run_scry(
        &home,
        &strings(&["--insecure-policy", "inspect", &missing_spec]),
    );
    assert_fail(&out, 1, "no such file or directory");
    assert!(stderr(&out).contains(&missing.display().to_string()));

    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            &missing_spec,
            &format!("dir:{}", work.join("missing-copy").display()),
        ]),
    );
    assert_fail(&out, 1, "no such file or directory");
}

// ---------------------------------------------------------------------------
// oci: index selection and no-tag behavior
// ---------------------------------------------------------------------------

fn inspect_raw(home: &Path, spec: &str) -> Output {
    run_scry(
        home,
        &strings(&["--insecure-policy", "inspect", "--raw", spec]),
    )
}

#[test]
fn oci_index_selection_and_no_tag_behavior() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let first = FixtureImage::single("latest", b"oci-index-first", true);
    let second = FixtureImage::single("latest", b"oci-index-second", true);
    let first_dir = work.join("first-src");
    let second_dir = work.join("second-src");
    first.write_dir(&first_dir).unwrap();
    second.write_dir(&second_dir).unwrap();

    let layout = work.join("layout");
    for (source, tag) in [(&first_dir, "one"), (&second_dir, "two")] {
        let out = run_scry(
            &home,
            &strings(&[
                "--insecure-policy",
                "copy",
                "--quiet",
                &format!("dir:{}", source.display()),
                &format!("oci:{}:{tag}", layout.display()),
            ]),
        );
        assert_ok(&out);
    }

    let index: Value =
        serde_json::from_slice(&std::fs::read(layout.join("index.json")).unwrap()).unwrap();
    let manifests = index["manifests"].as_array().unwrap();
    assert_eq!(manifests.len(), 2);
    let digest0 = manifests[0]["digest"].as_str().unwrap().to_string();
    let digest1 = manifests[1]["digest"].as_str().unwrap().to_string();
    let mut expected_digests = vec![digest0.clone(), digest1.clone()];
    let mut actual_digests = vec![
        first.manifest_digest.clone(),
        second.manifest_digest.clone(),
    ];
    expected_digests.sort();
    actual_digests.sort();
    assert_eq!(expected_digests, actual_digests);

    let out0 = inspect_raw(&home, &format!("oci:{}:@0", layout.display()));
    assert_ok(&out0);
    assert_eq!(sha256_digest(&out0.stdout), digest0);
    let out1 = inspect_raw(&home, &format!("oci:{}:@1", layout.display()));
    assert_ok(&out1);
    assert_eq!(sha256_digest(&out1.stdout), digest1);

    // No tag with multiple images requires an explicit selection.
    let out = inspect_raw(&home, &format!("oci:{}", layout.display()));
    assert_fail(&out, 1, "more than one image in oci, choose an image");

    // Invalid/out-of-range indices.
    let out = inspect_raw(&home, &format!("oci:{}:@2", layout.display()));
    assert_fail(&out, 1, "index 2 is too large, only 2 entries available");
    let out = inspect_raw(&home, &format!("oci:{}:@bad", layout.display()));
    assert_fail(&out, 1, "Invalid source index @bad: not an integer");

    // Missing tag is an ImageNotFound error (exit code 2).
    let out = inspect_raw(&home, &format!("oci:{}:missing", layout.display()));
    assert_fail(&out, 2, "no descriptor found for reference \"missing\"");

    // A single-image OCI layout can be read without a tag.
    let single = FixtureImage::single("latest", b"oci-single", true);
    let single_dir = work.join("single-layout");
    single.write_oci(&single_dir, Some("only")).unwrap();
    let out = inspect_raw(&home, &format!("oci:{}", single_dir.display()));
    assert_ok(&out);
    assert_eq!(sha256_digest(&out.stdout), single.manifest_digest);

    // Destination references must not contain @index.
    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            &format!("dir:{}", first_dir.display()),
            &format!("oci:{}:@0", work.join("bad-dest").display()),
        ]),
    );
    assert_fail(
        &out,
        1,
        "Destination reference must not contain a manifest index @0",
    );
}

// ---------------------------------------------------------------------------
// dir: destination rules
// ---------------------------------------------------------------------------

#[test]
fn dir_destination_rules_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let image = FixtureImage::single("latest", b"dir-destination-rules", true);
    let source_dir = work.join("source");
    image.write_dir(&source_dir).unwrap();
    let source = format!("dir:{}", source_dir.display());

    // Existing empty directory is allowed.
    let empty_dir = work.join("empty-dest");
    std::fs::create_dir_all(&empty_dir).unwrap();
    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--quiet",
            &source,
            &format!("dir:{}", empty_dir.display()),
        ]),
    );
    assert_ok(&out);
    assert_eq!(
        std::fs::read(empty_dir.join("manifest.json")).unwrap(),
        image.manifest
    );

    // Non-existent destination directory is created.
    let new_dir = work.join("new-dest");
    assert!(!new_dir.exists());
    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--quiet",
            &source,
            &format!("dir:{}", new_dir.display()),
        ]),
    );
    assert_ok(&out);
    assert_eq!(
        std::fs::read(new_dir.join("manifest.json")).unwrap(),
        image.manifest
    );
    assert!(new_dir.join("version").is_file());

    // Non-empty foreign directory is refused and left untouched.
    let foreign_dir = work.join("foreign-dest");
    std::fs::create_dir_all(&foreign_dir).unwrap();
    let important = foreign_dir.join("important.txt");
    write_file(&important, b"keep me");
    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--quiet",
            &source,
            &format!("dir:{}", foreign_dir.display()),
        ]),
    );
    assert_fail(
        &out,
        1,
        "not a containers image directory, don't want to overwrite important data",
    );
    assert_eq!(std::fs::read(&important).unwrap(), b"keep me");
    assert!(!foreign_dir.join("manifest.json").exists());

    // A regular file in place of a directory is refused.
    let file_dest = work.join("file-dest");
    write_file(&file_dest, b"not a directory");
    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--quiet",
            &source,
            &format!("dir:{}", file_dest.display()),
        ]),
    );
    assert_fail(&out, 1, "exists and is not a directory");
}

// ---------------------------------------------------------------------------
// sync unsupported transports
// ---------------------------------------------------------------------------

#[test]
fn sync_unsupported_transport_errors_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let source = work.join("src");
    let destination = work.join("dst");

    let out = run_scry(
        &home,
        &strings(&[
            "sync",
            "--append-suffix",
            "",
            "--src",
            "bogus",
            "--dest",
            "dir",
            source.to_str().unwrap(),
            destination.to_str().unwrap(),
        ]),
    );
    assert_fail(&out, 1, "\"bogus\" is not a valid source transport");

    let out = run_scry(
        &home,
        &strings(&[
            "sync",
            "--append-suffix",
            "",
            "--src",
            "dir",
            "--dest",
            "bogus",
            source.to_str().unwrap(),
            destination.to_str().unwrap(),
        ]),
    );
    assert_fail(&out, 1, "\"bogus\" is not a valid destination transport");

    let out = run_scry(
        &home,
        &strings(&[
            "sync",
            "--append-suffix",
            "",
            "--src",
            "dir",
            "--dest",
            "dir",
            source.to_str().unwrap(),
            destination.to_str().unwrap(),
        ]),
    );
    assert_fail(
        &out,
        1,
        "sync from 'dir' to 'dir' not implemented, consider using rsync instead",
    );

    let out = run_scry(
        &home,
        &strings(&[
            "sync",
            "--append-suffix",
            "",
            source.to_str().unwrap(),
            destination.to_str().unwrap(),
        ]),
    );
    assert_fail(&out, 1, "a source transport must be specified");

    let out = run_scry(
        &home,
        &strings(&[
            "sync",
            "--append-suffix",
            "",
            "--src",
            "dir",
            source.to_str().unwrap(),
            destination.to_str().unwrap(),
        ]),
    );
    assert_fail(&out, 1, "a destination transport must be specified");
}
