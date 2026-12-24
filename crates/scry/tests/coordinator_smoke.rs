use std::path::Path;
use std::process::Command;

use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::FixtureImage;
use tempfile::TempDir;

fn scry() -> Command {
    Command::new(env!("CARGO_BIN_EXE_scry"))
}

fn write_dir_image(root: &Path, image: &FixtureImage) {
    std::fs::create_dir_all(root).expect("mkdir");
    std::fs::write(root.join("manifest.json"), &image.manifest).expect("manifest");
    std::fs::write(root.join("version"), "Directory Transport Version: 1.1\n").expect("version");
    for (digest, bytes) in image.blobs() {
        let hex = digest.strip_prefix("sha256:").unwrap_or(&digest);
        std::fs::write(root.join(hex), bytes).expect("blob");
    }
}

fn run(cmd: &mut Command) -> std::process::Output {
    cmd.output().expect("spawn scry")
}

#[tokio::test(flavor = "multi_thread")]
async fn copy_push_pull_and_signature_lookaside() {
    let reg = FakeRegistry::start(AuthMode::None).await;
    let image = FixtureImage::single("latest", b"registry payload", false);
    let tmp = TempDir::new().expect("tempdir");
    let src_dir = tmp.path().join("src");
    write_dir_image(&src_dir, &image);
    let out_dir = tmp.path().join("out");
    let regs_d = tmp.path().join("registries.d");
    std::fs::create_dir_all(&regs_d).expect("regs.d");
    let sigstore_dir = tmp.path().join("sigstore");
    std::fs::write(
        regs_d.join("registries.yaml"),
        format!(
            "docker:\n  {}:\n    sigstore: file://{}\n",
            reg.addr,
            sigstore_dir.display()
        ),
    )
    .expect("write registries.d");

    let push = run(scry().args([
        "--insecure-policy",
        "--registries.d",
        regs_d.to_str().expect("utf8"),
        "copy",
        "--dest-tls-verify=false",
        &format!("dir:{}", src_dir.display()),
        &reg.docker_ref("demo", "pushed"),
    ]));
    assert!(
        push.status.success(),
        "push failed: {}",
        String::from_utf8_lossy(&push.stderr)
    );
    let push_stdout = String::from_utf8_lossy(&push.stdout);
    assert!(push_stdout.contains("Getting image source signatures"));
    assert!(push_stdout.contains("Writing manifest to image destination"));
    assert!(reg.state.manifest("demo", "pushed").is_some());

    let tags = run(scry().args([
        "list-tags",
        "--tls-verify=false",
        &format!("docker://{}/demo", reg.addr),
    ]));
    assert!(
        tags.status.success(),
        "list-tags failed: {}",
        String::from_utf8_lossy(&tags.stderr)
    );
    let tags_json: serde_json::Value = serde_json::from_slice(&tags.stdout).expect("json");
    assert_eq!(tags_json["Repository"], format!("{}/demo", reg.addr));
    assert_eq!(tags_json["Tags"][0], "pushed");

    let pull = run(scry().args([
        "--insecure-policy",
        "copy",
        "--src-tls-verify=false",
        &reg.docker_ref("demo", "pushed"),
        &format!("dir:{}", out_dir.display()),
    ]));
    assert!(
        pull.status.success(),
        "pull failed: {}",
        String::from_utf8_lossy(&pull.stderr)
    );
    assert!(out_dir.join("manifest.json").is_file());
}

#[tokio::test(flavor = "multi_thread")]
async fn login_get_login_logout_basic() {
    let reg = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let tmp = TempDir::new().expect("tempdir");
    let authfile = tmp.path().join("auth.json");

    let login = run(scry().args([
        "login",
        "--authfile",
        authfile.to_str().expect("utf8"),
        "--username",
        "alice",
        "--password",
        "secret",
        "--tls-verify=false",
        &reg.addr,
    ]));
    assert!(
        login.status.success(),
        "login failed: {}",
        String::from_utf8_lossy(&login.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&login.stdout).trim(),
        "Login Succeeded!"
    );
    let auth_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&authfile).expect("auth file")).expect("json");
    assert!(auth_json["auths"].get(&reg.addr).is_some());

    let get = run(scry().args([
        "login",
        "--get-login",
        "--authfile",
        authfile.to_str().expect("utf8"),
        &reg.addr,
    ]));
    assert!(
        get.status.success(),
        "get-login failed: {}",
        String::from_utf8_lossy(&get.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&get.stdout).trim(), "alice");

    let logout = run(scry().args([
        "logout",
        "--authfile",
        authfile.to_str().expect("utf8"),
        &reg.addr,
    ]));
    assert!(
        logout.status.success(),
        "logout failed: {}",
        String::from_utf8_lossy(&logout.stderr)
    );
    assert!(String::from_utf8_lossy(&logout.stdout).contains("Removed login credentials"));
}
