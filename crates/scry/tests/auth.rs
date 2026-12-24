#![allow(clippy::unwrap_used)]

mod common;
use std::fs;

use common::{code, run_async, run_async_env, run_async_stdin, run_sync, stderr, stdout};
use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::{basic_auth_value, decode_basic_auth};
use serde_json::Value;

fn read_auth_file(path: &std::path::Path) -> Value {
    serde_json::from_slice(&fs::read(path).expect("auth file exists")).expect("auth file JSON")
}

#[tokio::test]
async fn login_get_login_logout_basic_roundtrip() {
    let reg = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let authfile = tmp.path().join("auth.json");
    let auth = authfile.to_str().unwrap();

    let out = run_async(&[
        "login",
        "--tls-verify=false",
        "--authfile",
        auth,
        "-u",
        "alice",
        "-p",
        "secret",
        &reg.addr,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "Login Succeeded!\n");
    assert!(stderr(&out).is_empty());

    let file = read_auth_file(&authfile);
    let entry = &file["auths"][&reg.addr];
    assert_eq!(
        entry["auth"],
        basic_auth_value("alice", "secret"),
        "auth file: {file}"
    );
    assert_eq!(
        decode_basic_auth(entry["auth"].as_str().unwrap()),
        "alice:secret"
    );

    let out = run_async(&["login", "--authfile", auth, "--get-login", &reg.addr]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "alice\n");

    let out = run_async(&["logout", "--authfile", auth, &reg.addr]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("Removed login credentials for {}\n", reg.addr)
    );
    let file = read_auth_file(&authfile);
    assert_eq!(file["auths"], serde_json::json!({}));

    let out = run_async(&["login", "--authfile", auth, "--get-login", &reg.addr]).await;
    assert_eq!(code(&out), 1);
    assert!(stdout(&out).is_empty());
    assert!(
        stderr(&out).contains(&format!("not logged into {}", reg.addr)),
        "stderr: {}",
        stderr(&out)
    );

    let out = run_async(&["logout", "--authfile", auth, &reg.addr]).await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains(&format!("not logged into {}", reg.addr)),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn login_get_login_logout_bearer() {
    let reg = FakeRegistry::start(AuthMode::Bearer {
        username: "alice".into(),
        password: "secret".into(),
        token: "test-token-123".into(),
    })
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let authfile = tmp.path().join("auth.json");
    let auth = authfile.to_str().unwrap();

    let out = run_async(&[
        "login",
        "--tls-verify=false",
        "--authfile",
        auth,
        "-u",
        "alice",
        "-p",
        "secret",
        &reg.addr,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "Login Succeeded!\n");
    let file = read_auth_file(&authfile);
    assert_eq!(
        file["auths"][&reg.addr]["auth"],
        basic_auth_value("alice", "secret")
    );
    let requests = reg.state.requests();
    assert!(
        requests.iter().any(|r| r.path == "/token"),
        "Bearer login should fetch a token: {requests:?}"
    );

    let out = run_async(&["login", "--authfile", auth, "--get-login", &reg.addr]).await;
    assert_eq!(code(&out), 0);
    assert_eq!(stdout(&out), "alice\n");

    let out = run_async(&["logout", "--authfile", auth, &reg.addr]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("Removed login credentials for {}\n", reg.addr)
    );
    assert_eq!(read_auth_file(&authfile)["auths"], serde_json::json!({}));
}

#[tokio::test]
async fn login_reuses_valid_existing_credentials() {
    let reg = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let authfile = tmp.path().join("auth.json");
    let auth = authfile.to_str().unwrap();

    let out = run_async(&[
        "login",
        "--tls-verify=false",
        "--authfile",
        auth,
        "-u",
        "alice",
        "-p",
        "secret",
        &reg.addr,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));

    let out = run_async(&["login", "--tls-verify=false", "--authfile", auth, &reg.addr]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains(&format!(
            "Authenticating with existing credentials for {}",
            reg.addr
        )),
        "stdout: {text}"
    );
    assert!(
        text.contains(&format!(
            "Existing credentials are valid. Already logged in to {}",
            reg.addr
        )),
        "stdout: {text}"
    );
}

#[tokio::test]
async fn login_wrong_password_and_missing_credentials_fail() {
    let reg = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let authfile = tmp.path().join("auth.json");
    let auth = authfile.to_str().unwrap();

    let out = run_async(&[
        "login",
        "--tls-verify=false",
        "--authfile",
        auth,
        "-u",
        "alice",
        "-p",
        "wrong",
        &reg.addr,
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("invalid username/password"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(!authfile.exists() || read_auth_file(&authfile)["auths"] == serde_json::json!({}));

    let out = run_async(&["login", "--tls-verify=false", "--authfile", auth, &reg.addr]).await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("username and password must be provided"),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn login_password_stdin_and_flag_conflicts() {
    let reg = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let authfile = tmp.path().join("auth.json");
    let auth = authfile.to_str().unwrap();

    let out = run_async_stdin(
        &[
            "login",
            "--tls-verify=false",
            "--authfile",
            auth,
            "-u",
            "alice",
            "--password-stdin",
            &reg.addr,
        ],
        "secret\n",
    )
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "Login Succeeded!\n");
    assert_eq!(
        read_auth_file(&authfile)["auths"][&reg.addr]["auth"],
        basic_auth_value("alice", "secret")
    );

    let out = run_async(&[
        "login",
        "--tls-verify=false",
        "--authfile",
        auth,
        "-u",
        "alice",
        "-p",
        "secret",
        "--password-stdin",
        &reg.addr,
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("--password and --password-stdin cannot be used together"),
        "stderr: {}",
        stderr(&out)
    );

    let compat = tmp.path().join("config.json");
    let out = run_async(&[
        "login",
        "--authfile",
        auth,
        "--compat-auth-file",
        compat.to_str().unwrap(),
        &reg.addr,
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("can not be set simultaneously")
            || stderr(&out).contains("cannot be set simultaneously"),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn login_uses_registry_auth_file_env() {
    let reg = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let authfile = tmp.path().join("env-auth.json");
    let auth = authfile.to_str().unwrap();

    let out = run_async_env(
        &[
            "login",
            "--tls-verify=false",
            "-u",
            "alice",
            "-p",
            "secret",
            &reg.addr,
        ],
        &[("REGISTRY_AUTH_FILE", auth)],
    )
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        read_auth_file(&authfile)["auths"][&reg.addr]["auth"],
        basic_auth_value("alice", "secret")
    );

    let out = run_async_env(
        &["login", "--get-login", &reg.addr],
        &[("REGISTRY_AUTH_FILE", auth)],
    )
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "alice\n");
}

#[tokio::test]
async fn logout_all_and_missing_registry_errors() {
    let reg = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let authfile = tmp.path().join("auth.json");
    let auth = authfile.to_str().unwrap();
    let out = run_async(&[
        "login",
        "--tls-verify=false",
        "--authfile",
        auth,
        "-u",
        "alice",
        "-p",
        "secret",
        &reg.addr,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));

    let out = run_async(&["logout", "--authfile", auth, "--all"]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "Removed login credentials for all registries\n"
    );
    assert_eq!(read_auth_file(&authfile)["auths"], serde_json::json!({}));

    let out = run_async(&["login"]).await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("please provide a registry to log in to"),
        "stderr: {}",
        stderr(&out)
    );

    // With a registry but no credentials and no stored login, login fails
    // with a credentials error.
    let out = run_async(&["login", "--tls-verify=false", &reg.addr]).await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("username and password"),
        "stderr: {}",
        stderr(&out)
    );

    let out = run_async(&["logout", "--authfile", auth]).await;
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("please provide a registry to log out from"));

    let out = run_async(&["logout", "--authfile", auth, "--all", &reg.addr]).await;
    assert_eq!(code(&out), 1);
    assert!(stderr(&out).contains("--all takes no arguments"));
}

#[tokio::test]
async fn compat_auth_file_login_and_logout() {
    let reg = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let compat = tmp.path().join("config.json");
    let compat_s = compat.to_str().unwrap();

    let out = run_async(&[
        "login",
        "--tls-verify=false",
        "--compat-auth-file",
        compat_s,
        "-u",
        "alice",
        "-p",
        "secret",
        &reg.addr,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(
        read_auth_file(&compat)["auths"][&reg.addr]["auth"],
        basic_auth_value("alice", "secret")
    );

    let out = run_async(&[
        "login",
        "--compat-auth-file",
        compat_s,
        "--get-login",
        &reg.addr,
    ])
    .await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "alice\n");

    let out = run_async(&["logout", "--compat-auth-file", compat_s, &reg.addr]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert_eq!(read_auth_file(&compat)["auths"], serde_json::json!({}));
}

#[tokio::test]
async fn copy_credential_flag_conflicts_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let image = scry_test_support::fixtures::FixtureImage::single("latest", b"conflicts", true);
    let src_dir = tmp.path().join("src");
    image.write_dir(&src_dir).unwrap();
    let src = format!("dir:{}", src_dir.display());
    let dst = format!("dir:{}", tmp.path().join("dst").display());
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec!["--src-creds", "a:b", "--src-no-creds"],
            "creds and no-creds cannot be specified at the same time",
        ),
        (
            vec!["--src-username", "alice", "--src-no-creds"],
            "username and no-creds cannot be specified at the same time",
        ),
        (
            vec![
                "--src-creds",
                "a:b",
                "--src-username",
                "alice",
                "--src-password",
                "x",
            ],
            "creds and username cannot be specified at the same time",
        ),
        (
            vec!["--src-username", "alice"],
            "password must be specified when username is specified",
        ),
        (
            vec!["--src-password", "secret"],
            "username must be specified when password is specified",
        ),
        (vec!["--src-creds", ":pass"], "username can't be empty"),
        (
            vec!["--dest-creds", "a:b", "--dest-no-creds"],
            "creds and no-creds cannot be specified at the same time",
        ),
    ];
    for (extra, expected) in cases {
        let mut args = vec!["copy", "--insecure-policy"];
        args.extend(extra.iter().copied());
        args.push(&src);
        args.push(&dst);
        let out = run_async(&args).await;
        assert_eq!(code(&out), 1, "args={args:?}");
        assert!(
            stderr(&out).contains(expected),
            "args={args:?}: expected {expected:?}, stderr: {}",
            stderr(&out)
        );
    }
}

#[test]
fn sync_login_help_and_missing_args_synchronous_smoke() {
    // A small synchronous smoke check that assert_cmd-based helpers work too.
    let out = run_sync(&["login"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("please provide a registry to log in to")
    );
    let out = run_sync(&["--version"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("scry version "));
}
