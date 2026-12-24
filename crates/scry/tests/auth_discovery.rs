#![allow(clippy::unwrap_used)]

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::{FixtureImage, basic_auth_value, decode_basic_auth};
use serde_json::{Map, Value, json};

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

async fn run_scry(
    home: &Path,
    args: &[String],
    envs: &[(&str, &str)],
    stdin: Option<&str>,
) -> Output {
    let home = home.to_path_buf();
    let args = args.to_vec();
    let envs: Vec<(String, String)> = envs
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect();
    let stdin = stdin.map(str::to_string);
    tokio::task::spawn_blocking(move || {
        let _ = std::fs::create_dir_all(&home);
        let _ = std::fs::create_dir_all(home.join("run"));
        let _ = std::fs::create_dir_all(home.join(".config"));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_scry"));
        cmd.env("HOME", &home)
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
            .env_remove("GNUPGHOME");
        for (key, value) in &envs {
            cmd.env(key, value);
        }
        cmd.args(&args);
        if stdin.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn scry");
        if let Some(input) = stdin
            && let Some(mut child_stdin) = child.stdin.take()
        {
            child_stdin
                .write_all(input.as_bytes())
                .expect("write stdin");
        }
        child.wait_with_output().expect("wait for scry")
    })
    .await
    .expect("join scry invocation")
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

fn assert_fail_contains(out: &Output, needle: &str) {
    assert_eq!(
        out.status.code(),
        Some(1),
        "unexpected exit status\nstdout:\n{}\nstderr:\n{}",
        stdout(out),
        stderr(out)
    );
    let err = stderr(out);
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

fn write_json(path: &Path, value: &Value) {
    write_file(path, &serde_json::to_vec_pretty(value).unwrap());
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn write_auth_entries(path: &Path, entries: &[(&str, &str, &str)]) {
    let mut auths = Map::new();
    for (registry, username, password) in entries {
        auths.insert(
            (*registry).to_string(),
            json!({"auth": basic_auth_value(username, password)}),
        );
    }
    write_json(path, &json!({"auths": Value::Object(auths)}));
}

fn write_legacy_entries(path: &Path, entries: &[(&str, &str, &str)]) {
    let mut auths = Map::new();
    for (registry, username, password) in entries {
        auths.insert(
            (*registry).to_string(),
            json!({"auth": basic_auth_value(username, password)}),
        );
    }
    write_json(path, &Value::Object(auths));
}

fn auth_file_credential(path: &Path, registry: &str) -> Option<String> {
    let value = read_json(path);
    let auth = value.get("auths")?.get(registry)?.get("auth")?.as_str()?;
    Some(decode_basic_auth(auth))
}

// ---------------------------------------------------------------------------
// 1. REGISTRY_AUTH_FILE override across commands and login/logout
// ---------------------------------------------------------------------------

#[tokio::test]
async fn registry_auth_file_override_for_commands_and_login_logout() {
    let modes = [
        (
            "basic",
            AuthMode::Basic {
                username: "alice".into(),
                password: "secret".into(),
            },
            None,
        ),
        (
            "bearer",
            AuthMode::Bearer {
                username: "alice".into(),
                password: "secret".into(),
                token: "discovery-bearer-token".into(),
            },
            Some("discovery-bearer-token"),
        ),
    ];

    for (label, auth_mode, expected_token) in modes {
        let registry = FakeRegistry::start(auth_mode).await;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).unwrap();

        let env_auth = work.join("env-auth.json");
        let decoy = home.join("run/containers/auth.json");
        write_auth_entries(&decoy, &[(&registry.addr, "decoy", "wrong-password")]);
        let decoy_before = std::fs::read(&decoy).unwrap();
        let env_auth_str = env_auth.to_str().unwrap();
        let envs = [("REGISTRY_AUTH_FILE", env_auth_str)];

        // login writes to REGISTRY_AUTH_FILE rather than the default runtime file.
        let out = run_scry(
            &home,
            &strings(&[
                "login",
                "--tls-verify=false",
                "-u",
                "alice",
                "-p",
                "secret",
                &registry.addr,
            ]),
            &envs,
            None,
        )
        .await;
        assert_ok(&out);
        assert_eq!(
            auth_file_credential(&env_auth, &registry.addr).as_deref(),
            Some("alice:secret"),
            "{label}: auth file: {}",
            std::fs::read_to_string(&env_auth).unwrap()
        );
        assert_eq!(std::fs::read(&decoy).unwrap(), decoy_before);

        // --get-login reads from REGISTRY_AUTH_FILE.
        let out = run_scry(
            &home,
            &strings(&["login", "--get-login", "--tls-verify=false", &registry.addr]),
            &envs,
            None,
        )
        .await;
        assert_ok(&out);
        assert_eq!(stdout(&out), "alice\n");

        let image = FixtureImage::single("latest", format!("env-auth-{label}").as_bytes(), true);
        registry.state.seed(&image, "repo", "latest");
        let source = registry.docker_ref("repo", "latest");

        // copy reads credentials from REGISTRY_AUTH_FILE.
        let pulled = work.join("pulled");
        let out = run_scry(
            &home,
            &strings(&[
                "--insecure-policy",
                "copy",
                "--quiet",
                "--src-tls-verify=false",
                &source,
                &format!("dir:{}", pulled.display()),
            ]),
            &envs,
            None,
        )
        .await;
        assert_ok(&out);
        assert_eq!(
            std::fs::read(pulled.join("manifest.json")).unwrap(),
            image.manifest
        );

        // inspect reads credentials from REGISTRY_AUTH_FILE.
        let out = run_scry(
            &home,
            &strings(&[
                "--insecure-policy",
                "inspect",
                "--raw",
                "--tls-verify=false",
                &source,
            ]),
            &envs,
            None,
        )
        .await;
        assert_ok(&out);
        assert_eq!(out.stdout, image.manifest);

        // list-tags reads credentials from REGISTRY_AUTH_FILE.
        let list_ref = format!("docker://{}/repo", registry.addr);
        let out = run_scry(
            &home,
            &strings(&["list-tags", "--tls-verify=false", &list_ref]),
            &envs,
            None,
        )
        .await;
        assert_ok(&out);
        let tags: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(
            tags["Tags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|tag| tag == "latest"),
            "{label}: tags: {tags}"
        );

        // delete reads credentials from REGISTRY_AUTH_FILE.
        let out = run_scry(
            &home,
            &strings(&["--insecure-policy", "delete", "--tls-verify=false", &source]),
            &envs,
            None,
        )
        .await;
        assert_ok(&out);
        assert!(registry.state.manifest("repo", "latest").is_none());

        let requests = registry.state.requests();
        if let Some(token) = expected_token {
            assert!(
                requests.iter().any(|request| request.path == "/token"),
                "{label}: expected token endpoint request: {requests:?}"
            );
            assert!(
                requests.iter().any(|request| {
                    request.authorization.as_deref() == Some(&format!("Bearer {token}"))
                }),
                "{label}: expected Bearer token request: {requests:?}"
            );
        } else {
            assert!(
                requests.iter().any(|request| {
                    request
                        .authorization
                        .as_deref()
                        .is_some_and(|auth| auth.starts_with("Basic "))
                }),
                "{label}: expected Basic auth request: {requests:?}"
            );
        }

        // logout updates REGISTRY_AUTH_FILE and leaves the decoy untouched.
        let out = run_scry(
            &home,
            &strings(&["logout", "--tls-verify=false", &registry.addr]),
            &envs,
            None,
        )
        .await;
        assert_ok(&out);
        assert_eq!(
            stdout(&out),
            format!("Removed login credentials for {}\n", registry.addr)
        );
        assert!(auth_file_credential(&env_auth, &registry.addr).is_none());
        assert_eq!(std::fs::read(&decoy).unwrap(), decoy_before);

        let out = run_scry(
            &home,
            &strings(&["login", "--get-login", "--tls-verify=false", &registry.addr]),
            &envs,
            None,
        )
        .await;
        assert_fail_contains(&out, &format!("not logged into {}", registry.addr));
    }
}

// ---------------------------------------------------------------------------
// 2. Default auth file discovery paths
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_default_runtime_auth_path_and_default_read_cli() {
    let registry = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let image = FixtureImage::single("latest", b"default-runtime-auth", true);
    registry.state.seed(&image, "repo", "latest");
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let out = run_scry(
        &home,
        &strings(&[
            "login",
            "--tls-verify=false",
            "-u",
            "alice",
            "-p",
            "secret",
            &registry.addr,
        ]),
        &[],
        None,
    )
    .await;
    assert_ok(&out);

    let runtime_auth = home.join("run/containers/auth.json");
    assert!(
        runtime_auth.is_file(),
        "expected login to write {}",
        runtime_auth.display()
    );
    assert_eq!(
        auth_file_credential(&runtime_auth, &registry.addr).as_deref(),
        Some("alice:secret")
    );
    assert!(!home.join(".config/containers/auth.json").exists());

    let source = registry.docker_ref("repo", "latest");
    let pulled = work.join("pulled");
    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--quiet",
            "--src-tls-verify=false",
            &source,
            &format!("dir:{}", pulled.display()),
        ]),
        &[],
        None,
    )
    .await;
    assert_ok(&out);
    assert_eq!(
        std::fs::read(pulled.join("manifest.json")).unwrap(),
        image.manifest
    );

    let out = run_scry(
        &home,
        &strings(&["login", "--get-login", "--tls-verify=false", &registry.addr]),
        &[],
        None,
    )
    .await;
    assert_ok(&out);
    assert_eq!(stdout(&out), "alice\n");

    let out = run_scry(
        &home,
        &strings(&["logout", "--tls-verify=false", &registry.addr]),
        &[],
        None,
    )
    .await;
    assert_ok(&out);
    assert!(auth_file_credential(&runtime_auth, &registry.addr).is_none());
}

async fn assert_fallback_auth_reads(
    registry: &FakeRegistry,
    image: &FixtureImage,
    home: &Path,
    work: &Path,
    envs: &[(&str, &str)],
    label: &str,
) {
    let source = registry.docker_ref("repo", "latest");
    let pulled = work.join(format!("pulled-{label}"));
    let out = run_scry(
        home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--quiet",
            "--src-tls-verify=false",
            &source,
            &format!("dir:{}", pulled.display()),
        ]),
        envs,
        None,
    )
    .await;
    assert_ok(&out);
    assert_eq!(
        std::fs::read(pulled.join("manifest.json")).unwrap(),
        image.manifest,
        "{label}: pulled manifest mismatch"
    );

    let out = run_scry(
        home,
        &strings(&["login", "--get-login", "--tls-verify=false", &registry.addr]),
        envs,
        None,
    )
    .await;
    assert_ok(&out);
    assert_eq!(stdout(&out), "alice\n", "{label}");
}

#[tokio::test]
async fn fallback_auth_paths_discovery_cli() {
    let registry = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let image = FixtureImage::single("latest", b"fallback-auth-discovery", true);
    registry.state.seed(&image, "repo", "latest");

    // XDG_CONFIG_HOME/containers/auth.json (and HOME/.config fallback when
    // XDG_CONFIG_HOME is empty).
    {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        let config_auth = home.join(".config/containers/auth.json");
        write_auth_entries(&config_auth, &[(&registry.addr, "alice", "secret")]);
        assert_fallback_auth_reads(
            &registry,
            &image,
            &home,
            &work,
            &[("XDG_CONFIG_HOME", "")],
            "config-fallback",
        )
        .await;
    }

    // $HOME/.docker/config.json fallback.
    {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        let docker_config = home.join(".docker/config.json");
        write_auth_entries(&docker_config, &[(&registry.addr, "alice", "secret")]);
        assert_fallback_auth_reads(
            &registry,
            &image,
            &home,
            &work,
            &[],
            "docker-config-fallback",
        )
        .await;
    }

    // Legacy $HOME/.dockercfg bare map.
    {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        let legacy = home.join(".dockercfg");
        write_legacy_entries(&legacy, &[(&registry.addr, "alice", "secret")]);
        assert_fallback_auth_reads(&registry, &image, &home, &work, &[], "dockercfg-fallback")
            .await;
    }

    // DOCKER_CONFIG/config.json takes precedence over $HOME/.docker/config.json.
    {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        let docker_config_dir = work.join("docker-config");
        let docker_config = docker_config_dir.join("config.json");
        write_auth_entries(&docker_config, &[(&registry.addr, "alice", "secret")]);
        write_auth_entries(
            &home.join(".docker/config.json"),
            &[(&registry.addr, "wrong", "decoy-password")],
        );
        let dir_str = docker_config_dir.to_str().unwrap();
        assert_fallback_auth_reads(
            &registry,
            &image,
            &home,
            &work,
            &[("DOCKER_CONFIG", dir_str)],
            "docker-config-env",
        )
        .await;
    }
}

// ---------------------------------------------------------------------------
// 3. Copy per-endpoint authfile overrides
// ---------------------------------------------------------------------------

fn copy_auth_args(
    source: &str,
    destination: &str,
    shared: Option<&Path>,
    source_auth: Option<&Path>,
    destination_auth: Option<&Path>,
) -> Vec<String> {
    let mut args = strings(&["--insecure-policy", "copy"]);
    if let Some(path) = shared {
        args.push("--authfile".into());
        args.push(path.display().to_string());
    }
    if let Some(path) = source_auth {
        args.push("--src-authfile".into());
        args.push(path.display().to_string());
    }
    if let Some(path) = destination_auth {
        args.push("--dest-authfile".into());
        args.push(path.display().to_string());
    }
    args.extend(strings(&[
        "--src-tls-verify=false",
        "--dest-tls-verify=false",
        source,
        destination,
    ]));
    args
}

#[tokio::test]
async fn copy_per_endpoint_authfile_precedence_cli() {
    let source_registry = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "source-secret".into(),
    })
    .await;
    let destination_registry = FakeRegistry::start(AuthMode::Basic {
        username: "bob".into(),
        password: "destination-secret".into(),
    })
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let image = FixtureImage::single("latest", b"per-endpoint-auth", true);
    source_registry.state.seed(&image, "src", "latest");
    let source = source_registry.docker_ref("src", "latest");

    let source_auth = work.join("source-auth.json");
    write_auth_entries(
        &source_auth,
        &[(&source_registry.addr, "alice", "source-secret")],
    );
    let destination_auth = work.join("destination-auth.json");
    write_auth_entries(
        &destination_auth,
        &[(&destination_registry.addr, "bob", "destination-secret")],
    );
    let shared_ok = work.join("shared-ok.json");
    write_auth_entries(
        &shared_ok,
        &[
            (&source_registry.addr, "alice", "source-secret"),
            (&destination_registry.addr, "bob", "destination-secret"),
        ],
    );
    let shared_wrong = work.join("shared-wrong.json");
    write_auth_entries(
        &shared_wrong,
        &[
            (&source_registry.addr, "alice", "wrong-source"),
            (&destination_registry.addr, "bob", "wrong-destination"),
        ],
    );
    let wrong_source_auth = work.join("wrong-source-auth.json");
    write_auth_entries(
        &wrong_source_auth,
        &[(&source_registry.addr, "alice", "wrong-source")],
    );

    // A single --authfile works for both endpoints when it has both entries.
    let destination_ok = destination_registry.docker_ref("dst-ok", "latest");
    let out = run_scry(
        &home,
        &copy_auth_args(&source, &destination_ok, Some(&shared_ok), None, None),
        &[],
        None,
    )
    .await;
    assert_ok(&out);
    assert_eq!(
        destination_registry
            .state
            .manifest("dst-ok", "latest")
            .unwrap()
            .1,
        image.manifest
    );

    // Shared auth with wrong credentials fails.
    let destination_wrong = destination_registry.docker_ref("dst-wrong", "latest");
    let out = run_scry(
        &home,
        &copy_auth_args(&source, &destination_wrong, Some(&shared_wrong), None, None),
        &[],
        None,
    )
    .await;
    assert!(!out.status.success());
    assert!(
        stderr(&out).starts_with("Error: "),
        "stderr: {}",
        stderr(&out)
    );
    assert!(
        destination_registry
            .state
            .manifest("dst-wrong", "latest")
            .is_none()
    );

    // --src-authfile overrides --authfile with wrong source credentials.
    let destination_bad_override = destination_registry.docker_ref("dst-bad-src", "latest");
    let out = run_scry(
        &home,
        &copy_auth_args(
            &source,
            &destination_bad_override,
            Some(&shared_ok),
            Some(&wrong_source_auth),
            Some(&destination_auth),
        ),
        &[],
        None,
    )
    .await;
    assert!(!out.status.success());
    assert!(
        stderr(&out).starts_with("Error: "),
        "stderr: {}",
        stderr(&out)
    );

    // --src-authfile and --dest-authfile override wrong shared credentials.
    let destination_overridden = destination_registry.docker_ref("dst-overridden", "latest");
    let out = run_scry(
        &home,
        &copy_auth_args(
            &source,
            &destination_overridden,
            Some(&shared_wrong),
            Some(&source_auth),
            Some(&destination_auth),
        ),
        &[],
        None,
    )
    .await;
    assert_ok(&out);
    assert_eq!(
        destination_registry
            .state
            .manifest("dst-overridden", "latest")
            .unwrap()
            .1,
        image.manifest
    );
}

// ---------------------------------------------------------------------------
// 4. Compat auth file and logout --all
// ---------------------------------------------------------------------------

#[tokio::test]
async fn compat_auth_file_login_logout_and_logout_all_cli() {
    let registry = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let compat = work.join("docker-config.json");
    let compat_str = compat.to_str().unwrap();
    let out = run_scry(
        &home,
        &strings(&[
            "login",
            "--tls-verify=false",
            "--compat-auth-file",
            compat_str,
            "-u",
            "alice",
            "-p",
            "secret",
            &registry.addr,
        ]),
        &[],
        None,
    )
    .await;
    assert_ok(&out);
    assert_eq!(stdout(&out), "Login Succeeded!\n");
    let value = read_json(&compat);
    assert!(value.get("auths").is_some(), "compat config: {value}");
    assert_eq!(
        value["auths"][&registry.addr]["auth"],
        basic_auth_value("alice", "secret")
    );
    assert_eq!(
        auth_file_credential(&compat, &registry.addr).as_deref(),
        Some("alice:secret")
    );

    let out = run_scry(
        &home,
        &strings(&["logout", "--compat-auth-file", compat_str, &registry.addr]),
        &[],
        None,
    )
    .await;
    assert_ok(&out);
    assert_eq!(
        stdout(&out),
        format!("Removed login credentials for {}\n", registry.addr)
    );
    let value = read_json(&compat);
    assert_eq!(value["auths"], json!({}));

    // logout --all clears every registry entry from the selected auth file.
    let all_auth = work.join("all-auth.json");
    write_auth_entries(
        &all_auth,
        &[
            (&registry.addr, "alice", "secret"),
            ("example.invalid", "other", "other-secret"),
        ],
    );
    let all_str = all_auth.to_str().unwrap();
    let out = run_scry(
        &home,
        &strings(&["logout", "--all", "--authfile", all_str]),
        &[],
        None,
    )
    .await;
    assert_ok(&out);
    assert_eq!(
        stdout(&out),
        "Removed login credentials for all registries\n"
    );
    let value = read_json(&all_auth);
    assert_eq!(value["auths"], json!({}));
}

// ---------------------------------------------------------------------------
// 5. --password-stdin, --get-login errors, invalid JSON auth files
// ---------------------------------------------------------------------------

#[tokio::test]
async fn password_stdin_and_auth_errors_cli() {
    let registry = FakeRegistry::start(AuthMode::Basic {
        username: "alice".into(),
        password: "secret".into(),
    })
    .await;
    let image = FixtureImage::single("latest", b"password-stdin-auth", true);
    registry.state.seed(&image, "repo", "latest");
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    // Trailing newline is stripped.
    let auth_nl = work.join("stdin-newline.json");
    let out = run_scry(
        &home,
        &strings(&[
            "login",
            "--tls-verify=false",
            "--authfile",
            auth_nl.to_str().unwrap(),
            "-u",
            "alice",
            "--password-stdin",
            &registry.addr,
        ]),
        &[],
        Some("secret\n"),
    )
    .await;
    assert_ok(&out);
    assert_eq!(
        auth_file_credential(&auth_nl, &registry.addr).as_deref(),
        Some("alice:secret")
    );

    // CRLF and repeated trailing newlines are stripped as well.
    let auth_crlf = work.join("stdin-crlf.json");
    let out = run_scry(
        &home,
        &strings(&[
            "login",
            "--tls-verify=false",
            "--authfile",
            auth_crlf.to_str().unwrap(),
            "-u",
            "alice",
            "--password-stdin",
            &registry.addr,
        ]),
        &[],
        Some("secret\r\n\r\n"),
    )
    .await;
    assert_ok(&out);
    assert_eq!(
        auth_file_credential(&auth_crlf, &registry.addr).as_deref(),
        Some("alice:secret")
    );

    // --get-login for an unknown registry reports not logged in and exits 1.
    let out = run_scry(
        &home,
        &strings(&[
            "login",
            "--tls-verify=false",
            "--authfile",
            auth_nl.to_str().unwrap(),
            "--get-login",
            "unknown.example.invalid",
        ]),
        &[],
        None,
    )
    .await;
    assert_fail_contains(&out, "not logged into unknown.example.invalid");

    // Invalid JSON auth file errors clearly for login --get-login.
    let bad_auth = work.join("bad-auth.json");
    write_file(&bad_auth, b"{ this is not valid json\n");
    let bad_auth_str = bad_auth.to_str().unwrap();
    let out = run_scry(
        &home,
        &strings(&[
            "login",
            "--authfile",
            bad_auth_str,
            "--get-login",
            &registry.addr,
        ]),
        &[],
        None,
    )
    .await;
    assert_fail_contains(&out, "unmarshaling JSON at");
    assert_fail_contains(&out, bad_auth_str);

    // The same clear error appears during copy credential discovery.
    let source = registry.docker_ref("repo", "latest");
    let out = run_scry(
        &home,
        &strings(&[
            "--insecure-policy",
            "copy",
            "--quiet",
            "--src-authfile",
            bad_auth_str,
            "--src-tls-verify=false",
            &source,
            &format!("dir:{}", work.join("bad-auth-pull").display()),
        ]),
        &[],
        None,
    )
    .await;
    assert_fail_contains(&out, "unmarshaling JSON at");
    assert_fail_contains(&out, bad_auth_str);
}
