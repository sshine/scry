#![allow(clippy::unwrap_used)]

//! Shared helpers for `scry` CLI contract tests.
#![allow(dead_code)]

use assert_cmd::Command;
use serde_json::Value;
use std::ffi::OsStr;
use std::path::Path;
use std::process::Output;

/// Build a `scry` command with an isolated, empty HOME/XDG environment so that
/// user credential files and registry configs never leak into tests.
pub fn scry_cmd() -> Command {
    let mut cmd = Command::cargo_bin("scry").expect("scry binary");
    cmd.env_remove("REGISTRY_AUTH_FILE")
        .env_remove("DOCKER_CONFIG")
        .env(
            "CONTAINERS_POLICY_JSON",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/insecure-policy.json"
            ),
        );
    cmd
}

/// Like [`scry_cmd`], but with HOME and XDG_RUNTIME_DIR pointing at `home`.
pub fn scry_cmd_with_home(home: &Path) -> Command {
    let mut cmd = scry_cmd();
    cmd.env("HOME", home)
        .env("XDG_RUNTIME_DIR", home)
        .env("XDG_CONFIG_HOME", home.join(".config"));
    cmd
}

/// Run a synchronous CLI invocation with an isolated temporary HOME.
pub fn run_sync(args: &[&str]) -> Output {
    let home = tempfile::tempdir().expect("temp home");
    scry_cmd_with_home(home.path())
        .args(args)
        .output()
        .expect("run scry")
}

/// Run a synchronous CLI invocation with explicit extra environment variables.
pub fn run_sync_env(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let home = tempfile::tempdir().expect("temp home");
    let mut cmd = scry_cmd_with_home(home.path());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.args(args).output().expect("run scry")
}

/// Run the CLI from an async test without blocking the tokio runtime.
pub async fn run_async(args: &[&str]) -> Output {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        let home = tempfile::tempdir().expect("temp home");
        scry_cmd_with_home(home.path())
            .args(&args)
            .output()
            .expect("run scry")
    })
    .await
    .expect("join scry invocation")
}

/// Run the CLI from an async test with extra environment variables.
pub async fn run_async_env(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let envs: Vec<(String, String)> = envs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    tokio::task::spawn_blocking(move || {
        let home = tempfile::tempdir().expect("temp home");
        let mut cmd = scry_cmd_with_home(home.path());
        for (k, v) in &envs {
            cmd.env(k, v);
        }
        cmd.args(&args).output().expect("run scry")
    })
    .await
    .expect("join scry invocation")
}

pub fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

pub fn code(out: &Output) -> i32 {
    out.status.code().unwrap_or(-1)
}

pub fn json_stdout(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "command failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        stdout(out),
        stderr(out)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout: {e}\nstdout:\n{}\nstderr:\n{}",
            stdout(out),
            stderr(out)
        )
    })
}

pub fn assert_success(out: &Output) {
    assert!(
        out.status.success(),
        "command failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        stdout(out),
        stderr(out)
    );
}

pub fn os(s: &str) -> &OsStr {
    OsStr::new(s)
}

/// Run the CLI from an async test with stdin data (e.g. `login --password-stdin`).
pub async fn run_async_stdin(args: &[&str], stdin_data: &str) -> Output {
    use std::io::Write;
    use std::process::Stdio;
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let input = stdin_data.to_string();
    tokio::task::spawn_blocking(move || {
        let home = tempfile::tempdir().expect("temp home");
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_scry"))
            .args(&args)
            .env("HOME", home.path())
            .env("XDG_RUNTIME_DIR", home.path())
            .env("XDG_CONFIG_HOME", home.path().join(".config"))
            .env_remove("REGISTRY_AUTH_FILE")
            .env_remove("DOCKER_CONFIG")
            .env(
                "CONTAINERS_POLICY_JSON",
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/insecure-policy.json"
                ),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn scry");
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes()).expect("write stdin");
        }
        child.wait_with_output().expect("wait scry")
    })
    .await
    .expect("join scry invocation")
}

/// Run the CLI from an async test with a specific working directory.
pub async fn run_async_in_dir(dir: &Path, args: &[&str]) -> Output {
    let dir = dir.to_path_buf();
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        let home = tempfile::tempdir().expect("temp home");
        scry_cmd_with_home(home.path())
            .current_dir(&dir)
            .args(&args)
            .output()
            .expect("run scry")
    })
    .await
    .expect("join scry invocation")
}
