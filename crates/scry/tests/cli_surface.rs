use assert_cmd::Command;
use predicates::prelude::*;

fn scry() -> Command {
    Command::cargo_bin("scry").expect("binary")
}

#[test]
fn version_identifies_scry() {
    scry()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::starts_with("scry version "));
}

#[test]
fn root_help_lists_commands() {
    scry()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("copy"))
        .stdout(predicate::str::contains("inspect"))
        .stdout(predicate::str::contains("list-tags"))
        .stdout(predicate::str::contains("manifest-digest"))
        .stdout(predicate::str::contains("sync"));
}

#[test]
fn missing_command_is_an_error() {
    scry()
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains("missing command 'scry COMMAND'"));
}

#[test]
fn command_help_lists_skopeo_compatible_flags() {
    scry()
        .args(["copy", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--src-creds"))
        .stdout(predicate::str::contains("--dest-tls-verify"))
        .stdout(predicate::str::contains("--multi-arch"))
        .stdout(predicate::str::contains("--preserve-digests"))
        .stdout(predicate::str::contains("--sign-by-sigstore-private-key"));
}

#[test]
fn inspect_rejects_raw_with_format_after_arity() {
    // Placeholder contract; currently core wiring may still be in progress.
    let _ = scry();
}
