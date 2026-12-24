#![allow(clippy::unwrap_used)]

mod common;
use common::{assert_success, code, run_async, stderr, stdout};

#[tokio::test]
async fn version_flags() {
    for flag in ["--version", "-v"] {
        let out = run_async(&[flag]).await;
        assert_success(&out);
        assert_eq!(
            stdout(&out),
            format!("scry version {}\n", env!("CARGO_PKG_VERSION"))
        );
        assert!(stderr(&out).is_empty());
    }
}

#[tokio::test]
async fn root_help_lists_commands_and_global_flags() {
    let out = run_async(&["--help"]).await;
    assert_success(&out);
    let help = stdout(&out);
    for command in [
        "copy",
        "delete",
        "generate-sigstore-key",
        "inspect",
        "list-tags",
        "login",
        "logout",
        "manifest-digest",
        "standalone-sign",
        "standalone-verify",
        "sync",
    ] {
        assert!(
            help.contains(command),
            "root help missing command {command}:\n{help}"
        );
    }
    for flag in [
        "--command-timeout",
        "--debug",
        "--insecure-policy",
        "--override-arch",
        "--override-os",
        "--override-variant",
        "--policy",
        "--registries.d",
        "--require-signed",
        "--tls-details",
        "--tmpdir",
        "--user-agent-prefix",
        "--version",
    ] {
        assert!(
            help.contains(flag),
            "root help missing flag {flag}:\n{help}"
        );
    }
}

#[tokio::test]
async fn much_help_uses_documented_subcommand_names() {
    let out = run_async(&["help", "copy"]).await;
    assert_success(&out);
    assert!(stdout(&out).contains("--src-creds"));
    assert!(stdout(&out).contains("--multi-arch"));
}

#[tokio::test]
async fn no_command_is_an_error_with_guidance() {
    let out = run_async(&[]).await;
    assert_eq!(code(&out), 1);
    let err = stderr(&out);
    assert!(
        err.contains("missing command 'scry COMMAND'"),
        "stderr: {err}"
    );
    assert!(
        err.contains("Try 'scry --help' for more information"),
        "stderr: {err}"
    );
}

#[tokio::test]
async fn copy_help_lists_expected_flags() {
    let out = run_async(&["copy", "--help"]).await;
    assert_success(&out);
    let help = stdout(&out);
    for flag in [
        "--additional-tag",
        "--all",
        "--digestfile",
        "--dest-tls-verify",
        "--dest-compress",
        "--dest-decompress",
        "--dest-compress-format",
        "--dest-compress-level",
        "--dest-oci-accept-uncompressed-layers",
        "--format",
        "--multi-arch",
        "--preserve-digests",
        "--quiet",
        "--remove-signatures",
        "--src-creds",
        "--src-tls-verify",
        "--sign-by",
        "--sign-by-sigstore",
        "--sign-by-sigstore-private-key",
        "--sign-by-sq-fingerprint",
        "--strip-removed-platforms",
        "--download-foreign-layers",
    ] {
        assert!(help.contains(flag), "copy --help missing {flag}:\n{help}");
    }
}

#[tokio::test]
async fn inspect_help_lists_expected_flags() {
    let out = run_async(&["inspect", "--help"]).await;
    assert_success(&out);
    let help = stdout(&out);
    for flag in [
        "--config",
        "--format",
        "--no-tags",
        "--raw",
        "--manifest-digest",
        "--authfile",
        "--creds",
        "--tls-verify",
        "--retry-times",
        "--override-arch",
    ] {
        assert!(
            help.contains(flag),
            "inspect --help missing {flag}:\n{help}"
        );
    }
}

#[tokio::test]
async fn other_command_help_flags() {
    for (command, flags) in [
        (
            "list-tags",
            vec![
                "--authfile",
                "--creds",
                "--no-creds",
                "--registry-token",
                "--tls-verify",
                "--retry-times",
            ],
        ),
        (
            "login",
            vec![
                "--authfile",
                "--compat-auth-file",
                "--get-login",
                "--password",
                "--password-stdin",
                "--username",
                "--tls-verify",
                "--verbose",
            ],
        ),
        (
            "logout",
            vec!["--all", "--authfile", "--compat-auth-file", "--tls-verify"],
        ),
        (
            "delete",
            vec!["--authfile", "--creds", "--tls-verify", "--retry-times"],
        ),
        ("manifest-digest", vec!["--help"]),
    ] {
        let out = run_async(&[command, "--help"]).await;
        assert_success(&out);
        let help = stdout(&out);
        assert!(
            help.contains(command),
            "{command} --help should mention itself:\n{help}"
        );
        for flag in flags {
            assert!(
                help.contains(flag),
                "{command} --help missing {flag}:\n{help}"
            );
        }
    }
}

#[tokio::test]
async fn wrong_arity_errors_and_prints_command_help_to_stderr() {
    for (args, expected_error) in [
        (vec!["copy"], "exactly two arguments expected"),
        (vec!["copy", "dir:/tmp/a"], "exactly two arguments expected"),
        (
            vec!["copy", "a", "b", "c"],
            "exactly two arguments expected",
        ),
        (vec!["inspect"], "exactly one argument expected"),
        (vec!["inspect", "a", "b"], "exactly one argument expected"),
        (vec!["delete"], "exactly one argument expected"),
        (vec!["delete", "a", "b"], "exactly one argument expected"),
        (
            vec!["list-tags"],
            "exactly one non-option argument expected",
        ),
        (
            vec!["list-tags", "a", "b"],
            "exactly one non-option argument expected",
        ),
        (vec!["sync"], "exactly two arguments expected"),
        (
            vec!["sync", "a", "b", "c"],
            "exactly two arguments expected",
        ),
        (vec!["layers"], "at least one argument expected"),
        (
            vec!["generate-sigstore-key", "extra"],
            "no arguments expected",
        ),
    ] {
        let out = run_async(&args).await;
        assert_eq!(code(&out), 1, "args={args:?}");
        assert!(
            stdout(&out).is_empty(),
            "stdout should be empty for {args:?}: {}",
            stdout(&out)
        );
        let err = stderr(&out);
        assert!(
            err.contains(expected_error),
            "missing error {expected_error:?} for {args:?}: {err}"
        );
        assert!(
            err.contains("Usage:") && err.contains("Options:"),
            "expected command help on stderr for {args:?}: {err}"
        );
    }
}

#[tokio::test]
async fn login_and_logout_arity_errors_include_help() {
    for (args, expected) in [
        (
            vec!["login", "a", "b"],
            "login accepts only one registry to log in to",
        ),
        (vec!["login"], "please provide a registry to log in to"),
        (
            vec!["logout", "a", "b"],
            "logout accepts only one registry to log out from",
        ),
        (vec!["logout"], "please provide a registry to log out from"),
    ] {
        let out = run_async(&args).await;
        assert_eq!(code(&out), 1, "args={args:?}");
        let err = stderr(&out);
        assert!(err.contains(expected), "args={args:?} stderr: {err}");
        assert!(
            err.contains("Usage:") && err.contains("Options:"),
            "args={args:?} should print command help on stderr: {err}"
        );
    }
}

#[tokio::test]
async fn unknown_command_and_flag_are_errors() {
    let out = run_async(&["bogus"]).await;
    assert_eq!(code(&out), 1);
    let err = stderr(&out);
    assert!(err.contains("bogus"), "stderr: {err}");
    assert!(
        err.to_ascii_lowercase().contains("unrecognized") || err.contains("unknown"),
        "stderr: {err}"
    );

    let out = run_async(&["--bogus"]).await;
    assert_eq!(code(&out), 1);
    let err = stderr(&out);
    assert!(err.contains("--bogus"), "stderr: {err}");
}

#[tokio::test]
async fn insecure_policy_and_require_signed_are_mutually_exclusive() {
    let out = run_async(&[
        "--insecure-policy",
        "--require-signed",
        "inspect",
        "dir:/tmp/does-not-matter",
    ])
    .await;
    assert_eq!(code(&out), 1);
    assert!(
        stderr(&out).contains("--insecure-policy and --require-signed are mutually exclusive"),
        "stderr: {}",
        stderr(&out)
    );
}

#[tokio::test]
async fn global_flags_can_appear_before_or_after_subcommand() {
    for args in [
        vec!["--debug", "manifest-digest"],
        vec!["manifest-digest", "--debug"],
    ] {
        let out = run_async(&args).await;
        assert_eq!(code(&out), 1, "args={args:?}");
        assert!(stderr(&out).contains("exactly one argument expected"));
    }
}
