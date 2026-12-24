#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use base64::Engine as _;
use scry_core::config::RegistriesDConfig;
use scry_core::signing::gpg::{KeyRing, generate_gpg_keypair, sign_manifest_with_keyring};
use scry_test_support::fake_registry::{AuthMode, FakeRegistry};
use scry_test_support::fixtures::FixtureImage;
use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// CLI and fixture helpers
// ---------------------------------------------------------------------------

async fn cli(home: &Path, args: &[String], envs: &[(&str, &str)]) -> Output {
    let home = home.to_path_buf();
    let args = args.to_vec();
    let envs: Vec<(String, String)> = envs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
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
        for (key, value) in envs {
            cmd.env(key, value);
        }
        cmd.args(&args);
        cmd.output().expect("run scry")
    })
    .await
    .expect("join scry invocation")
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).to_string()).collect()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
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

fn assert_source_rejected(out: &Output, needle: &str) {
    assert_eq!(
        out.status.code(),
        Some(1),
        "unexpected exit status\nstdout:\n{}\nstderr:\n{}",
        stdout(out),
        stderr(out)
    );
    let err = stderr(out);
    assert!(
        err.starts_with("Error: Source image rejected:"),
        "unexpected rejection framing:\n{err}\nstdout:\n{}",
        stdout(out)
    );
    assert!(
        err.contains(needle),
        "expected rejection to contain {needle:?}, got:\n{err}"
    );
}

fn assert_policy_error(out: &Output, needle: &str) {
    assert_eq!(
        out.status.code(),
        Some(1),
        "unexpected exit status\nstdout:\n{}\nstderr:\n{}",
        stdout(out),
        stderr(out)
    );
    let err = stderr(out);
    assert!(
        err.starts_with("Error: loading trust policy:"),
        "unexpected policy error framing:\n{err}\nstdout:\n{}",
        stdout(out)
    );
    assert!(
        err.contains(needle),
        "expected policy error to contain {needle:?}, got:\n{err}"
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

fn write_policy(path: &Path, value: &Value) {
    write_json(path, value);
}

fn dir_scope_policy(scope: &str, requirements: Value) -> Value {
    let mut scopes = serde_json::Map::new();
    scopes.insert(scope.to_string(), requirements);
    json!({
        "default": [{"type": "reject"}],
        "transports": {
            "dir": Value::Object(scopes),
        },
    })
}

fn dir_policy_for(source: &Path, requirement: Value) -> Value {
    let canonical = std::fs::canonicalize(source).unwrap();
    dir_scope_policy(
        &canonical.to_string_lossy(),
        Value::Array(vec![requirement]),
    )
}

fn docker_policy_for(scope: &str, requirement: Value) -> Value {
    let mut scopes = serde_json::Map::new();
    scopes.insert(scope.to_string(), json!([requirement]));
    json!({
        "default": [{"type": "reject"}],
        "transports": {
            "docker": Value::Object(scopes),
        },
    })
}

async fn copy_with_policy(
    home: &Path,
    policy_path: &Path,
    source: &Path,
    destination: &Path,
    require_signed: bool,
) -> Output {
    let mut args = strings(&["--policy", policy_path.to_str().unwrap()]);
    if require_signed {
        args.push("--require-signed".into());
    }
    args.push("copy".into());
    args.push(format!("dir:{}", source.display()));
    args.push(format!("dir:{}", destination.display()));
    cli(home, &args, &[]).await
}

struct GpgKey {
    uid: String,
    secret: Vec<u8>,
    public: Vec<u8>,
}

fn make_gpg_key(uid: &str) -> GpgKey {
    let (secret, public) = generate_gpg_keypair(uid, None).unwrap();
    GpgKey {
        uid: uid.to_string(),
        secret,
        public,
    }
}

fn sign_gpg(key: &GpgKey, manifest: &[u8], reference: &str) -> Vec<u8> {
    let mut ring = KeyRing::from_bytes(&key.secret).unwrap();
    ring.merge(KeyRing::from_bytes(&key.public).unwrap());
    sign_manifest_with_keyring(&ring, manifest, reference, &key.uid, None).unwrap()
}

fn write_dir_with_signatures(image: &FixtureImage, dir: &Path, signatures: &[Vec<u8>]) {
    image.write_dir(dir).unwrap();
    for (index, signature) in signatures.iter().enumerate() {
        write_file(&dir.join(format!("signature-{}", index + 1)), signature);
    }
}

fn write_lookaside_signature(
    lookaside: &Path,
    registry_addr: &str,
    repository: &str,
    manifest_digest: &str,
    signature: &[u8],
) -> PathBuf {
    let yaml = format!(
        "default-docker:\n  lookaside: file://{}\n",
        lookaside.display()
    );
    let config = RegistriesDConfig::parse_yaml(&yaml).unwrap();
    let image_ref = format!("{registry_addr}/{repository}:latest");
    let url = config
        .signature_storage_url(&image_ref, manifest_digest, 0, false)
        .unwrap();
    let path = PathBuf::from(url.strip_prefix("file://").unwrap());
    write_file(&path, signature);
    path
}

// ---------------------------------------------------------------------------
// 1a. signedBy reference matching on dir fixtures
// ---------------------------------------------------------------------------

#[tokio::test]
async fn signed_by_dir_reference_identity_variants_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let key = make_gpg_key("Dir Identity <dir-identity@example.com>");
    let image = FixtureImage::single("latest", b"policy-dir-identities", true);
    let signed_reference = "signed.example.com/path/app:v1";
    let signature = sign_gpg(&key, &image.manifest, signed_reference);
    let source = work.join("signed-dir");
    write_dir_with_signatures(&image, &source, &[signature]);
    let public_path = work.join("dir-identity.pub");
    write_file(&public_path, &key.public);

    let base_requirement = |signed_identity: Value| {
        json!({
            "type": "signedBy",
            "keyType": "GPGKeys",
            "keyPath": public_path.to_string_lossy().to_string(),
            "signedIdentity": signed_identity,
        })
    };

    // exactReference matching the signed reference.
    let policy = work.join("exact-reference-ok.json");
    write_policy(
        &policy,
        &dir_policy_for(
            &source,
            base_requirement(json!({
                "type": "exactReference",
                "dockerReference": signed_reference,
            })),
        ),
    );
    let output = work.join("exact-reference-ok");
    let out = copy_with_policy(&home, &policy, &source, &output, false).await;
    assert_ok(&out);
    assert_eq!(
        std::fs::read(output.join("manifest.json")).unwrap(),
        image.manifest
    );

    // exactReference with a different tag and a different repository.
    for (name, wrong_reference) in [
        ("wrong-tag.json", "signed.example.com/path/app:v2"),
        ("wrong-repo.json", "signed.example.com/other/app:v1"),
    ] {
        let policy = work.join(name);
        write_policy(
            &policy,
            &dir_policy_for(
                &source,
                base_requirement(json!({
                    "type": "exactReference",
                    "dockerReference": wrong_reference,
                })),
            ),
        );
        let out = copy_with_policy(
            &home,
            &policy,
            &source,
            &work.join(format!("out-{name}")),
            false,
        )
        .await;
        assert_source_rejected(&out, "not accepted");
    }

    // exactRepository accepts any tag in the configured repository.
    let policy = work.join("exact-repository-ok.json");
    write_policy(
        &policy,
        &dir_policy_for(
            &source,
            base_requirement(json!({
                "type": "exactRepository",
                "dockerRepository": "signed.example.com/path/app",
            })),
        ),
    );
    let out = copy_with_policy(
        &home,
        &policy,
        &source,
        &work.join("exact-repository-ok"),
        false,
    )
    .await;
    assert_ok(&out);

    let policy = work.join("exact-repository-bad.json");
    write_policy(
        &policy,
        &dir_policy_for(
            &source,
            base_requirement(json!({
                "type": "exactRepository",
                "dockerRepository": "signed.example.com/other/app",
            })),
        ),
    );
    let out = copy_with_policy(
        &home,
        &policy,
        &source,
        &work.join("exact-repository-bad"),
        false,
    )
    .await;
    assert_source_rejected(&out, "not accepted");

    // matchRepository/matchExact/matchRepoDigestOrExact require an image with
    // a known Docker reference; a dir: image has none, so they reject.
    let policy = work.join("dir-match-repository.json");
    write_policy(
        &policy,
        &dir_policy_for(
            &source,
            base_requirement(json!({"type": "matchRepository"})),
        ),
    );
    let out = copy_with_policy(
        &home,
        &policy,
        &source,
        &work.join("dir-match-repository"),
        false,
    )
    .await;
    assert_source_rejected(&out, "not accepted");
}

// ---------------------------------------------------------------------------
// 1b. signedBy reference matching on a Docker registry image
// ---------------------------------------------------------------------------

#[tokio::test]
async fn signed_by_docker_reference_match_variants_cli() {
    let registry = FakeRegistry::start(AuthMode::None).await;
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let key = make_gpg_key("Docker Identity <docker-identity@example.com>");
    let image = FixtureImage::single("latest", b"policy-docker-identities", true);
    registry.state.seed(&image, "repo", "latest");
    registry.state.seed(&image, "remap/app", "latest");
    let public_path = work.join("docker-identity.pub");
    write_file(&public_path, &key.public);

    let lookaside = work.join("lookaside");
    let regdir = work.join("registries.d");
    write_file(
        &regdir.join("default.yaml"),
        format!(
            "default-docker:\n  lookaside: file://{}\n",
            lookaside.display()
        )
        .as_bytes(),
    );

    let repo_scope = format!("{}/repo", registry.addr);
    let repo_latest = format!("{}/repo:latest", registry.addr);
    let repo_v2 = format!("{}/repo:v2", registry.addr);

    let pull = |policy_path: PathBuf, target: String, output: PathBuf| {
        let home = home.clone();
        let regdir = regdir.clone();
        async move {
            cli(
                &home,
                &strings(&[
                    "--registries.d",
                    regdir.to_str().unwrap(),
                    "--policy",
                    policy_path.to_str().unwrap(),
                    "copy",
                    "--src-tls-verify=false",
                    &target,
                    &format!("dir:{}", output.display()),
                ]),
                &[],
            )
            .await
        }
    };

    let run_case = |name: &'static str,
                    repo: &'static str,
                    signed_reference: String,
                    signed_identity: Value,
                    expect_accept: bool| {
        let registry_addr = registry.addr.clone();
        let image_manifest = image.manifest.clone();
        let image_digest = image.manifest_digest.clone();
        let key = &key;
        let work = work.clone();
        let lookaside = lookaside.clone();
        let pull = &pull;
        async move {
            let signature = sign_gpg(key, &image_manifest, &signed_reference);
            write_lookaside_signature(&lookaside, &registry_addr, repo, &image_digest, &signature);
            let policy_path = work.join(format!("{name}.json"));
            write_policy(
                &policy_path,
                &docker_policy_for(
                    &format!("{registry_addr}/{repo}"),
                    json!({
                        "type": "signedBy",
                        "keyType": "GPGKeys",
                        "keyPath": work.join("docker-identity.pub").to_string_lossy(),
                        "signedIdentity": signed_identity,
                    }),
                ),
            );
            let target = format!("docker://{registry_addr}/{repo}:latest");
            let output = work.join(format!("out-{name}"));
            let out = pull(policy_path, target, output.clone()).await;
            if expect_accept {
                assert_ok(&out);
                assert_eq!(
                    std::fs::read(output.join("manifest.json")).unwrap(),
                    image_manifest
                );
            } else {
                assert_source_rejected(&out, "not accepted");
            }
        }
    };

    // matchExact: exact tag match accepted, different tag rejected.
    run_case(
        "match-exact-ok",
        "repo",
        repo_latest.clone(),
        json!({"type": "matchExact"}),
        true,
    )
    .await;
    run_case(
        "match-exact-bad",
        "repo",
        repo_v2.clone(),
        json!({"type": "matchExact"}),
        false,
    )
    .await;

    // matchRepository: same repository with different tag accepted.
    run_case(
        "match-repository-ok",
        "repo",
        repo_v2.clone(),
        json!({"type": "matchRepository"}),
        true,
    )
    .await;
    run_case(
        "match-repository-bad",
        "repo",
        "other.example.com/repo:latest".to_string(),
        json!({"type": "matchRepository"}),
        false,
    )
    .await;

    // matchRepoDigestOrExact: tagged intended reference requires exact match.
    run_case(
        "match-repo-digest-or-exact-ok",
        "repo",
        repo_latest.clone(),
        json!({"type": "matchRepoDigestOrExact"}),
        true,
    )
    .await;
    run_case(
        "match-repo-digest-or-exact-bad",
        "repo",
        repo_v2,
        json!({"type": "matchRepoDigestOrExact"}),
        false,
    )
    .await;

    // remapIdentity: image under <registry>/remap signed as signed.example.com/remap.
    let remap_requirement = json!({
        "type": "remapIdentity",
        "prefix": repo_scope.replace("/repo", "/remap"),
        "signedPrefix": "signed.example.com/remap",
    });
    run_case(
        "remap-ok",
        "remap/app",
        "signed.example.com/remap/app:latest".to_string(),
        remap_requirement.clone(),
        true,
    )
    .await;
    run_case(
        "remap-bad-signed-prefix",
        "remap/app",
        "other.example.com/remap/app:latest".to_string(),
        remap_requirement.clone(),
        false,
    )
    .await;
    let mut wrong_remap = remap_requirement;
    wrong_remap["signedPrefix"] = Value::String("signed.example.com/other".into());
    run_case(
        "remap-bad-config",
        "remap/app",
        "signed.example.com/remap/app:latest".to_string(),
        wrong_remap,
        false,
    )
    .await;
}

// ---------------------------------------------------------------------------
// 2. Policy transport scoping
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dir_policy_scope_lookup_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let image = FixtureImage::single("latest", b"policy-scopes", true);
    let source = work.join("scope-images").join("parent").join("image");
    image.write_dir(&source).unwrap();
    let canonical_source = std::fs::canonicalize(&source).unwrap();
    let canonical_parent = std::fs::canonicalize(canonical_source.parent().unwrap()).unwrap();
    let exact_scope = canonical_source.to_string_lossy().to_string();
    let parent_scope = canonical_parent.to_string_lossy().to_string();

    // No matching transport scope: default reject.
    let policy = work.join("default-reject.json");
    write_policy(
        &policy,
        &json!({"default": [{"type": "reject"}], "transports": {}}),
    );
    let out = copy_with_policy(
        &home,
        &policy,
        &source,
        &work.join("out-default-reject"),
        false,
    )
    .await;
    assert_source_rejected(&out, "is rejected by policy");

    // transports.dir exact canonical path accepts.
    let policy = work.join("exact-scope.json");
    write_policy(
        &policy,
        &dir_scope_policy(&exact_scope, json!([{"type": "insecureAcceptAnything"}])),
    );
    let output = work.join("out-exact-scope");
    let out = copy_with_policy(&home, &policy, &source, &output, false).await;
    assert_ok(&out);
    assert_eq!(
        std::fs::read(output.join("manifest.json")).unwrap(),
        image.manifest
    );

    // transports.dir parent namespace accepts when exact scope is absent.
    let policy = work.join("parent-scope.json");
    write_policy(
        &policy,
        &dir_scope_policy(&parent_scope, json!([{"type": "insecureAcceptAnything"}])),
    );
    let out = copy_with_policy(
        &home,
        &policy,
        &source,
        &work.join("out-parent-scope"),
        false,
    )
    .await;
    assert_ok(&out);

    // transports.dir "" default scope accepts when no exact/parent scope exists.
    let policy = work.join("empty-scope.json");
    write_policy(
        &policy,
        &dir_scope_policy("", json!([{"type": "insecureAcceptAnything"}])),
    );
    let out = copy_with_policy(
        &home,
        &policy,
        &source,
        &work.join("out-empty-scope"),
        false,
    )
    .await;
    assert_ok(&out);

    // An exact scope takes precedence over a parent namespace scope.
    let policy = work.join("exact-overrides-parent.json");
    let mut exact_reject =
        dir_scope_policy(&parent_scope, json!([{"type": "insecureAcceptAnything"}]));
    exact_reject["transports"]["dir"][&exact_scope] = json!([{"type": "reject"}]);
    write_policy(&policy, &exact_reject);
    let out = copy_with_policy(
        &home,
        &policy,
        &source,
        &work.join("out-exact-overrides-parent"),
        false,
    )
    .await;
    assert_source_rejected(&out, "is rejected by policy");

    // transports.dir "" reject overrides a permissive default.
    let policy = work.join("empty-scope-reject.json");
    write_policy(
        &policy,
        &json!({
            "default": [{"type": "insecureAcceptAnything"}],
            "transports": {
                "dir": {
                    "": [{"type": "reject"}]
                }
            }
        }),
    );
    let out = copy_with_policy(
        &home,
        &policy,
        &source,
        &work.join("out-empty-scope-reject"),
        false,
    )
    .await;
    assert_source_rejected(&out, "is rejected by policy");
}

// ---------------------------------------------------------------------------
// 3. GPG keyData/keyPaths and multiple signatures
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dir_policy_key_data_key_paths_and_multiple_signatures_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let key_a = make_gpg_key("Key A <key-a@example.com>");
    let key_b = make_gpg_key("Key B <key-b@example.com>");
    let key_c = make_gpg_key("Key C <key-c@example.com>");
    let identity = "multi.signed/app:latest";
    let image = FixtureImage::single("latest", b"policy-multi-signature", true);
    let signature_a = sign_gpg(&key_a, &image.manifest, identity);
    let signature_b = sign_gpg(&key_b, &image.manifest, identity);
    let source = work.join("multi-signed");
    write_dir_with_signatures(&image, &source, &[signature_a, signature_b]);

    let key_a_path = work.join("key-a.pub");
    let key_b_path = work.join("key-b.pub");
    let key_c_path = work.join("key-c.pub");
    write_file(&key_a_path, &key_a.public);
    write_file(&key_b_path, &key_b.public);
    write_file(&key_c_path, &key_c.public);

    let signed_identity = json!({
        "type": "exactReference",
        "dockerReference": identity,
    });

    // keyData: key B trusts the second signature even though key A is not trusted.
    let policy = work.join("key-data.json");
    write_policy(
        &policy,
        &dir_policy_for(
            &source,
            json!({
                "type": "signedBy",
                "keyType": "GPGKeys",
                "keyData": base64::engine::general_purpose::STANDARD.encode(&key_b.public),
                "signedIdentity": signed_identity,
            }),
        ),
    );
    let output = work.join("out-key-data");
    let out = copy_with_policy(&home, &policy, &source, &output, false).await;
    assert_ok(&out);
    assert_eq!(
        std::fs::read(output.join("manifest.json")).unwrap(),
        image.manifest
    );

    // keyPaths: one non-matching path plus one matching path accepts.
    let policy = work.join("key-paths.json");
    write_policy(
        &policy,
        &dir_policy_for(
            &source,
            json!({
                "type": "signedBy",
                "keyType": "GPGKeys",
                "keyPaths": [
                    key_c_path.to_string_lossy(),
                    key_a_path.to_string_lossy(),
                ],
                "signedIdentity": signed_identity,
            }),
        ),
    );
    let out = copy_with_policy(&home, &policy, &source, &work.join("out-key-paths"), false).await;
    assert_ok(&out);

    // keyPaths with only an unrelated key rejects.
    let policy = work.join("key-paths-wrong.json");
    write_policy(
        &policy,
        &dir_policy_for(
            &source,
            json!({
                "type": "signedBy",
                "keyType": "GPGKeys",
                "keyPaths": [key_c_path.to_string_lossy()],
                "signedIdentity": signed_identity,
            }),
        ),
    );
    let out = copy_with_policy(
        &home,
        &policy,
        &source,
        &work.join("out-key-paths-wrong"),
        false,
    )
    .await;
    assert_source_rejected(&out, "Source image rejected");

    // Invalid keyData base64 is rejected while loading the policy.
    let policy = work.join("key-data-bad-base64.json");
    write_policy(
        &policy,
        &dir_policy_for(
            &source,
            json!({
                "type": "signedBy",
                "keyType": "GPGKeys",
                "keyData": "!!!not-base64!!!",
                "signedIdentity": signed_identity,
            }),
        ),
    );
    let out = copy_with_policy(
        &home,
        &policy,
        &source,
        &work.join("out-key-data-bad"),
        false,
    )
    .await;
    assert_policy_error(&out, "invalid base64");
}

// ---------------------------------------------------------------------------
// 4. --require-signed and malformed policies
// ---------------------------------------------------------------------------

#[tokio::test]
async fn require_signed_and_malformed_policy_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    let key = make_gpg_key("Require Signed <require-signed@example.com>");
    let identity = "require.signed/app:latest";
    let image = FixtureImage::single("latest", b"policy-require-signed", true);
    let signature = sign_gpg(&key, &image.manifest, identity);
    let signed = work.join("signed");
    write_dir_with_signatures(&image, &signed, &[signature]);
    let unsigned = work.join("unsigned");
    write_dir_with_signatures(&image, &unsigned, &[]);
    let public_path = work.join("require-sign.pub");
    write_file(&public_path, &key.public);

    let signed_by_requirement = json!({
        "type": "signedBy",
        "keyType": "GPGKeys",
        "keyPath": public_path.to_string_lossy(),
        "signedIdentity": {
            "type": "exactReference",
            "dockerReference": identity,
        },
    });

    // Signed image with signedBy policy satisfies --require-signed.
    let signed_policy = work.join("signed-policy.json");
    write_policy(
        &signed_policy,
        &dir_policy_for(&signed, signed_by_requirement.clone()),
    );
    let output = work.join("out-require-signed");
    let out = copy_with_policy(&home, &signed_policy, &signed, &output, true).await;
    assert_ok(&out);
    assert_eq!(
        std::fs::read(output.join("manifest.json")).unwrap(),
        image.manifest
    );

    // --require-signed rejects a policy which only accepts without verifying.
    let insecure_policy = work.join("insecure-policy.json");
    write_policy(
        &insecure_policy,
        &dir_policy_for(&signed, json!({"type": "insecureAcceptAnything"})),
    );
    let out = copy_with_policy(
        &home,
        &insecure_policy,
        &signed,
        &work.join("out-require-signed-reject"),
        true,
    )
    .await;
    assert_source_rejected(&out, "No signature verification policy found");

    // SignedBy policy rejects an unsigned image with the no-signature message.
    let unsigned_policy = work.join("unsigned-policy.json");
    write_policy(
        &unsigned_policy,
        &dir_policy_for(&unsigned, signed_by_requirement.clone()),
    );
    let out = copy_with_policy(
        &home,
        &unsigned_policy,
        &unsigned,
        &work.join("out-unsigned"),
        false,
    )
    .await;
    assert_source_rejected(&out, "no signature exists");

    // Unknown field in a policy requirement is rejected while loading policy.
    let unknown_requirement = work.join("unknown-requirement.json");
    let mut bad_requirement = signed_by_requirement.clone();
    bad_requirement["unknownField"] = Value::Bool(true);
    write_policy(
        &unknown_requirement,
        &dir_policy_for(&signed, bad_requirement),
    );
    let out = copy_with_policy(
        &home,
        &unknown_requirement,
        &signed,
        &work.join("out-unknown-requirement"),
        false,
    )
    .await;
    assert_policy_error(&out, "Unknown key \"unknownField\"");

    // Unknown field in signedIdentity is rejected while loading policy.
    let unknown_identity = work.join("unknown-identity.json");
    let mut bad_identity = signed_by_requirement;
    bad_identity["signedIdentity"] = json!({
        "type": "matchExact",
        "unknownIdentityField": true,
    });
    write_policy(&unknown_identity, &dir_policy_for(&signed, bad_identity));
    let out = copy_with_policy(
        &home,
        &unknown_identity,
        &signed,
        &work.join("out-unknown-identity"),
        false,
    )
    .await;
    assert_policy_error(&out, "Unknown key \"unknownIdentityField\"");
}
