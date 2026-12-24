#![allow(clippy::unwrap_used)]

//! Focused tests for `inspect --format` Go-template compatibility.

mod common;

use common::{code, run_async, stderr, stdout};
use scry_test_support::fixtures::{FixtureImage, sha256_digest};
use serde_json::{Value, json};

fn customize_image(mut image: FixtureImage, configure: impl FnOnce(&mut Value)) -> FixtureImage {
    let mut config: Value = serde_json::from_slice(&image.config).unwrap();
    configure(&mut config);
    let config_bytes = serde_json::to_vec(&config).unwrap();
    let config_digest = sha256_digest(&config_bytes);

    let mut manifest: Value = serde_json::from_slice(&image.manifest).unwrap();
    manifest["config"]["digest"] = Value::String(config_digest.clone());
    manifest["config"]["size"] = json!(config_bytes.len());
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();

    image.config = config_bytes;
    image.config_digest = config_digest;
    image.manifest = manifest_bytes;
    image.manifest_digest = sha256_digest(&image.manifest);
    image
}

fn template_fixture(tmp: &tempfile::TempDir) -> (FixtureImage, String) {
    let image = customize_image(
        FixtureImage::single("latest", b"inspect-template", true),
        |config| {
            config["config"]["Env"] = json!(["PATH=/usr/bin:/bin", "LANG=C.UTF-8"]);
            config["config"]["Labels"] = json!({
                "org.example.alpha": "one",
                "org.example.beta": "two"
            });
        },
    );
    let dir = tmp.path().join("img");
    image.write_dir(&dir).unwrap();
    (image, format!("dir:{}", dir.display()))
}

async fn run_format(spec: &str, format: &str) -> String {
    let out = run_async(&["inspect", "--insecure-policy", "--format", format, spec]).await;
    assert_eq!(code(&out), 0, "format={format} stderr: {}", stderr(&out));
    stdout(&out)
}

async fn run_config_format(spec: &str, format: &str) -> String {
    let out = run_async(&[
        "inspect",
        "--insecure-policy",
        "--config",
        "--format",
        format,
        spec,
    ])
    .await;
    assert_eq!(code(&out), 0, "format={format} stderr: {}", stderr(&out));
    stdout(&out)
}

#[tokio::test]
async fn inspect_template_fields_json_and_go_sprint_formatting() {
    let tmp = tempfile::tempdir().unwrap();
    let (image, spec) = template_fixture(&tmp);
    let layer_digest = &image.layers[0].0;

    let cases = [
        ("{{.Name}}", "\n".to_string()),
        ("{{.Digest}}", format!("{}\n", image.manifest_digest)),
        ("{{.Architecture}}", "amd64\n".to_string()),
        ("{{.Os}}", "linux\n".to_string()),
        (
            "{{.Created}}",
            "2024-01-01 00:00:00 +0000 UTC\n".to_string(),
        ),
        (
            "{{json .Created}}",
            "\"2024-01-01T00:00:00Z\"\n".to_string(),
        ),
        (
            "{{.Env}}",
            "[PATH=/usr/bin:/bin LANG=C.UTF-8]\n".to_string(),
        ),
        (
            "{{.Labels}}",
            "map[org.example.alpha:one org.example.beta:two]\n".to_string(),
        ),
        ("{{.Layers}}", format!("[{layer_digest}]\n")),
        ("{{json .RepoTags}}", "[]\n".to_string()),
        (
            "{{json .Labels}}",
            "{\"org.example.alpha\":\"one\",\"org.example.beta\":\"two\"}\n".to_string(),
        ),
        ("{{ .Architecture }}", "amd64\n".to_string()),
    ];

    for (format, expected) in cases {
        assert_eq!(run_format(&spec, format).await, expected, "format={format}");
    }
}

#[tokio::test]
async fn inspect_template_functions_conditionals_and_ranges() {
    let tmp = tempfile::tempdir().unwrap();
    let (image, spec) = template_fixture(&tmp);
    let truncated = &image.manifest_digest[..12];

    let cases = [
        (
            "{{join .Env \",\"}}",
            "PATH=/usr/bin:/bin,LANG=C.UTF-8\n".to_string(),
        ),
        ("{{lower .Architecture}}", "amd64\n".to_string()),
        ("{{upper .Architecture}}", "AMD64\n".to_string()),
        ("{{title .Architecture}}", "Amd64\n".to_string()),
        ("{{pad .Architecture 1 2}}", " amd64  \n".to_string()),
        ("{{truncate .Digest 12}}", format!("{truncated}\n")),
        (
            "{{printf \"%s:%s\" .Architecture .Os}}",
            "amd64:linux\n".to_string(),
        ),
        ("{{len .Layers}}", "1\n".to_string()),
        ("{{index .Env 0}}", "PATH=/usr/bin:/bin\n".to_string()),
        (
            "{{if .Architecture}}yes{{else}}no{{end}}",
            "yes\n".to_string(),
        ),
        ("{{if .Created}}yes{{else}}no{{end}}", "yes\n".to_string()),
        ("{{if .Name}}yes{{else}}no{{end}}", "no\n".to_string()),
        ("{{if not .Name}}empty{{end}}", "empty\n".to_string()),
        (
            "{{range .Env}}[{{.}}]{{end}}",
            "[PATH=/usr/bin:/bin][LANG=C.UTF-8]\n".to_string(),
        ),
    ];

    for (format, expected) in cases {
        assert_eq!(run_format(&spec, format).await, expected, "format={format}");
    }
}

#[tokio::test]
async fn inspect_config_format_exposes_architecture_and_config_fields() {
    let tmp = tempfile::tempdir().unwrap();
    let (_image, spec) = template_fixture(&tmp);

    let cases = [
        ("{{ .Architecture }}", "amd64\n"),
        ("{{ .Config.Env }}", "[PATH=/usr/bin:/bin LANG=C.UTF-8]\n"),
        (
            "{{json .Config.Labels}}",
            "{\"org.example.alpha\":\"one\",\"org.example.beta\":\"two\"}\n",
        ),
        ("{{ .Created }}", "2024-01-01 00:00:00 +0000 UTC\n"),
        ("{{json .Created}}", "\"2024-01-01T00:00:00Z\"\n"),
        (
            "{{range .History}}{{.Created}}{{end}}",
            "2024-01-01 00:00:00 +0000 UTC\n",
        ),
        (
            "{{range .History}}{{json .Created}}{{end}}",
            "\"2024-01-01T00:00:00Z\"\n",
        ),
    ];

    for (format, expected) in cases {
        assert_eq!(
            run_config_format(&spec, format).await,
            expected,
            "format={format}"
        );
    }
}

#[tokio::test]
async fn inspect_created_template_formats_fractional_and_offset_times() {
    let tmp = tempfile::tempdir().unwrap();
    let created = "2024-01-01T01:02:03.123400+02:00";
    let image = customize_image(
        FixtureImage::single("latest", b"inspect-template-time", true),
        |config| {
            config["created"] = json!(created);
            config["history"][0]["created"] = json!(created);
        },
    );
    let dir = tmp.path().join("img");
    image.write_dir(&dir).unwrap();
    let spec = format!("dir:{}", dir.display());
    let canonical = "2024-01-01T01:02:03.1234+02:00";

    assert_eq!(
        run_format(&spec, "{{.Created}}").await,
        "2024-01-01 01:02:03.1234 +0200 +0200\n"
    );
    assert_eq!(
        run_format(&spec, "{{json .Created}}").await,
        format!("\"{canonical}\"\n")
    );
    assert_eq!(
        run_config_format(&spec, "{{.Created}}").await,
        "2024-01-01 01:02:03.1234 +0200 +0200\n"
    );
    assert_eq!(
        run_config_format(&spec, "{{json .Created}}").await,
        format!("\"{canonical}\"\n")
    );
    assert_eq!(
        run_config_format(&spec, "{{range .History}}{{.Created}}{{end}}").await,
        "2024-01-01 01:02:03.1234 +0200 +0200\n"
    );
    assert_eq!(
        run_config_format(&spec, "{{range .History}}{{json .Created}}{{end}}").await,
        format!("\"{canonical}\"\n")
    );

    // Markers must not leak through a whole-object json helper.
    let all_json = run_format(&spec, "{{json .}}").await;
    assert!(
        all_json.contains(&format!("\"Created\":\"{canonical}\"")),
        "json . should unwrap Created marker: {all_json}"
    );
    assert!(!all_json.contains("__scry_go_time__"));
}

#[tokio::test]
async fn inspect_json_escapes_html_while_template_json_keeps_literals() {
    let tmp = tempfile::tempdir().unwrap();
    let image = customize_image(
        FixtureImage::single("latest", b"inspect-template-escape", true),
        |config| {
            config["config"]["Labels"] = json!({
                "org.example.lines": "line\u{2028}sep\u{2029}end",
                "org.example.special": "a<b>c&d"
            });
        },
    );
    let dir = tmp.path().join("img");
    image.write_dir(&dir).unwrap();
    let spec = format!("dir:{}", dir.display());

    // Normal inspect output matches Go encoding/json.MarshalIndent escaping.
    let out = run_async(&["inspect", "--insecure-policy", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains(r#""org.example.special": "a\u003cb\u003ec\u0026d""#),
        "inspect JSON should HTML-escape labels: {text}"
    );
    assert!(
        text.contains(r#""org.example.lines": "line\u2028sep\u2029end""#),
        "inspect JSON should escape U+2028/U+2029: {text}"
    );
    assert!(!text.contains("a<b>c&d"));
    let parsed: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(parsed["Labels"]["org.example.special"], "a<b>c&d");
    assert_eq!(
        parsed["Labels"]["org.example.lines"],
        "line\u{2028}sep\u{2029}end"
    );

    // `--config` pretty JSON uses the same Go escaping.
    let out = run_async(&["inspect", "--insecure-policy", "--config", &spec]).await;
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let config_text = stdout(&out);
    assert!(
        config_text.contains(r#""org.example.special": "a\u003cb\u003ec\u0026d""#),
        "--config JSON should HTML-escape labels: {config_text}"
    );
    assert!(
        config_text.contains(r#""org.example.lines": "line\u2028sep\u2029end""#),
        "--config JSON should escape U+2028/U+2029: {config_text}"
    );
    assert!(!config_text.contains("a<b>c&d"));
    let parsed: Value = serde_json::from_str(&config_text).unwrap();
    assert_eq!(parsed["config"]["Labels"]["org.example.special"], "a<b>c&d");
    assert_eq!(
        parsed["config"]["Labels"]["org.example.lines"],
        "line\u{2028}sep\u{2029}end"
    );

    // The Go template `json` helper disables HTML escaping for `<`, `>`, `&`.
    let format_out = run_format(&spec, "{{json .Labels}}").await;
    assert!(
        format_out.contains(r#""org.example.special":"a<b>c&d""#),
        "template json should keep literal HTML characters: {format_out}"
    );
    assert!(!format_out.contains("\\u003c"));
    assert!(!format_out.contains("\\u003e"));
    assert!(!format_out.contains("\\u0026"));
}
