#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::path::Path;
use std::process::Output;
use std::sync::{Arc, Mutex};

use assert_cmd::Command;
use scry_test_support::fixtures::{FixtureImage, read_tar_files};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// ---------------------------------------------------------------------------
// CLI helper (isolated HOME/XDG environment)
// ---------------------------------------------------------------------------

async fn run_scry(home: &Path, command_args: Vec<String>) -> Output {
    let home = home.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut command = Command::cargo_bin("scry").expect("scry binary");
        command
            .env_remove("REGISTRY_AUTH_FILE")
            .env_remove("DOCKER_CONFIG")
            .env(
                "CONTAINERS_POLICY_JSON",
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/insecure-policy.json"
                ),
            )
            .env("HOME", &home)
            .env("XDG_RUNTIME_DIR", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .args(command_args)
            .output()
            .expect("run scry")
    })
    .await
    .expect("join scry invocation")
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "command failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        stdout_text(output),
        stderr_text(output)
    );
}

// ---------------------------------------------------------------------------
// Tiny fake Docker Engine HTTP server
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct HttpRequest {
    method: String,
    path: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    fn query(&self) -> HashMap<String, String> {
        let Some((_, query)) = self.target.split_once('?') else {
            return HashMap::new();
        };
        query
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| {
                let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                (percent_decode(key), percent_decode(value))
            })
            .collect()
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = &input[index + 1..index + 3];
                if let Ok(value) = u8::from_str_radix(hex, 16) {
                    out.push(value);
                    index += 3;
                    continue;
                }
                out.push(bytes[index]);
                index += 1;
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Clone, Debug)]
struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }
}

async fn spawn_server<F>(handler: F) -> (String, Arc<Mutex<Vec<HttpRequest>>>)
where
    F: Fn(HttpRequest) -> HttpResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_for_task = log.clone();
    let handler: Arc<dyn Fn(HttpRequest) -> HttpResponse + Send + Sync> = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let handler = handler.clone();
            let log = log_for_task.clone();
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 4096];
                let header_end = loop {
                    if let Some(position) =
                        buffer.windows(4).position(|window| window == b"\r\n\r\n")
                    {
                        break position;
                    }
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                    }
                    if buffer.len() > 4 * 1024 * 1024 {
                        return;
                    }
                };
                let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
                let mut lines = head.split("\r\n");
                let Some(request_line) = lines.next() else {
                    return;
                };
                let mut parts = request_line.split_whitespace();
                let Some(method) = parts.next() else {
                    return;
                };
                let Some(target) = parts.next() else {
                    return;
                };
                let mut headers = HashMap::new();
                for line in lines {
                    if let Some((name, value)) = line.split_once(':') {
                        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
                    }
                }
                let content_length = headers
                    .get("content-length")
                    .and_then(|value| value.parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body = buffer[header_end + 4..].to_vec();
                while body.len() < content_length {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => body.extend_from_slice(&chunk[..read]),
                    }
                }
                body.truncate(content_length);
                let path = target.split('?').next().unwrap_or(target).to_string();
                let request = HttpRequest {
                    method: method.to_string(),
                    path,
                    target: target.to_string(),
                    headers,
                    body,
                };
                log.lock().unwrap().push(request.clone());
                let response = handler(request);
                let reason = match response.status {
                    200 => "OK",
                    201 => "Created",
                    404 => "Not Found",
                    500 => "Internal Server Error",
                    _ => "Status",
                };
                let mut out = format!(
                    "HTTP/1.1 {} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    response.status,
                    response.body.len()
                );
                for (name, value) in &response.headers {
                    out.push_str(&format!("{name}: {value}\r\n"));
                }
                out.push_str("\r\n");
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.write_all(&response.body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (address, log)
}

fn daemon_docker_error(status: u16, message: &str) -> HttpResponse {
    HttpResponse::new(
        status,
        serde_json::to_vec(&serde_json::json!({
            "message": message,
            "errors": [{"code": "UNKNOWN", "message": message}]
        }))
        .unwrap(),
    )
    .header("Content-Type", "application/json")
}

fn daemon_save_tar(fixture: &FixtureImage, temp: &Path) -> Vec<u8> {
    let archive_path = temp.join("daemon-save.tar");
    fixture
        .write_docker_archive(&archive_path, &["alpine:latest"])
        .unwrap();
    std::fs::read(&archive_path).unwrap()
}

#[tokio::test]
async fn docker_daemon_source_inspect_copy_and_errors() {
    let fixture = FixtureImage::single("latest", b"daemon-cli-source", false);
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let save_tar = daemon_save_tar(&fixture, temp.path());
    let save_tar_for_handler = save_tar.clone();
    let (address, log) = spawn_server(move |request| {
        if request.path == "/_ping" {
            return HttpResponse::new(200, Vec::new()).header("Api-Version", "1.47");
        }
        if request.path == "/v1.47/images/get" || request.path == "/images/get" {
            let names = request.query().get("names").cloned().unwrap_or_default();
            if names.contains("missing") {
                return daemon_docker_error(404, &format!("No such image: {names}"));
            }
            return HttpResponse::new(200, save_tar_for_handler.clone())
                .header("Content-Type", "application/x-tar");
        }
        daemon_docker_error(404, "page not found")
    })
    .await;
    let daemon_host = format!("http://{address}");

    // copy docker-daemon: -> dir:
    let destination = temp.path().join("dir-out");
    let output = run_scry(
        home.path(),
        strings(&[
            "--insecure-policy",
            "copy",
            "--src-daemon-host",
            &daemon_host,
            "docker-daemon:alpine:latest",
            &format!("dir:{}", destination.display()),
        ]),
    )
    .await;
    assert_success(&output);
    assert!(destination.join("manifest.json").is_file());
    assert!(destination.join("version").is_file());
    let dest_manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(destination.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(dest_manifest["schemaVersion"], 2);

    let save_requests: Vec<HttpRequest> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|request| request.path.ends_with("/images/get"))
        .cloned()
        .collect();
    assert!(!save_requests.is_empty());
    assert_eq!(
        save_requests[0].query().get("names").map(String::as_str),
        Some("alpine:latest")
    );

    // inspect docker-daemon: by tag
    let output = run_scry(
        home.path(),
        strings(&[
            "--insecure-policy",
            "inspect",
            "--daemon-host",
            &daemon_host,
            "docker-daemon:alpine:latest",
        ]),
    )
    .await;
    assert_success(&output);
    let inspect: serde_json::Value = serde_json::from_str(&stdout_text(&output)).unwrap();
    assert_eq!(inspect["Architecture"], "amd64");
    assert_eq!(inspect["Os"], "linux");

    // inspect docker-daemon: by image ID
    let id_reference = format!("docker-daemon:{}", fixture.config_digest);
    let output = run_scry(
        home.path(),
        strings(&[
            "--insecure-policy",
            "inspect",
            "--daemon-host",
            &daemon_host,
            &id_reference,
        ]),
    )
    .await;
    assert_success(&output);
    let inspect: serde_json::Value = serde_json::from_str(&stdout_text(&output)).unwrap();
    assert_eq!(inspect["Architecture"], "amd64");
    let id_requests: Vec<HttpRequest> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|request| request.path.ends_with("/images/get"))
        .cloned()
        .collect();
    assert!(
        id_requests
            .iter()
            .any(|request| request.query().get("names").map(String::as_str)
                == Some(fixture.config_digest.as_str())),
        "expected image ID lookup request"
    );

    // Error path from the daemon
    let output = run_scry(
        home.path(),
        strings(&[
            "--insecure-policy",
            "inspect",
            "--daemon-host",
            &daemon_host,
            "docker-daemon:missing:tag",
        ]),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    let stderr = stderr_text(&output);
    assert!(
        stderr.contains("No such image: missing:tag"),
        "stderr:\n{stderr}"
    );

    // list-tags is not supported for docker-daemon:
    let output = run_scry(
        home.path(),
        strings(&[
            "--insecure-policy",
            "list-tags",
            "docker-daemon:alpine:latest",
        ]),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    let stderr = stderr_text(&output);
    assert!(
        stderr.contains("unsupported transport 'docker-daemon' for tag listing"),
        "stderr:\n{stderr}"
    );
}

#[tokio::test]
async fn docker_daemon_destination_copy_and_load_error() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let fixture = FixtureImage::single("latest", b"daemon-cli-dest", false);
    let source_dir = temp.path().join("source");
    fixture.write_dir(&source_dir).unwrap();

    let captured: Arc<Mutex<Vec<HttpRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_for_handler = captured.clone();
    let (address, _log) = spawn_server(move |request| {
        if request.path == "/images/load" {
            captured_for_handler.lock().unwrap().push(request);
            return HttpResponse::new(
                200,
                b"{\"stream\":\"Loaded image: example.com/repo:tag\\n\"}\n".to_vec(),
            )
            .header("Content-Type", "application/json");
        }
        daemon_docker_error(404, "page not found")
    })
    .await;
    let daemon_host = format!("http://{address}");
    let output = run_scry(
        home.path(),
        strings(&[
            "--insecure-policy",
            "copy",
            "--dest-daemon-host",
            &daemon_host,
            &format!("dir:{}", source_dir.display()),
            "docker-daemon:example.com/repo:tag",
        ]),
    )
    .await;
    assert_success(&output);
    let requests = captured.lock().unwrap().clone();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/images/load");
    assert_eq!(request.query().get("quiet").map(String::as_str), Some("1"));
    assert_eq!(request.header("content-type"), Some("application/x-tar"));

    let uploaded = temp.path().join("uploaded.tar");
    std::fs::write(&uploaded, &request.body).unwrap();
    let entries = read_tar_files(&uploaded).unwrap();
    let manifest: serde_json::Value =
        serde_json::from_slice(entries.get("manifest.json").unwrap()).unwrap();
    let items = manifest.as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(
        items[0]["RepoTags"],
        serde_json::json!(["example.com/repo:tag"])
    );
    assert!(entries.contains_key(&format!(
        "{}.json",
        fixture.config_digest.trim_start_matches("sha256:")
    )));
    let (diff_id, _) = fixture.uncompressed_layers().into_iter().next().unwrap();
    assert!(entries.contains_key(&format!("{}.tar", diff_id.trim_start_matches("sha256:"))));

    // Daemon-reported load error is surfaced by the CLI.
    let (error_address, _) = spawn_server(|request| {
        if request.path == "/images/load" {
            return HttpResponse::new(
                200,
                b"{\"errorDetail\":{\"message\":\"boom-load\"},\"error\":\"boom-load\"}\n".to_vec(),
            );
        }
        daemon_docker_error(404, "page not found")
    })
    .await;
    let output = run_scry(
        home.path(),
        strings(&[
            "--insecure-policy",
            "copy",
            "--dest-daemon-host",
            &format!("http://{error_address}"),
            &format!("dir:{}", source_dir.display()),
            "docker-daemon:example.com/repo:tag",
        ]),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    let stderr = stderr_text(&output);
    assert!(
        stderr.contains("docker engine reported") && stderr.contains("boom-load"),
        "stderr:\n{stderr}"
    );
}

#[tokio::test]
async fn docker_daemon_cert_dir_and_tls_verify_flags_reach_transport() {
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let cert_dir = temp.path().join("empty-certs");
    std::fs::create_dir_all(&cert_dir).unwrap();

    // With verification enabled and an empty cert dir, the daemon client tries
    // to read ca.pem: this proves --daemon-host/--cert-dir are wired.
    let output = run_scry(
        home.path(),
        strings(&[
            "--insecure-policy",
            "inspect",
            "--daemon-host",
            "tcp://127.0.0.1:1",
            "--cert-dir",
            &cert_dir.display().to_string(),
            "docker-daemon:alpine:latest",
        ]),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    let stderr = stderr_text(&output);
    assert!(stderr.contains("reading CA file"), "stderr:\n{stderr}");

    // --tls-verify=false skips ca.pem loading and proceeds to the client
    // certificate, proving the TLS-verify flag reaches the daemon transport.
    let output = run_scry(
        home.path(),
        strings(&[
            "--insecure-policy",
            "inspect",
            "--daemon-host",
            "tcp://127.0.0.1:1",
            "--cert-dir",
            &cert_dir.display().to_string(),
            "--tls-verify=false",
            "docker-daemon:alpine:latest",
        ]),
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    let stderr = stderr_text(&output);
    assert!(
        stderr.contains("loading X509 key pair") && stderr.contains("cert.pem"),
        "stderr:\n{stderr}"
    );
}

const SKOPEO_SIF_FIXTURE: &str =
    "/home/sshine/Projects/nursery/skopeo/systemtest/testdata/busybox_latest.sif";

#[tokio::test]
async fn sif_cli_inspect_copy_and_errors() {
    let path = Path::new(SKOPEO_SIF_FIXTURE);
    if !path.is_file() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let sif_spec = format!("sif:{}", path.display());

    let output = run_scry(
        home.path(),
        vec![
            "--insecure-policy".to_string(),
            "inspect".to_string(),
            sif_spec.clone(),
        ],
    )
    .await;
    if !output.status.success() && stderr_text(&output).to_lowercase().contains("unsquashfs") {
        eprintln!("skipping SIF CLI test: unsquashfs unavailable");
        return;
    }
    assert_success(&output);
    let inspect: serde_json::Value = serde_json::from_str(&stdout_text(&output)).unwrap();
    assert_eq!(inspect["Architecture"], "amd64");
    assert_eq!(inspect["Os"], "linux");

    let destination = temp.path().join("sif-dir-out");
    let output = run_scry(
        home.path(),
        vec![
            "--insecure-policy".to_string(),
            "copy".to_string(),
            sif_spec.clone(),
            format!("dir:{}", destination.display()),
        ],
    )
    .await;
    assert_success(&output);
    assert!(destination.join("manifest.json").is_file());
    let output = run_scry(
        home.path(),
        vec![
            "--insecure-policy".to_string(),
            "inspect".to_string(),
            format!("dir:{}", destination.display()),
        ],
    )
    .await;
    assert_success(&output);
    let inspect: serde_json::Value = serde_json::from_str(&stdout_text(&output)).unwrap();
    assert_eq!(inspect["Architecture"], "amd64");

    let out_sif = temp.path().join("out.sif");
    let output = run_scry(
        home.path(),
        vec![
            "--insecure-policy".to_string(),
            "copy".to_string(),
            format!("dir:{}", destination.display()),
            format!("sif:{}", out_sif.display()),
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    let stderr = stderr_text(&output);
    assert!(
        stderr.contains("only be read from, not written to"),
        "stderr:\n{stderr}"
    );

    let output = run_scry(
        home.path(),
        vec![
            "--insecure-policy".to_string(),
            "delete".to_string(),
            sif_spec,
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(1));
    let stderr = stderr_text(&output);
    assert!(
        stderr.contains("Deleting images not implemented for sif"),
        "stderr:\n{stderr}"
    );
}
