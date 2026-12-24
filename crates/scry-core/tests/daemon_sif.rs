#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use scry_core::copy::{CopyOptions, copy_image};
use scry_core::digest::Digest;
use scry_core::error::Error;
use scry_core::manifest::{
    DOCKER_V2_CONFIG_MEDIA_TYPE, DOCKER_V2_LAYER_UNCOMPRESSED_MEDIA_TYPE,
    DOCKER_V2_MANIFEST_MEDIA_TYPE, ImageConfig, OCI_LAYER_TAR_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPE,
};
use scry_core::reference::{ImageReference, ReferenceSpec};
use scry_core::transport::{self, SystemContext};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};

// ---------------------------------------------------------------------------
// Tiny HTTP/1.1 server over TCP or Unix sockets
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct HttpRequest {
    method: String,
    target: String,
    path: String,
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
        let url = reqwest::Url::parse(&format!("http://dummy{}", self.target)).unwrap();
        url.query_pairs().into_owned().collect()
    }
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

async fn handle_connection<S>(
    mut stream: S,
    handler: Arc<dyn Fn(HttpRequest) -> HttpResponse + Send + Sync>,
    log: Arc<Mutex<Vec<HttpRequest>>>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(position) = find_bytes(&buffer, b"\r\n\r\n") {
            break position;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
        }
        if buffer.len() > 1024 * 1024 {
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
        target: target.to_string(),
        path,
        headers,
        body,
    };
    log.lock().unwrap().push(request.clone());
    let response = handler(request);
    let reason = match response.status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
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
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn spawn_unix_server<F>(path: &Path, handler: F) -> Arc<Mutex<Vec<HttpRequest>>>
where
    F: Fn(HttpRequest) -> HttpResponse + Send + Sync + 'static,
{
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_for_task = log.clone();
    let handler: Arc<dyn Fn(HttpRequest) -> HttpResponse + Send + Sync> = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let handler = handler.clone();
            let log = log_for_task.clone();
            tokio::spawn(async move {
                handle_connection(stream, handler, log).await;
            });
        }
    });
    log
}

async fn spawn_tcp_server<F>(handler: F) -> (String, Arc<Mutex<Vec<HttpRequest>>>)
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
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let handler = handler.clone();
            let log = log_for_task.clone();
            tokio::spawn(async move {
                handle_connection(stream, handler, log).await;
            });
        }
    });
    (address, log)
}

// ---------------------------------------------------------------------------
// Docker archive / daemon fixtures
// ---------------------------------------------------------------------------

fn write_tar_entry(builder: &mut tar::Builder<Vec<u8>>, name: &str, data: &[u8]) {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_size(data.len() as u64);
    builder.append_data(&mut header, name, data).unwrap();
}

fn make_layer_tar() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    write_tar_entry(&mut builder, "hello.txt", b"hello from fixture\n");
    builder.into_inner().unwrap()
}

struct DockerSaveFixture {
    tar: Vec<u8>,
    config_digest: Digest,
    config: Vec<u8>,
    layer_digest: Digest,
    layer: Vec<u8>,
}

fn make_docker_save_fixture() -> DockerSaveFixture {
    let layer = make_layer_tar();
    let layer_digest = Digest::from_bytes(&layer);
    let config_value = serde_json::json!({
        "architecture": "amd64",
        "os": "linux",
        "config": {"Cmd": ["/bin/sh"]},
        "rootfs": {"type": "layers", "diff_ids": [layer_digest.to_string()]},
        "history": [{"created_by": "fixture", "empty_layer": false}]
    });
    let config = serde_json::to_vec(&config_value).unwrap();
    let config_digest = Digest::from_bytes(&config);
    let manifest_item = serde_json::json!([{
        "Config": format!("{}.json", config_digest.hex()),
        "RepoTags": ["alpine:latest"],
        "Layers": [format!("{}.tar", layer_digest.hex())]
    }]);
    let manifest_json = serde_json::to_vec(&manifest_item).unwrap();
    let mut builder = tar::Builder::new(Vec::new());
    write_tar_entry(
        &mut builder,
        &format!("{}.json", config_digest.hex()),
        &config,
    );
    write_tar_entry(&mut builder, &format!("{}.tar", layer_digest.hex()), &layer);
    write_tar_entry(&mut builder, "manifest.json", &manifest_json);
    let tar = builder.into_inner().unwrap();
    DockerSaveFixture {
        tar,
        config_digest,
        config,
        layer_digest,
        layer,
    }
}

fn write_dir_image(dir: &Path) -> (Digest, Digest) {
    let layer = make_layer_tar();
    let layer_digest = Digest::from_bytes(&layer);
    let config_value = serde_json::json!({
        "architecture": "amd64",
        "os": "linux",
        "config": {"Cmd": ["/bin/sh"]},
        "rootfs": {"type": "layers", "diff_ids": [layer_digest.to_string()]},
        "history": [{"created_by": "fixture", "empty_layer": false}]
    });
    let config = serde_json::to_vec(&config_value).unwrap();
    let config_digest = Digest::from_bytes(&config);
    let manifest_value = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": DOCKER_V2_MANIFEST_MEDIA_TYPE,
        "config": {
            "mediaType": DOCKER_V2_CONFIG_MEDIA_TYPE,
            "size": config.len(),
            "digest": config_digest.to_string()
        },
        "layers": [{
            "mediaType": DOCKER_V2_LAYER_UNCOMPRESSED_MEDIA_TYPE,
            "size": layer.len(),
            "digest": layer_digest.to_string()
        }]
    });
    let manifest = serde_json::to_vec(&manifest_value).unwrap();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("manifest.json"), manifest).unwrap();
    std::fs::write(dir.join(config_digest.hex()), &config).unwrap();
    std::fs::write(dir.join(layer_digest.hex()), &layer).unwrap();
    std::fs::write(dir.join("version"), "Directory Transport Version: 1.1\n").unwrap();
    (config_digest, layer_digest)
}

// ---------------------------------------------------------------------------
// docker-daemon tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn docker_daemon_source_over_unix_socket() {
    let fixture = make_docker_save_fixture();
    let tar = fixture.tar.clone();
    let temp = tempfile::tempdir().unwrap();
    let socket_path: PathBuf = temp.path().join("docker.sock");
    let log = spawn_unix_server(&socket_path, move |request| {
        if request.path == "/_ping" {
            return HttpResponse::new(200, Vec::new()).header("Api-Version", "1.47");
        }
        if request.path == "/v1.47/images/get" || request.path == "/images/get" {
            return HttpResponse::new(200, tar.clone()).header("Content-Type", "application/x-tar");
        }
        HttpResponse::new(404, br#"{"message":"not found"}"#.to_vec())
            .header("Content-Type", "application/json")
    })
    .await;

    let sys = SystemContext {
        docker_daemon_host: Some(format!("unix://{}", socket_path.display())),
        ..SystemContext::default()
    };
    let source = transport::open_source_from_str("docker-daemon:alpine:latest", &sys).unwrap();
    let manifest = source.manifest().await.unwrap();
    assert_eq!(manifest.media_type, DOCKER_V2_MANIFEST_MEDIA_TYPE);
    let parsed = manifest.as_image_manifest().unwrap();
    assert_eq!(parsed.config.digest, fixture.config_digest);
    assert_eq!(parsed.layers[0].digest, fixture.layer_digest);
    assert_eq!(
        source.blob(&fixture.config_digest).await.unwrap(),
        fixture.config
    );
    assert_eq!(
        source.blob(&fixture.layer_digest).await.unwrap(),
        fixture.layer
    );

    let requests = log.lock().unwrap().clone();
    let save_requests: Vec<&HttpRequest> = requests
        .iter()
        .filter(|request| request.path.ends_with("/images/get"))
        .collect();
    assert_eq!(save_requests.len(), 1);
    assert_eq!(
        save_requests[0].query().get("names").map(String::as_str),
        Some("alpine:latest")
    );

    // Image ID lookup sends the sha256 image ID as the `names` parameter.
    let id_spec = format!("docker-daemon:{}", fixture.config_digest);
    let id_source = transport::open_source_from_str(&id_spec, &sys).unwrap();
    id_source.manifest().await.unwrap();
    let requests = log.lock().unwrap().clone();
    let id_request = requests
        .iter()
        .rev()
        .find(|request| request.path.ends_with("/images/get"))
        .unwrap();
    let expected_id = fixture.config_digest.to_string();
    assert_eq!(
        id_request.query().get("names").map(String::as_str),
        Some(expected_id.as_str())
    );
}

#[tokio::test]
async fn docker_daemon_source_unversioned_fallback() {
    let fixture = make_docker_save_fixture();
    let tar = fixture.tar.clone();
    let temp = tempfile::tempdir().unwrap();
    let socket_path = temp.path().join("docker.sock");
    let log = spawn_unix_server(&socket_path, move |request| {
        if request.path == "/_ping" {
            return HttpResponse::new(404, Vec::new());
        }
        if request.path == "/images/get" {
            return HttpResponse::new(200, tar.clone());
        }
        HttpResponse::new(404, Vec::new())
    })
    .await;
    let sys = SystemContext {
        docker_daemon_host: Some(format!("unix://{}", socket_path.display())),
        ..SystemContext::default()
    };
    let source = transport::open_source_from_str("docker-daemon:alpine:latest", &sys).unwrap();
    source.manifest().await.unwrap();
    let requests = log.lock().unwrap().clone();
    assert!(requests.iter().any(|request| request.path == "/images/get"));
}

#[tokio::test]
async fn docker_daemon_destination_loads_docker_save_tar() {
    let captured: Arc<Mutex<Vec<HttpRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_for_handler = captured.clone();
    let (address, _log) = spawn_tcp_server(move |request| {
        if request.path == "/images/load" {
            captured_for_handler.lock().unwrap().push(request.clone());
            return HttpResponse::new(
                200,
                b"{\"stream\":\"Loaded image: example.com/repo:tag\\n\"}\n".to_vec(),
            )
            .header("Content-Type", "application/json");
        }
        // No Api-Version header, so the client falls back to unversioned paths.
        HttpResponse::new(404, Vec::new())
    })
    .await;

    let temp = tempfile::tempdir().unwrap();
    let source_dir = temp.path().join("source");
    let (config_digest, layer_digest) = write_dir_image(&source_dir);

    let sys = SystemContext {
        docker_daemon_host: Some(format!("http://{address}")),
        ..SystemContext::default()
    };
    let source =
        transport::open_source_from_str(&format!("dir:{}", source_dir.display()), &sys).unwrap();
    let mut destination =
        transport::open_destination_from_str("docker-daemon:example.com/repo:tag", &sys).unwrap();
    let result = copy_image(
        source.as_ref(),
        destination.as_mut(),
        &CopyOptions::default(),
    )
    .await
    .unwrap();
    assert!(!result.manifest_bytes.is_empty());

    let requests = captured.lock().unwrap().clone();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/images/load");
    assert_eq!(request.query().get("quiet").map(String::as_str), Some("1"));
    assert_eq!(request.header("content-type"), Some("application/x-tar"));

    let mut archive = tar::Archive::new(std::io::Cursor::new(request.body.clone()));
    let mut entries = HashMap::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_string_lossy().replace('\\', "/");
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        entries.insert(path, data);
    }
    let manifest_bytes = entries
        .get("manifest.json")
        .expect("manifest.json in load tar");
    let manifest: serde_json::Value = serde_json::from_slice(manifest_bytes).unwrap();
    let items = manifest.as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(
        items[0]["RepoTags"],
        serde_json::json!(["example.com/repo:tag"])
    );
    assert!(entries.contains_key(&format!("{}.json", config_digest.hex())));
    assert!(entries.contains_key(&format!("{}.tar", layer_digest.hex())));
}

#[tokio::test]
async fn docker_daemon_destination_reports_load_errors() {
    let (address, _log) = spawn_tcp_server(|request| {
        if request.path == "/images/load" {
            return HttpResponse::new(
                200,
                b"{\"errorDetail\":{\"message\":\"boom\"},\"error\":\"boom\"}\n".to_vec(),
            );
        }
        HttpResponse::new(404, Vec::new())
    })
    .await;
    let temp = tempfile::tempdir().unwrap();
    let source_dir = temp.path().join("source");
    write_dir_image(&source_dir);
    let sys = SystemContext {
        docker_daemon_host: Some(format!("http://{address}")),
        ..SystemContext::default()
    };
    let source =
        transport::open_source_from_str(&format!("dir:{}", source_dir.display()), &sys).unwrap();
    let mut destination =
        transport::open_destination_from_str("docker-daemon:example.com/repo:tag", &sys).unwrap();
    let error = copy_image(
        source.as_ref(),
        destination.as_mut(),
        &CopyOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(
        error.to_string().contains("docker engine reported") && error.to_string().contains("boom"),
        "unexpected error: {error}"
    );
}

#[tokio::test]
async fn docker_daemon_reference_and_destination_validation() {
    let sys = SystemContext::default();
    assert!(matches!(
        ImageReference::parse("docker-daemon:alpine:latest")
            .unwrap()
            .spec(),
        ReferenceSpec::DockerDaemon { .. }
    ));
    assert!(ImageReference::parse("docker-daemon:alpine").is_err());
    assert!(ImageReference::parse("docker-daemon:alpine:tag@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_err());

    let digest = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
    assert!(ImageReference::parse(&format!("docker-daemon:{digest}")).is_ok());
    let error = transport::open_destination_from_str(&format!("docker-daemon:{digest}"), &sys)
        .err()
        .expect("id destinations are rejected");
    assert!(
        error
            .to_string()
            .contains("a destination must be a name:tag"),
        "unexpected error: {error}"
    );
    let error = transport::open_destination_from_str(
        &format!("docker-daemon:example.com/repo@{digest}"),
        &sys,
    )
    .err()
    .expect("digest destinations are rejected");
    assert!(
        error
            .to_string()
            .contains("a destination must be a name:tag"),
        "unexpected error: {error}"
    );
    assert!(
        transport::open_destination_from_str("docker-daemon:example.com/repo:tag", &sys).is_ok()
    );
}

// ---------------------------------------------------------------------------
// SIF tests
// ---------------------------------------------------------------------------

const SKOPEO_SIF_FIXTURE: &str =
    "/home/sshine/Projects/nursery/skopeo/systemtest/testdata/busybox_latest.sif";

#[tokio::test]
async fn sif_source_reads_skopeo_fixture() {
    let path = Path::new(SKOPEO_SIF_FIXTURE);
    if !path.is_file() {
        return;
    }
    let sys = SystemContext::default();
    let source = match transport::open_source_from_str(&format!("sif:{}", path.display()), &sys) {
        Ok(source) => source,
        Err(error) => {
            // If unsquashfs is unavailable in this environment, skip rather
            // than failing the rest of the test suite.
            if error.to_string().contains("unsquashfs") {
                eprintln!("skipping SIF fixture test: {error}");
                return;
            }
            panic!("opening SIF fixture failed: {error}");
        }
    };
    let manifest = source.manifest().await.unwrap();
    assert_eq!(manifest.media_type, OCI_MANIFEST_MEDIA_TYPE);
    let parsed = manifest.as_image_manifest().unwrap();
    let config_bytes = source.blob(&parsed.config.digest).await.unwrap();
    let config = ImageConfig::parse(&config_bytes).unwrap();
    assert_eq!(config.architecture, "amd64");
    assert_eq!(config.os, "linux");
    assert_eq!(parsed.layers.len(), 1);
    assert_eq!(parsed.layers[0].media_type, OCI_LAYER_TAR_MEDIA_TYPE);
    let layer = source.blob(&parsed.layers[0].digest).await.unwrap();
    assert_eq!(layer.len() as i64, parsed.layers[0].size);
    assert!(!layer.is_empty());
    let diff_ids = config.diff_ids();
    assert_eq!(diff_ids.len(), 1);
    assert_eq!(diff_ids[0], parsed.layers[0].digest);
    // The layer is a valid tar archive containing busybox.
    let mut archive = tar::Archive::new(std::io::Cursor::new(layer));
    let names: Vec<String> = archive
        .entries()
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path().unwrap().to_string_lossy().replace('\\', "/"))
        .collect();
    assert!(names.iter().any(|name| name.contains("busybox")));

    // Copying the SIF image to a local dir layout works end to end.
    let out = tempfile::tempdir().unwrap();
    let dir_path = out.path().join("image");
    let mut destination =
        transport::open_destination_from_str(&format!("dir:{}", dir_path.display()), &sys).unwrap();
    copy_image(
        source.as_ref(),
        destination.as_mut(),
        &CopyOptions::default(),
    )
    .await
    .unwrap();
    let reopened =
        transport::open_source_from_str(&format!("dir:{}", dir_path.display()), &sys).unwrap();
    let copied_manifest = reopened.manifest().await.unwrap();
    let copied_config = ImageConfig::parse(
        &reopened
            .blob(&copied_manifest.as_image_manifest().unwrap().config.digest)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(copied_config.architecture, "amd64");
}

#[tokio::test]
async fn sif_errors_and_unsupported_destination() {
    let temp = tempfile::tempdir().unwrap();
    let sys = SystemContext::default();

    let missing = temp.path().join("missing.sif");
    let error = transport::open_source_from_str(&format!("sif:{}", missing.display()), &sys)
        .err()
        .expect("missing SIF must fail");
    assert!(error.to_string().contains("loading SIF file"));
    assert!(error.to_string().contains("no such file or directory"));

    let invalid = temp.path().join("invalid.sif");
    std::fs::write(&invalid, vec![0u8; 256]).unwrap();
    let error = transport::open_source_from_str(&format!("sif:{}", invalid.display()), &sys)
        .err()
        .expect("invalid SIF must fail");
    assert!(
        error.to_string().contains("invalid SIF magic"),
        "error: {error}"
    );

    let valid_path = temp.path().join("out.sif");
    let error =
        transport::open_destination_from_str(&format!("sif:{}", valid_path.display()), &sys)
            .err()
            .expect("sif destination must fail");
    assert!(
        error
            .to_string()
            .contains("only be read from, not written to"),
        "unexpected error: {error}"
    );
    assert!(matches!(error, Error::Unsupported(_)));

    let error = transport::delete_image(
        &ImageReference::parse(&format!("sif:{}", valid_path.display())).unwrap(),
        &sys,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("Deleting images not implemented for sif")
    );
}

#[test]
fn sif_reference_spec_parse() {
    let reference = ImageReference::parse("sif:/tmp/example.sif").unwrap();
    assert_eq!(
        reference.spec(),
        &ReferenceSpec::Sif {
            path: PathBuf::from("/tmp/example.sif")
        }
    );
    assert_eq!(reference.canonical_string(), "sif:/tmp/example.sif");
    assert!(ImageReference::parse("sif:").is_err());
}
