#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use scry_core::digest::Digest;
use scry_core::manifest::{
    OCI_CONFIG_MEDIA_TYPE, OCI_LAYER_TAR_MEDIA_TYPE, OCI_MANIFEST_MEDIA_TYPE,
};
use scry_core::signing::ImageSignature;
use scry_core::signing::gpg::{KeyRing, generate_gpg_keypair, sign_manifest_with_keyring};
use scry_core::sync::{SyncEndpointOptions, SyncOptions, sync_images, sync_images_collect};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// ---------------------------------------------------------------------------
// Minimal raw HTTP/1.1 test server
// ---------------------------------------------------------------------------

#[allow(dead_code)]
#[derive(Clone, Debug)]
struct TestRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Clone, Debug)]
struct TestResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl TestResponse {
    fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    fn json(status: u16, value: serde_json::Value) -> Self {
        Self::new(status, serde_json::to_vec(&value).unwrap())
            .header("Content-Type", "application/json")
    }

    fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }
}

async fn spawn_server<F>(handler: F) -> (String, Arc<Mutex<Vec<TestRequest>>>)
where
    F: Fn(TestRequest) -> TestResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let requests_for_task = requests.clone();
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let handler = handler.clone();
            let requests = requests_for_task.clone();
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 4096];
                let first = match stream.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(read) => read,
                };
                if !chunk[0].is_ascii_alphabetic() {
                    return;
                }
                buffer.extend_from_slice(&chunk[..first]);
                let header_end = loop {
                    if let Some(position) = find_bytes(&buffer, b"\r\n\r\n") {
                        break position;
                    }
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                    }
                    if buffer.len() > 128 * 1024 {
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
                let Some(path) = parts.next() else {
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
                let request = TestRequest {
                    method: method.to_string(),
                    path: path.to_string(),
                    headers,
                    body,
                };
                requests.lock().unwrap().push(request.clone());
                let response = handler(request);
                let reason = match response.status {
                    200 => "OK",
                    201 => "Created",
                    202 => "Accepted",
                    404 => "Not Found",
                    500 => "Internal Server Error",
                    _ => "Status",
                };
                let mut response_head = format!(
                    "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    response.status,
                    reason,
                    response.body.len()
                );
                for (name, value) in &response.headers {
                    response_head.push_str(&format!("{name}: {value}\r\n"));
                }
                response_head.push_str("\r\n");
                let _ = stream.write_all(response_head.as_bytes()).await;
                let _ = stream.write_all(&response.body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (format!("127.0.0.1:{port}"), requests)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn write_dir_image(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("manifest.json"), b"{}").unwrap();
}

fn base_options() -> SyncOptions {
    SyncOptions {
        // Keep non-policy tests independent of the host's policy.json.
        insecure_policy: true,
        ..SyncOptions::default()
    }
}

// ---------------------------------------------------------------------------
// Validation and transport checks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn validates_transports_and_endpoint_options() {
    let dir = tempfile::tempdir().unwrap();

    let mut options = base_options();
    options.source = dir.path().display().to_string();
    options.destination = dir.path().join("dest").display().to_string();
    let error = sync_images(&options).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("a source transport must be specified")
    );

    options.src_transport = "bogus".to_string();
    let error = sync_images(&options).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("is not a valid source transport")
    );

    options.src_transport = "docker".to_string();
    let error = sync_images(&options).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("a destination transport must be specified")
    );

    options.dest_transport = "bogus".to_string();
    let error = sync_images(&options).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("is not a valid destination transport")
    );

    options.src_transport = "dir".to_string();
    options.dest_transport = "dir".to_string();
    let error = sync_images(&options).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("sync from 'dir' to 'dir' not implemented")
    );

    let mut options = base_options();
    options.src_transport = "yaml".to_string();
    options.dest_transport = "dir".to_string();
    options.source = dir.path().join("missing.yaml").display().to_string();
    options.destination = dir.path().join("dest").display().to_string();
    options.src.creds = Some("user:pass".to_string());
    options.src.no_creds = true;
    let error = sync_images(&options).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("creds and no-creds cannot be specified at the same time")
    );
}

// ---------------------------------------------------------------------------
// Dir source discovery and destination path construction
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dir_source_dry_run_paths_scoped_and_append_suffix() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("images");
    write_dir_image(&source.join("busybox:latest"));
    write_dir_image(&source.join("quay.io/libpod/foo:1"));

    let mut options = base_options();
    options.src_transport = "dir".to_string();
    options.dest_transport = "docker".to_string();
    options.source = source.display().to_string();
    options.destination = "registry.example.com/out".to_string();
    options.dry_run = true;
    options.append_suffix = "-mirror".to_string();

    // Unscoped: destination uses only the final path component plus suffix.
    let result = sync_images(&options).await.unwrap();
    assert_eq!(result.images_number, 2);
    assert_eq!(result.sources_number, 1);
    assert!(result.errors.is_empty());
    assert!(
        result
            .messages
            .iter()
            .any(|message| message.contains("Would have copied image ref"))
    );
    assert!(
        result
            .messages
            .iter()
            .any(|message| message.contains("Would have synced 2 images from 1 sources"))
    );
    assert!(
        result.messages.iter().any(|message| {
            message.contains(&format!(
                "from=dir:{}/busybox:latest to=docker://registry.example.com/out/busybox:latest-mirror",
                source.display()
            ))
        }),
        "messages: {:#?}",
        result.messages
    );
    assert!(
        result.messages.iter().any(|message| {
            message.contains("to=docker://registry.example.com/out/foo:1-mirror")
        }),
        "messages: {:#?}",
        result.messages
    );

    // Scoped: full source path (minus the base directory) is preserved.
    options.scoped = true;
    let result = sync_images(&options).await.unwrap();
    assert_eq!(result.images_number, 2);
    assert!(
        result.messages.iter().any(|message| {
            message.contains("to=docker://registry.example.com/out/quay.io/libpod/foo:1-mirror")
        }),
        "messages: {:#?}",
        result.messages
    );
}

#[tokio::test]
async fn dir_destination_refuses_to_overwrite_and_creates_directory() {
    let dir = tempfile::tempdir().unwrap();
    let yaml_path = dir.path().join("sync.yaml");
    std::fs::write(
        &yaml_path,
        "example.com:\n  images:\n    org/img:\n      - v1\n",
    )
    .unwrap();
    let destination = dir.path().join("dest");

    let mut options = base_options();
    options.src_transport = "yaml".to_string();
    options.dest_transport = "dir".to_string();
    options.source = yaml_path.display().to_string();
    options.destination = destination.display().to_string();
    options.dry_run = true;

    let result = sync_images(&options).await.unwrap();
    assert_eq!(result.images_number, 1);
    assert_eq!(result.sources_number, 1);
    // destination dir/<image:tag> is created even for dry runs, matching skopeo.
    assert!(destination.join("img:v1").is_dir());

    let error = sync_images(&options).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("refusing to overwrite destination directory"),
        "unexpected error: {error}"
    );
}

// ---------------------------------------------------------------------------
// YAML source parsing, regex and semver filtering
// ---------------------------------------------------------------------------

#[tokio::test]
async fn yaml_source_supports_images_regex_and_semver() {
    let (host, requests) = spawn_server(|request| match request.path.as_str() {
        "/v2/" => TestResponse::new(200, b"{}".to_vec()),
        "/v2/org/regex/tags/list" => TestResponse::json(
            200,
            serde_json::json!({"name": "org/regex", "tags": ["v1", "v2", "latest"]}),
        ),
        "/v2/org/semver/tags/list" => TestResponse::json(
            200,
            serde_json::json!({
                "name": "org/semver",
                "tags": ["1.1.0", "1.2.0", "1.3.5", "2.0.0", "not-semver", "v2.1.0"]
            }),
        ),
        _ => TestResponse::new(404, b"{}".to_vec()),
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    let yaml_path = dir.path().join("sync.yaml");
    let yaml = format!(
        r#"
{host}:
  tls-verify: false
  images:
    org/img:
      - v1
      - sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
  images-by-tag-regex:
    org/regex: "^v[0-9]+$"
  images-by-semver:
    org/semver: ">= 1.2.0"
"#
    );
    std::fs::write(&yaml_path, yaml).unwrap();

    let mut options = base_options();
    options.src_transport = "yaml".to_string();
    options.dest_transport = "docker".to_string();
    options.source = yaml_path.display().to_string();
    options.destination = "mirror.example.com/repo".to_string();
    options.dry_run = true;

    let result = sync_images(&options).await.unwrap();
    // images: 2 explicit; regex: v1,v2 (2); semver: 1.2.0,1.3.5,2.0.0,v2.1.0 (4)
    assert_eq!(result.images_number, 8, "messages: {:#?}", result.messages);
    assert_eq!(result.sources_number, 3);
    assert!(result.errors.is_empty());
    assert!(
        result
            .messages
            .iter()
            .any(|message| message.contains("Would have synced 8 images from 3 sources"))
    );
    // The digest reference keeps its @sha256 form in the destination path.
    assert!(
        result
            .messages
            .iter()
            .any(|message| { message.contains("to=docker://mirror.example.com/repo/img@sha256:") }),
        "messages: {:#?}",
        result.messages
    );
    // Tag listing requests were made for the regex and semver repos only.
    let requested_paths: Vec<String> = requests
        .lock()
        .unwrap()
        .iter()
        .map(|request| request.path.clone())
        .collect();
    assert!(
        requested_paths
            .iter()
            .any(|path| path == "/v2/org/regex/tags/list")
    );
    assert!(
        requested_paths
            .iter()
            .any(|path| path == "/v2/org/semver/tags/list")
    );
    assert!(
        !requested_paths
            .iter()
            .any(|path| path == "/v2/org/img/tags/list")
    );
}

// ---------------------------------------------------------------------------
// End-to-end docker source -> dir destination copy + keep-going
// ---------------------------------------------------------------------------

fn fake_image() -> (String, Vec<u8>, String, Vec<u8>, String, Vec<u8>) {
    let config = br#"{"architecture":"amd64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":[]}}"#.to_vec();
    let config_digest = Digest::from_bytes(&config);
    let layer = b"layer bytes for sync test".to_vec();
    let layer_digest = Digest::from_bytes(&layer);
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST_MEDIA_TYPE,
        "config": {
            "mediaType": OCI_CONFIG_MEDIA_TYPE,
            "digest": config_digest.to_string(),
            "size": config.len()
        },
        "layers": [{
            "mediaType": OCI_LAYER_TAR_MEDIA_TYPE,
            "digest": layer_digest.to_string(),
            "size": layer.len()
        }]
    }))
    .unwrap();
    let manifest_digest = Digest::from_bytes(&manifest);
    (
        manifest_digest.to_string(),
        manifest,
        config_digest.to_string(),
        config,
        layer_digest.to_string(),
        layer,
    )
}

#[tokio::test]
async fn docker_source_to_dir_copies_image_and_writes_digestfile() {
    let (manifest_digest, manifest, config_digest, config, layer_digest, layer) = fake_image();
    let manifest_for_handler = manifest.clone();
    let config_for_handler = config.clone();
    let layer_for_handler = layer.clone();
    let config_digest_for_handler = config_digest.clone();
    let layer_digest_for_handler = layer_digest.clone();
    let (host, _requests) = spawn_server(move |request| match request.path.as_str() {
        "/v2/" => TestResponse::new(200, b"{}".to_vec()),
        "/v2/org/img/manifests/good" => TestResponse::new(200, manifest_for_handler.clone())
            .header("Content-Type", OCI_MANIFEST_MEDIA_TYPE)
            .header("Docker-Content-Digest", Digest::from_bytes(&manifest_for_handler).to_string()),
        path if path == format!("/v2/org/img/blobs/{config_digest_for_handler}") => {
            TestResponse::new(200, config_for_handler.clone())
        }
        path if path == format!("/v2/org/img/blobs/{layer_digest_for_handler}") => {
            TestResponse::new(200, layer_for_handler.clone())
        }
        _ => TestResponse::json(
            404,
            serde_json::json!({"errors": [{"code": "MANIFEST_UNKNOWN", "message": "manifest unknown"}]}),
        ),
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    let yaml_path = dir.path().join("sync.yaml");
    std::fs::write(
        &yaml_path,
        format!("{host}:\n  tls-verify: false\n  images:\n    org/img:\n      - good\n"),
    )
    .unwrap();
    let destination = dir.path().join("out");
    let digestfile = dir.path().join("digests.txt");

    let mut options = base_options();
    options.src_transport = "yaml".to_string();
    options.dest_transport = "dir".to_string();
    options.source = yaml_path.display().to_string();
    options.destination = destination.display().to_string();
    options.scoped = true;
    options.digestfile = Some(digestfile.clone());

    let result = sync_images(&options).await.unwrap();
    assert_eq!(result.images_number, 1);
    assert_eq!(result.sources_number, 1);
    assert!(result.errors.is_empty());
    assert_eq!(result.digests.len(), 1);
    let (digest, dest_display) = &result.digests[0];
    assert_eq!(digest, &manifest_digest);

    let image_dir = destination.join(&host).join("org").join("img:good");
    assert!(image_dir.join("manifest.json").is_file());
    assert_eq!(
        std::fs::read(image_dir.join("manifest.json")).unwrap(),
        manifest
    );
    assert!(image_dir.join("version").is_file());
    assert!(image_dir.join(&config_digest[7..]).is_file());
    assert!(image_dir.join(&layer_digest[7..]).is_file());
    assert_eq!(dest_display, &format!("dir:{}", image_dir.display()));

    let digest_contents = std::fs::read_to_string(&digestfile).unwrap();
    assert_eq!(
        digest_contents,
        format!("{manifest_digest} dir:{}\n", image_dir.display())
    );
    assert!(result.messages.iter().any(|message| {
        message.contains(&format!(
            "Copying image ref 1/1 from=docker://{host}/org/img:good to=dir:{}",
            image_dir.display()
        ))
    }));
    assert!(
        result
            .messages
            .iter()
            .any(|message| message.contains("Synced 1 images from 1 sources"))
    );
}

#[tokio::test]
async fn keep_going_collects_copy_errors() {
    let (manifest_digest, manifest, config_digest, config, layer_digest, layer) = fake_image();
    let manifest_for_handler = manifest.clone();
    let config_for_handler = config.clone();
    let layer_for_handler = layer.clone();
    let (host, _requests) = spawn_server(move |request| match request.path.as_str() {
        "/v2/" => TestResponse::new(200, b"{}".to_vec()),
        "/v2/org/img/manifests/good" => TestResponse::new(200, manifest_for_handler.clone())
            .header("Content-Type", OCI_MANIFEST_MEDIA_TYPE),
        "/v2/org/img/manifests/bad" => TestResponse::json(
            404,
            serde_json::json!({"errors": [{"code": "MANIFEST_UNKNOWN", "message": "manifest unknown"}]}),
        ),
        path if path == format!("/v2/org/img/blobs/{config_digest}") => {
            TestResponse::new(200, config_for_handler.clone())
        }
        path if path == format!("/v2/org/img/blobs/{layer_digest}") => {
            TestResponse::new(200, layer_for_handler.clone())
        }
        _ => TestResponse::new(404, b"{}".to_vec()),
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    let yaml_path = dir.path().join("sync.yaml");
    std::fs::write(
        &yaml_path,
        format!(
            "{host}:\n  tls-verify: false\n  images:\n    org/img:\n      - good\n      - bad\n"
        ),
    )
    .unwrap();
    let destination = dir.path().join("out");

    let mut options = base_options();
    options.src_transport = "yaml".to_string();
    options.dest_transport = "dir".to_string();
    options.source = yaml_path.display().to_string();
    options.destination = destination.display().to_string();
    options.keep_going = true;

    let collect = sync_images_collect(&options).await.unwrap();
    assert_eq!(collect.images_number, 1);
    assert_eq!(collect.sources_number, 1);
    assert_eq!(collect.errors.len(), 1, "errors: {:#?}", collect.errors);
    assert!(collect.errors[0].contains("bad"));
    assert_eq!(collect.digests.len(), 1);
    assert_eq!(collect.digests[0].0, manifest_digest);
    assert!(
        collect
            .messages
            .iter()
            .any(|message| message.contains("Error copying ref="))
    );
    assert!(
        collect
            .messages
            .iter()
            .any(|message| message.contains("Synced 1 images from 1 sources"))
    );

    // The strict API reports the collected failure as an error. Use a fresh
    // destination so we do not trip the dir-overwrite guard.
    options.destination = dir.path().join("out-strict").display().to_string();
    let error = sync_images(&options).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("sync failed due to previous reported error(s) for one or more images"),
        "unexpected error: {error}"
    );
    assert!(error.to_string().contains("bad"));
}

// ---------------------------------------------------------------------------
// Trust policy enforcement
// ---------------------------------------------------------------------------

fn write_policy(path: &Path, value: serde_json::Value) {
    std::fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
}

fn write_full_dir_image(dir: &Path) -> Vec<u8> {
    let (_manifest_digest, manifest, config_digest, config, layer_digest, layer) = fake_image();
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("manifest.json"), &manifest).unwrap();
    std::fs::write(dir.join(&config_digest[7..]), &config).unwrap();
    std::fs::write(dir.join(&layer_digest[7..]), &layer).unwrap();
    std::fs::write(dir.join("version"), "Directory Transport Version: 1.1\n").unwrap();
    manifest
}

#[tokio::test]
async fn policy_reject_fails_unsigned_dir_and_dry_run() {
    let temp = tempfile::tempdir().unwrap();
    let source_root = temp.path().join("images");
    write_dir_image(&source_root.join("app:latest"));
    let policy_path = temp.path().join("policy.json");
    write_policy(
        &policy_path,
        serde_json::json!({"default": [{"type": "reject"}]}),
    );

    let mut options = SyncOptions {
        src_transport: "dir".to_string(),
        dest_transport: "docker".to_string(),
        source: source_root.display().to_string(),
        destination: "mirror.example.com/repo".to_string(),
        policy_path: Some(policy_path.clone()),
        insecure_policy: false,
        ..SyncOptions::default()
    };

    let error = sync_images(&options).await.unwrap_err();
    assert!(
        error.to_string().contains("Source image rejected")
            && error.to_string().contains("is rejected by policy"),
        "unexpected error: {error}"
    );

    // Policy is also enforced for dry-run plans.
    options.dry_run = true;
    let error = sync_images(&options).await.unwrap_err();
    assert!(
        error.to_string().contains("Source image rejected")
            && error.to_string().contains("is rejected by policy"),
        "unexpected dry-run error: {error}"
    );

    // --insecure-policy bypasses the configured policy file.
    options.insecure_policy = true;
    let result = sync_images(&options).await.unwrap();
    assert_eq!(result.images_number, 1);
    assert!(result.errors.is_empty());
    assert!(
        result
            .messages
            .iter()
            .any(|message| message.contains("Would have copied image ref 1/1"))
    );
}

#[tokio::test]
async fn policy_missing_path_and_require_signed() {
    let temp = tempfile::tempdir().unwrap();
    let source_root = temp.path().join("images");
    write_dir_image(&source_root.join("app:latest"));

    let mut options = SyncOptions {
        src_transport: "dir".to_string(),
        dest_transport: "docker".to_string(),
        source: source_root.display().to_string(),
        destination: "mirror.example.com/repo".to_string(),
        policy_path: Some(temp.path().join("missing-policy.json")),
        ..SyncOptions::default()
    };
    let error = sync_images(&options).await.unwrap_err();
    assert!(
        error.to_string().contains("loading trust policy:"),
        "unexpected error: {error}"
    );

    let permissive = temp.path().join("permissive.json");
    write_policy(
        &permissive,
        serde_json::json!({"default": [{"type": "insecureAcceptAnything"}]}),
    );
    options.policy_path = Some(permissive);
    options.require_signed = true;
    options.dry_run = true;
    let error = sync_images(&options).await.unwrap_err();
    assert!(
        error.to_string().contains("Source image rejected")
            && error
                .to_string()
                .contains("No signature verification policy found"),
        "unexpected error: {error}"
    );
}

#[tokio::test]
async fn policy_signed_dir_source_succeeds_and_copies() {
    let temp = tempfile::tempdir().unwrap();
    let source_root = temp.path().join("images");
    let image_dir = source_root.join("app:latest");
    let manifest = write_full_dir_image(&image_dir);

    let (secret, public) = generate_gpg_keypair("Sync Signer <sync@example.com>", None).unwrap();
    let mut ring = KeyRing::from_bytes(&secret).unwrap();
    ring.merge(KeyRing::from_bytes(&public).unwrap());
    let signature = sign_manifest_with_keyring(
        &ring,
        &manifest,
        "testing/sync:latest",
        "Sync Signer <sync@example.com>",
        None,
    )
    .unwrap();
    std::fs::write(
        image_dir.join("signature-1"),
        ImageSignature::SimpleSigning(signature).to_blob().unwrap(),
    )
    .unwrap();

    let public_path = temp.path().join("pub.gpg");
    std::fs::write(&public_path, &public).unwrap();
    let canonical_dir = std::fs::canonicalize(&image_dir).unwrap();
    let policy_path = temp.path().join("policy.json");
    write_policy(
        &policy_path,
        serde_json::json!({
            "default": [{"type": "reject"}],
            "transports": {
                "dir": {
                    canonical_dir.to_string_lossy().to_string(): [{
                        "type": "signedBy",
                        "keyType": "GPGKeys",
                        "keyPath": public_path.to_string_lossy().to_string(),
                        "signedIdentity": {
                            "type": "exactReference",
                            "dockerReference": "testing/sync:latest"
                        }
                    }]
                }
            }
        }),
    );

    let (host, requests) = spawn_server(|request| {
        let path = request.path.split('?').next().unwrap_or(&request.path);
        match (request.method.as_str(), path) {
            ("GET", "/v2/") => TestResponse::new(200, b"{}".to_vec()),
            ("HEAD", path) if path.starts_with("/v2/repo/app/blobs/") => {
                TestResponse::new(404, Vec::new())
            }
            ("POST", "/v2/repo/app/blobs/uploads/") => TestResponse::new(202, Vec::new())
                .header("Location", "/v2/repo/app/blobs/uploads/uuid-1"),
            ("PATCH", "/v2/repo/app/blobs/uploads/uuid-1") => TestResponse::new(202, Vec::new())
                .header("Location", "/v2/repo/app/blobs/uploads/uuid-1"),
            ("PUT", "/v2/repo/app/blobs/uploads/uuid-1") => TestResponse::new(201, Vec::new()),
            ("PUT", "/v2/repo/app/manifests/latest") => TestResponse::new(201, Vec::new()),
            _ => TestResponse::new(404, b"{}".to_vec()),
        }
    })
    .await;

    let options = SyncOptions {
        src_transport: "dir".to_string(),
        dest_transport: "docker".to_string(),
        source: source_root.display().to_string(),
        destination: format!("{host}/repo"),
        policy_path: Some(policy_path),
        insecure_policy: false,
        dest: SyncEndpointOptions {
            tls_verify: Some(false),
            ..SyncEndpointOptions::default()
        },
        // Do not write lookaside signatures to the host store during this test;
        // policy verification reads the source signatures independently.
        remove_signatures: true,
        ..SyncOptions::default()
    };

    let result = sync_images(&options).await.unwrap();
    assert_eq!(result.images_number, 1);
    assert_eq!(result.sources_number, 1);
    assert_eq!(result.digests.len(), 1);
    assert!(result.errors.is_empty());
    let requests = requests.lock().unwrap().clone();
    assert!(requests.iter().any(|request| {
        request.method == "PUT" && request.path == "/v2/repo/app/manifests/latest"
    }));
}

#[tokio::test]
async fn keep_going_collects_policy_errors() {
    let temp = tempfile::tempdir().unwrap();
    let source_root = temp.path().join("images");
    write_dir_image(&source_root.join("a:latest"));
    write_dir_image(&source_root.join("b:latest"));
    let policy_path = temp.path().join("policy.json");
    write_policy(
        &policy_path,
        serde_json::json!({"default": [{"type": "reject"}]}),
    );

    let options = SyncOptions {
        src_transport: "dir".to_string(),
        dest_transport: "docker".to_string(),
        source: source_root.display().to_string(),
        destination: "mirror.example.com/repo".to_string(),
        policy_path: Some(policy_path),
        insecure_policy: false,
        keep_going: true,
        ..SyncOptions::default()
    };

    let collect = sync_images_collect(&options).await.unwrap();
    assert_eq!(collect.images_number, 0);
    assert_eq!(collect.sources_number, 1);
    assert_eq!(collect.errors.len(), 2, "errors: {:#?}", collect.errors);
    assert!(
        collect
            .errors
            .iter()
            .all(|error| error.contains("Source image rejected"))
    );
    assert!(collect.digests.is_empty());

    let error = sync_images(&options).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("sync failed due to previous reported error(s) for one or more images"),
        "unexpected error: {error}"
    );
}
