#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use scry_core::auth::{
    self, AuthFile, AuthPathEntry, Credentials, LoginOptions, LogoutOptions, ResolvedAuthPaths,
    write_credentials,
};
use scry_core::config::{
    ConfigOptions, RegistriesConfig, TlsDetails, load_registries_conf, load_registries_d,
};
use scry_core::registry::{
    ClientConfig, ImageReference, OCI_MANIFEST_MEDIA_TYPE, RegistryClient, RegistryError,
    sha256_prefixed,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// ---------------------------------------------------------------------------
// Tiny raw HTTP/1.1 test server
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct TestRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl TestRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    fn host(&self) -> &str {
        self.header("host").unwrap_or("127.0.0.1")
    }

    fn url(&self) -> reqwest::Url {
        reqwest::Url::parse(&format!("http://dummy{}", self.path)).unwrap()
    }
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

    fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }

    fn json(status: u16, value: serde_json::Value) -> Self {
        Self::new(status, serde_json::to_vec(&value).unwrap())
            .header("Content-Type", "application/json")
    }
}

struct ServerState {
    requests: Mutex<Vec<TestRequest>>,
}

impl ServerState {
    fn requests(&self) -> Vec<TestRequest> {
        self.requests.lock().unwrap().clone()
    }

    fn count_matching(&self, predicate: impl Fn(&TestRequest) -> bool) -> usize {
        self.requests()
            .iter()
            .filter(|request| predicate(request))
            .count()
    }
}

async fn spawn_server<F>(handler: F) -> (String, Arc<ServerState>)
where
    F: Fn(TestRequest) -> TestResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(ServerState {
        requests: Mutex::new(Vec::new()),
    });
    let handler = Arc::new(handler);
    let state_clone = state.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let handler = handler.clone();
            let state = state_clone.clone();
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 4096];
                // First read: reject TLS ClientHello immediately so the
                // HTTPS-probe -> HTTP-fallback path is fast.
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
                state.requests.lock().unwrap().push(request.clone());
                let response = handler(request);
                let reason = match response.status {
                    200 => "OK",
                    201 => "Created",
                    202 => "Accepted",
                    204 => "No Content",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    404 => "Not Found",
                    405 => "Method Not Allowed",
                    500 => "Internal Server Error",
                    503 => "Service Unavailable",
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
    (format!("127.0.0.1:{port}"), state)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

// ---------------------------------------------------------------------------
// Auth file tests
// ---------------------------------------------------------------------------

fn basic_header(username: &str, password: &str) -> String {
    format!("Basic {}", BASE64.encode(format!("{username}:{password}")))
}

#[test]
fn auth_file_roundtrip_and_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("auth.json");
    let docker_auth = BASE64.encode("dockeruser:dockerpass");
    let nested_auth = BASE64.encode("nesteduser:nestedpass");
    let content = serde_json::json!({
        "auths": {
            "https://index.docker.io/v1/": {
                "auth": docker_auth,
                "identitytoken": "identity-123",
                "custom": "keep-me"
            },
            "quay.io": {
                "username": "plainuser",
                "password": "plainpass"
            },
            "registry.local:5000/org/sub": {
                "auth": nested_auth
            }
        },
        "credHelpers": {"helper.example.com": "pass"},
        "credsStore": "desktop",
        "otherUnknown": {"nested": true}
    });
    std::fs::write(&path, serde_json::to_vec(&content).unwrap()).unwrap();

    let mut file = AuthFile::load(&path).unwrap();
    let docker = file.get("docker.io").unwrap().unwrap();
    assert_eq!(docker.username, "dockeruser");
    assert_eq!(docker.password, "dockerpass");
    assert_eq!(docker.identity_token.as_deref(), Some("identity-123"));

    let plain = file.get("quay.io").unwrap().unwrap();
    assert_eq!(plain.username, "plainuser");
    assert_eq!(plain.password, "plainpass");

    let nested = file
        .get("registry.local:5000/org/sub/image")
        .unwrap()
        .unwrap();
    assert_eq!(nested.username, "nesteduser");
    assert_eq!(nested.password, "nestedpass");

    assert!(
        file.get("registry.local:5000/other/image")
            .unwrap()
            .is_none()
    );

    file.set("example.com", "alice", "secret");
    file.save(&path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let reloaded = AuthFile::load(&path).unwrap();
    assert_eq!(
        reloaded
            .extra
            .get("credsStore")
            .and_then(|value| value.as_str()),
        Some("desktop")
    );
    assert!(reloaded.extra.contains_key("otherUnknown"));
    assert_eq!(
        reloaded
            .cred_helpers
            .get("helper.example.com")
            .map(String::as_str),
        Some("pass")
    );
    assert_eq!(
        reloaded.auths["https://index.docker.io/v1/"]
            .extra
            .get("custom")
            .and_then(|value| value.as_str()),
        Some("keep-me")
    );
    let example = reloaded.get("example.com").unwrap().unwrap();
    assert_eq!(example.username, "alice");
    assert_eq!(example.password, "secret");

    let mut removable = reloaded;
    assert!(removable.remove("docker.io"));
    assert!(removable.get("docker.io").unwrap().is_none());
    assert!(removable.remove("quay.io"));
    assert!(!removable.remove("quay.io"));
}

#[test]
fn compat_auth_file_uses_docker_key_and_rejects_namespaces() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let paths = ResolvedAuthPaths {
        primary: path.clone(),
        write_path: path.clone(),
        docker_compat: true,
        user_specified: true,
        read_paths: vec![AuthPathEntry {
            path: path.clone(),
            legacy: false,
        }],
    };
    write_credentials(&paths, "docker.io", "alice", "secret").unwrap();
    let file = AuthFile::load(&path).unwrap();
    assert!(file.auths.contains_key("https://index.docker.io/v1/"));
    assert_eq!(
        auth::lookup_credentials(&paths, "docker.io")
            .unwrap()
            .unwrap()
            .username,
        "alice"
    );

    let error = write_credentials(&paths, "quay.io/org", "alice", "secret").unwrap_err();
    assert!(error.to_string().contains("Docker-compatible"));
}

#[tokio::test]
async fn basic_login_get_login_logout() {
    let (host, state) = spawn_server(|request| {
        let expected = basic_header("alice", "secret");
        let authorized = request.header("authorization") == Some(expected.as_str());
        if request.path == "/v2/" {
            if authorized {
                TestResponse::new(200, b"{}".to_vec())
            } else {
                TestResponse::new(401, b"{}".to_vec())
                    .header("WWW-Authenticate", "Basic realm=\"test\"")
            }
        } else {
            TestResponse::new(404, b"{}".to_vec())
        }
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    let auth_path = dir.path().join("auth.json");

    let options = LoginOptions {
        authfile: Some(auth_path.clone()),
        username: Some("alice".to_string()),
        password: Some("secret".to_string()),
        tls_verify: false,
        ..Default::default()
    };
    let outcome = auth::login(&host, &options).await.unwrap();
    assert_eq!(outcome.message(), "Login Succeeded!");
    assert_eq!(outcome.username(), "alice");
    assert_eq!(outcome.auth_file(), Some(auth_path.as_path()));

    let get = auth::get_login(&host, &options).unwrap();
    assert_eq!(get, "alice");
    let file = AuthFile::load(&auth_path).unwrap();
    assert!(file.auths.contains_key(&host));
    assert_eq!(file.get(&host).unwrap().unwrap().password, "secret");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&auth_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Wrong credentials are rejected with skopeo's error text.
    let bad_options = LoginOptions {
        authfile: Some(auth_path.clone()),
        username: Some("alice".to_string()),
        password: Some("wrong".to_string()),
        tls_verify: false,
        ..Default::default()
    };
    let error = auth::login(&host, &bad_options).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains(&format!("logging into {host:?}: invalid username/password")),
        "unexpected error: {error}"
    );

    // Logout removes the entry and reports success.
    let logout_options = LogoutOptions {
        authfile: Some(auth_path.clone()),
        ..Default::default()
    };
    let logout = auth::logout(Some(&host), &logout_options).unwrap();
    assert!(logout.removed());
    assert_eq!(
        logout.message(),
        format!("Removed login credentials for {host}")
    );
    assert!(AuthFile::load(&auth_path).unwrap().auths.is_empty());

    // Logging out again reports not logged in.
    let error = auth::logout(Some(&host), &logout_options).unwrap_err();
    assert!(matches!(error, auth::AuthError::NotLoggedIn(_)));
    assert_eq!(error.to_string(), format!("not logged into {host}"));

    // Login again and remove all.
    auth::login(&host, &options).await.unwrap();
    let all_options = LogoutOptions {
        authfile: Some(auth_path.clone()),
        all: true,
        ..Default::default()
    };
    let outcome = auth::logout(None, &all_options).unwrap();
    assert_eq!(
        outcome.message(),
        "Removed login credentials for all registries"
    );
    assert!(AuthFile::load(&auth_path).unwrap().auths.is_empty());

    // Missing explicit auth file produces the accessibility error.
    let missing = dir.path().join("missing.json");
    let error = auth::logout(
        Some(&host),
        &LogoutOptions {
            authfile: Some(missing),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("credential file is not accessible")
    );

    assert!(
        state
            .requests()
            .iter()
            .any(|request| request.path == "/v2/")
    );
}

// ---------------------------------------------------------------------------
// Bearer auth + pull/list/delete tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn bearer_pull_blob_tags_delete_and_errors() {
    let blob_data = b"hello blob".to_vec();
    let blob_digest = sha256_prefixed(&blob_data);
    let blob_digest_for_handler = blob_digest.clone();
    let blob_data_for_handler = blob_data.clone();
    let manifest_body =
        br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}"#.to_vec();
    let manifest_body_for_handler = manifest_body.clone();
    let manifest_digest = sha256_prefixed(&manifest_body);
    let manifest_digest_for_handler = manifest_digest.clone();

    let (host, state) = spawn_server(move |request| {
        let host_header = request.host().to_string();
        let authorized = request.header("authorization") == Some("Bearer goodtoken");
        if request.path == "/v2/" {
            let challenge = format!(
                "Bearer realm=\"http://{host_header}/token\",service=\"fake\""
            );
            return if authorized {
                TestResponse::new(200, b"{}".to_vec())
            } else {
                TestResponse::new(401, b"{}".to_vec())
                    .header("WWW-Authenticate", challenge)
            };
        }
        if request.path.starts_with("/token") {
            let url = request.url();
            let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
            assert_eq!(query.get("service").map(String::as_str), Some("fake"));
            match request.header("authorization") {
                Some(header) if header.starts_with("Basic ") => {
                    assert_eq!(header, basic_header("alice", "secret"));
                }
                Some(_) => return TestResponse::new(401, b"{}".to_vec()),
                None => {}
            }
            return TestResponse::json(
                200,
                serde_json::json!({"token": "goodtoken", "expires_in": 300}),
            );
        }
        if request.path == "/v2/org/img/manifests/latest" {
            if !authorized {
                return TestResponse::new(401, b"{}".to_vec()).header(
                    "WWW-Authenticate",
                    format!(
                        "Bearer realm=\"http://{host_header}/token\",service=\"fake\",scope=\"repository:org/img:pull\""
                    ),
                );
            }
            return match request.method.as_str() {
                "GET" => TestResponse::new(200, manifest_body_for_handler.clone())
                    .header("Content-Type", OCI_MANIFEST_MEDIA_TYPE)
                    .header("Docker-Content-Digest", manifest_digest_for_handler.clone()),
                "HEAD" => TestResponse::new(200, Vec::new())
                    .header("Content-Type", OCI_MANIFEST_MEDIA_TYPE)
                    .header("Docker-Content-Digest", manifest_digest_for_handler.clone())
                    .header("Content-Length", manifest_body_for_handler.len().to_string()),
                _ => TestResponse::new(405, Vec::new()),
            };
        }
        if request.path == "/v2/org/img/manifests/missing" {
            if !authorized {
                return TestResponse::new(401, b"{}".to_vec());
            }
            return TestResponse::json(
                404,
                serde_json::json!({
                    "errors": [{
                        "code": "MANIFEST_UNKNOWN",
                        "message": "manifest unknown"
                    }]
                }),
            );
        }
        if request.path == format!("/v2/org/img/blobs/{blob_digest_for_handler}") {
            if !authorized {
                return TestResponse::new(401, b"{}".to_vec());
            }
            return TestResponse::new(200, blob_data_for_handler.clone());
        }
        if request.path.starts_with("/v2/org/img/tags/list") {
            if !authorized {
                return TestResponse::new(401, b"{}".to_vec());
            }
            let url = request.url();
            let page = url
                .query_pairs()
                .find(|(key, _)| key == "page")
                .map(|(_, value)| value.to_string());
            if page.as_deref() == Some("2") {
                return TestResponse::json(
                    200,
                    serde_json::json!({"name": "org/img", "tags": ["v2"]}),
                );
            }
            return TestResponse::json(
                200,
                serde_json::json!({"name": "org/img", "tags": ["v1"]}),
            )
            .header("Link", "</v2/org/img/tags/list?page=2>; rel=\"next\"");
        }
        if request.path.starts_with("/v2/org/img/manifests/") && request.method == "DELETE" {
            if !authorized {
                return TestResponse::new(401, b"{}".to_vec());
            }
            return TestResponse::new(202, Vec::new());
        }
        TestResponse::new(404, b"{}".to_vec())
    })
    .await;

    let config = ClientConfig {
        auth: Some(Credentials::new("alice", "secret")),
        tls_verify: false,
        user_agent_prefix: Some("scry-test".to_string()),
        ..Default::default()
    };
    let client = RegistryClient::new(&host, config).unwrap();
    assert_eq!(
        client.user_agent(),
        format!("scry-test scry/{}", env!("CARGO_PKG_VERSION"))
    );

    client.check_auth().await.unwrap();

    let reference = ImageReference::parse(&format!("{host}/org/img:latest")).unwrap();
    assert_eq!(reference.registry, host);
    assert_eq!(reference.repository, "org/img");
    assert_eq!(reference.reference(), "latest");

    let manifest = client.pull_manifest(&reference, &[]).await.unwrap();
    assert_eq!(manifest.bytes, manifest_body);
    assert_eq!(
        manifest.content_type.as_deref(),
        Some(OCI_MANIFEST_MEDIA_TYPE)
    );
    assert_eq!(manifest.digest.as_deref(), Some(manifest_digest.as_str()));

    let head = client
        .head_manifest("org/img", "latest", &[])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(head.digest.as_deref(), Some(manifest_digest.as_str()));

    let blob = client.get_blob("org/img", &blob_digest).await.unwrap();
    assert_eq!(blob, blob_data);
    let verified = client
        .get_blob_verified("org/img", &blob_digest)
        .await
        .unwrap();
    assert_eq!(verified, blob_data);
    assert!(client.head_blob("org/img", &blob_digest).await.unwrap());

    let tags = client.list_tags("org/img").await.unwrap();
    assert_eq!(tags, vec!["v1".to_string(), "v2".to_string()]);

    let error = client
        .get_manifest("org/img", "missing", &[])
        .await
        .unwrap_err();
    assert!(error.is_not_found());
    match &error {
        RegistryError::Api(api_error) => {
            assert_eq!(api_error.status, 404);
            assert_eq!(api_error.primary_code(), Some("MANIFEST_UNKNOWN"));
            assert!(api_error.message().contains("manifest unknown"));
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // Deleting by tag fetches the manifest, computes its digest and deletes
    // that digest.
    client.delete_manifest("org/img", "latest").await.unwrap();
    let delete_requests: Vec<_> = state
        .requests()
        .into_iter()
        .filter(|request| {
            request.method == "DELETE"
                && request.header("authorization") == Some("Bearer goodtoken")
        })
        .collect();
    assert_eq!(delete_requests.len(), 1);
    assert_eq!(
        delete_requests[0].path,
        format!("/v2/org/img/manifests/{manifest_digest}")
    );

    // A token request was made with Basic auth.
    let token_requests: Vec<_> = state
        .requests()
        .into_iter()
        .filter(|request| request.path.starts_with("/token"))
        .collect();
    assert!(!token_requests.is_empty());
    assert!(
        token_requests
            .iter()
            .any(|request| request.header("authorization")
                == Some(basic_header("alice", "secret").as_str()))
    );

    // Explicit registry token is used directly without calling /token.
    let token_count_before = state.count_matching(|request| request.path.starts_with("/token"));
    let token_client = RegistryClient::new(
        &host,
        ClientConfig {
            registry_token: Some("goodtoken".to_string()),
            tls_verify: false,
            ..Default::default()
        },
    )
    .unwrap();
    token_client
        .get_manifest("org/img", "latest", &[])
        .await
        .unwrap();
    assert_eq!(
        state.count_matching(|request| request.path.starts_with("/token")),
        token_count_before
    );

    // Anonymous bearer flow obtains a token without credentials.
    let anonymous = RegistryClient::new(
        &host,
        ClientConfig {
            tls_verify: false,
            ..Default::default()
        },
    )
    .unwrap();
    let anonymous_manifest = anonymous
        .get_manifest("org/img", "latest", &[])
        .await
        .unwrap();
    assert_eq!(anonymous_manifest.bytes, manifest_body);

    // Login against the bearer registry validates through the token endpoint.
    let login_dir = tempfile::tempdir().unwrap();
    let login_auth = login_dir.path().join("auth.json");
    let login_options = LoginOptions {
        authfile: Some(login_auth.clone()),
        username: Some("alice".to_string()),
        password: Some("secret".to_string()),
        tls_verify: false,
        ..Default::default()
    };
    let outcome = auth::login(&host, &login_options).await.unwrap();
    assert_eq!(outcome.message(), "Login Succeeded!");
    assert!(
        AuthFile::load(&login_auth)
            .unwrap()
            .auths
            .contains_key(&host)
    );
}

// ---------------------------------------------------------------------------
// Push tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn push_blob_then_manifest() {
    let blob_data = b"layer-bytes".to_vec();
    let blob_digest = sha256_prefixed(&blob_data);
    let blob_digest_for_handler = blob_digest.clone();
    let blob_data_for_handler = blob_data.clone();
    let manifest_data = b"{\"schemaVersion\":2}".to_vec();
    let manifest_data_for_handler = manifest_data.clone();
    let blob_exists = Arc::new(Mutex::new(false));
    let blob_exists_for_handler = blob_exists.clone();

    let (host, state) = spawn_server(move |request| {
        let host_header = request.host().to_string();
        if request.path == "/v2/" {
            return TestResponse::new(200, b"{}".to_vec());
        }
        let blob_exists = *blob_exists_for_handler.lock().unwrap();
        if request.method == "HEAD"
            && request.path == format!("/v2/org/img/blobs/{blob_digest_for_handler}")
        {
            return if blob_exists {
                TestResponse::new(200, Vec::new())
                    .header("Content-Length", blob_data_for_handler.len().to_string())
            } else {
                TestResponse::new(404, Vec::new())
            };
        }
        if request.path == "/v2/org/img/blobs/uploads/" && request.method == "POST" {
            return TestResponse::new(202, Vec::new()).header(
                "Location",
                format!("http://{host_header}/v2/org/img/blobs/uploads/uuid-1?_state=abc"),
            );
        }
        if request.path.starts_with("/v2/org/img/blobs/uploads/uuid-1") {
            let url = request.url();
            match request.method.as_str() {
                "PATCH" => {
                    assert_eq!(request.body, blob_data_for_handler);
                    assert_eq!(
                        request.header("content-type"),
                        Some("application/octet-stream")
                    );
                    return TestResponse::new(202, Vec::new()).header(
                        "Location",
                        format!("http://{host_header}/v2/org/img/blobs/uploads/uuid-1?_state=def"),
                    );
                }
                "PUT" => {
                    assert!(request.body.is_empty());
                    let digest = url
                        .query_pairs()
                        .find(|(key, _)| key == "digest")
                        .map(|(_, value)| value.to_string());
                    assert_eq!(digest.as_deref(), Some(blob_digest_for_handler.as_str()));
                    *blob_exists_for_handler.lock().unwrap() = true;
                    return TestResponse::new(201, Vec::new()).header(
                        "Location",
                        format!("/v2/org/img/blobs/{blob_digest_for_handler}"),
                    );
                }
                _ => {}
            }
        }
        if request.method == "PUT" && request.path == "/v2/org/img/manifests/latest" {
            assert_eq!(
                request.header("content-type"),
                Some(OCI_MANIFEST_MEDIA_TYPE)
            );
            assert_eq!(request.body, manifest_data_for_handler);
            return TestResponse::new(201, Vec::new())
                .header("Location", "/v2/org/img/manifests/sha256:manifest");
        }
        TestResponse::new(404, b"{}".to_vec())
    })
    .await;

    let client = RegistryClient::new(
        &host,
        ClientConfig {
            tls_verify: false,
            ..Default::default()
        },
    )
    .unwrap();

    let uploaded = client
        .push_blob("org/img", &blob_digest, &blob_data)
        .await
        .unwrap();
    assert!(uploaded);
    let methods: Vec<_> = state
        .requests()
        .into_iter()
        .filter(|request| request.path != "/v2/")
        .map(|request| request.method)
        .collect();
    assert_eq!(methods, vec!["HEAD", "POST", "PATCH", "PUT"]);

    // Second push reuses the existing blob after only a HEAD.
    let before = state.requests().len();
    let uploaded_again = client
        .push_blob("org/img", &blob_digest, &blob_data)
        .await
        .unwrap();
    assert!(!uploaded_again);
    let after_requests = state.requests();
    assert_eq!(after_requests.len(), before + 1);
    assert_eq!(after_requests.last().unwrap().method, "HEAD");

    client
        .push_manifest("org/img", "latest", OCI_MANIFEST_MEDIA_TYPE, &manifest_data)
        .await
        .unwrap();
    let last = state.requests().pop().unwrap();
    assert_eq!(last.method, "PUT");
    assert!(last.path.contains("manifests/latest"));
}

#[tokio::test]
async fn push_blob_monolithic_fallback() {
    let blob_data = b"mono-bytes".to_vec();
    let blob_digest = sha256_prefixed(&blob_data);
    let digest_for_handler = blob_digest.clone();
    let data_for_handler = blob_data.clone();
    let (host, state) = spawn_server(move |request| {
        if request.path == "/v2/" {
            return TestResponse::new(200, b"{}".to_vec());
        }
        if request.method == "HEAD" {
            return TestResponse::new(404, Vec::new());
        }
        if request.method == "POST" && request.path == "/v2/org/img/blobs/uploads/" {
            return TestResponse::new(202, Vec::new())
                .header("Location", "/v2/org/img/blobs/uploads/uuid-2");
        }
        if request.method == "PATCH" {
            return TestResponse::new(405, Vec::new());
        }
        if request.method == "PUT" && request.path.starts_with("/v2/org/img/blobs/uploads/uuid-2") {
            assert_eq!(request.body, data_for_handler);
            let digest = request
                .url()
                .query_pairs()
                .find(|(key, _)| key == "digest")
                .map(|(_, value)| value.to_string());
            assert_eq!(digest.as_deref(), Some(digest_for_handler.as_str()));
            return TestResponse::new(201, Vec::new());
        }
        TestResponse::new(404, Vec::new())
    })
    .await;
    let client = RegistryClient::new(
        &host,
        ClientConfig {
            tls_verify: false,
            ..Default::default()
        },
    )
    .unwrap();
    let uploaded = client
        .push_blob("org/img", &blob_digest, &blob_data)
        .await
        .unwrap();
    assert!(uploaded);
    let methods: Vec<_> = state
        .requests()
        .into_iter()
        .filter(|request| request.path != "/v2/")
        .map(|request| request.method)
        .collect();
    assert_eq!(methods, vec!["HEAD", "POST", "PATCH", "PUT"]);
}

#[tokio::test]
async fn retries_transient_manifest_failure() {
    let first = Arc::new(Mutex::new(true));
    let first_for_handler = first.clone();
    let (host, state) = spawn_server(move |request| {
        if request.path == "/v2/" {
            return TestResponse::new(200, b"{}".to_vec());
        }
        if request.path == "/v2/org/img/manifests/latest" {
            let mut flag = first_for_handler.lock().unwrap();
            if *flag {
                *flag = false;
                return TestResponse::new(503, b"temporarily unavailable".to_vec());
            }
            return TestResponse::new(200, b"{}".to_vec())
                .header("Content-Type", OCI_MANIFEST_MEDIA_TYPE);
        }
        TestResponse::new(404, Vec::new())
    })
    .await;
    let client = RegistryClient::new(
        &host,
        ClientConfig {
            tls_verify: false,
            retry_times: 1,
            retry_delay: Some(Duration::from_millis(1)),
            ..Default::default()
        },
    )
    .unwrap();
    let manifest = client.get_manifest("org/img", "latest", &[]).await.unwrap();
    assert_eq!(manifest.bytes, b"{}");
    assert_eq!(
        state.count_matching(|request| request.path == "/v2/org/img/manifests/latest"),
        2
    );
}

// ---------------------------------------------------------------------------
// Config tests
// ---------------------------------------------------------------------------

#[test]
fn registries_conf_parse_and_lookup() {
    let content = r#"
# top-level configuration
unqualified-search-registries = ["docker.io", "quay.io"]
credential-helpers = ["containers-auth.json"]
short-name-mode = "enforcing"
future-top-level-option = true

[[registry]]
prefix = "example.com"
location = "mirror.example.com/base"
insecure = true
blocked = false
future-registry-option = "ignored"

[[registry.mirror]]
location = "mirror1.example.com/"
insecure = true
pull-from-mirror = "digest-only"

[[registry]]
prefix = "*.corp.example.com"
location = "registry.corp.example.com"

[[registry]]
prefix = "quay.io/org"
location = "quay.io"
blocked = true
"#;
    let config = RegistriesConfig::parse_toml(content).unwrap();
    assert_eq!(
        config.unqualified_search_registries,
        vec!["docker.io".to_string(), "quay.io".to_string()]
    );
    assert_eq!(config.default_registry(), Some("docker.io"));
    assert_eq!(config.registries.len(), 3);

    let lookup = config.lookup("example.com/team/image:tag").unwrap();
    assert_eq!(lookup.registry.prefix, "example.com");
    assert_eq!(lookup.endpoint.location, "mirror.example.com/base");
    assert!(lookup.endpoint.insecure);
    assert_eq!(lookup.mirrors.len(), 1);
    assert_eq!(lookup.mirrors[0].location, "mirror1.example.com");
    assert!(lookup.mirrors[0].insecure);
    assert_eq!(lookup.mirrors[0].pull_from_mirror, Some("digest-only"));
    assert!(config.is_insecure("example.com/team/image:tag"));
    assert!(!config.is_blocked("example.com/team/image:tag"));

    let wildcard = config.find_registry("team.corp.example.com/image").unwrap();
    assert_eq!(wildcard.prefix, "*.corp.example.com");
    assert_eq!(wildcard.location, "registry.corp.example.com");

    let quay = config.lookup("quay.io/org/image").unwrap();
    assert_eq!(quay.registry.prefix, "quay.io/org");
    assert!(quay.registry.blocked);

    assert!(config.find_registry("unknown.example.net/image").is_none());
    assert!(!config.is_insecure("unknown.example.net/image"));

    // Invalid location schemes are rejected.
    let bad = r#"
[[registry]]
prefix = "bad.example.com"
location = "https://bad.example.com"
"#;
    let error = RegistriesConfig::parse_toml(bad).unwrap_err();
    assert!(error.to_string().contains("URI schemes are not supported"));

    // Loading from an explicit file path.
    let dir = tempfile::tempdir().unwrap();
    let conf_path = dir.path().join("registries.conf");
    std::fs::write(&conf_path, content).unwrap();
    let dropins = dir.path().join("registries.conf.d");
    std::fs::create_dir_all(&dropins).unwrap();
    let loaded = load_registries_conf(&ConfigOptions {
        registries_conf: Some(conf_path),
        registries_conf_dir: Some(dropins),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(loaded.registries.len(), 3);
    assert_eq!(loaded.credential_helpers, vec!["containers-auth.json"]);
}

#[test]
fn registries_conf_dropin_override() {
    let dir = tempfile::tempdir().unwrap();
    let main = dir.path().join("registries.conf");
    let dropin_dir = dir.path().join("registries.conf.d");
    std::fs::create_dir_all(&dropin_dir).unwrap();
    std::fs::write(
        &main,
        r#"
unqualified-search-registries = ["docker.io"]
[[registry]]
prefix = "example.com"
location = "example.com"
insecure = false
"#,
    )
    .unwrap();
    std::fs::write(
        dropin_dir.join("50-extra.conf"),
        r#"
[[registry]]
prefix = "example.com"
location = "example.com"
insecure = true
[[registry]]
prefix = "extra.example.com"
location = "extra.example.com"
"#,
    )
    .unwrap();
    let loaded = load_registries_conf(&ConfigOptions {
        registries_conf: Some(main),
        registries_conf_dir: Some(dropin_dir),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(loaded.registries.len(), 2);
    assert!(loaded.is_insecure("example.com/image"));
    assert!(loaded.find_registry("extra.example.com/image").is_some());
}

#[test]
fn registries_d_signature_lookup() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("default.yaml"),
        r#"
default-docker:
  sigstore: file:///var/lib/containers/sigstore
  use-sigstore-attachments: false
docker:
  "docker.io/library":
    sigstore: file:///etc/containers/sigstore
  "example.com/org":
    lookaside: file:///var/lib/lookaside
    lookaside-staging: file:///var/lib/lookaside-staging
    use-sigstore-attachments: true
  "staging.example.com/repo":
    lookaside: file:///read
    lookaside-staging: file:///write
  "*.wild.example.com":
    lookaside: file:///wild
unknown-field: ignored
"#,
    )
    .unwrap();
    let config = load_registries_d(&ConfigOptions {
        registries_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    })
    .unwrap();

    assert_eq!(
        config.lookaside_top_level("docker.io/library/alpine:latest", false),
        Some("file:///etc/containers/sigstore".to_string())
    );
    assert_eq!(
        config.signature_storage_base_url("docker.io/library/alpine:latest", false),
        "file:///etc/containers/sigstore/library/alpine"
    );
    assert_eq!(
        config.signature_storage_base_url("example.com/org/image:tag", false),
        "file:///var/lib/lookaside/org/image"
    );
    assert_eq!(
        config.signature_storage_base_url("example.com/org/image:tag", true),
        "file:///var/lib/lookaside-staging/org/image"
    );
    assert!(config.use_sigstore_attachments("example.com/org/image:tag"));
    assert!(config.use_sigstore_attachments("example.com/org/other:tag"));
    assert_eq!(
        config
            .signature_storage_url("example.com/org/image:tag", "sha256:abcdef", 0, false)
            .unwrap(),
        "file:///var/lib/lookaside/org/image@sha256=abcdef/signature-1"
    );
    assert_eq!(
        config.signature_storage_base_url("team.wild.example.com/repo/image:tag", false),
        "file:///wild/repo/image"
    );
    // Unmatched repository uses default-docker.
    assert_eq!(
        config.signature_storage_base_url("unmatched.example.net/repo:tag", false),
        "file:///var/lib/containers/sigstore/repo"
    );

    // Built-in default is used when no default-docker is configured.
    let empty_dir = tempfile::tempdir().unwrap();
    let empty = load_registries_d(&ConfigOptions {
        registries_dir: Some(empty_dir.path().to_path_buf()),
        ..Default::default()
    })
    .unwrap();
    assert!(
        empty
            .signature_storage_base_url("example.com/repo:tag", false)
            .starts_with("file://")
    );
    assert!(
        empty
            .signature_storage_base_url("example.com/repo:tag", false)
            .ends_with("/repo")
    );
}

#[test]
fn registries_d_duplicate_namespace_errors() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("a.yaml"),
        "docker:\n  example.com/repo:\n    lookaside: file:///a\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("b.yaml"),
        "docker:\n  example.com/repo:\n    lookaside: file:///b\n",
    )
    .unwrap();
    let error = load_registries_d(&ConfigOptions {
        registries_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    })
    .unwrap_err();
    assert!(error.to_string().contains("defined both"));
}

#[test]
fn tls_details_parse_tolerates_unknown_fields() {
    let details = TlsDetails::parse_yaml(
        r#"
minVersion: "1.2"
cipherSuites:
  - TLS_AES_128_GCM_SHA256
namedGroups:
  - x25519
unknownFutureSetting: true
"#,
    )
    .unwrap();
    assert_eq!(details.min_version.as_deref(), Some("1.2"));
    assert_eq!(
        details.cipher_suites,
        Some(vec!["TLS_AES_128_GCM_SHA256".to_string()])
    );
    assert_eq!(details.named_groups, Some(vec!["x25519".to_string()]));
    assert!(!details.is_empty());
    assert!(TlsDetails::parse_yaml("").unwrap().is_empty());
}

#[test]
fn image_reference_parsing_and_accept_headers() {
    let docker = ImageReference::parse("alpine").unwrap();
    assert_eq!(docker.registry, "docker.io");
    assert_eq!(docker.repository, "library/alpine");
    assert_eq!(docker.reference(), "latest");
    assert_eq!(docker.api_host(), "registry-1.docker.io");

    let docker_org = ImageReference::parse("docker.io/myorg/image:v1").unwrap();
    assert_eq!(docker_org.registry, "docker.io");
    assert_eq!(docker_org.repository, "myorg/image");
    assert_eq!(docker_org.reference(), "v1");

    let digest_ref = ImageReference::parse("quay.io/org/image@sha256:abcd").unwrap();
    assert_eq!(digest_ref.registry, "quay.io");
    assert_eq!(digest_ref.repository, "org/image");
    assert_eq!(digest_ref.reference(), "sha256:abcd");

    let local = ImageReference::parse("localhost:5000/repo:tag").unwrap();
    assert_eq!(local.registry, "localhost:5000");
    assert_eq!(local.repository, "repo");
    assert_eq!(local.tag.as_deref(), Some("tag"));

    let header = scry_core::registry::manifest_accept_header(&["application/custom".to_string()]);
    assert!(header.contains(OCI_MANIFEST_MEDIA_TYPE));
    assert!(header.contains("application/custom"));
}

#[test]
fn parse_registry_error_classification() {
    let not_found = scry_core::registry::parse_registry_error(
        404,
        br#"{"errors":[{"code":"NAME_UNKNOWN","message":"repository name not known"}]}"#,
    );
    assert!(not_found.is_not_found());
    assert_eq!(not_found.primary_code(), Some("NAME_UNKNOWN"));
    assert!(not_found.message().contains("repository name not known"));

    let forbidden = scry_core::registry::parse_registry_error(
        403,
        br#"{"errors":[{"code":"DENIED","message":"requested access to the resource is denied"}]}"#,
    );
    assert!(!forbidden.is_not_found());
    assert!(forbidden.is_unauthorized());

    let raw = scry_core::registry::parse_registry_error(500, b"oops");
    assert_eq!(raw.raw_body, "oops");
    assert!(!raw.is_not_found());
}
