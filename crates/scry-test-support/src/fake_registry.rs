//! A tiny in-process Docker Registry HTTP API v2 test double.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

type HttpResponse = (u16, Vec<(String, String)>, Vec<u8>);

#[derive(Clone, Debug)]
pub enum AuthMode {
    None,
    Basic {
        username: String,
        password: String,
    },
    Bearer {
        username: String,
        password: String,
        token: String,
    },
}

#[derive(Clone, Debug)]
pub struct RequestLog {
    pub method: String,
    pub path: String,
    pub query: String,
    pub authorization: Option<String>,
    pub user_agent: Option<String>,
    pub body_len: usize,
}

struct InjectedFailure {
    path_contains: Option<String>,
    status: u16,
    code: String,
    raw_body: Option<Vec<u8>>,
}

#[derive(Default)]
struct Inner {
    blobs: HashMap<String, Vec<u8>>,
    manifests: HashMap<String, HashMap<String, (String, Vec<u8>)>>,
    uploads: HashMap<String, (String, Vec<u8>)>,
    requests: Vec<RequestLog>,
    upload_counter: u64,
}

pub struct RegistryState {
    inner: Mutex<Inner>,
    auth: AuthMode,
    /// If set, the next matching request returns this status.
    fail_next: Mutex<Option<InjectedFailure>>,
}

impl RegistryState {
    fn new(auth: AuthMode) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            auth,
            fail_next: Mutex::new(None),
        }
    }

    /// Make the next request fail with the given status and Docker error code.
    pub fn fail_next(&self, status: u16, code: &str) {
        *self.fail_next.lock().expect("lock") = Some(InjectedFailure {
            path_contains: None,
            status,
            code: code.to_string(),
            raw_body: None,
        });
    }

    /// Make the next request fail with an arbitrary non-JSON response body.
    pub fn fail_next_raw(&self, status: u16, body: &[u8]) {
        *self.fail_next.lock().expect("lock") = Some(InjectedFailure {
            path_contains: None,
            status,
            code: String::new(),
            raw_body: Some(body.to_vec()),
        });
    }

    /// Make the next matching request fail with an arbitrary non-JSON body.
    pub fn fail_next_raw_path(&self, path_contains: &str, status: u16, body: &[u8]) {
        *self.fail_next.lock().expect("lock") = Some(InjectedFailure {
            path_contains: Some(path_contains.to_string()),
            status,
            code: String::new(),
            raw_body: Some(body.to_vec()),
        });
    }

    /// Make the next request whose path contains `path_contains` fail with the
    /// given status and Docker error code.
    pub fn fail_next_path(&self, path_contains: &str, status: u16, code: &str) {
        *self.fail_next.lock().expect("lock") = Some(InjectedFailure {
            path_contains: Some(path_contains.to_string()),
            status,
            code: code.to_string(),
            raw_body: None,
        });
    }

    pub fn requests(&self) -> Vec<RequestLog> {
        self.inner.lock().expect("lock").requests.clone()
    }

    pub fn manifest(&self, repo: &str, reference: &str) -> Option<(String, Vec<u8>)> {
        self.inner
            .lock()
            .expect("lock")
            .manifests
            .get(repo)
            .and_then(|m| m.get(reference).cloned())
    }

    pub fn put_manifest(&self, repo: &str, reference: &str, media_type: &str, body: Vec<u8>) {
        self.inner
            .lock()
            .expect("lock")
            .manifests
            .entry(repo.to_string())
            .or_default()
            .insert(
                reference.to_string(),
                (media_type.to_string(), body.clone()),
            );
    }

    pub fn tags(&self, repo: &str) -> Vec<String> {
        let mut tags: Vec<String> = self
            .inner
            .lock()
            .expect("lock")
            .manifests
            .get(repo)
            .map(|m| {
                m.keys()
                    .filter(|k| !k.starts_with("sha256:") && !k.contains(':'))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        tags.sort();
        tags
    }

    pub fn blob(&self, digest: &str) -> Option<Vec<u8>> {
        self.inner.lock().expect("lock").blobs.get(digest).cloned()
    }

    pub fn put_blob(&self, digest: &str, body: Vec<u8>) {
        self.inner
            .lock()
            .expect("lock")
            .blobs
            .insert(digest.to_string(), body);
    }

    pub fn seed(&self, image: &crate::fixtures::FixtureImage, repo: &str, tag: &str) {
        for (digest, bytes) in image.blobs() {
            self.put_blob(&digest, bytes);
        }
        self.put_manifest(
            repo,
            tag,
            &image.manifest_media_type,
            image.manifest.clone(),
        );
        self.put_manifest(
            repo,
            &image.manifest_digest,
            &image.manifest_media_type,
            image.manifest.clone(),
        );
    }

    pub fn seed_index(
        &self,
        image: &crate::fixtures::FixtureImage,
        other: Option<&crate::fixtures::FixtureImage>,
        repo: &str,
        tag: &str,
    ) {
        self.seed(image, repo, &image.manifest_digest);
        if let Some(other) = other {
            self.seed(other, repo, &other.manifest_digest);
        }
        let (bytes, digest) = image.index(other);
        self.put_manifest(
            repo,
            tag,
            "application/vnd.oci.image.index.v1+json",
            bytes.clone(),
        );
        self.put_manifest(
            repo,
            &digest,
            "application/vnd.oci.image.index.v1+json",
            bytes,
        );
    }
}

pub struct FakeRegistry {
    pub addr: String,
    pub base_url: String,
    pub state: Arc<RegistryState>,
    handle: JoinHandle<()>,
}

impl Drop for FakeRegistry {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl FakeRegistry {
    pub async fn start(auth: AuthMode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr").to_string();
        let state = Arc::new(RegistryState::new(auth));
        let accept_state = state.clone();
        let listen_addr = addr.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let state = accept_state.clone();
                let conn_addr = listen_addr.clone();
                tokio::spawn(async move {
                    let _ = serve_connection(socket, state, conn_addr).await;
                });
            }
        });
        Self {
            base_url: format!("http://{addr}"),
            addr,
            state,
            handle,
        }
    }

    pub fn docker_ref(&self, repo: &str, tag: &str) -> String {
        format!("docker://{}/{}:{}", self.addr, repo, tag)
    }
}

struct Request {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl Request {
    fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or(&self.target)
    }

    fn query(&self) -> &str {
        self.target.split_once('?').map(|(_, q)| q).unwrap_or("")
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

async fn read_request(socket: &mut TcpStream) -> std::io::Result<Option<Request>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let header_end;
    loop {
        if let Some(pos) = find_header_end(&buf) {
            header_end = pos;
            break;
        }
        let n = socket.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        // A TLS ClientHello (from the client's HTTPS probe before HTTP fallback)
        // is not an HTTP request; closing the connection lets the client fall back.
        if buf.len() >= 2 && buf[0] == 0x16 && buf[1] == 0x03 {
            return Ok(None);
        }
        // If a client probes us with TLS (after our HTTPS-first fallback),
        // this is not an HTTP request; close instead of waiting forever for
        // '\r\n\r\n' that will never arrive.
        if let Some(&first) = buf.first()
            && !first.is_ascii_uppercase()
        {
            return Ok(None);
        }
        if buf.len() > 1024 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "headers too large",
            ));
        }
    }
    let header_bytes = &buf[..header_end];
    let header_text = String::from_utf8_lossy(header_bytes);
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    let mut raw_body = buf[header_end + 4..].to_vec();
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        raw_body = read_to_end_chunked(socket, raw_body).await?;
    } else if let Some(len) = headers.get("content-length") {
        let len: usize = len.parse().unwrap_or(0);
        while raw_body.len() < len {
            let n = socket.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            raw_body.extend_from_slice(&tmp[..n]);
        }
        raw_body.truncate(len);
    }
    Ok(Some(Request {
        method,
        target,
        headers,
        body: raw_body,
    }))
}

async fn read_to_end_chunked(socket: &mut TcpStream, mut raw: Vec<u8>) -> std::io::Result<Vec<u8>> {
    let mut decoded = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        let line_end = loop {
            if let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            let n = socket.read(&mut tmp).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected eof in chunked body",
                ));
            }
            raw.extend_from_slice(&tmp[..n]);
        };
        let size_str = String::from_utf8_lossy(&raw[..line_end]);
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad chunk size"))?;
        raw.drain(..line_end + 2);
        while raw.len() < size + 2 {
            let n = socket.read(&mut tmp).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected eof in chunk data",
                ));
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        decoded.extend_from_slice(&raw[..size]);
        raw.drain(..size + 2);
        if size == 0 {
            break;
        }
    }
    Ok(decoded)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn serve_connection(
    mut socket: TcpStream,
    state: Arc<RegistryState>,
    addr: String,
) -> std::io::Result<()> {
    while let Some(req) = read_request(&mut socket).await? {
        let fail = {
            let mut inner = state.inner.lock().expect("lock");
            inner.requests.push(RequestLog {
                method: req.method.clone(),
                path: req.path().to_string(),
                query: req.query().to_string(),
                authorization: req.header("authorization").map(str::to_string),
                user_agent: req.header("user-agent").map(str::to_string),
                body_len: req.body.len(),
            });
            let mut guard = state.fail_next.lock().expect("lock");
            match guard.as_ref() {
                Some(failure)
                    if failure
                        .path_contains
                        .as_deref()
                        .is_none_or(|needle| req.path().contains(needle)) =>
                {
                    guard.take()
                }
                _ => None,
            }
        };

        let (status, mut headers, body) = if let Some(failure) = fail {
            if let Some(raw_body) = failure.raw_body {
                (
                    failure.status,
                    vec![("Content-Type".into(), "text/plain".into())],
                    raw_body,
                )
            } else {
                error_response(failure.status, &failure.code, "injected failure")
            }
        } else if let Some(resp) = check_auth(&state, &req, &addr) {
            resp
        } else {
            handle_request(&state, &req).await
        };
        let body = if req.method == "HEAD" {
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            {
                headers.push(("Content-Length".into(), body.len().to_string()));
            }
            Vec::new()
        } else {
            body
        };
        write_response(&mut socket, status, &headers, &body).await?;
        if req
            .header("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"))
        {
            break;
        }
    }
    Ok(())
}

fn check_auth(state: &RegistryState, req: &Request, addr: &str) -> Option<HttpResponse> {
    let path = req.path();
    let auth_header = req.header("authorization");
    match &state.auth {
        AuthMode::None => None,
        AuthMode::Basic { username, password } => {
            if let Some(header) = auth_header
                && let Some(encoded) = header.strip_prefix("Basic ")
                && let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded)
                && decoded == format!("{username}:{password}").as_bytes()
            {
                return None;
            }
            Some((
                401,
                vec![(
                    "WWW-Authenticate".into(),
                    "Basic realm=\"scry test registry\"".into(),
                )],
                docker_error("UNAUTHORIZED", "authentication required"),
            ))
        }
        AuthMode::Bearer {
            username,
            password,
            token,
        } => {
            if path == "/token" {
                // Token endpoint: optional basic auth.
                let basic_ok = match auth_header.and_then(|h| h.strip_prefix("Basic ")) {
                    Some(encoded) => base64::engine::general_purpose::STANDARD
                        .decode(encoded)
                        .map(|d| d == format!("{username}:{password}").as_bytes())
                        .unwrap_or(false),
                    None => false,
                };
                if basic_ok {
                    let body = serde_json::to_vec(&json!({
                        "token": token,
                        "access_token": token,
                        "expires_in": 3600
                    }))
                    .unwrap_or_default();
                    return Some((
                        200,
                        vec![("Content-Type".into(), "application/json".into())],
                        body,
                    ));
                }
                return Some((
                    401,
                    vec![(
                        "WWW-Authenticate".into(),
                        "Basic realm=\"scry token\"".into(),
                    )],
                    docker_error("UNAUTHORIZED", "authentication required"),
                ));
            }
            if auth_header == Some(&format!("Bearer {token}")) {
                return None;
            }
            let repo = path
                .strip_prefix("/v2/")
                .and_then(|rest| rest.split_once("/manifests/").map(|(r, _)| r))
                .or_else(|| {
                    path.strip_prefix("/v2/")
                        .and_then(|rest| rest.split_once("/tags/").map(|(r, _)| r))
                })
                .or_else(|| {
                    path.strip_prefix("/v2/")
                        .and_then(|rest| rest.split_once("/blobs/").map(|(r, _)| r))
                })
                .unwrap_or("");
            let scope = if repo.is_empty() {
                String::new()
            } else {
                format!(",scope=\"repository:{repo}:pull,push\"")
            };
            Some((
                401,
                vec![(
                    "WWW-Authenticate".into(),
                    format!("Bearer realm=\"http://{addr}/token\",service=\"scry\"{scope}"),
                )],
                docker_error("UNAUTHORIZED", "authentication required"),
            ))
        }
    }
}

fn docker_error(code: &str, message: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"errors": [{"code": code, "message": message}]})).unwrap_or_default()
}

fn error_response(status: u16, code: &str, message: &str) -> HttpResponse {
    (
        status,
        vec![("Content-Type".into(), "application/json".into())],
        docker_error(code, message),
    )
}

fn json_ok(body: Vec<u8>) -> HttpResponse {
    (
        200,
        vec![("Content-Type".into(), "application/json".into())],
        body,
    )
}

fn parse_repo_and_rest(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/v2/")?;
    for marker in ["/manifests/", "/blobs/uploads/", "/blobs/", "/tags/list"] {
        if let Some((repo, _tail)) = rest.split_once(marker) {
            if marker == "/tags/list" {
                return Some((repo, marker));
            }
            return Some((repo, &rest[repo.len()..]));
        }
    }
    if let Some(repo) = rest.strip_suffix("/tags/list") {
        return Some((repo, "/tags/list"));
    }
    None
}

async fn handle_request(state: &RegistryState, req: &Request) -> HttpResponse {
    let path = req.path();
    let method = req.method.as_str();
    if path == "/v2/" || path == "/v2" {
        return json_ok(b"{}".to_vec());
    }
    if path == "/token" {
        return error_response(404, "NOT_FOUND", "token endpoint only for bearer auth");
    }
    let Some((repo, rest)) = parse_repo_and_rest(path) else {
        return error_response(404, "NOT_FOUND", "not found");
    };
    let repo = repo.to_string();
    if rest == "/tags/list" && method == "GET" {
        let inner = state.inner.lock().expect("lock");
        let mut tags: Vec<String> = inner
            .manifests
            .get(&repo)
            .map(|m| {
                m.keys()
                    .filter(|k| !k.starts_with("sha256:") && !k.contains(':'))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        tags.sort();
        let body = serde_json::to_vec(&json!({"name": repo, "tags": tags})).unwrap_or_default();
        return json_ok(body);
    }
    if let Some(reference) = rest.strip_prefix("/manifests/") {
        match method {
            "GET" | "HEAD" => {
                let inner = state.inner.lock().expect("lock");
                let found = inner
                    .manifests
                    .get(&repo)
                    .and_then(|m| m.get(reference).cloned());
                match found {
                    Some((media_type, body)) => {
                        let mut headers = vec![("Content-Type".into(), media_type)];
                        let resp_body = if method == "HEAD" {
                            headers.push(("Content-Length".into(), body.len().to_string()));
                            Vec::new()
                        } else {
                            body
                        };
                        drop(inner);
                        (200, headers, resp_body)
                    }
                    None => error_response(404, "MANIFEST_UNKNOWN", "manifest unknown"),
                }
            }
            "PUT" => {
                let media_type = req
                    .header("content-type")
                    .unwrap_or("application/vnd.oci.image.manifest.v1+json")
                    .to_string();
                let digest = crate::fixtures::sha256_digest(&req.body);
                let mut inner = state.inner.lock().expect("lock");
                let entry = inner.manifests.entry(repo.clone()).or_default();
                entry.insert(
                    reference.to_string(),
                    (media_type.clone(), req.body.clone()),
                );
                entry.insert(digest.clone(), (media_type, req.body.clone()));
                drop(inner);
                (
                    201,
                    vec![("Location".into(), format!("/v2/{repo}/manifests/{digest}"))],
                    Vec::new(),
                )
            }
            "DELETE" => {
                let mut inner = state.inner.lock().expect("lock");
                let removed = if let Some(map) = inner.manifests.get_mut(&repo) {
                    let removed_digest = map
                        .get(reference)
                        .map(|(_, body)| crate::fixtures::sha256_digest(body))
                        .or_else(|| {
                            reference
                                .starts_with("sha256:")
                                .then(|| reference.to_string())
                        });
                    let direct = map.remove(reference).is_some();
                    let mut removed_any = direct;
                    if let Some(digest) = removed_digest {
                        let doomed: Vec<String> = map
                            .iter()
                            .filter(|(key, (_, body))| {
                                *key == &digest || crate::fixtures::sha256_digest(body) == digest
                            })
                            .map(|(key, _)| key.clone())
                            .collect();
                        for key in doomed {
                            map.remove(&key);
                            removed_any = true;
                        }
                    }
                    removed_any
                } else {
                    false
                };
                if removed {
                    drop(inner);
                    (202, Vec::new(), Vec::new())
                } else {
                    error_response(404, "MANIFEST_UNKNOWN", "manifest unknown")
                }
            }
            _ => error_response(405, "UNSUPPORTED", "method not allowed"),
        }
    } else if rest.starts_with("/blobs/") && !rest.starts_with("/blobs/uploads/") {
        let digest = rest.strip_prefix("/blobs/").unwrap_or_default();
        match method {
            "GET" | "HEAD" => {
                let inner = state.inner.lock().expect("lock");
                match inner.blobs.get(digest).cloned() {
                    Some(body) => {
                        let headers = vec![
                            ("Content-Type".into(), "application/octet-stream".into()),
                            ("Docker-Content-Digest".into(), digest.to_string()),
                        ];
                        drop(inner);
                        if method == "HEAD" {
                            (
                                200,
                                {
                                    let mut h = headers;
                                    h.push(("Content-Length".into(), body.len().to_string()));
                                    h
                                },
                                Vec::new(),
                            )
                        } else {
                            (200, headers, body)
                        }
                    }
                    None => error_response(404, "BLOB_UNKNOWN", "blob unknown"),
                }
            }
            _ => error_response(405, "UNSUPPORTED", "method not allowed"),
        }
    } else if rest == "/blobs/uploads/" && method == "POST" {
        let mut inner = state.inner.lock().expect("lock");
        inner.upload_counter += 1;
        let id = format!("upload-{}", inner.upload_counter);
        inner.uploads.insert(id.clone(), (repo.clone(), Vec::new()));
        drop(inner);
        (
            202,
            vec![("Location".into(), format!("/v2/{repo}/blobs/uploads/{id}"))],
            Vec::new(),
        )
    } else if let Some(id) = rest.strip_prefix("/blobs/uploads/") {
        match method {
            "PATCH" => {
                let mut inner = state.inner.lock().expect("lock");
                if let Some((_, data)) = inner.uploads.get_mut(id) {
                    data.extend_from_slice(&req.body);
                    drop(inner);
                    (
                        202,
                        vec![("Location".into(), format!("/v2/{repo}/blobs/uploads/{id}"))],
                        Vec::new(),
                    )
                } else {
                    error_response(404, "BLOB_UPLOAD_UNKNOWN", "upload unknown")
                }
            }
            "PUT" => {
                let query = req.query();
                let digest = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("digest="))
                    .map(percent_decode)
                    .unwrap_or_default();
                let mut inner = state.inner.lock().expect("lock");
                if let Some((_, mut data)) = inner.uploads.remove(id) {
                    data.extend_from_slice(&req.body);
                    let actual = crate::fixtures::sha256_digest(&data);
                    if digest.is_empty() || digest == actual {
                        inner.blobs.insert(actual.clone(), data);
                        drop(inner);
                        (
                            201,
                            vec![
                                ("Location".into(), format!("/v2/{repo}/blobs/{actual}")),
                                ("Docker-Content-Digest".into(), actual),
                            ],
                            Vec::new(),
                        )
                    } else {
                        error_response(400, "DIGEST_INVALID", "provided digest did not match")
                    }
                } else {
                    error_response(404, "BLOB_UPLOAD_UNKNOWN", "upload unknown")
                }
            }
            "DELETE" => {
                let mut inner = state.inner.lock().expect("lock");
                inner.uploads.remove(id);
                drop(inner);
                (204, Vec::new(), Vec::new())
            }
            _ => error_response(405, "UNSUPPORTED", "method not allowed"),
        }
    } else {
        error_response(404, "NOT_FOUND", "not found")
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(v) = u8::from_str_radix(&input[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn write_response(
    socket: &mut TcpStream,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let mut out = format!("HTTP/1.1 {status} {reason}\r\n");
    let has_cl = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_cl {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("Connection: keep-alive\r\n\r\n");
    socket.write_all(out.as_bytes()).await?;
    socket.write_all(body).await?;
    socket.flush().await
}
