//! Registry credential storage (`containers/auth.json` and Docker
//! `config.json`) plus login/logout/get-login operations.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::registry::{ClientConfig, RegistryClient, RegistryError};

/// Credentials for a registry or repository.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    pub identity_token: Option<String>,
}

impl Credentials {
    /// Creates username/password credentials.
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            identity_token: None,
        }
    }

    /// Returns an empty (anonymous) credential set.
    pub fn anonymous() -> Self {
        Self::default()
    }

    /// Returns true when no username, password or identity token is present.
    pub fn is_empty(&self) -> bool {
        self.username.is_empty()
            && self.password.is_empty()
            && self
                .identity_token
                .as_deref()
                .is_none_or(|token| token.is_empty())
    }
}

/// Errors from credential storage and login/logout operations.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("{0}")]
    Message(String),
    #[error("reading {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("writing to file {path:?}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("unmarshaling JSON at {path:?}: {source}")]
    ReadJson {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("unmarshaling JSON at {path:?}: {message}")]
    InvalidJson { path: PathBuf, message: String },
    #[error("marshaling JSON {path:?}: {source}")]
    Serialize {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("invalid base64 in credentials for {key:?}: {source}")]
    Base64 {
        key: String,
        #[source]
        source: base64::DecodeError,
    },
    #[error(transparent)]
    Registry(#[from] RegistryError),
    #[error("not logged into {0}")]
    NotLoggedIn(String),
}

/// One entry under `auths` in a credentials file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identitytoken: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// In-memory representation of `auth.json` / `config.json`.
#[derive(Debug, Clone, Default)]
pub struct AuthFile {
    pub auths: BTreeMap<String, AuthEntry>,
    pub cred_helpers: BTreeMap<String, String>,
    pub extra: Map<String, Value>,
}

impl AuthFile {
    /// Loads a containers auth file or Docker config file. A missing file is
    /// treated as an empty configuration (matching containers/image).
    pub fn load(path: &Path) -> Result<Self, AuthError> {
        let raw = match std::fs::read(path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(source) => {
                return Err(AuthError::Read {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        if raw.iter().all(|byte| byte.is_ascii_whitespace()) {
            return Err(AuthError::InvalidJson {
                path: path.to_path_buf(),
                message: "empty credentials file".to_string(),
            });
        }
        let value: Value = serde_json::from_slice(&raw).map_err(|source| AuthError::ReadJson {
            path: path.to_path_buf(),
            source,
        })?;
        let Value::Object(mut root) = value else {
            return Err(AuthError::InvalidJson {
                path: path.to_path_buf(),
                message: "expected a JSON object".to_string(),
            });
        };

        let mut auth_file = Self::default();
        if let Some(auths_value) = root.remove("auths") {
            match auths_value {
                Value::Null => {}
                Value::Object(auths) => {
                    for (key, value) in auths {
                        let entry: AuthEntry = serde_json::from_value(value).map_err(|source| {
                            AuthError::ReadJson {
                                path: path.to_path_buf(),
                                source,
                            }
                        })?;
                        auth_file.auths.insert(key, entry);
                    }
                }
                _ => {
                    return Err(AuthError::InvalidJson {
                        path: path.to_path_buf(),
                        message: "\"auths\" must be an object".to_string(),
                    });
                }
            }
        }
        if let Some(helpers_value) = root.remove("credHelpers") {
            match helpers_value {
                Value::Null => {}
                Value::Object(helpers) => {
                    for (key, value) in helpers {
                        let helper = value.as_str().ok_or_else(|| AuthError::InvalidJson {
                            path: path.to_path_buf(),
                            message: "credHelpers values must be strings".to_string(),
                        })?;
                        auth_file.cred_helpers.insert(key, helper.to_string());
                    }
                }
                _ => {
                    return Err(AuthError::InvalidJson {
                        path: path.to_path_buf(),
                        message: "\"credHelpers\" must be an object".to_string(),
                    });
                }
            }
        }
        auth_file.extra = root;
        Ok(auth_file)
    }

    /// Loads a legacy `~/.dockercfg` file (a bare map of registry to auth
    /// entries).
    pub fn load_legacy(path: &Path) -> Result<Self, AuthError> {
        let raw = match std::fs::read(path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(source) => {
                return Err(AuthError::Read {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        if raw.iter().all(|byte| byte.is_ascii_whitespace()) {
            return Err(AuthError::InvalidJson {
                path: path.to_path_buf(),
                message: "empty credentials file".to_string(),
            });
        }
        let value: Value = serde_json::from_slice(&raw).map_err(|source| AuthError::ReadJson {
            path: path.to_path_buf(),
            source,
        })?;
        let Value::Object(root) = value else {
            return Err(AuthError::InvalidJson {
                path: path.to_path_buf(),
                message: "expected a JSON object".to_string(),
            });
        };
        let mut auth_file = Self::default();
        for (key, value) in root {
            if !value.is_object() {
                continue;
            }
            let entry: AuthEntry =
                serde_json::from_value(value).map_err(|source| AuthError::ReadJson {
                    path: path.to_path_buf(),
                    source,
                })?;
            auth_file.auths.insert(key, entry);
        }
        Ok(auth_file)
    }

    /// Serializes the credentials file, preserving unknown top-level and
    /// per-entry fields.
    pub fn to_json_value(&self) -> Value {
        let mut root = self.extra.clone();
        let auths = serde_json::to_value(&self.auths).unwrap_or_else(|_| Value::Object(Map::new()));
        root.insert("auths".to_string(), auths);
        if !self.cred_helpers.is_empty()
            && let Ok(value) = serde_json::to_value(&self.cred_helpers)
        {
            root.insert("credHelpers".to_string(), value);
        }
        Value::Object(root)
    }

    /// Writes the credentials file atomically with mode 0600.
    pub fn save(&self, path: &Path) -> Result<(), AuthError> {
        let value = self.to_json_value();
        let mut data =
            serde_json::to_vec_pretty(&value).map_err(|source| AuthError::Serialize {
                path: path.to_path_buf(),
                source,
            })?;
        data.push(b'\n');
        write_file_atomic(path, &data).map_err(|source| AuthError::Write {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Looks up credentials for a registry, repository or namespace key.
    pub fn get(&self, key: &str) -> Result<Option<Credentials>, AuthError> {
        for candidate in auth_lookup_order(key) {
            if let Some(entry) = self.auths.get(&candidate) {
                return decode_entry(&candidate, entry);
            }
        }
        // Fall back to normalized registry entries (e.g. Docker's
        // `https://index.docker.io/v1/` key matching `docker.io`).
        let registry = key.split('/').next().unwrap_or(key);
        let normalized_registry = normalize_registry(registry);
        for (entry_key, entry) in &self.auths {
            if normalize_auth_file_key(entry_key, false) == normalized_registry {
                return decode_entry(entry_key, entry);
            }
        }
        Ok(None)
    }

    /// Sets username/password credentials for `key`.
    pub fn set(&mut self, key: &str, username: &str, password: &str) {
        let encoded = BASE64.encode(format!("{username}:{password}"));
        let entry = self.auths.entry(key.to_string()).or_default();
        entry.auth = Some(encoded);
        entry.identitytoken = None;
        entry.username = None;
        entry.password = None;
    }

    /// Sets an identity token for `key`.
    pub fn set_identity_token(&mut self, key: &str, token: &str) {
        let entry = self.auths.entry(key.to_string()).or_default();
        entry.auth = None;
        entry.identitytoken = Some(token.to_string());
        entry.username = None;
        entry.password = None;
    }

    /// Removes credentials for `key`. Returns true when an entry was removed.
    pub fn remove(&mut self, key: &str) -> bool {
        if self.auths.remove(key).is_some() {
            return true;
        }
        let registry = key.split('/').next().unwrap_or(key);
        if key == registry {
            let normalized_registry = normalize_registry(registry);
            let matching: Vec<String> = self
                .auths
                .keys()
                .filter(|entry_key| {
                    normalize_auth_file_key(entry_key, false) == normalized_registry
                })
                .cloned()
                .collect();
            let mut removed = false;
            for entry_key in matching {
                removed |= self.auths.remove(&entry_key).is_some();
            }
            return removed;
        }
        false
    }

    /// Clears all stored credentials.
    pub fn clear_all(&mut self) {
        self.auths.clear();
        self.cred_helpers.clear();
    }
}

fn auth_lookup_order(key: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut current = key.trim_end_matches('/').to_string();
    loop {
        keys.push(current.clone());
        match current.rfind('/') {
            Some(index) => current.truncate(index),
            None => break,
        }
    }
    keys
}

fn normalize_registry(registry: &str) -> String {
    match registry {
        "registry-1.docker.io" | "docker.io" => "index.docker.io".to_string(),
        other => other.to_string(),
    }
}

fn normalize_auth_file_key(key: &str, legacy: bool) -> String {
    let stripped = key
        .strip_prefix("http://")
        .or_else(|| key.strip_prefix("https://"));
    let mut normalized = match stripped {
        Some(rest) => rest,
        None => key,
    };
    if legacy || stripped.is_some() {
        normalized = normalized.split('/').next().unwrap_or(normalized);
    }
    normalize_registry(normalized.trim_end_matches('/'))
}

fn decode_entry(key: &str, entry: &AuthEntry) -> Result<Option<Credentials>, AuthError> {
    let identity_token = entry
        .identitytoken
        .as_deref()
        .filter(|token| !token.is_empty())
        .map(str::to_string);
    let mut username = String::new();
    let mut password = String::new();
    let mut had_auth_field = false;

    if let Some(auth) = entry.auth.as_deref().filter(|auth| !auth.is_empty()) {
        had_auth_field = true;
        let decoded = BASE64.decode(auth).map_err(|source| AuthError::Base64 {
            key: key.to_string(),
            source,
        })?;
        let decoded = String::from_utf8_lossy(&decoded);
        match decoded.split_once(':') {
            Some((user, pass)) => {
                username = user.to_string();
                password = pass.trim_end_matches('\0').to_string();
            }
            None => return Ok(None),
        }
    }
    if let Some(explicit_username) = entry.username.as_deref().filter(|value| !value.is_empty()) {
        username = explicit_username.to_string();
    }
    if let Some(explicit_password) = entry.password.as_deref().filter(|value| !value.is_empty()) {
        password = explicit_password.to_string();
    }

    if username.is_empty() && password.is_empty() && identity_token.is_none() {
        return Ok(None);
    }
    if !had_auth_field && username.is_empty() && password.is_empty() && identity_token.is_none() {
        return Ok(None);
    }
    Ok(Some(Credentials {
        username,
        password,
        identity_token,
    }))
}

fn write_file_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("auth.json");
    let temp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp_path)?;
    if let Err(error) = file.write_all(data).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(error);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    drop(file);
    if let Err(error) = std::fs::rename(&temp_path, path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(error);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Auth file path resolution
// ---------------------------------------------------------------------------

/// Explicit auth file path overrides (`--authfile` /
/// `--compat-auth-file`).
#[derive(Debug, Clone, Default)]
pub struct AuthFileOptions {
    pub authfile: Option<PathBuf>,
    pub compat_auth_file: Option<PathBuf>,
}

/// One path searched when reading credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPathEntry {
    pub path: PathBuf,
    pub legacy: bool,
}

/// Resolved read/write credential file locations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAuthPaths {
    pub primary: PathBuf,
    pub write_path: PathBuf,
    pub docker_compat: bool,
    pub user_specified: bool,
    pub read_paths: Vec<AuthPathEntry>,
}

#[cfg(unix)]
fn current_uid() -> u32 {
    unsafe extern "C" {
        fn getuid() -> u32;
    }
    // SAFETY: getuid takes no parameters and always succeeds.
    unsafe { getuid() }
}

#[cfg(not(unix))]
fn current_uid() -> u32 {
    0
}

fn default_primary_auth_path() -> PathBuf {
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR")
        && !runtime_dir.is_empty()
    {
        return PathBuf::from(runtime_dir).join("containers/auth.json");
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from(format!("/run/containers/{}/auth.json", current_uid()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let home = std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));
        home.join(".config/containers/auth.json")
    }
}

/// Resolves credential file read/write locations following
/// containers/common and containers/image rules.
pub fn resolve_auth_paths(options: &AuthFileOptions) -> Result<ResolvedAuthPaths, AuthError> {
    if options.authfile.is_some() && options.compat_auth_file.is_some() {
        return Err(AuthError::Message(
            "options for paths to the credential file and to the Docker-compatible credential file can not be set simultaneously".to_string(),
        ));
    }

    if let Some(path) = &options.authfile {
        return Ok(ResolvedAuthPaths {
            primary: path.clone(),
            write_path: path.clone(),
            docker_compat: false,
            user_specified: true,
            read_paths: vec![AuthPathEntry {
                path: path.clone(),
                legacy: false,
            }],
        });
    }
    if let Some(path) = &options.compat_auth_file {
        return Ok(ResolvedAuthPaths {
            primary: path.clone(),
            write_path: path.clone(),
            docker_compat: true,
            user_specified: true,
            read_paths: vec![AuthPathEntry {
                path: path.clone(),
                legacy: false,
            }],
        });
    }
    if let Some(env_path) = std::env::var_os("REGISTRY_AUTH_FILE")
        && !env_path.is_empty()
    {
        let path = PathBuf::from(env_path);
        return Ok(ResolvedAuthPaths {
            primary: path.clone(),
            write_path: path.clone(),
            docker_compat: false,
            user_specified: true,
            read_paths: vec![AuthPathEntry {
                path,
                legacy: false,
            }],
        });
    }
    if let Some(docker_config) = std::env::var_os("DOCKER_CONFIG")
        && !docker_config.is_empty()
    {
        let path = PathBuf::from(docker_config).join("config.json");
        return Ok(ResolvedAuthPaths {
            primary: path.clone(),
            write_path: path.clone(),
            docker_compat: true,
            user_specified: true,
            read_paths: vec![AuthPathEntry {
                path,
                legacy: false,
            }],
        });
    }

    let primary = default_primary_auth_path();
    let home = std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from);
    let config_home = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|home| home.join(".config")));

    let mut read_paths = vec![AuthPathEntry {
        path: primary.clone(),
        legacy: false,
    }];
    if let Some(config_home) = config_home {
        let path = config_home.join("containers/auth.json");
        if path != primary {
            read_paths.push(AuthPathEntry {
                path,
                legacy: false,
            });
        }
    }
    if let Some(home) = &home {
        let docker_config = home.join(".docker/config.json");
        if docker_config != primary {
            read_paths.push(AuthPathEntry {
                path: docker_config,
                legacy: false,
            });
        }
        read_paths.push(AuthPathEntry {
            path: home.join(".dockercfg"),
            legacy: true,
        });
    }

    Ok(ResolvedAuthPaths {
        primary: primary.clone(),
        write_path: primary,
        docker_compat: false,
        user_specified: false,
        read_paths,
    })
}

/// Returns the default credential file path used for reading/writing.
pub fn default_auth_file_path() -> Result<PathBuf, AuthError> {
    Ok(resolve_auth_paths(&AuthFileOptions::default())?.write_path)
}

/// Looks up credentials across all read paths, returning the credentials and
/// the file they came from.
pub fn lookup_credentials_with_path(
    paths: &ResolvedAuthPaths,
    key: &str,
) -> Result<Option<(Credentials, PathBuf)>, AuthError> {
    for entry in &paths.read_paths {
        let file = if entry.legacy {
            AuthFile::load_legacy(&entry.path)?
        } else {
            AuthFile::load(&entry.path)?
        };
        if let Some(credentials) = file.get(key)?
            && !credentials.is_empty()
        {
            return Ok(Some((credentials, entry.path.clone())));
        }
    }
    Ok(None)
}

/// Looks up credentials across all read paths.
pub fn lookup_credentials(
    paths: &ResolvedAuthPaths,
    key: &str,
) -> Result<Option<Credentials>, AuthError> {
    Ok(lookup_credentials_with_path(paths, key)?.map(|(credentials, _)| credentials))
}

// ---------------------------------------------------------------------------
// Login / logout / get-login
// ---------------------------------------------------------------------------

/// Options for [`login`] and [`get_login`].
#[derive(Debug, Clone)]
pub struct LoginOptions {
    pub authfile: Option<PathBuf>,
    pub compat_auth_file: Option<PathBuf>,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Optional Bearer token used directly to validate the login.
    pub registry_token: Option<String>,
    pub tls_verify: bool,
    pub cert_dir: Option<PathBuf>,
    pub tls_details: Option<PathBuf>,
    pub get_login: bool,
    pub verbose: bool,
    pub accept_repositories: bool,
    pub write_back: bool,
    pub timeout: Option<Duration>,
    pub retry_times: u32,
    pub retry_delay: Option<Duration>,
    pub user_agent_prefix: Option<String>,
}

impl Default for LoginOptions {
    fn default() -> Self {
        Self {
            authfile: None,
            compat_auth_file: None,
            username: None,
            password: None,
            registry_token: None,
            tls_verify: true,
            cert_dir: None,
            tls_details: None,
            get_login: false,
            verbose: false,
            accept_repositories: true,
            write_back: true,
            timeout: None,
            retry_times: 0,
            retry_delay: None,
            user_agent_prefix: None,
        }
    }
}

/// Result of a successful login or get-login operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginOutcome {
    LoginSucceeded {
        key: String,
        registry: String,
        username: String,
        auth_file: PathBuf,
    },
    ExistingCredentialsValid {
        key: String,
        registry: String,
        username: String,
    },
    GetLogin {
        key: String,
        username: String,
    },
}

impl LoginOutcome {
    /// Returns the lines skopeo prints for this outcome.
    pub fn messages(&self) -> Vec<String> {
        match self {
            Self::LoginSucceeded { .. } => vec!["Login Succeeded!".to_string()],
            Self::ExistingCredentialsValid { key, registry, .. } => vec![
                format!("Authenticating with existing credentials for {key}"),
                format!("Existing credentials are valid. Already logged in to {registry}"),
            ],
            Self::GetLogin { username, .. } => vec![username.clone()],
        }
    }

    /// Returns the primary output line for this outcome.
    pub fn message(&self) -> String {
        self.messages().last().cloned().unwrap_or_default()
    }

    /// Returns the logged-in username, if available.
    pub fn username(&self) -> &str {
        match self {
            Self::LoginSucceeded { username, .. }
            | Self::ExistingCredentialsValid { username, .. }
            | Self::GetLogin { username, .. } => username,
        }
    }

    /// Returns the auth file that was written, if any.
    pub fn auth_file(&self) -> Option<&Path> {
        match self {
            Self::LoginSucceeded { auth_file, .. } => Some(auth_file),
            _ => None,
        }
    }
}

/// Options for [`logout`].
#[derive(Debug, Clone)]
pub struct LogoutOptions {
    pub authfile: Option<PathBuf>,
    pub compat_auth_file: Option<PathBuf>,
    pub all: bool,
    pub accept_repositories: bool,
    pub tls_verify: bool,
}

impl Default for LogoutOptions {
    fn default() -> Self {
        Self {
            authfile: None,
            compat_auth_file: None,
            all: false,
            accept_repositories: true,
            tls_verify: true,
        }
    }
}

/// Result of a successful logout operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogoutOutcome {
    Removed { key: String, auth_file: PathBuf },
    RemovedAll { auth_file: PathBuf },
}

impl LogoutOutcome {
    /// Returns the output line skopeo prints.
    pub fn message(&self) -> String {
        match self {
            Self::Removed { key, .. } => format!("Removed login credentials for {key}"),
            Self::RemovedAll { .. } => "Removed login credentials for all registries".to_string(),
        }
    }

    /// Returns true because logout only returns `Ok` when something was
    /// removed (not-logged-in is reported as `AuthError::NotLoggedIn`).
    pub fn removed(&self) -> bool {
        true
    }

    /// Returns the auth file that was updated.
    pub fn auth_file(&self) -> &Path {
        match self {
            Self::Removed { auth_file, .. } | Self::RemovedAll { auth_file } => auth_file,
        }
    }
}

fn replace_url_by_host_port(arg: &str) -> String {
    if let Some(rest) = arg
        .strip_prefix("https://")
        .or_else(|| arg.strip_prefix("http://"))
    {
        return rest.split('/').next().unwrap_or(rest).to_string();
    }
    arg.to_string()
}

/// Normalizes a login/logout argument into `(key, registry)`.
pub fn parse_credentials_key(
    arg: &str,
    accept_repositories: bool,
) -> Result<(String, String), AuthError> {
    let key = replace_url_by_host_port(arg.trim());
    if key.is_empty() {
        return Err(AuthError::Message(
            "please provide a registry to log in to".to_string(),
        ));
    }
    let registry = key.split('/').next().unwrap_or(&key).to_string();
    if !accept_repositories {
        return Ok((registry.clone(), registry));
    }
    if key == registry {
        return Ok((key, registry));
    }
    if key.contains('@') {
        return Err(AuthError::Message(format!(
            "parse reference from {key:?}: contains a digest"
        )));
    }
    if let Some((_, rest)) = key.split_once('/')
        && rest.contains(':')
    {
        return Err(AuthError::Message(format!(
            "parse reference from {key:?}: contains a tag"
        )));
    }
    Ok((key, registry))
}

fn client_config_for(
    options: &LoginOptions,
    auth: Option<Credentials>,
    registry_token: Option<String>,
) -> ClientConfig {
    ClientConfig {
        auth,
        registry_token,
        tls_verify: options.tls_verify,
        cert_dir: options.cert_dir.clone(),
        tls_details: options.tls_details.clone(),
        timeout: options.timeout,
        retry_times: options.retry_times,
        retry_delay: options.retry_delay,
        user_agent_prefix: options.user_agent_prefix.clone(),
        extra_accept: Vec::new(),
    }
}

async fn validate_credentials(
    registry: &str,
    options: &LoginOptions,
    credentials: Option<Credentials>,
    registry_token: Option<String>,
) -> Result<(), RegistryError> {
    let config = client_config_for(options, credentials, registry_token);
    let client = RegistryClient::new(registry, config)?;
    client.check_auth().await
}

/// Writes username/password credentials to the configured write path.
pub fn write_credentials(
    paths: &ResolvedAuthPaths,
    key: &str,
    username: &str,
    password: &str,
) -> Result<PathBuf, AuthError> {
    let write_key = if paths.docker_compat {
        if key.contains('/') {
            return Err(AuthError::Message(format!(
                "Credentials cannot be recorded in Docker-compatible format with namespaced key {key:?}"
            )));
        }
        if matches!(
            key,
            "docker.io"
                | "https://index.docker.io/v1/"
                | "index.docker.io"
                | "registry-1.docker.io"
        ) {
            "https://index.docker.io/v1/".to_string()
        } else {
            key.to_string()
        }
    } else {
        key.to_string()
    };

    let mut file = AuthFile::load(&paths.write_path)?;
    file.set(&write_key, username, password);
    file.save(&paths.write_path)?;
    Ok(paths.write_path.clone())
}

fn write_identity_token(
    paths: &ResolvedAuthPaths,
    key: &str,
    token: &str,
) -> Result<PathBuf, AuthError> {
    if paths.docker_compat && key.contains('/') {
        return Err(AuthError::Message(format!(
            "Credentials cannot be recorded in Docker-compatible format with namespaced key {key:?}"
        )));
    }
    let write_key = if paths.docker_compat
        && matches!(
            key,
            "docker.io"
                | "https://index.docker.io/v1/"
                | "index.docker.io"
                | "registry-1.docker.io"
        ) {
        "https://index.docker.io/v1/"
    } else {
        key
    };
    let mut file = AuthFile::load(&paths.write_path)?;
    file.set_identity_token(write_key, token);
    file.save(&paths.write_path)?;
    Ok(paths.write_path.clone())
}

/// Validates credentials against the registry's `/v2/` endpoint and writes
/// them to the auth file on success.
pub async fn login(registry: &str, options: &LoginOptions) -> Result<LoginOutcome, AuthError> {
    let paths = resolve_auth_paths(&AuthFileOptions {
        authfile: options.authfile.clone(),
        compat_auth_file: options.compat_auth_file.clone(),
    })?;
    let (key, registry_host) = parse_credentials_key(registry, options.accept_repositories)?;
    let existing = lookup_credentials(&paths, &key)?.unwrap_or_default();

    if options.get_login {
        if existing.username.is_empty() {
            return Err(AuthError::NotLoggedIn(key));
        }
        return Ok(LoginOutcome::GetLogin {
            key,
            username: existing.username,
        });
    }

    if existing
        .identity_token
        .as_deref()
        .is_some_and(|token| !token.is_empty())
    {
        return Err(AuthError::Message(
            "currently logged in, auth file contains an Identity token".to_string(),
        ));
    }

    let has_new_input = options
        .username
        .as_deref()
        .is_some_and(|value| !value.is_empty())
        || options
            .password
            .as_deref()
            .is_some_and(|value| !value.is_empty())
        || options
            .registry_token
            .as_deref()
            .is_some_and(|value| !value.is_empty());

    if !has_new_input {
        if !existing.username.is_empty() && !existing.password.is_empty() {
            match validate_credentials(
                &registry_host,
                options,
                Some(Credentials::new(
                    existing.username.clone(),
                    existing.password.clone(),
                )),
                None,
            )
            .await
            {
                Ok(()) => {
                    return Ok(LoginOutcome::ExistingCredentialsValid {
                        key,
                        registry: registry_host,
                        username: existing.username,
                    });
                }
                Err(_) => {
                    return Err(AuthError::Message(
                        "Existing credentials are invalid, please enter valid username and password".to_string(),
                    ));
                }
            }
        }
        return Err(AuthError::Message(
            "getting username and password: username and password must be provided".to_string(),
        ));
    }

    let registry_token = options
        .registry_token
        .clone()
        .filter(|token| !token.is_empty());
    let username = options
        .username
        .clone()
        .unwrap_or_else(|| existing.username.clone());
    let password = options.password.clone().unwrap_or_default();

    let credentials = if username.is_empty() && password.is_empty() {
        None
    } else {
        Some(Credentials::new(username.clone(), password.clone()))
    };

    match validate_credentials(&registry_host, options, credentials, registry_token.clone()).await {
        Ok(()) => {
            let written_username = username;
            let auth_file = if options.write_back {
                if written_username.is_empty() && password.is_empty() {
                    if let Some(token) = registry_token.as_deref() {
                        write_identity_token(&paths, &key, token)?
                    } else {
                        paths.write_path.clone()
                    }
                } else {
                    let stored_password = if password.is_empty() {
                        registry_token.clone().unwrap_or_default()
                    } else {
                        password
                    };
                    write_credentials(&paths, &key, &written_username, &stored_password)?
                }
            } else {
                paths.write_path.clone()
            };
            Ok(LoginOutcome::LoginSucceeded {
                key,
                registry: registry_host,
                username: written_username,
                auth_file,
            })
        }
        Err(RegistryError::Unauthorized(_)) => Err(AuthError::Message(format!(
            "logging into {key:?}: invalid username/password"
        ))),
        Err(error) => Err(AuthError::Message(format!(
            "authenticating creds for {key:?}: {error}"
        ))),
    }
}

/// Removes credentials for a registry (or all registries with `--all`).
pub fn logout(registry: Option<&str>, options: &LogoutOptions) -> Result<LogoutOutcome, AuthError> {
    for explicit in [&options.authfile, &options.compat_auth_file]
        .into_iter()
        .flatten()
    {
        if !explicit.exists() {
            return Err(AuthError::Message(format!(
                "credential file is not accessible: faccessat {}: no such file or directory",
                explicit.display()
            )));
        }
    }
    let paths = resolve_auth_paths(&AuthFileOptions {
        authfile: options.authfile.clone(),
        compat_auth_file: options.compat_auth_file.clone(),
    })?;

    if options.all {
        if registry.is_some() {
            return Err(AuthError::Message("--all takes no arguments".to_string()));
        }
        let mut file = AuthFile::load(&paths.write_path)?;
        file.clear_all();
        file.save(&paths.write_path)?;
        return Ok(LogoutOutcome::RemovedAll {
            auth_file: paths.write_path,
        });
    }

    let Some(arg) = registry else {
        return Err(AuthError::Message(
            "please provide a registry to log out from".to_string(),
        ));
    };
    let (key, _registry_host) = parse_credentials_key(arg, options.accept_repositories)?;
    let mut file = AuthFile::load(&paths.write_path)?;
    if file.remove(&key) {
        file.save(&paths.write_path)?;
        Ok(LogoutOutcome::Removed {
            key,
            auth_file: paths.write_path,
        })
    } else {
        Err(AuthError::NotLoggedIn(key))
    }
}

/// Returns the username currently logged into a registry.
pub fn get_login(registry: &str, options: &LoginOptions) -> Result<String, AuthError> {
    let paths = resolve_auth_paths(&AuthFileOptions {
        authfile: options.authfile.clone(),
        compat_auth_file: options.compat_auth_file.clone(),
    })?;
    let (key, _registry_host) = parse_credentials_key(registry, options.accept_repositories)?;
    let credentials = lookup_credentials(&paths, &key)?.unwrap_or_default();
    if credentials.username.is_empty() {
        Err(AuthError::NotLoggedIn(key))
    } else {
        Ok(credentials.username)
    }
}
