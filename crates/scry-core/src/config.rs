//! Containers configuration files: `registries.conf`, `registries.d` and
//! `containers-tls-details.yaml`.
//!
//! The parsers in this module are intentionally tolerant of unknown fields so
//! that newer configuration options do not break older `scry` builds.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Path to the system-wide `registries.conf`.
pub const DEFAULT_REGISTRIES_CONF: &str = "/etc/containers/registries.conf";
/// Path to the user-specific `registries.conf` below `$XDG_CONFIG_HOME`.
pub const USER_REGISTRIES_CONF: &str = "containers/registries.conf";
/// Directory containing the system-wide `registries.conf.d` drop-ins.
pub const DEFAULT_REGISTRIES_CONF_DIR: &str = "/etc/containers/registries.conf.d";
/// Directory containing the system-wide `registries.d` signature configuration.
pub const DEFAULT_REGISTRIES_D: &str = "/etc/containers/registries.d";
/// Default certificates directory used by the `docker` transport.
pub const DEFAULT_CERTS_D: &str = "/etc/containers/certs.d";

/// Errors returned while loading configuration files.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("parsing registries configuration {path:?}: {message}")]
    ParseToml { path: String, message: String },
    #[error("parsing YAML {path:?}: {message}")]
    ParseYaml { path: String, message: String },
    #[error("{0}")]
    Message(String),
}

/// Returns the user's home directory from `$HOME`.
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
}

/// Returns `$XDG_CONFIG_HOME`, falling back to `$HOME/.config`.
pub fn xdg_config_home() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME")
        && !dir.is_empty() {
            return Some(PathBuf::from(dir));
        }
    home_dir().map(|home| home.join(".config"))
}

/// Returns the default search paths for the main `registries.conf` file,
/// ordered from highest to lowest priority.
pub fn default_registries_conf_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(config_home) = xdg_config_home() {
        paths.push(config_home.join(USER_REGISTRIES_CONF));
    }
    paths.push(PathBuf::from(DEFAULT_REGISTRIES_CONF));
    paths.push(PathBuf::from("/usr/share/containers/registries.conf"));
    paths
}

/// Returns the default drop-in directories for `registries.conf.d`.
pub fn default_registries_conf_dropin_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(config_home) = xdg_config_home() {
        dirs.push(config_home.join("containers/registries.conf.d"));
    }
    dirs.push(PathBuf::from(DEFAULT_REGISTRIES_CONF_DIR));
    dirs.push(PathBuf::from("/usr/share/containers/registries.conf.d"));
    dirs
}

/// Returns the default search directories for `registries.d` YAML files.
pub fn default_registries_d_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(config_home) = xdg_config_home() {
        dirs.push(config_home.join("containers/registries.d"));
    }
    dirs.push(PathBuf::from(DEFAULT_REGISTRIES_D));
    dirs.push(PathBuf::from("/usr/share/containers/registries.d"));
    dirs
}

/// Options controlling how configuration files are located.
#[derive(Debug, Clone, Default)]
pub struct ConfigOptions {
    /// Explicit `--registries-conf` path.
    pub registries_conf: Option<PathBuf>,
    /// Explicit drop-in directory for `registries.conf`, mostly useful for tests.
    pub registries_conf_dir: Option<PathBuf>,
    /// Explicit `--registries.d` directory.
    pub registries_dir: Option<PathBuf>,
    /// Explicit `--tls-details` YAML file.
    pub tls_details: Option<PathBuf>,
}

/// One mirror endpoint of a registry block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MirrorConfig {
    pub location: String,
    pub insecure: bool,
    #[serde(rename = "pull-from-mirror", skip_serializing_if = "Option::is_none")]
    pub pull_from_mirror: Option<String>,
    #[serde(rename = "namespace-proxy", skip_serializing_if = "Option::is_none")]
    pub namespace_proxy: Option<String>,
}

/// A `[[registry]]` block in `registries.conf`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RegistryConfig {
    pub prefix: String,
    pub location: String,
    pub insecure: bool,
    pub blocked: bool,
    #[serde(rename = "mirror")]
    pub mirrors: Vec<MirrorConfig>,
    #[serde(rename = "mirror-by-digest-only")]
    pub mirror_by_digest_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(rename = "namespace-proxy", skip_serializing_if = "Option::is_none")]
    pub namespace_proxy: Option<String>,
}

impl RegistryConfig {
    /// Returns the prefix used for matching references, defaulting to the
    /// location when no explicit prefix is configured.
    pub fn effective_prefix(&self) -> &str {
        if self.prefix.is_empty() {
            &self.location
        } else {
            &self.prefix
        }
    }

    /// Returns the normalized location (the prefix is only a rewrite rule;
    /// when location is empty, callers keep the original reference).
    pub fn effective_location(&self) -> &str {
        if self.location.is_empty() {
            &self.prefix
        } else {
            &self.location
        }
    }
}

/// Parsed `registries.conf` configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RegistriesConfig {
    #[serde(rename = "unqualified-search-registries")]
    pub unqualified_search_registries: Vec<String>,
    #[serde(rename = "credential-helpers")]
    pub credential_helpers: Vec<String>,
    #[serde(rename = "short-name-mode", skip_serializing_if = "Option::is_none")]
    pub short_name_mode: Option<String>,
    #[serde(rename = "registry")]
    pub registries: Vec<RegistryConfig>,
}

/// The effective registry configuration for a lookup.
#[derive(Debug, Clone)]
pub struct RegistryLookup<'a> {
    pub registry: &'a RegistryConfig,
    /// The endpoint that should actually be contacted (rewritten location).
    pub endpoint: LookupEndpoint<'a>,
    pub mirrors: Vec<LookupEndpoint<'a>>,
}

/// An endpoint selected for a registry lookup.
#[derive(Debug, Clone)]
pub struct LookupEndpoint<'a> {
    pub location: &'a str,
    pub insecure: bool,
    pub pull_from_mirror: Option<&'a str>,
    pub namespace_proxy: Option<&'a str>,
}

impl RegistriesConfig {
    /// Parses the TOML subset used by `registries.conf`.
    pub fn parse_toml(content: &str) -> Result<Self, ConfigError> {
        Ok(parse_registries_toml(content, "<input>")?.config)
    }

    /// Loads and validates a single `registries.conf` file.
    pub fn load_file(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(parse_registries_toml(&content, &path.display().to_string())?.config)
    }

    /// Returns the first configured unqualified search registry, if any.
    pub fn default_registry(&self) -> Option<&str> {
        self.unqualified_search_registries
            .first()
            .map(String::as_str)
    }

    /// Finds the registry block with the longest matching prefix for a
    /// fully-explicit reference such as `quay.io/org/image:tag`.
    pub fn find_registry(&self, reference: &str) -> Option<&RegistryConfig> {
        let mut best: Option<(&RegistryConfig, usize)> = None;
        for registry in &self.registries {
            let prefix = registry.effective_prefix();
            if let Some(len) = ref_matching_prefix(reference, prefix)
                && best.is_none_or(|(_, best_len)| len > best_len) {
                    best = Some((registry, len));
                }
        }
        best.map(|(registry, _)| registry)
    }

    /// Returns the deterministic registry lookup result for a reference.
    pub fn lookup(&self, reference: &str) -> Option<RegistryLookup<'_>> {
        let registry = self.find_registry(reference)?;
        let mirrors = registry
            .mirrors
            .iter()
            .map(|mirror| LookupEndpoint {
                location: &mirror.location,
                insecure: mirror.insecure,
                pull_from_mirror: mirror.pull_from_mirror.as_deref(),
                namespace_proxy: mirror.namespace_proxy.as_deref(),
            })
            .collect();
        Some(RegistryLookup {
            registry,
            endpoint: LookupEndpoint {
                location: registry.effective_location(),
                insecure: registry.insecure,
                pull_from_mirror: None,
                namespace_proxy: registry.namespace_proxy.as_deref(),
            },
            mirrors,
        })
    }

    /// Returns whether the matching registry block is marked insecure.
    pub fn is_insecure(&self, reference: &str) -> bool {
        self.find_registry(reference)
            .is_some_and(|registry| registry.insecure)
    }

    /// Returns whether the matching registry block is blocked.
    pub fn is_blocked(&self, reference: &str) -> bool {
        self.find_registry(reference)
            .is_some_and(|registry| registry.blocked)
    }

    /// Returns mirrored endpoints for a reference (without rewriting the
    /// reference itself; callers handle prefix rewriting).
    pub fn mirrors_for(&self, reference: &str) -> Vec<&MirrorConfig> {
        self.find_registry(reference)
            .map(|registry| registry.mirrors.iter().collect())
            .unwrap_or_default()
    }

    fn merge_parsed(&mut self, update: ParsedRegistries) {
        for registry in update.config.registries {
            let prefix = registry.effective_prefix().to_string();
            if let Some(existing) = self
                .registries
                .iter_mut()
                .find(|r| r.effective_prefix() == prefix)
            {
                *existing = registry;
            } else {
                self.registries.push(registry);
            }
        }
        self.registries
            .sort_by(|a, b| a.effective_prefix().cmp(b.effective_prefix()));
        if update.has_unqualified_search_registries {
            self.unqualified_search_registries = update.config.unqualified_search_registries;
        }
        if update.has_credential_helpers {
            self.credential_helpers = update.config.credential_helpers;
        }
        if update.has_short_name_mode {
            self.short_name_mode = update.config.short_name_mode;
        }
    }
}

/// Loads `registries.conf` and its drop-ins according to the standard
/// containers configuration lookup rules.
pub fn load_registries_conf(options: &ConfigOptions) -> Result<RegistriesConfig, ConfigError> {
    let mut config = RegistriesConfig::default();

    let explicit_main = options.registries_conf.clone().or_else(|| {
        std::env::var_os("CONTAINERS_REGISTRIES_CONF")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    });
    let env_main = options.registries_conf.is_none()
        && std::env::var_os("CONTAINERS_REGISTRIES_CONF")
            .filter(|value| !value.is_empty())
            .is_some();

    if let Some(path) = &explicit_main {
        let content = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.clone(),
            source,
        })?;
        config.merge_parsed(parse_registries_toml(
            &content,
            &path.display().to_string(),
        )?);
    } else {
        for path in default_registries_conf_paths() {
            if path.is_file() {
                let content = std::fs::read_to_string(&path).map_err(|source| ConfigError::Read {
                    path: path.clone(),
                    source,
                })?;
                config.merge_parsed(parse_registries_toml(
                    &content,
                    &path.display().to_string(),
                )?);
                break;
            }
        }
    }

    // The CONTAINERS_REGISTRIES_CONF environment variable suppresses the
    // regular drop-in directories (matching containers/image), while an
    // explicit --registries-conf still reads system drop-ins.
    if !env_main {
        let dirs = match &options.registries_conf_dir {
            Some(dir) => vec![dir.clone()],
            None => default_registries_conf_dropin_dirs(),
        };
        for path in collect_dropin_files(&dirs, &["conf"])? {
            let content = std::fs::read_to_string(&path).map_err(|source| ConfigError::Read {
                path: path.clone(),
                source,
            })?;
            config.merge_parsed(parse_registries_toml(
                &content,
                &path.display().to_string(),
            )?);
        }
    }

    if options.registries_conf.is_none() && options.registries_conf_dir.is_none()
        && let Some(path) = std::env::var_os("CONTAINERS_REGISTRIES_CONF_OVERRIDE")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
        {
            let content = std::fs::read_to_string(&path).map_err(|source| ConfigError::Read {
                path: path.clone(),
                source,
            })?;
            config.merge_parsed(parse_registries_toml(
                &content,
                &path.display().to_string(),
            )?);
        }

    if config.credential_helpers.is_empty() {
        config
            .credential_helpers
            .push("containers-auth.json".to_string());
    }
    Ok(config)
}

fn collect_dropin_files(dirs: &[PathBuf], extensions: &[&str]) -> Result<Vec<PathBuf>, ConfigError> {
    // `dirs` is ordered from highest to lowest priority. A file with the same
    // basename in a higher-priority directory wins; the resulting files are
    // processed sorted by basename.
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    for dir in dirs.iter().rev() {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(ConfigError::Read {
                    path: dir.clone(),
                    source,
                });
            }
        };
        for entry in entries {
            let entry = entry.map_err(|source| ConfigError::Read {
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let matches = path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| extensions.contains(&ext));
            if !matches {
                continue;
            }
            if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
                files.insert(name.to_string(), path);
            }
        }
    }
    Ok(files.into_values().collect())
}

fn ref_matching_prefix(reference: &str, prefix: &str) -> Option<usize> {
    if prefix.is_empty() {
        return None;
    }
    if let Some(suffix) = prefix.strip_prefix("*.") {
        let index = reference.find(suffix)?;
        if reference[..index].contains('/') {
            return None;
        }
        let end = index + suffix.len();
        if end == reference.len()
            || matches!(reference.as_bytes()[end], b':' | b'/' | b'@')
        {
            return Some(end);
        }
        return None;
    }
    if !reference.starts_with(prefix) {
        return None;
    }
    if reference.len() == prefix.len() {
        return Some(prefix.len());
    }
    match reference.as_bytes()[prefix.len()] {
        b':' | b'/' | b'@' => Some(prefix.len()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Minimal TOML parser for registries.conf
// ---------------------------------------------------------------------------

struct ParsedRegistries {
    config: RegistriesConfig,
    has_unqualified_search_registries: bool,
    has_credential_helpers: bool,
    has_short_name_mode: bool,
}

enum Table {
    Root,
    Registry(usize),
    Mirror(usize, usize),
    Ignore,
}

enum TomlValue {
    String(String),
    Bool(bool),
    Array(Vec<TomlValue>),
    Other,
}

struct TomlParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> TomlParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws_comments(&mut self) {
        loop {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b'#' {
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn skip_inline_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn starts_with(&self, text: &str) -> bool {
        self.input[self.pos..].starts_with(text)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        let quote = self
            .peek()
            .ok_or_else(|| "unexpected end of input in string".to_string())?;
        self.pos += 1;
        let mut out = String::new();
        while let Some(byte) = self.peek() {
            self.pos += 1;
            if byte == quote {
                return Ok(out);
            }
            if quote == b'"' && byte == b'\\' {
                let escaped = self
                    .peek()
                    .ok_or_else(|| "unterminated escape sequence".to_string())?;
                self.pos += 1;
                match escaped {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'u' => {
                        let code = self.read_hex(4)?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| "invalid unicode escape".to_string())?;
                        out.push(ch);
                    }
                    b'U' => {
                        let code = self.read_hex(8)?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| "invalid unicode escape".to_string())?;
                        out.push(ch);
                    }
                    other => out.push(other as char),
                }
            } else if quote == b'"' && byte >= 0x80 {
                // Re-read the full UTF-8 character starting at this byte.
                let start = self.pos - 1;
                let ch = self.input[start..]
                    .chars()
                    .next()
                    .ok_or_else(|| "invalid UTF-8 in string".to_string())?;
                self.pos = start + ch.len_utf8();
                out.push(ch);
            } else {
                out.push(byte as char);
            }
        }
        Err("unterminated string".to_string())
    }

    fn read_hex(&mut self, digits: usize) -> Result<u32, String> {
        let end = self.pos + digits;
        if end > self.bytes.len() {
            return Err("truncated unicode escape".to_string());
        }
        let text = &self.input[self.pos..end];
        self.pos = end;
        u32::from_str_radix(text, 16).map_err(|_| "invalid unicode escape".to_string())
    }

    fn parse_key(&mut self) -> Result<String, String> {
        if matches!(self.peek(), Some(b'"') | Some(b'\'')) {
            return self.parse_string();
        }
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.') {
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(self.input[start..self.pos].to_string())
    }

    fn parse_array(&mut self) -> Result<TomlValue, String> {
        debug_assert_eq!(self.peek(), Some(b'['));
        self.pos += 1;
        let mut values = Vec::new();
        loop {
            self.skip_ws_comments();
            match self.peek() {
                Some(b']') => {
                    self.pos += 1;
                    return Ok(TomlValue::Array(values));
                }
                None => return Err("unterminated array".to_string()),
                _ => {}
            }
            let value = self.parse_value()?;
            values.push(value);
            self.skip_ws_comments();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b']') {
                return Err("expected ',' or ']' in array".to_string());
            }
        }
    }

    fn parse_inline_table(&mut self) -> Result<TomlValue, String> {
        debug_assert_eq!(self.peek(), Some(b'{'));
        let mut depth = 0usize;
        while let Some(byte) = self.peek() {
            self.pos += 1;
            match byte {
                b'"' | b'\'' => {
                    let quote = byte;
                    while let Some(inner) = self.peek() {
                        self.pos += 1;
                        if inner == b'\\' && quote == b'"' {
                            if self.peek().is_some() {
                                self.pos += 1;
                            }
                        } else if inner == quote {
                            break;
                        }
                    }
                }
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Ok(TomlValue::Other);
                    }
                }
                _ => {}
            }
        }
        Err("unterminated inline table".to_string())
    }

    fn parse_value(&mut self) -> Result<TomlValue, String> {
        self.skip_inline_ws();
        match self.peek() {
            Some(b'"') | Some(b'\'') => Ok(TomlValue::String(self.parse_string()?)),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_inline_table(),
            Some(_) => {
                let start = self.pos;
                while let Some(byte) = self.peek() {
                    if byte.is_ascii_whitespace()
                        || matches!(byte, b',' | b']' | b'}' | b'#')
                    {
                        break;
                    }
                    self.pos += 1;
                }
                let token = &self.input[start..self.pos];
                Ok(match token {
                    "true" => TomlValue::Bool(true),
                    "false" => TomlValue::Bool(false),
                    _ => TomlValue::Other,
                })
            }
            None => Err("expected a value".to_string()),
        }
    }

    fn parse_header(&mut self) -> Result<String, String> {
        let double = self.starts_with("[[");
        self.pos += if double { 2 } else { 1 };
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos] != b']' {
            self.pos += 1;
        }
        let name = self.input[start..self.pos].trim().to_string();
        if self.pos >= self.bytes.len() {
            return Err("unterminated table header".to_string());
        }
        self.pos += 1;
        if double {
            if self.peek() != Some(b']') {
                return Err("expected ']]' in table header".to_string());
            }
            self.pos += 1;
        }
        Ok(name)
    }
}

fn parse_registries_toml(content: &str, path: &str) -> Result<ParsedRegistries, ConfigError> {
    let mut parser = TomlParser::new(content);
    let mut config = RegistriesConfig::default();
    let mut parsed = ParsedRegistries {
        config: RegistriesConfig::default(),
        has_unqualified_search_registries: false,
        has_credential_helpers: false,
        has_short_name_mode: false,
    };
    let mut table = Table::Root;

    let error = |message: String| ConfigError::ParseToml {
        path: path.to_string(),
        message,
    };

    loop {
        parser.skip_ws_comments();
        if parser.pos >= parser.bytes.len() {
            break;
        }
        if let Some(b'[') = parser.peek() {
            let name = parser.parse_header().map_err(&error)?;
            match name.as_str() {
                "registry" => {
                    config.registries.push(RegistryConfig::default());
                    table = Table::Registry(config.registries.len() - 1);
                }
                "registry.mirror" => {
                    if let Some(index) = config
                        .registries
                        .iter()
                        .rposition(|registry| !registry.location.is_empty() || !registry.prefix.is_empty())
                    {
                        config.registries[index].mirrors.push(MirrorConfig::default());
                        let mirror_index = config.registries[index].mirrors.len() - 1;
                        table = Table::Mirror(index, mirror_index);
                    } else if let Some(registry) = config.registries.last_mut() {
                        registry.mirrors.push(MirrorConfig::default());
                        let mirror_index = registry.mirrors.len() - 1;
                        let index = config.registries.len() - 1;
                        table = Table::Mirror(index, mirror_index);
                    } else {
                        // A mirror without a preceding registry is invalid;
                        // keep a placeholder registry so the error surfaces
                        // during validation instead of silently passing.
                        config.registries.push(RegistryConfig::default());
                        let index = config.registries.len() - 1;
                        config.registries[index].mirrors.push(MirrorConfig::default());
                        table = Table::Mirror(index, 0);
                    }
                }
                _ => {
                    // Unknown tables (for example `[aliases]` from distro
                    // short-name drop-ins) are ignored but their keys still
                    // need to be skipped using the normal key/value parser.
                    table = Table::Ignore;
                }
            }
            continue;
        }

        let key = parser.parse_key().map_err(&error)?;
        if key.is_empty() {
            return Err(error(format!(
                "unexpected character at byte {}",
                parser.pos
            )));
        }
        parser.skip_inline_ws();
        if parser.peek() != Some(b'=') {
            return Err(error(format!("expected '=' after key {key:?}")));
        }
        parser.pos += 1;
        let value = parser.parse_value().map_err(&error)?;

        match &mut table {
            Table::Root => match key.as_str() {
                "unqualified-search-registries" => {
                    parsed.has_unqualified_search_registries = true;
                    config.unqualified_search_registries = string_array(value);
                }
                "credential-helpers" => {
                    parsed.has_credential_helpers = true;
                    config.credential_helpers = string_array(value);
                }
                "short-name-mode" => {
                    parsed.has_short_name_mode = true;
                    config.short_name_mode = match value {
                        TomlValue::String(text) => Some(text),
                        _ => None,
                    };
                }
                _ => {}
            },
            Table::Registry(index) => {
                if let Some(registry) = config.registries.get_mut(*index) {
                    match key.as_str() {
                        "prefix" => set_string(&mut registry.prefix, value),
                        "location" => set_string(&mut registry.location, value),
                        "insecure" => set_bool(&mut registry.insecure, value),
                        "blocked" => set_bool(&mut registry.blocked, value),
                        "mirror-by-digest-only" => {
                            set_bool(&mut registry.mirror_by_digest_only, value)
                        }
                        "identity" => {
                            if let TomlValue::String(text) = value {
                                registry.identity = Some(text);
                            }
                        }
                        "namespace-proxy" => {
                            if let TomlValue::String(text) = value {
                                registry.namespace_proxy = Some(text);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Table::Mirror(registry_index, mirror_index) => {
                if let Some(mirror) = config
                    .registries
                    .get_mut(*registry_index)
                    .and_then(|registry| registry.mirrors.get_mut(*mirror_index))
                {
                    match key.as_str() {
                        "location" => set_string(&mut mirror.location, value),
                        "insecure" => set_bool(&mut mirror.insecure, value),
                        "pull-from-mirror" => {
                            if let TomlValue::String(text) = value {
                                mirror.pull_from_mirror = Some(text);
                            }
                        }
                        "namespace-proxy" => {
                            if let TomlValue::String(text) = value {
                                mirror.namespace_proxy = Some(text);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Table::Ignore => {}
        }
    }

    for registry in &mut config.registries {
        validate_registry(registry).map_err(&error)?;
    }
    parsed.config = config;
    Ok(parsed)
}

fn string_array(value: TomlValue) -> Vec<String> {
    match value {
        TomlValue::Array(values) => values
            .into_iter()
            .filter_map(|value| match value {
                TomlValue::String(text) => Some(text),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn set_string(target: &mut String, value: TomlValue) {
    if let TomlValue::String(text) = value {
        *target = text;
    }
}

fn set_bool(target: &mut bool, value: TomlValue) {
    if let TomlValue::Bool(flag) = value {
        *target = flag;
    }
}

fn normalize_location(input: &str) -> Result<String, String> {
    let trimmed = input.trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return Err(format!(
            "invalid location '{input}': URI schemes are not supported"
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_registry(registry: &mut RegistryConfig) -> Result<(), String> {
    registry.location = normalize_location(&registry.location)?;
    if registry.prefix.is_empty() {
        if registry.location.is_empty() {
            return Err("invalid condition: both location and prefix are unset".to_string());
        }
        registry.prefix = registry.location.clone();
    } else {
        registry.prefix = normalize_location(&registry.prefix)?;
        if !registry.prefix.starts_with("*.") && registry.location.is_empty() {
            return Err(
                "invalid condition: location is unset and prefix is not in the format: *.example.com"
                    .to_string(),
            );
        }
    }
    for mirror in &mut registry.mirrors {
        mirror.location = normalize_location(&mirror.location)?;
        if mirror.location.is_empty() {
            return Err("invalid mirror: location cannot be empty".to_string());
        }
        if let Some(pull_from_mirror) = &mirror.pull_from_mirror
            && !matches!(pull_from_mirror.as_str(), "all" | "digest-only" | "tag-only") {
                return Err(format!(
                    "invalid pull-from-mirror value {pull_from_mirror:?}: must be \"all\", \"digest-only\" or \"tag-only\""
                ));
            }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// registries.d
// ---------------------------------------------------------------------------

/// Lookaside / sigstore configuration for one namespace.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RegistryNamespace {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lookaside: Option<String>,
    #[serde(rename = "lookaside-staging", skip_serializing_if = "Option::is_none")]
    pub lookaside_staging: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sigstore: Option<String>,
    #[serde(rename = "sigstore-staging", skip_serializing_if = "Option::is_none")]
    pub sigstore_staging: Option<String>,
    #[serde(
        rename = "use-sigstore-attachments",
        skip_serializing_if = "Option::is_none"
    )]
    pub use_sigstore_attachments: Option<bool>,
}

fn nonempty_option(value: &Option<String>) -> Option<&str> {
    value
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

impl RegistryNamespace {
    /// Returns the top-level signature storage URL for read or write access.
    pub fn signature_top_level(&self, write: bool) -> Option<&str> {
        if write {
            if let Some(value) = nonempty_option(&self.lookaside_staging) {
                return Some(value);
            }
            if let Some(value) = nonempty_option(&self.sigstore_staging) {
                return Some(value);
            }
        }
        nonempty_option(&self.lookaside).or_else(|| nonempty_option(&self.sigstore))
    }
}

/// Parsed `registries.d` configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RegistriesDConfig {
    #[serde(rename = "default-docker", skip_serializing_if = "Option::is_none")]
    pub default_docker: Option<RegistryNamespace>,
    pub docker: BTreeMap<String, RegistryNamespace>,
}

impl RegistriesDConfig {
    /// Parses a single `registries.d` YAML document.
    pub fn parse_yaml(content: &str) -> Result<Self, ConfigError> {
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        let value: serde_yaml::Value =
            serde_yaml::from_str(content).map_err(|error| ConfigError::ParseYaml {
                path: "<input>".to_string(),
                message: error.to_string(),
            })?;
        if value.is_null() {
            return Ok(Self::default());
        }
        serde_yaml::from_value(value).map_err(|error| ConfigError::ParseYaml {
            path: "<input>".to_string(),
            message: error.to_string(),
        })
    }

    /// Loads a single `registries.d` YAML file.
    pub fn load_file(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        let value: serde_yaml::Value =
            serde_yaml::from_str(&content).map_err(|error| ConfigError::ParseYaml {
                path: path.display().to_string(),
                message: error.to_string(),
            })?;
        if value.is_null() {
            return Ok(Self::default());
        }
        serde_yaml::from_value(value).map_err(|error| ConfigError::ParseYaml {
            path: path.display().to_string(),
            message: error.to_string(),
        })
    }

    /// Loads and merges all YAML files in a `registries.d` directory.
    pub fn load_dir(dir: &Path) -> Result<Self, ConfigError> {
        let content = load_registries_d_from_dirs(std::slice::from_ref(&dir.to_path_buf()))?;
        Ok(content)
    }

    /// Returns the configured top-level signature storage URL for an image
    /// reference, or `None` when no `docker` namespace or `default-docker`
    /// entry applies.
    pub fn lookaside_top_level(&self, image_ref: &str, write: bool) -> Option<String> {
        let parsed = parse_image_ref(image_ref);
        for candidate in &parsed.policy_candidates {
            if let Some(namespace) = self.docker.get(candidate)
                && let Some(top) = namespace_top_level(namespace, write) {
                    return Some(top);
                }
        }
        self.default_docker
            .as_ref()
            .and_then(|namespace| namespace_top_level(namespace, write))
    }

    /// Returns whether sigstore attachments should be used for an image.
    pub fn use_sigstore_attachments(&self, image_ref: &str) -> bool {
        let parsed = parse_image_ref(image_ref);
        for candidate in &parsed.policy_candidates {
            if let Some(namespace) = self.docker.get(candidate)
                && let Some(flag) = namespace.use_sigstore_attachments {
                    return flag;
                }
        }
        self.default_docker
            .as_ref()
            .and_then(|namespace| namespace.use_sigstore_attachments)
            .unwrap_or(false)
    }

    /// Returns the signature storage base URL (including the repository path
    /// but not the manifest digest) for an image reference.
    pub fn signature_storage_base_url(&self, image_ref: &str, write: bool) -> String {
        let parsed = parse_image_ref(image_ref);
        let top = self
            .lookaside_top_level(image_ref, write)
            .unwrap_or_else(default_lookaside_storage_url);
        format!(
            "{}/{}",
            top.trim_end_matches('/'),
            parsed.repository_path.trim_start_matches('/')
        )
    }

    /// Returns the lookaside URL for a particular manifest digest and
    /// signature index (0-based, serialized as `signature-1`, ...).
    pub fn signature_storage_url(
        &self,
        image_ref: &str,
        manifest_digest: &str,
        index: usize,
        write: bool,
    ) -> Result<String, ConfigError> {
        let (algorithm, encoded) = manifest_digest.split_once(':').ok_or_else(|| {
            ConfigError::Message(format!("invalid manifest digest {manifest_digest:?}"))
        })?;
        if algorithm.is_empty()
            || encoded.is_empty()
            || !encoded
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(ConfigError::Message(format!(
                "invalid manifest digest {manifest_digest:?}"
            )));
        }
        let base = self.signature_storage_base_url(image_ref, write);
        Ok(format!(
            "{base}@{algorithm}={encoded}/signature-{}",
            index + 1
        ))
    }
}

fn namespace_top_level(namespace: &RegistryNamespace, write: bool) -> Option<String> {
    namespace
        .signature_top_level(write)
        .map(str::to_string)
}

/// Loads `registries.d` from the explicit directory or the standard search
/// directories. Duplicate namespace definitions are an error, matching
/// containers/image.
pub fn load_registries_d(options: &ConfigOptions) -> Result<RegistriesDConfig, ConfigError> {
    let dirs = match &options.registries_dir {
        Some(dir) => vec![dir.clone()],
        None => default_registries_d_dirs(),
    };
    load_registries_d_from_dirs(&dirs)
}

fn load_registries_d_from_dirs(dirs: &[PathBuf]) -> Result<RegistriesDConfig, ConfigError> {
    let files = collect_dropin_files(dirs, &["yaml", "yml"])?;
    let mut merged = RegistriesDConfig::default();
    let mut default_docker_origin: Option<PathBuf> = None;
    let mut namespace_origins: BTreeMap<String, PathBuf> = BTreeMap::new();
    for path in files {
        let parsed = RegistriesDConfig::load_file(&path)?;
        if let Some(default_docker) = parsed.default_docker {
            if let Some(previous) = &default_docker_origin {
                return Err(ConfigError::Message(format!(
                    "Error parsing signature storage configuration: \"default-docker\" defined both in {previous:?} and {path:?}"
                )));
            }
            default_docker_origin = Some(path.clone());
            merged.default_docker = Some(default_docker);
        }
        for (name, namespace) in parsed.docker {
            if let Some(previous) = namespace_origins.get(&name) {
                return Err(ConfigError::Message(format!(
                    "Error parsing signature storage configuration: \"docker\" namespace {name:?} defined both in {previous:?} and {path:?}"
                )));
            }
            namespace_origins.insert(name.clone(), path.clone());
            merged.docker.insert(name, namespace);
        }
    }
    Ok(merged)
}

/// Returns the built-in default signature lookaside directory URL
/// (`file:///var/lib/containers/sigstore` for root, otherwise below
/// `$HOME/.local/share/containers/sigstore`).
pub fn default_lookaside_storage_url() -> String {
    #[cfg(unix)]
    fn is_root() -> bool {
        unsafe extern "C" {
            fn getuid() -> u32;
        }
        // SAFETY: getuid has no preconditions and never fails.
        unsafe { getuid() == 0 }
    }
    #[cfg(not(unix))]
    fn is_root() -> bool {
        false
    }

    if is_root() {
        "file:///var/lib/containers/sigstore".to_string()
    } else {
        let home = home_dir().unwrap_or_else(|| PathBuf::from("/"));
        format!(
            "file://{}/.local/share/containers/sigstore",
            home.display()
        )
    }
}

struct ParsedImageRef {
    repository_path: String,
    policy_candidates: Vec<String>,
}

fn parse_image_ref(image_ref: &str) -> ParsedImageRef {
    let input = image_ref.strip_prefix("docker://").unwrap_or(image_ref);
    // Strip digest and tag to obtain the repository name, while keeping the
    // full identity for exact policy lookup.
    let without_digest = input.split('@').next().unwrap_or(input);
    let last_slash = without_digest.rfind('/');
    let tag_index = without_digest
        .rfind(':')
        .filter(|index| last_slash.is_none_or(|slash| *index > slash));
    let name = match tag_index {
        Some(index) => &without_digest[..index],
        None => without_digest,
    };

    let (registry, path) = split_registry_and_path(name);
    let full_name = if registry.is_empty() {
        path.to_string()
    } else {
        format!("{registry}/{path}")
    };

    let mut policy_candidates = Vec::new();
    // Full identity including tag/digest, as understood by
    // PolicyConfigurationIdentity.
    let suffix = &input[name.len()..];
    let full_identity = format!("{full_name}{suffix}");
    policy_candidates.push(full_identity);

    // Namespaces: repository, parent namespaces, registry host.
    let mut current = full_name.clone();
    loop {
        if !policy_candidates.contains(&current) {
            policy_candidates.push(current.clone());
        }
        let Some(slash) = current.rfind('/') else {
            break;
        };
        current.truncate(slash);
    }
    // Wildcard domains based on the registry host without port.
    let host = registry.split(':').next().unwrap_or(registry);
    let mut domain = host;
    while let Some(dot) = domain.find('.') {
        domain = &domain[dot + 1..];
        let candidate = format!("*.{domain}");
        if !policy_candidates.contains(&candidate) {
            policy_candidates.push(candidate);
        }
    }

    let repository_path = if registry.is_empty() {
        // For unqualified references default to docker.io/library/name.
        if path.contains('/') {
            format!("docker.io/{path}")
        } else {
            format!("docker.io/library/{path}")
        }
    } else {
        path.to_string()
    };

    ParsedImageRef {
        repository_path,
        policy_candidates,
    }
}

fn split_registry_and_path(name: &str) -> (&str, &str) {
    if let Some((first, rest)) = name.split_once('/')
        && (first.contains('.') || first.contains(':') || first.eq_ignore_ascii_case("localhost")) {
            return (first, rest);
        }
    ("", name)
}

// ---------------------------------------------------------------------------
// containers-tls-details.yaml
// ---------------------------------------------------------------------------

/// Minimal representation of `containers-tls-details.yaml(5)`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsDetails {
    #[serde(rename = "minVersion", skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    #[serde(rename = "cipherSuites", skip_serializing_if = "Option::is_none")]
    pub cipher_suites: Option<Vec<String>>,
    #[serde(rename = "namedGroups", skip_serializing_if = "Option::is_none")]
    pub named_groups: Option<Vec<String>>,
}

impl TlsDetails {
    /// Parses a `containers-tls-details.yaml` document. Unknown fields are
    /// ignored.
    pub fn parse_yaml(content: &str) -> Result<Self, ConfigError> {
        if content.trim().is_empty() {
            return Ok(Self::default());
        }
        let value: serde_yaml::Value =
            serde_yaml::from_str(content).map_err(|error| ConfigError::ParseYaml {
                path: "<input>".to_string(),
                message: error.to_string(),
            })?;
        if value.is_null() {
            return Ok(Self::default());
        }
        serde_yaml::from_value(value).map_err(|error| ConfigError::ParseYaml {
            path: "<input>".to_string(),
            message: error.to_string(),
        })
    }

    /// Loads a `containers-tls-details.yaml` file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        if content.trim().is_empty() {
            return Ok(Self::default());
        }
        let value: serde_yaml::Value =
            serde_yaml::from_str(&content).map_err(|error| ConfigError::ParseYaml {
                path: path.display().to_string(),
                message: error.to_string(),
            })?;
        if value.is_null() {
            return Ok(Self::default());
        }
        serde_yaml::from_value(value).map_err(|error| ConfigError::ParseYaml {
            path: path.display().to_string(),
            message: error.to_string(),
        })
    }

    /// Loads `--tls-details` if it was configured.
    pub fn load_optional(options: &ConfigOptions) -> Result<Option<Self>, ConfigError> {
        match &options.tls_details {
            Some(path) => Ok(Some(Self::load(path)?)),
            None => Ok(None),
        }
    }

    /// Returns `true` if no settings are present.
    pub fn is_empty(&self) -> bool {
        self.min_version.is_none()
            && self.cipher_suites.is_none()
            && self.named_groups.is_none()
    }
}
