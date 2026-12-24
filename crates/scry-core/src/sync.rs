//! `scry sync`: synchronize one or more images between registries and local
//! `dir:` transports, including the `yaml` source transport.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::auth::{AuthFileOptions, Credentials, lookup_credentials, resolve_auth_paths};
use crate::compression::CompressionAlgorithm;
use crate::config::{
    ConfigOptions, RegistriesConfig, RegistriesDConfig, load_registries_conf, load_registries_d,
};
use crate::copy::{CopyOptions, CryptoOptions, MultiArchSelection, SigningOptions, copy_image};
use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::manifest::Platform;
use crate::policy::{ImageInfo, Policy, PolicyContext, PolicyRequirement};
use crate::reference::{DockerReference, ImageReference, ReferenceSpec, Transport};
use crate::registry::{ClientConfig, RegistryClient, RegistryError};
use crate::remote::{RemoteDestination, RemoteSource};
use crate::signing::ImageSignature;
use crate::transport::{
    ImageDestination, ImageSource, SystemContext, open_destination, open_source,
};

/// Per-endpoint options for a sync source or destination.
#[derive(Debug, Clone, Default)]
pub struct SyncEndpointOptions {
    /// `--authfile` for this endpoint.
    pub authfile: Option<PathBuf>,
    /// `--compat-auth-file` for this endpoint (Docker-compatible format).
    pub compat_auth_file: Option<PathBuf>,
    /// `--cert-dir` for this endpoint.
    pub cert_dir: Option<PathBuf>,
    /// `--creds` (`username[:password]`).
    pub creds: Option<String>,
    /// `--username`.
    pub username: Option<String>,
    /// `--password`.
    pub password: Option<String>,
    /// `--registry-token` used directly as a Bearer token.
    pub registry_token: Option<String>,
    /// `--no-creds`: access anonymously.
    pub no_creds: bool,
    /// `--tls-verify`; `None` uses `registries.conf` / default verification.
    pub tls_verify: Option<bool>,
    /// Optional shared blob directory for local `oci:` destinations.
    pub shared_blob_dir: Option<PathBuf>,
}

impl SyncEndpointOptions {
    /// Validates mutually exclusive credential options and credential syntax.
    pub fn validate(&self) -> Result<()> {
        if self.creds.is_some() && self.no_creds {
            return Err(Error::Other(
                "creds and no-creds cannot be specified at the same time".into(),
            ));
        }
        if self.username.is_some() && self.no_creds {
            return Err(Error::Other(
                "username and no-creds cannot be specified at the same time".into(),
            ));
        }
        if self.creds.is_some() && self.username.is_some() {
            return Err(Error::Other(
                "creds and username cannot be specified at the same time".into(),
            ));
        }
        if self.username.is_some() != self.password.is_some() {
            if self.username.is_some() {
                return Err(Error::Other(
                    "password must be specified when username is specified".into(),
                ));
            }
            return Err(Error::Other(
                "username must be specified when password is specified".into(),
            ));
        }
        if let Some(creds) = &self.creds {
            parse_creds(creds)?;
        }
        Ok(())
    }

    /// Resolves the explicitly-specified credentials for this endpoint, if any.
    pub fn explicit_credentials(&self) -> Result<Option<Credentials>> {
        if self.no_creds {
            return Ok(Some(Credentials::default()));
        }
        if let Some(creds) = &self.creds {
            let (username, password) = parse_creds(creds)?;
            return Ok(Some(Credentials::new(username, password)));
        }
        if let Some(username) = &self.username {
            return Ok(Some(Credentials::new(
                username.clone(),
                self.password.clone().unwrap_or_default(),
            )));
        }
        Ok(None)
    }
}

fn parse_creds(creds: &str) -> Result<(String, String)> {
    if creds.is_empty() {
        return Err(Error::Other("credentials can't be empty".into()));
    }
    let (username, password) = creds.split_once(':').unwrap_or((creds, ""));
    if username.is_empty() {
        return Err(Error::Other("username can't be empty".into()));
    }
    Ok((username.to_string(), password.to_string()))
}

/// Options for [`sync_images`] / [`sync_images_collect`].
#[derive(Debug, Clone, Default)]
pub struct SyncOptions {
    /// Source transport: `docker`, `dir`, or `yaml`.
    pub src_transport: String,
    /// Destination transport: `docker` or `dir`.
    pub dest_transport: String,
    /// Source argument (repository/image name, directory path or YAML path).
    pub source: String,
    /// Destination argument (registry/repository prefix or directory path).
    pub destination: String,
    /// Source registry / auth options.
    pub src: SyncEndpointOptions,
    /// Destination registry / auth options.
    pub dest: SyncEndpointOptions,
    /// Prefix copied images with the full source image path at the destination.
    pub scoped: bool,
    /// String appended to destination tags/paths.
    pub append_suffix: String,
    /// Copy all instances of a manifest list/index.
    pub all: bool,
    /// Compute and report operations without copying image data.
    pub dry_run: bool,
    /// Continue syncing after individual image copy errors.
    pub keep_going: bool,
    /// Optional digest file path (`digest image-reference` per line).
    pub digestfile: Option<PathBuf>,
    /// Manifest format (`oci`, `v2s1`, or `v2s2`).
    pub format: Option<String>,
    /// Preserve manifest digests during copy.
    pub preserve_digests: bool,
    /// Do not copy signatures.
    pub remove_signatures: bool,
    /// Do not copy manifest-list signatures while preserving per-instance ones.
    pub remove_list_signatures: bool,
    /// Download nondistributable (foreign) layers.
    pub download_foreign_layers: bool,
    /// Strip removed platforms when copying selected platforms.
    pub strip_removed_platforms: bool,
    /// Force compression of `dir:` destination layers.
    pub dest_compress: bool,
    /// Force decompression of `dir:` destination layers.
    pub dest_decompress: bool,
    /// Allow uncompressed layers for OCI destinations.
    pub dest_oci_accept_uncompressed_layers: bool,
    /// Explicit compression format name for destination layers.
    pub dest_compress_format: Option<String>,
    /// Compression level for destination layers.
    pub dest_compress_level: Option<i32>,
    /// Force conversion to the destination compression format.
    pub dest_force_compression_format: bool,
    /// Platform overrides.
    pub override_os: Option<String>,
    pub override_arch: Option<String>,
    pub override_variant: Option<String>,
    /// Explicit platform for manifest-list selection; overrides the fields above.
    pub platform: Option<Platform>,
    /// Signing options forwarded to the copy engine.
    pub signing: SigningOptions,
    /// Encryption/decryption options forwarded to the copy engine.
    pub crypto: CryptoOptions,
    /// Suppress copy engine progress messages.
    pub quiet: bool,
    /// Use an "allow everything" policy (`--insecure-policy`).
    pub insecure_policy: bool,
    /// Explicit trust policy file (`--policy`).
    pub policy_path: Option<PathBuf>,
    /// Require at least one policy requirement to verify signatures
    /// (`--require-signed`).
    pub require_signed: bool,
    /// Global config paths (`--registries-conf`, `--registries.d`,
    /// `--tls-details`).
    pub registries_conf: Option<PathBuf>,
    pub registries_conf_dir: Option<PathBuf>,
    pub registries_dir: Option<PathBuf>,
    pub tls_details: Option<PathBuf>,
    /// Command timeout applied to registry clients.
    pub timeout: Option<Duration>,
    /// Retry count and delay for transient registry errors.
    pub retry_times: u32,
    pub retry_delay: Option<Duration>,
    /// Optional user-agent prefix.
    pub user_agent_prefix: Option<String>,
}

/// Result of a sync run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncResult {
    /// Human-readable progress / warning / error lines.
    pub messages: Vec<String>,
    /// `(manifest digest, destination image reference)` pairs for successful
    /// copies (empty in dry-run mode).
    pub digests: Vec<(String, String)>,
    /// Errors collected in keep-going mode.
    pub errors: Vec<String>,
    /// Number of images copied (or that would be copied in dry-run mode).
    pub images_number: usize,
    /// Number of source repositories processed.
    pub sources_number: usize,
}

/// Synchronize images according to `options`.
///
/// In `keep_going` mode, individual copy failures are collected in
/// [`SyncResult::errors`] and an error is returned once all images have been
/// attempted. Use [`sync_images_collect`] to retrieve the full result even when
/// errors occurred.
pub async fn sync_images(options: &SyncOptions) -> Result<SyncResult> {
    let result = sync_images_collect(options).await?;
    if result.errors.is_empty() {
        Ok(result)
    } else {
        Err(Error::Other(format!(
            "sync failed due to previous reported error(s) for one or more images: {}",
            result.errors.join("; ")
        )))
    }
}

/// Like [`sync_images`], but returns the populated [`SyncResult`] (including
/// collected errors and messages) even when some image copies failed.
pub async fn sync_images_collect(options: &SyncOptions) -> Result<SyncResult> {
    let policy_context = load_policy_context(options)?;
    validate_transports(options)?;
    options.src.validate()?;
    options.dest.validate()?;
    let dest_registry_options = resolve_docker_options(&options.dest)?;
    let config_options = ConfigOptions {
        registries_conf: options.registries_conf.clone(),
        registries_conf_dir: options.registries_conf_dir.clone(),
        registries_dir: options.registries_dir.clone(),
        tls_details: options.tls_details.clone(),
    };
    let registries_config =
        load_registries_conf(&config_options).map_err(|error| Error::Other(error.to_string()))?;
    let registries_d = load_registries_d(&config_options).unwrap_or_default();

    let mut result = SyncResult::default();
    let source_repos = discover_sources(options, &registries_config, &mut result.messages).await?;
    result.sources_number = source_repos.len();

    let sys_dest = build_system_context(options, &options.dest, true);
    let sys_source = build_system_context(options, &options.src, false);
    let platform = options
        .platform
        .clone()
        .unwrap_or_else(|| sys_dest.platform());
    let copy_options = build_copy_options(options, &sys_dest, platform);

    if options.dry_run {
        result.messages.push("Running in dry-run mode".to_string());
    }

    let mut digest_file = if !options.dry_run {
        match &options.digestfile {
            Some(path) => {
                let file = std::fs::OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(path)
                    .map_err(|error| {
                        Error::Other(format!("creating digest file: {}: {error}", path.display()))
                    })?;
                Some(file)
            }
            None => None,
        }
    } else {
        None
    };

    for source_repo in &source_repos {
        let total = source_repo.images.len();
        for (counter, source_image) in source_repo.images.iter().enumerate() {
            let mut dest_suffix = source_image.dest_suffix.clone();
            if !options.scoped {
                dest_suffix = posix_base(&dest_suffix).to_string();
            }
            let destination_arg = format!(
                "{}{}",
                posix_join(&options.destination, &dest_suffix),
                options.append_suffix
            );
            let dest_ref =
                destination_reference(&options.dest_transport, &destination_arg, options)?;
            let to_display = dest_ref.canonical_string();

            let outcome: Result<Option<crate::copy::CopyResult>> = if options.dry_run {
                if policy_allows_without_source(options, &policy_context, source_image) {
                    Ok(None)
                } else {
                    verify_source_policy(
                        options,
                        &policy_context,
                        source_repo,
                        source_image,
                        &registries_config,
                        &registries_d,
                        &sys_source,
                    )
                    .await
                    .map(|()| None)
                }
            } else {
                match verify_source_policy(
                    options,
                    &policy_context,
                    source_repo,
                    source_image,
                    &registries_config,
                    &registries_d,
                    &sys_source,
                )
                .await
                {
                    Ok(()) => copy_one_image(
                        options,
                        source_repo,
                        source_image,
                        &dest_ref,
                        &dest_registry_options,
                        &registries_config,
                        &registries_d,
                        &sys_source,
                        &sys_dest,
                        &copy_options,
                    )
                    .await
                    .map(Some),
                    Err(error) => Err(error),
                }
            };

            match outcome {
                Ok(None) => {
                    result.messages.push(format!(
                        "Would have copied image ref {}/{} from={} to={}",
                        counter + 1,
                        total,
                        source_image.from_display,
                        to_display
                    ));
                    result.images_number += 1;
                }
                Ok(Some(copy_result)) => {
                    result.messages.push(format!(
                        "Copying image ref {}/{} from={} to={}",
                        counter + 1,
                        total,
                        source_image.from_display,
                        to_display
                    ));
                    if !options.quiet {
                        result.messages.extend(copy_result.messages.iter().cloned());
                    }
                    let digest = copy_result.manifest_digest.to_string();
                    result.digests.push((digest.clone(), to_display.clone()));
                    if let Some(file) = digest_file.as_mut() {
                        let line = format!("{digest} {to_display}\n");
                        file.write_all(line.as_bytes()).map_err(|error| {
                            let path = options
                                .digestfile
                                .as_deref()
                                .map(|path| path.display().to_string())
                                .unwrap_or_default();
                            Error::Other(format!("writing digest to file {path:?}: {error}"))
                        })?;
                    }
                    result.images_number += 1;
                }
                Err(error) => {
                    if !options.keep_going {
                        let message =
                            format!("copying ref {:?}: {error}", source_image.from_display);
                        return if error.is_not_found() {
                            Err(Error::ImageNotFound(message))
                        } else {
                            Err(Error::Other(message))
                        };
                    }
                    let line = format!(
                        "Error copying ref={} err={error}",
                        source_image.from_display
                    );
                    result.messages.push(line.clone());
                    result.errors.push(line);
                }
            }
        }
    }

    if options.dry_run {
        result.messages.push(format!(
            "Would have synced {} images from {} sources",
            result.images_number, result.sources_number
        ));
    } else {
        result.messages.push(format!(
            "Synced {} images from {} sources",
            result.images_number, result.sources_number
        ));
    }

    // Flush/close the digest file explicitly so errors are not silently lost.
    if let Some(mut file) = digest_file {
        file.flush().map_err(|error| {
            let path = options
                .digestfile
                .as_deref()
                .map(|path| path.display().to_string())
                .unwrap_or_default();
            Error::Other(format!("writing digest to file {path:?}: {error}"))
        })?;
    }

    Ok(result)
}

fn validate_transports(options: &SyncOptions) -> Result<()> {
    if options.src_transport.is_empty() {
        return Err(Error::Other("a source transport must be specified".into()));
    }
    if !matches!(options.src_transport.as_str(), "docker" | "dir" | "yaml") {
        return Err(Error::Other(format!(
            "{:?} is not a valid source transport",
            options.src_transport
        )));
    }
    if options.dest_transport.is_empty() {
        return Err(Error::Other(
            "a destination transport must be specified".into(),
        ));
    }
    if !matches!(options.dest_transport.as_str(), "docker" | "dir") {
        return Err(Error::Other(format!(
            "{:?} is not a valid destination transport",
            options.dest_transport
        )));
    }
    if options.src_transport == "dir" && options.dest_transport == "dir" {
        return Err(Error::Other(
            "sync from 'dir' to 'dir' not implemented, consider using rsync instead".into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Source discovery
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ResolvedRegistryOptions {
    authfile: Option<PathBuf>,
    compat_auth_file: Option<PathBuf>,
    explicit_credentials: Option<Credentials>,
    registry_token: Option<String>,
    tls_verify_override: Option<bool>,
    cert_dir: Option<PathBuf>,
}

fn resolve_docker_options(endpoint: &SyncEndpointOptions) -> Result<ResolvedRegistryOptions> {
    Ok(ResolvedRegistryOptions {
        authfile: endpoint.authfile.clone(),
        compat_auth_file: endpoint.compat_auth_file.clone(),
        explicit_credentials: endpoint.explicit_credentials()?,
        registry_token: endpoint.registry_token.clone(),
        tls_verify_override: endpoint.tls_verify,
        cert_dir: endpoint.cert_dir.clone(),
    })
}

#[derive(Debug, Clone)]
struct SourceImage {
    image_ref: ImageReference,
    docker_ref: Option<DockerReference>,
    from_display: String,
    /// Suffix before `--scoped` / `path.Base` processing (e.g.
    /// `quay.io/libpod/busybox:latest` or `/sub/dir`).
    dest_suffix: String,
}

#[derive(Debug, Clone)]
struct SourceRepo {
    images: Vec<SourceImage>,
    registry: Option<ResolvedRegistryOptions>,
}

async fn discover_sources(
    options: &SyncOptions,
    registries_config: &RegistriesConfig,
    messages: &mut Vec<String>,
) -> Result<Vec<SourceRepo>> {
    match options.src_transport.as_str() {
        "docker" => {
            discover_docker_source(
                options,
                &options.src,
                &options.source,
                registries_config,
                messages,
            )
            .await
        }
        "dir" => discover_dir_source(options),
        "yaml" => discover_yaml_source(options, &options.src, registries_config, messages).await,
        other => Err(Error::Other(format!(
            "{other:?} is not a valid source transport"
        ))),
    }
}

async fn discover_docker_source(
    options: &SyncOptions,
    endpoint: &SyncEndpointOptions,
    source: &str,
    registries_config: &RegistriesConfig,
    messages: &mut Vec<String>,
) -> Result<Vec<SourceRepo>> {
    let registry_options = resolve_docker_options(endpoint)?;
    let repo_ref = match DockerReference::parse_repository(source) {
        Ok(repo_ref) => repo_ref,
        Err(_) => {
            let docker_ref = DockerReference::parse(source).map_err(|error| {
                Error::InvalidReference(format!(
                    "obtaining a valid image reference for transport \"docker\" and reference {source:?}: {error}"
                ))
            })?;
            let image = make_docker_source_image(docker_ref)?;
            return Ok(vec![SourceRepo {
                images: vec![image],
                registry: Some(registry_options),
            }]);
        }
    };

    let name = repo_ref.name();
    let client = make_registry_client(options, &registry_options, &name, registries_config)?;
    messages.push(format!("Getting tags for {name}"));
    let tags = client
        .list_tags(repo_ref.repository())
        .await
        .map_err(|error| {
            map_registry_error(
                error,
                &format!("determining repository tags for repo {name}"),
            )
        })?;
    let mut images = Vec::new();
    for tag in tags {
        if let Some(docker_ref) = with_tag_checked(&repo_ref, &tag) {
            images.push(make_docker_source_image(docker_ref)?);
        }
    }
    if images.is_empty() {
        return Err(Error::Other(format!(
            "no images to sync found in {source:?}"
        )));
    }
    Ok(vec![SourceRepo {
        images,
        registry: Some(registry_options),
    }])
}

fn with_tag_checked(repo_ref: &DockerReference, tag: &str) -> Option<DockerReference> {
    let candidate = format!("{}:{tag}", repo_ref.name());
    DockerReference::parse(&candidate).ok()
}

fn make_docker_source_image(docker_ref: DockerReference) -> Result<SourceImage> {
    let image_string = docker_ref.to_string();
    let from_display = format!("docker://{image_string}");
    let image_ref = ImageReference::parse(&from_display)?;
    Ok(SourceImage {
        image_ref,
        docker_ref: Some(docker_ref),
        from_display,
        dest_suffix: image_string,
    })
}

fn discover_dir_source(options: &SyncOptions) -> Result<Vec<SourceRepo>> {
    let source = &options.source;
    let root = Path::new(source);
    let metadata = std::fs::metadata(root).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Error::Other(format!(
                "invalid source directory specified: stat {source}: no such file or directory"
            ))
        } else {
            Error::Other(format!("invalid source directory specified: {error}"))
        }
    })?;
    let mut image_dirs = Vec::new();
    if metadata.is_dir() {
        walk_image_dirs(root, &mut image_dirs)
            .map_err(|error| Error::Other(format!("walking the path {source:?}: {error}")))?;
    }
    if image_dirs.is_empty() {
        return Err(Error::Other(format!(
            "no images to sync found in {source:?}"
        )));
    }
    let mut images = Vec::new();
    for dir in image_dirs {
        let dir_string = dir.to_string_lossy().to_string();
        let image_ref = ImageReference::parse(&format!("dir:{dir_string}"))?;
        let mut dest_suffix = dir_string
            .strip_prefix(source.as_str())
            .unwrap_or(&dir_string)
            .to_string();
        if dest_suffix.is_empty() {
            dest_suffix = posix_base(source).to_string();
        }
        images.push(SourceImage {
            from_display: format!("dir:{dir_string}"),
            image_ref,
            docker_ref: None,
            dest_suffix,
        });
    }
    Ok(vec![SourceRepo {
        images,
        registry: None,
    }])
}

fn walk_image_dirs(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    if dir.join("manifest.json").is_file() {
        out.push(dir.to_path_buf());
        return Ok(());
    }
    let mut entries: Vec<std::fs::DirEntry> = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        entries.push(entry?);
    }
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            walk_image_dirs(&entry.path(), out)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// YAML source
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct YamlRegistryConfig {
    images: BTreeMap<String, Option<Vec<String>>>,
    #[serde(rename = "images-by-tag-regex")]
    images_by_tag_regex: BTreeMap<String, String>,
    #[serde(rename = "images-by-semver")]
    images_by_semver: BTreeMap<String, String>,
    credentials: YamlCredentials,
    #[serde(rename = "tls-verify")]
    tls_verify: Option<bool>,
    #[serde(rename = "cert-dir")]
    cert_dir: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct YamlCredentials {
    username: String,
    password: String,
}

fn resolve_yaml_registry_options(
    endpoint: &SyncEndpointOptions,
    yaml: &YamlRegistryConfig,
) -> Result<ResolvedRegistryOptions> {
    let explicit_credentials =
        if !yaml.credentials.username.is_empty() || !yaml.credentials.password.is_empty() {
            Some(Credentials::new(
                yaml.credentials.username.clone(),
                yaml.credentials.password.clone(),
            ))
        } else {
            endpoint.explicit_credentials()?
        };
    let tls_verify_override = yaml.tls_verify.or(endpoint.tls_verify);
    // containers/image sets DockerCertPath from the per-registry YAML
    // `cert-dir` unconditionally; absent means no CLI cert dir inheritance for
    // YAML registries.
    let cert_dir = yaml
        .cert_dir
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    Ok(ResolvedRegistryOptions {
        authfile: endpoint.authfile.clone(),
        compat_auth_file: endpoint.compat_auth_file.clone(),
        explicit_credentials,
        registry_token: endpoint.registry_token.clone(),
        tls_verify_override,
        cert_dir,
    })
}

async fn discover_yaml_source(
    options: &SyncOptions,
    endpoint: &SyncEndpointOptions,
    registries_config: &RegistriesConfig,
    messages: &mut Vec<String>,
) -> Result<Vec<SourceRepo>> {
    let path = &options.source;
    let content = std::fs::read_to_string(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Error::Other(format!("open {path}: no such file or directory"))
        } else {
            Error::Other(format!("reading {path}: {error}"))
        }
    })?;
    let config: BTreeMap<String, YamlRegistryConfig> = if content.trim().is_empty() {
        BTreeMap::new()
    } else {
        serde_yaml::from_str(&content)
            .map_err(|error| Error::Other(format!("unmarshaling {path:?}: {error}")))?
    };

    let mut repos = Vec::new();
    for (registry_name, registry_config) in config {
        let registry_options = resolve_yaml_registry_options(endpoint, &registry_config)?;
        if registry_config.images.is_empty()
            && registry_config.images_by_tag_regex.is_empty()
            && registry_config.images_by_semver.is_empty()
        {
            messages.push(format!("No images specified for registry {registry_name}"));
            continue;
        }

        // Explicit `images` map.
        for (image_name, refs) in registry_config.images {
            let repo_name = format!("{registry_name}/{image_name}");
            let repo_ref = match DockerReference::parse_repository(&repo_name) {
                Ok(repo_ref) => repo_ref,
                Err(error) => {
                    messages.push(format!(
                        "Error parsing repository name {repo_name:?}, skipping: {error}"
                    ));
                    continue;
                }
            };
            let refs = refs.unwrap_or_default();
            let mut images = Vec::new();
            if refs.is_empty() {
                let tags = list_tags_for_yaml(
                    options,
                    &registry_options,
                    &repo_ref,
                    registries_config,
                    messages,
                )
                .await;
                match tags {
                    Ok(tags) => {
                        for tag in tags {
                            if let Some(docker_ref) = with_tag_checked(&repo_ref, &tag) {
                                images.push(make_docker_source_image(docker_ref)?);
                            }
                        }
                    }
                    Err(error) => {
                        messages.push(format!(
                            "Error processing repo {repo_name}, skipping: {error}"
                        ));
                        continue;
                    }
                }
            } else {
                for reference in refs {
                    match parse_yaml_reference(&repo_ref, &reference) {
                        Ok(docker_ref) => {
                            images.push(make_docker_source_image(docker_ref)?);
                        }
                        Err(error) => {
                            messages.push(format!(
                                "Error processing ref {reference:?} in {repo_name}, skipping: {error}"
                            ));
                        }
                    }
                }
            }
            if images.is_empty() {
                messages.push(format!("No refs to sync found for {repo_name}"));
                continue;
            }
            repos.push(SourceRepo {
                images,
                registry: Some(registry_options.clone()),
            });
        }

        // `images-by-tag-regex` map.
        repos.extend(
            discover_yaml_filtered(
                options,
                &registry_name,
                &registry_config.images_by_tag_regex,
                &registry_options,
                registries_config,
                messages,
                YamlFilter::TagRegex,
            )
            .await,
        );

        // `images-by-semver` map.
        repos.extend(
            discover_yaml_filtered(
                options,
                &registry_name,
                &registry_config.images_by_semver,
                &registry_options,
                registries_config,
                messages,
                YamlFilter::Semver,
            )
            .await,
        );
    }
    Ok(repos)
}

fn parse_yaml_reference(repo_ref: &DockerReference, reference: &str) -> Result<DockerReference> {
    if let Ok(digest) = Digest::parse(reference) {
        return Ok(repo_ref.with_digest(digest));
    }
    with_tag_checked(repo_ref, reference).ok_or_else(|| {
        Error::InvalidReference(format!(
            "invalid tag {reference:?} for repository {}",
            repo_ref.name()
        ))
    })
}

async fn list_tags_for_yaml(
    options: &SyncOptions,
    registry_options: &ResolvedRegistryOptions,
    repo_ref: &DockerReference,
    registries_config: &RegistriesConfig,
    messages: &mut Vec<String>,
) -> Result<Vec<String>> {
    let name = repo_ref.name();
    let client = make_registry_client(options, registry_options, &name, registries_config)?;
    messages.push(format!("Getting tags for {name}"));
    client
        .list_tags(repo_ref.repository())
        .await
        .map_err(|error| {
            map_registry_error(
                error,
                &format!("determining repository tags for repo {name}"),
            )
        })
}

enum YamlFilter {
    TagRegex,
    Semver,
}

async fn discover_yaml_filtered(
    options: &SyncOptions,
    registry_name: &str,
    collection: &BTreeMap<String, String>,
    registry_options: &ResolvedRegistryOptions,
    registries_config: &RegistriesConfig,
    messages: &mut Vec<String>,
    filter_kind: YamlFilter,
) -> Vec<SourceRepo> {
    if collection.is_empty() {
        return Vec::new();
    }

    // Compile/parse the whole collection first; a bad expression skips the
    // entire collection (matching skopeo).
    enum PreparedFilter {
        Regex(regex::Regex),
        Semver(SemverConstraint),
    }
    let mut prepared = Vec::new();
    for (repo_name, expression) in collection {
        let filter = match filter_kind {
            YamlFilter::TagRegex => match regex::Regex::new(expression) {
                Ok(regex) => PreparedFilter::Regex(regex),
                Err(error) => {
                    messages.push(format!(
                        "Error compiling tags regex {expression:?} for {repo_name}: {error}"
                    ));
                    return Vec::new();
                }
            },
            YamlFilter::Semver => match SemverConstraint::parse(expression) {
                Ok(constraint) => PreparedFilter::Semver(constraint),
                Err(error) => {
                    messages.push(format!(
                        "Error parsing semver constraint {expression:?} for {repo_name}: {error}"
                    ));
                    return Vec::new();
                }
            },
        };
        prepared.push((repo_name.clone(), filter));
    }

    let mut repos = Vec::new();
    for (repo_name, filter) in prepared {
        let full_name = format!("{registry_name}/{repo_name}");
        let repo_ref = match DockerReference::parse_repository(&full_name) {
            Ok(repo_ref) => repo_ref,
            Err(error) => {
                messages.push(format!(
                    "Error parsing repository name {full_name:?}, skipping: {error}"
                ));
                continue;
            }
        };
        let tags = match list_tags_for_yaml(
            options,
            registry_options,
            &repo_ref,
            registries_config,
            messages,
        )
        .await
        {
            Ok(tags) => tags,
            Err(error) => {
                messages.push(format!(
                    "Error processing repo {full_name}, skipping: {error}"
                ));
                continue;
            }
        };
        let mut images = Vec::new();
        for tag in tags {
            let matched = match &filter {
                PreparedFilter::Regex(regex) => regex.is_match(&tag),
                PreparedFilter::Semver(constraint) => match lenient_version(&tag) {
                    Some(version) => constraint.matches(&version),
                    None => false,
                },
            };
            if !matched {
                continue;
            }
            if let Some(docker_ref) = with_tag_checked(&repo_ref, &tag) {
                match make_docker_source_image(docker_ref) {
                    Ok(image) => images.push(image),
                    Err(error) => messages.push(format!(
                        "Error processing tag {tag:?} in {full_name}, skipping: {error}"
                    )),
                }
            }
        }
        if images.is_empty() {
            messages.push(format!("No refs to sync found for {full_name}"));
            continue;
        }
        repos.push(SourceRepo {
            images,
            registry: Some(registry_options.clone()),
        });
    }
    repos
}

// ---------------------------------------------------------------------------
// Semver filtering
// ---------------------------------------------------------------------------

struct SemverConstraint {
    branches: Vec<semver::VersionReq>,
}

impl SemverConstraint {
    fn parse(input: &str) -> std::result::Result<Self, String> {
        let mut branches = Vec::new();
        for branch in input.split("||") {
            let branch = branch.trim();
            if branch.is_empty() {
                return Err(format!("empty semver constraint in {input:?}"));
            }
            let normalized = normalize_semver_branch(branch);
            let requirement =
                semver::VersionReq::parse(&normalized).map_err(|error| format!("{error}"))?;
            branches.push(requirement);
        }
        if branches.is_empty() {
            return Err(format!("empty semver constraint {input:?}"));
        }
        Ok(Self { branches })
    }

    fn matches(&self, version: &semver::Version) -> bool {
        self.branches.iter().any(|branch| branch.matches(version))
    }
}

fn normalize_semver_branch(branch: &str) -> String {
    let mut branch = branch.trim().to_string();
    if let Some((lower, upper)) = branch.split_once(" - ") {
        let lower = lower.trim();
        let upper = upper.trim();
        if !lower.is_empty() && !upper.is_empty() {
            branch = format!(">= {lower}, <= {upper}");
        }
    }

    // Masterminds accepts whitespace-separated comparators without commas;
    // semver::VersionReq requires commas. Insert commas between comparator
    // groups where needed.
    let bytes = branch.as_bytes();
    let mut out = String::with_capacity(branch.len() + 4);
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b' '
            && index + 1 < bytes.len()
            && matches!(bytes[index + 1], b'<' | b'>' | b'=' | b'^' | b'~')
        {
            let previous = out.chars().rev().find(|ch| !ch.is_whitespace());
            let needs_comma =
                previous.is_some_and(|ch| !matches!(ch, ',' | '<' | '>' | '=' | '^' | '~'));
            if needs_comma {
                out.push(',');
            }
        }
        // Advance one UTF-8 character (operators/whitespace are ASCII).
        if byte.is_ascii() {
            out.push(byte as char);
            index += 1;
        } else {
            let ch = branch[index..].chars().next().unwrap_or(' ');
            out.push(ch);
            index += ch.len_utf8();
        }
    }
    out.trim().to_string()
}

fn lenient_version(tag: &str) -> Option<semver::Version> {
    if let Ok(version) = semver::Version::parse(tag) {
        return Some(version);
    }
    let stripped = tag
        .strip_prefix('v')
        .or_else(|| tag.strip_prefix('V'))
        .unwrap_or(tag);
    if let Ok(version) = semver::Version::parse(stripped) {
        return Some(version);
    }
    // Masterminds accepts partial versions like "1.2" or "1".
    let split_index = stripped.find(['-', '+']).unwrap_or(stripped.len());
    let core = &stripped[..split_index];
    let suffix = &stripped[split_index..];
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let mut numbers = Vec::new();
    for part in &parts {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        numbers.push(*part);
    }
    while numbers.len() < 3 {
        numbers.push("0");
    }
    let candidate = format!("{}.{}.{}{suffix}", numbers[0], numbers[1], numbers[2]);
    semver::Version::parse(&candidate).ok()
}

// ---------------------------------------------------------------------------
// Registry client construction
// ---------------------------------------------------------------------------

fn make_registry_client(
    options: &SyncOptions,
    registry_options: &ResolvedRegistryOptions,
    repo_name: &str,
    registries_config: &RegistriesConfig,
) -> Result<RegistryClient> {
    let registry_host = repo_name.split('/').next().unwrap_or(repo_name);
    let credentials = match &registry_options.explicit_credentials {
        Some(credentials) => Some(credentials.clone()),
        None => {
            let paths = resolve_auth_paths(&AuthFileOptions {
                authfile: registry_options.authfile.clone(),
                compat_auth_file: registry_options.compat_auth_file.clone(),
            })
            .map_err(|error| Error::Other(error.to_string()))?;
            lookup_credentials(&paths, repo_name)
                .map_err(|error| Error::Other(error.to_string()))?
        }
    };
    let tls_verify = match registry_options.tls_verify_override {
        Some(verify) => verify,
        None => !registries_config.is_insecure(repo_name),
    };
    let config = ClientConfig {
        auth: credentials,
        registry_token: registry_options.registry_token.clone(),
        tls_verify,
        cert_dir: registry_options.cert_dir.clone(),
        tls_details: options.tls_details.clone(),
        timeout: options.timeout,
        retry_times: options.retry_times,
        retry_delay: options.retry_delay,
        user_agent_prefix: options.user_agent_prefix.clone(),
        extra_accept: Vec::new(),
    };
    RegistryClient::new(registry_host, config).map_err(|error| Error::Other(error.to_string()))
}

fn map_registry_error(error: RegistryError, context: &str) -> Error {
    let not_found = error.is_not_found();
    let message = format!("{context}: {error}");
    if not_found {
        Error::ImageNotFound(message)
    } else {
        Error::Other(message)
    }
}

// ---------------------------------------------------------------------------
// Destination reference construction
// ---------------------------------------------------------------------------

fn destination_reference(
    dest_transport: &str,
    destination: &str,
    _options: &SyncOptions,
) -> Result<ImageReference> {
    match dest_transport {
        "docker" => {
            let spec = format!("docker://{destination}");
            ImageReference::parse(&spec).map_err(|error| {
                Error::InvalidReference(format!(
                    "obtaining a valid image reference for transport \"docker\" and reference {destination:?}: {error}"
                ))
            })
        }
        "dir" => {
            if Path::new(destination).exists() {
                return Err(Error::Other(format!(
                    "refusing to overwrite destination directory {destination:?}"
                )));
            }
            std::fs::create_dir_all(destination).map_err(|error| {
                Error::Other(format!(
                    "creating directory for image {destination}: {error}"
                ))
            })?;
            ImageReference::parse(&format!("dir:{destination}"))
        }
        other => Err(Error::Other(format!(
            "{other:?} is not a valid destination transport"
        ))),
    }
}

fn posix_join(base: &str, suffix: &str) -> String {
    if base.is_empty() {
        return posix_clean(suffix);
    }
    if suffix.is_empty() {
        return posix_clean(base);
    }
    let combined = if base.ends_with('/') {
        format!("{base}{suffix}")
    } else {
        format!("{base}/{suffix}")
    };
    posix_clean(&combined)
}

fn posix_clean(path: &str) -> String {
    let absolute = path.starts_with('/');
    let mut components: Vec<&str> = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                if let Some(last) = components.last() {
                    if *last != ".." {
                        components.pop();
                    } else if !absolute {
                        components.push("..");
                    }
                } else if !absolute {
                    components.push("..");
                }
            }
            other => components.push(other),
        }
    }
    let joined = components.join("/");
    if absolute {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

fn posix_base(path: &str) -> &str {
    if path.is_empty() {
        return ".";
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/";
    }
    trimmed.rsplit('/').next().unwrap_or(".")
}

// ---------------------------------------------------------------------------
// Copy engine glue
// ---------------------------------------------------------------------------

fn build_system_context(
    options: &SyncOptions,
    endpoint: &SyncEndpointOptions,
    for_destination: bool,
) -> SystemContext {
    let mut sys = SystemContext::new();
    sys.override_os = options.override_os.clone();
    sys.override_arch = options.override_arch.clone();
    sys.override_variant = options.override_variant.clone();
    sys.preserve_digests = options.preserve_digests;
    if for_destination {
        sys.dir_force_compress = options.dest_compress;
        sys.dir_force_decompress = options.dest_decompress;
        sys.oci_accept_uncompressed_layers = options.dest_oci_accept_uncompressed_layers;
        if let Some(format) = &options.dest_compress_format
            && let Ok(algorithm) = CompressionAlgorithm::parse(format)
        {
            sys.compression_algorithm = algorithm;
        }
        sys.compression_level = options.dest_compress_level;
    }
    if let Some(shared_blob_dir) = &endpoint.shared_blob_dir {
        sys.oci_shared_blob_dir = Some(shared_blob_dir.clone());
    }
    sys
}

fn build_copy_options(
    options: &SyncOptions,
    sys_dest: &SystemContext,
    platform: Platform,
) -> CopyOptions {
    let compression_format = options
        .dest_compress_format
        .as_deref()
        .and_then(|format| CompressionAlgorithm::parse(format).ok());
    CopyOptions {
        remove_signatures: options.remove_signatures,
        remove_list_signatures: options.remove_list_signatures,
        preserve_digests: options.preserve_digests,
        download_foreign_layers: options.download_foreign_layers,
        format: options.format.clone(),
        multi_arch: if options.all {
            MultiArchSelection::All
        } else {
            MultiArchSelection::System
        },
        strip_removed_platforms: options.strip_removed_platforms,
        quiet: options.quiet,
        compression_format,
        compression_level: options.dest_compress_level,
        force_compression_format: options.dest_force_compression_format,
        default_compression: sys_dest.compression_algorithm,
        crypto: options.crypto.clone(),
        signing: options.signing.clone(),
        platform,
    }
}

fn load_policy_context(options: &SyncOptions) -> Result<PolicyContext> {
    let policy = if options.insecure_policy {
        Policy::insecure()
    } else {
        let path_string = match &options.policy_path {
            Some(path) => Some(path.to_str().ok_or_else(|| {
                Error::Other(format!(
                    "loading trust policy: policy path is not valid UTF-8: {}",
                    path.display()
                ))
            })?),
            None => None,
        };
        Policy::load_default(path_string)
            .map_err(|error| Error::Other(format!("loading trust policy: {error}")))?
    };
    let mut context = PolicyContext::new(policy);
    context.require_signature_verification(options.require_signed);
    Ok(context)
}

fn wrap_policy_error(error: impl std::fmt::Display) -> Error {
    let message = error.to_string();
    if message.starts_with("Source image rejected: ") {
        Error::Other(message)
    } else {
        Error::Other(format!("Source image rejected: {message}"))
    }
}

fn image_info_for_policy(
    source_image: &SourceImage,
    manifest: Vec<u8>,
    signatures: Vec<ImageSignature>,
) -> Result<ImageInfo> {
    let info = match source_image.image_ref.transport() {
        Transport::Docker => {
            let docker_ref = source_image.docker_ref.as_ref().ok_or_else(|| {
                Error::Other("internal error: docker source missing reference".into())
            })?;
            ImageInfo::docker(&docker_ref.to_string(), manifest).map_err(wrap_policy_error)?
        }
        Transport::Dir => {
            let ReferenceSpec::Dir { path } = source_image.image_ref.spec() else {
                return Err(Error::Other(
                    "internal error: dir source reference missing path".into(),
                ));
            };
            ImageInfo::dir(&path.to_string_lossy(), manifest).map_err(wrap_policy_error)?
        }
        transport => ImageInfo::new(
            transport.as_str(),
            source_image.image_ref.canonical_string(),
            Vec::new(),
            source_image.docker_ref.as_ref().map(ToString::to_string),
            manifest,
        ),
    };
    Ok(info.with_signatures(signatures))
}

fn policy_allows_without_source(
    options: &SyncOptions,
    policy_context: &PolicyContext,
    source_image: &SourceImage,
) -> bool {
    if options.require_signed {
        return false;
    }
    let Ok(info) = image_info_for_policy(source_image, Vec::new(), Vec::new()) else {
        return false;
    };
    let requirements = policy_context.requirements_for_image(&info);
    requirements
        .iter()
        .all(|requirement| matches!(requirement, PolicyRequirement::InsecureAcceptAnything))
}

fn open_sync_source(
    options: &SyncOptions,
    source_repo: &SourceRepo,
    source_image: &SourceImage,
    registries_config: &RegistriesConfig,
    registries_d: &RegistriesDConfig,
    sys_source: &SystemContext,
) -> Result<Box<dyn ImageSource>> {
    let source: Box<dyn ImageSource> = match &source_image.docker_ref {
        Some(docker_ref) => {
            let registry_options = source_repo.registry.as_ref().ok_or_else(|| {
                Error::Other("internal error: docker source missing registry context".into())
            })?;
            let client = make_registry_client(
                options,
                registry_options,
                &docker_ref.name(),
                registries_config,
            )?;
            let remote = RemoteSource::new(source_image.image_ref.clone(), client)?
                .with_registries_d(registries_d.clone());
            Box::new(remote)
        }
        None => open_source(&source_image.image_ref, sys_source)?,
    };
    Ok(source)
}

#[allow(clippy::too_many_arguments)]
async fn verify_source_policy(
    options: &SyncOptions,
    policy_context: &PolicyContext,
    source_repo: &SourceRepo,
    source_image: &SourceImage,
    registries_config: &RegistriesConfig,
    registries_d: &RegistriesDConfig,
    sys_source: &SystemContext,
) -> Result<()> {
    let source = open_sync_source(
        options,
        source_repo,
        source_image,
        registries_config,
        registries_d,
        sys_source,
    )?;
    let result = async {
        let manifest = source.manifest().await?;
        let raw_signatures = source.signatures(None).await.unwrap_or_default();
        let signatures: Vec<ImageSignature> = raw_signatures
            .into_iter()
            .map(|blob| {
                ImageSignature::from_blob(&blob).unwrap_or(ImageSignature::SimpleSigning(blob))
            })
            .collect();
        let info = image_info_for_policy(source_image, manifest.bytes.clone(), signatures)?;
        policy_context
            .verify_image(&info)
            .map(|_| ())
            .map_err(wrap_policy_error)
    }
    .await;
    let _ = source.close().await;
    result
}

#[allow(clippy::too_many_arguments)]
async fn copy_one_image(
    options: &SyncOptions,
    source_repo: &SourceRepo,
    source_image: &SourceImage,
    dest_ref: &ImageReference,
    dest_registry_options: &ResolvedRegistryOptions,
    registries_config: &RegistriesConfig,
    registries_d: &RegistriesDConfig,
    sys_source: &SystemContext,
    sys_dest: &SystemContext,
    copy_options: &CopyOptions,
) -> Result<crate::copy::CopyResult> {
    let source = open_sync_source(
        options,
        source_repo,
        source_image,
        registries_config,
        registries_d,
        sys_source,
    )?;

    let mut destination: Box<dyn ImageDestination> = match dest_ref.transport() {
        crate::reference::Transport::Docker => {
            let docker_ref = dest_ref.docker_reference().ok_or_else(|| {
                Error::Other("internal error: docker destination missing reference".into())
            })?;
            let client = make_registry_client(
                options,
                dest_registry_options,
                &docker_ref.name(),
                registries_config,
            )?;
            Box::new(RemoteDestination::new(dest_ref.clone(), client)?)
        }
        crate::reference::Transport::Dir => open_destination(dest_ref, sys_dest)?,
        _ => {
            return Err(Error::Unsupported(format!(
                "destination transport '{}' is not supported by sync",
                dest_ref.transport()
            )));
        }
    };

    let result = copy_image(source.as_ref(), destination.as_mut(), copy_options).await;
    let _ = source.close().await;
    let _ = destination.close().await;
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn posix_path_semantics_match_go_path_join() {
        assert_eq!(
            posix_join("/media/usb", "busybox:latest"),
            "/media/usb/busybox:latest"
        );
        assert_eq!(
            posix_join("my-registry.local.lan/repo/", "busybox:latest"),
            "my-registry.local.lan/repo/busybox:latest"
        );
        assert_eq!(
            posix_join("my-registry.local.lan", "/quay.io/libpod/busybox:latest"),
            "my-registry.local.lan/quay.io/libpod/busybox:latest"
        );
        assert_eq!(
            posix_base("/quay.io/libpod/busybox:latest"),
            "busybox:latest"
        );
        assert_eq!(posix_base("busybox:latest"), "busybox:latest");
    }

    #[test]
    fn semver_matching_supports_spaces_and_or() {
        let constraint = SemverConstraint::parse(">= 1.2.0").unwrap();
        assert!(constraint.matches(&lenient_version("1.2.0").unwrap()));
        assert!(constraint.matches(&lenient_version("1.3.5").unwrap()));
        assert!(constraint.matches(&lenient_version("2.0.0").unwrap()));
        assert!(!constraint.matches(&lenient_version("1.1.9").unwrap()));
        assert!(lenient_version("v1.2").is_none_or(|version| version.minor == 2));
        assert_eq!(
            lenient_version("1.2").unwrap(),
            semver::Version::new(1, 2, 0)
        );

        let ranged = SemverConstraint::parse(">= 1.2.0, < 2.0.0 || 3.0.0").unwrap();
        assert!(ranged.matches(&lenient_version("1.5.0").unwrap()));
        assert!(!ranged.matches(&lenient_version("2.1.0").unwrap()));
        assert!(ranged.matches(&lenient_version("3.0.0").unwrap()));

        let hyphen = SemverConstraint::parse("1.2.0 - 2.0.0").unwrap();
        assert!(hyphen.matches(&lenient_version("1.5.0").unwrap()));
        assert!(!hyphen.matches(&lenient_version("2.1.0").unwrap()));
    }
}
