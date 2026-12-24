//! Parsing and formatting of `skopeo`/`containers/image` image references.
//!
//! Supports the local transports (`dir:`, `oci:`, `oci-archive:`,
//! `docker-archive:`, `tarball:`) and the registry transport syntax
//! (`docker://`). Other transports (`containers-storage:`, `docker-daemon:`,
//! `sif:`) are recognized so the CLI can report a clear unsupported error.
//!
//! Docker references are normalized the same way `containerd`/`docker` do:
//! `alpine` becomes `docker.io/library/alpine:latest` and `foo/bar` becomes
//! `docker.io/foo/bar:latest`. The unmodified input string is preserved in
//! [`ImageReference::original`] for display purposes.

use std::fmt;
use std::path::PathBuf;

use crate::digest::Digest;
use crate::error::{Error, Result};

/// Image transports known to `skopeo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Docker,
    Dir,
    Oci,
    OciArchive,
    DockerArchive,
    Tarball,
    ContainersStorage,
    DockerDaemon,
    Sif,
}

impl Transport {
    /// Transport name as used before the `:`/`://` in an image reference.
    pub const fn as_str(self) -> &'static str {
        match self {
            Transport::Docker => "docker",
            Transport::Dir => "dir",
            Transport::Oci => "oci",
            Transport::OciArchive => "oci-archive",
            Transport::DockerArchive => "docker-archive",
            Transport::Tarball => "tarball",
            Transport::ContainersStorage => "containers-storage",
            Transport::DockerDaemon => "docker-daemon",
            Transport::Sif => "sif",
        }
    }

    /// Look up a transport by its name.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "docker" => Transport::Docker,
            "dir" => Transport::Dir,
            "oci" => Transport::Oci,
            "oci-archive" => Transport::OciArchive,
            "docker-archive" => Transport::DockerArchive,
            "tarball" => Transport::Tarball,
            "containers-storage" => Transport::ContainersStorage,
            "docker-daemon" => Transport::DockerDaemon,
            "sif" => Transport::Sif,
            _ => return None,
        })
    }

    /// Whether this transport is implemented by the local transport module.
    pub const fn is_local(self) -> bool {
        matches!(
            self,
            Transport::Dir
                | Transport::Oci
                | Transport::OciArchive
                | Transport::DockerArchive
                | Transport::Tarball
        )
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A normalized Docker/OCI-style named reference.
///
/// The registry is always explicit (`docker.io` by default), library images
/// have the `library/` namespace, and a tag defaults to `latest` unless the
/// reference carries a digest or was parsed as a repository-only reference.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DockerReference {
    registry: String,
    repository: String,
    tag: Option<String>,
    digest: Option<Digest>,
}

impl DockerReference {
    /// Parse and normalize a full Docker reference.
    ///
    /// Examples:
    /// - `alpine` -> `docker.io/library/alpine:latest`
    /// - `foo/bar` -> `docker.io/foo/bar:latest`
    /// - `localhost:5000/foo` -> `localhost:5000/foo:latest`
    /// - `alpine@sha256:...` -> `docker.io/library/alpine@sha256:...`
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        if input.is_empty() {
            return Err(Error::InvalidReference("empty Docker reference".into()));
        }
        if input.contains("://") {
            return Err(Error::InvalidReference(format!(
                "Docker reference {input:?} must not contain a scheme"
            )));
        }
        if input.chars().any(char::is_whitespace) {
            return Err(Error::InvalidReference(format!(
                "Docker reference {input:?} must not contain whitespace"
            )));
        }

        let (name_tag, digest) = match input.split_once('@') {
            Some((name_tag, digest_str)) => {
                if digest_str.contains('@') {
                    return Err(Error::InvalidReference(format!(
                        "invalid Docker reference {input:?}: multiple '@'"
                    )));
                }
                let digest = Digest::parse(digest_str).map_err(|e| {
                    Error::InvalidReference(format!("invalid Docker reference {input:?}: {e}"))
                })?;
                (name_tag, Some(digest))
            }
            None => (input, None),
        };

        let (name, tag) = split_tag(name_tag)?;
        if digest.is_some() && tag.is_none() {
            // Digest references do not get a default tag.
        }

        let (registry, repository) = split_docker_domain(name)?;
        let tag = if digest.is_none() {
            Some(tag.unwrap_or_else(|| "latest".to_string()))
        } else {
            tag
        };

        Ok(Self {
            registry,
            repository,
            tag,
            digest,
        })
    }

    /// Parse a repository-only reference for tag listing.
    ///
    /// Tags and digests are rejected; the result has neither a tag nor a
    /// digest. The registry/repository are normalized like [`Self::parse`].
    pub fn parse_repository(input: &str) -> Result<Self> {
        let input = input.trim();
        if input.is_empty() {
            return Err(Error::InvalidReference("empty repository name".into()));
        }
        if input.contains('@') {
            return Err(Error::InvalidReference(
                "no tag or digest allowed in reference".into(),
            ));
        }
        if input.chars().any(char::is_whitespace) {
            return Err(Error::InvalidReference(format!(
                "Docker reference {input:?} must not contain whitespace"
            )));
        }
        // A colon after the last slash is a tag separator. A colon before a
        // slash is part of the registry host (e.g. localhost:5000/foo).
        let last_slash = input.rfind('/');
        if let Some(colon) = input.rfind(':') {
            let is_tag = match last_slash {
                Some(slash) => colon > slash,
                None => true,
            };
            if is_tag {
                return Err(Error::InvalidReference(
                    "no tag or digest allowed in reference".into(),
                ));
            }
        }
        let (registry, repository) = split_docker_domain(input)?;
        Ok(Self {
            registry,
            repository,
            tag: None,
            digest: None,
        })
    }

    /// Registry host (always present, e.g. `docker.io`).
    pub fn registry(&self) -> &str {
        &self.registry
    }

    /// Repository path without the registry, e.g. `library/alpine`.
    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// Fully-qualified repository name (`registry/repository`).
    pub fn name(&self) -> String {
        format!("{}/{}", self.registry, self.repository)
    }

    /// Tag, if present.
    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    /// Digest, if present.
    pub fn digest(&self) -> Option<&Digest> {
        self.digest.as_ref()
    }

    /// Return a copy with the given tag.
    pub fn with_tag(&self, tag: impl Into<String>) -> Self {
        let mut copy = self.clone();
        copy.tag = Some(tag.into());
        copy
    }

    /// Return a copy with the given digest.
    pub fn with_digest(&self, digest: Digest) -> Self {
        let mut copy = self.clone();
        copy.digest = Some(digest);
        copy
    }

    /// Format as `name:tag`, ignoring any digest. Returns `None` if untagged.
    pub fn name_with_tag(&self) -> Option<String> {
        self.tag
            .as_ref()
            .map(|tag| format!("{}:{}", self.name(), tag))
    }

    /// Docker's "familiar name": `docker.io/library/` is omitted for Docker
    /// Hub library images, other registries are kept explicit.
    pub fn familiar_name(&self) -> String {
        if self.registry == "docker.io" {
            if let Some(rest) = self.repository.strip_prefix("library/")
                && !rest.contains('/')
            {
                return rest.to_string();
            }
            return self.repository.clone();
        }
        self.name()
    }

    /// Docker's `FamiliarString` (familiar name plus tag/digest).
    pub fn familiar_string(&self) -> String {
        let mut out = self.familiar_name();
        if let Some(tag) = &self.tag {
            out.push(':');
            out.push_str(tag);
        }
        if let Some(digest) = &self.digest {
            out.push('@');
            out.push_str(&digest.to_string());
        }
        out
    }
}

impl fmt::Display for DockerReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        if let Some(tag) = &self.tag {
            write!(f, ":{tag}")?;
        }
        if let Some(digest) = &self.digest {
            write!(f, "@{digest}")?;
        }
        Ok(())
    }
}

/// Split `name[:tag]` from a reference without a digest.
fn split_tag(name_tag: &str) -> Result<(&str, Option<String>)> {
    let last_slash = name_tag.rfind('/');
    let colon = name_tag.rfind(':');
    match (colon, last_slash) {
        (Some(c), Some(s)) if c < s => Ok((name_tag, None)),
        (Some(c), _) => {
            let (name, tag) = name_tag.split_at(c);
            let tag = &tag[1..];
            if tag.is_empty() {
                return Err(Error::InvalidReference(format!(
                    "invalid Docker reference {name_tag:?}: empty tag"
                )));
            }
            validate_tag(tag)?;
            Ok((name, Some(tag.to_string())))
        }
        (None, _) => Ok((name_tag, None)),
    }
}

fn validate_tag(tag: &str) -> Result<()> {
    let bytes = tag.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(Error::InvalidReference(format!(
            "invalid tag {tag:?}: must be 1-128 characters"
        )));
    }
    let first = bytes[0];
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return Err(Error::InvalidReference(format!(
            "invalid tag {tag:?}: must start with a letter, digit or '_'"
        )));
    }
    if !bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(Error::InvalidReference(format!(
            "invalid tag {tag:?}: contains invalid characters"
        )));
    }
    Ok(())
}

fn validate_repository_path(path: &str) -> Result<()> {
    if path.is_empty() {
        return Err(Error::InvalidReference(
            "repository name must not be empty".into(),
        ));
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains("//") {
        return Err(Error::InvalidReference(format!(
            "invalid repository name {path:?}"
        )));
    }
    for component in path.split('/') {
        if component.is_empty() {
            return Err(Error::InvalidReference(format!(
                "invalid repository name {path:?}: empty path component"
            )));
        }
        let bytes = component.as_bytes();
        if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
            || !matches!(bytes[bytes.len() - 1], b'a'..=b'z' | b'0'..=b'9')
        {
            return Err(Error::InvalidReference(format!(
                "invalid repository name {path:?}: component {component:?} must start and end with a lowercase letter or digit"
            )));
        }
        if !bytes
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
        {
            return Err(Error::InvalidReference(format!(
                "invalid repository name {path:?}: component {component:?} contains invalid characters"
            )));
        }
    }
    Ok(())
}

fn is_registry_host(component: &str) -> bool {
    component.contains('.')
        || component.contains(':')
        || component.eq_ignore_ascii_case("localhost")
}

/// Split a name into normalized `(registry, repository)` following Docker's
/// `splitDockerDomain` rules.
fn split_docker_domain(name: &str) -> Result<(String, String)> {
    let (domain, remainder) = match name.find('/') {
        Some(i) => {
            let first = &name[..i];
            if is_registry_host(first) {
                (first, &name[i + 1..])
            } else {
                ("docker.io", name)
            }
        }
        None => ("docker.io", name),
    };
    let domain = if domain == "index.docker.io" || domain == "registry-1.docker.io" {
        "docker.io"
    } else {
        domain
    };
    if domain.is_empty() {
        return Err(Error::InvalidReference(format!(
            "invalid Docker reference {name:?}: empty registry"
        )));
    }
    let remainder = if domain == "docker.io" && !remainder.contains('/') {
        format!("library/{remainder}")
    } else {
        remainder.to_string()
    };
    validate_repository_path(&remainder)?;
    Ok((domain.to_string(), remainder))
}

/// Validate an OCI layout image annotation (`org.opencontainers.image.ref.name`).
//
// Follows opencontainers/image-spec grammar reasonably closely: slash-separated
// components of alphanumerics and separators `-._:@+` or `--`.
fn validate_oci_image_name(image: &str) -> Result<()> {
    if image.is_empty() {
        return Ok(());
    }
    if image.starts_with('/') || image.ends_with('/') || image.contains("//") {
        return Err(Error::InvalidReference(format!(
            "invalid OCI image name {image:?}"
        )));
    }
    for component in image.split('/') {
        let bytes = component.as_bytes();
        if bytes.is_empty() {
            return Err(Error::InvalidReference(format!(
                "invalid OCI image name {image:?}"
            )));
        }
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(Error::InvalidReference(format!(
                "invalid OCI image name {image:?}"
            )));
        }
        if !bytes.iter().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':' | b'@' | b'+')
        }) {
            return Err(Error::InvalidReference(format!(
                "invalid OCI image name {image:?}"
            )));
        }
    }
    Ok(())
}

fn add_transport_prefix(transport: Transport, rest: &str) -> String {
    if transport == Transport::Docker {
        format!("docker://{rest}")
    } else {
        format!("{}:{rest}", transport.as_str())
    }
}

/// Transport-specific part of an [`ImageReference`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReferenceSpec {
    /// `docker://...`
    Docker(DockerReference),
    /// `dir:path`
    Dir { path: PathBuf },
    /// `oci:path[:tag]` or `oci:path:@index`
    Oci {
        path: PathBuf,
        tag: Option<String>,
        index: Option<usize>,
    },
    /// `oci-archive:path[:tag]`
    OciArchive { path: PathBuf, tag: Option<String> },
    /// `docker-archive:path[:name:tag]` or `docker-archive:path:@index`
    DockerArchive {
        path: PathBuf,
        reference: Option<DockerReference>,
        index: Option<usize>,
    },
    /// `tarball:path[:path...]`
    Tarball { paths: Vec<String> },
    /// `docker-daemon:<docker-reference>` or `docker-daemon:sha256:<id>`
    DockerDaemon {
        id: Option<Digest>,
        reference: Option<DockerReference>,
    },
    /// `sif:path` (read-only SIF image file)
    Sif { path: PathBuf },
    /// A recognized transport that is not implemented locally.
    Unsupported { transport: Transport, raw: String },
}

/// A parsed image reference, preserving the original input string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReference {
    original: String,
    transport: Transport,
    spec: ReferenceSpec,
}

impl ImageReference {
    /// Parse a skopeo image reference.
    pub fn parse(input: &str) -> Result<Self> {
        if input.is_empty() {
            return Err(Error::InvalidReference("empty image reference".into()));
        }

        if let Some(rest) = input.strip_prefix("docker://") {
            if rest.is_empty() {
                return Err(Error::InvalidReference(
                    "docker: image reference does not contain a name".into(),
                ));
            }
            let docker = DockerReference::parse(rest)?;
            return Ok(Self {
                original: input.to_string(),
                transport: Transport::Docker,
                spec: ReferenceSpec::Docker(docker),
            });
        }
        if input.starts_with("docker:") {
            return Err(Error::InvalidReference(format!(
                "docker: image reference {input:?} does not start with docker://"
            )));
        }

        let (name, rest) = input.split_once(':').ok_or_else(|| {
            Error::InvalidReference(format!(
                "invalid image name {input:?}: does not specify a transport"
            ))
        })?;
        let transport = Transport::from_name(name).ok_or_else(|| {
            Error::InvalidReference(format!(
                "invalid image name {input:?}: unknown transport {name:?}"
            ))
        })?;

        let spec = match transport {
            Transport::Dir => {
                if rest.is_empty() {
                    return Err(Error::InvalidReference(
                        "dir: reference requires a directory path".into(),
                    ));
                }
                ReferenceSpec::Dir {
                    path: PathBuf::from(rest),
                }
            }
            Transport::Oci => parse_oci_like(rest, false)?,
            Transport::OciArchive => parse_oci_like(rest, true)?,
            Transport::DockerArchive => parse_docker_archive(rest)?,
            Transport::Tarball => parse_tarball(rest)?,
            Transport::DockerDaemon => parse_docker_daemon(rest)?,
            Transport::Sif => {
                if rest.is_empty() {
                    return Err(Error::InvalidReference(
                        "sif: reference requires a file path".into(),
                    ));
                }
                ReferenceSpec::Sif {
                    path: PathBuf::from(rest),
                }
            }
            Transport::ContainersStorage => {
                if rest.is_empty() {
                    return Err(Error::InvalidReference(format!(
                        "{transport}: reference requires a value"
                    )));
                }
                ReferenceSpec::Unsupported {
                    transport,
                    raw: rest.to_string(),
                }
            }
            Transport::Docker => {
                return Err(Error::InvalidReference(format!(
                    "docker: image reference {input:?} does not start with docker://"
                )));
            }
        };

        Ok(Self {
            original: input.to_string(),
            transport,
            spec,
        })
    }

    /// The exact input string supplied by the user.
    pub fn original(&self) -> &str {
        &self.original
    }

    /// Transport of this reference.
    pub const fn transport(&self) -> Transport {
        self.transport
    }

    /// Transport-specific parsed data.
    pub fn spec(&self) -> &ReferenceSpec {
        &self.spec
    }

    /// Docker reference for `docker://`, `docker-archive:` and
    /// `docker-daemon:` named references.
    pub fn docker_reference(&self) -> Option<&DockerReference> {
        match &self.spec {
            ReferenceSpec::Docker(r) => Some(r),
            ReferenceSpec::DockerArchive {
                reference: Some(r), ..
            } => Some(r),
            ReferenceSpec::DockerDaemon {
                reference: Some(r), ..
            } => Some(r),
            _ => None,
        }
    }

    /// Canonical string form (transport prefix + normalized/parsed elements).
    ///
    /// For `docker://` this uses the normalized Docker reference; for local
    /// transports it reconstructs the reference with its tag/index.
    pub fn canonical_string(&self) -> String {
        match &self.spec {
            ReferenceSpec::Docker(r) => add_transport_prefix(Transport::Docker, &r.to_string()),
            ReferenceSpec::Dir { path } => {
                format!("dir:{}", path.display())
            }
            ReferenceSpec::Oci { path, tag, index } => {
                let mut s = format!("oci:{}", path.display());
                if let Some(i) = index {
                    s.push_str(&format!(":@{i}"));
                } else if let Some(t) = tag {
                    s.push_str(&format!(":{t}"));
                }
                s
            }
            ReferenceSpec::OciArchive { path, tag } => {
                let mut s = format!("oci-archive:{}", path.display());
                if let Some(t) = tag {
                    s.push_str(&format!(":{t}"));
                }
                s
            }
            ReferenceSpec::DockerArchive {
                path,
                reference,
                index,
            } => {
                let mut s = format!("docker-archive:{}", path.display());
                if let Some(i) = index {
                    s.push_str(&format!(":@{i}"));
                } else if let Some(r) = reference {
                    s.push_str(&format!(":{r}"));
                }
                s
            }
            ReferenceSpec::Tarball { paths } => {
                format!("tarball:{}", paths.join(":"))
            }
            ReferenceSpec::DockerDaemon { id, reference } => {
                if let Some(id) = id {
                    format!("docker-daemon:{id}")
                } else if let Some(reference) = reference {
                    format!("docker-daemon:{}", reference.familiar_string())
                } else {
                    "docker-daemon:".to_string()
                }
            }
            ReferenceSpec::Sif { path } => format!("sif:{}", path.display()),
            ReferenceSpec::Unsupported { transport, raw } => {
                format!("{}:{raw}", transport.as_str())
            }
        }
    }

    /// Returns an [`Error::Unsupported`] if this reference uses a transport
    /// that is recognized but not implemented locally.
    pub fn ensure_supported(&self) -> Result<()> {
        match &self.spec {
            ReferenceSpec::Unsupported { transport, .. } => Err(Error::Unsupported(format!(
                "transport '{transport}' is not supported"
            ))),
            _ => Ok(()),
        }
    }
}

impl fmt::Display for ImageReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Preserve the user's original reference for transport display.
        f.write_str(&self.original)
    }
}

impl std::str::FromStr for ImageReference {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

fn parse_oci_like(rest: &str, archive: bool) -> Result<ReferenceSpec> {
    let (path, tag_part) = match rest.split_once(':') {
        Some((path, tag)) => (path, Some(tag)),
        None => (rest, None),
    };
    if path.is_empty() {
        return Err(Error::InvalidReference(format!(
            "{}: reference requires a path",
            if archive { "oci-archive" } else { "oci" }
        )));
    }
    let mut tag = None;
    let mut index = None;
    if let Some(tag_part) = tag_part {
        if !archive {
            if let Some(idx) = tag_part.strip_prefix('@') {
                let parsed: usize = idx.parse().map_err(|_| {
                    Error::InvalidReference(format!("Invalid source index @{idx}: not an integer"))
                })?;
                index = Some(parsed);
            } else if !tag_part.is_empty() {
                validate_oci_image_name(tag_part)?;
                tag = Some(tag_part.to_string());
            }
        } else if !tag_part.is_empty() {
            validate_oci_image_name(tag_part)?;
            tag = Some(tag_part.to_string());
        }
    }
    if archive {
        Ok(ReferenceSpec::OciArchive {
            path: PathBuf::from(path),
            tag,
        })
    } else {
        Ok(ReferenceSpec::Oci {
            path: PathBuf::from(path),
            tag,
            index,
        })
    }
}

fn parse_docker_archive(rest: &str) -> Result<ReferenceSpec> {
    let (path, tag_or_index) = match rest.split_once(':') {
        Some((path, rest)) => (path, Some(rest)),
        None => (rest, None),
    };
    if path.is_empty() {
        return Err(Error::InvalidReference(
            "docker-archive: reference isn't of the form <path>[:<reference>]".into(),
        ));
    }
    let mut reference = None;
    let mut index = None;
    if let Some(tag_or_index) = tag_or_index {
        if let Some(idx) = tag_or_index.strip_prefix('@') {
            let parsed: usize = idx.parse().map_err(|_| {
                Error::InvalidReference(format!("Invalid source index @{idx}: not an integer"))
            })?;
            index = Some(parsed);
        } else if tag_or_index.is_empty() {
            return Err(Error::InvalidReference(format!(
                "docker-archive reference {rest:?} isn't of the form <path>[:<reference>]"
            )));
        } else {
            let parsed = DockerReference::parse(tag_or_index)?;
            if let Some(digest) = parsed.digest() {
                return Err(Error::InvalidReference(format!(
                    "docker-archive doesn't support digest references: {}@{digest}",
                    parsed.name()
                )));
            }
            reference = Some(parsed);
        }
    }
    Ok(ReferenceSpec::DockerArchive {
        path: PathBuf::from(path),
        reference,
        index,
    })
}

fn parse_tarball(rest: &str) -> Result<ReferenceSpec> {
    let paths: Vec<String> = rest.split(':').map(str::to_string).collect();
    if paths.is_empty() || paths.iter().any(|p| p.is_empty()) {
        return Err(Error::InvalidReference(
            "tarball: reference requires one or more file paths".into(),
        ));
    }
    Ok(ReferenceSpec::Tarball { paths })
}

fn parse_docker_daemon(rest: &str) -> Result<ReferenceSpec> {
    if rest.is_empty() {
        return Err(Error::InvalidReference(
            "docker-daemon: reference requires a value".into(),
        ));
    }
    if let Ok(digest) = Digest::parse(rest) {
        if digest.algorithm() != crate::digest::Algorithm::Sha256 {
            return Err(Error::InvalidReference(format!(
                "Invalid docker-daemon: reference {rest}: only digest algorithm sha256 accepted"
            )));
        }
        return Ok(ReferenceSpec::DockerDaemon {
            id: Some(digest),
            reference: None,
        });
    }
    if rest.len() == 64 && rest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::InvalidReference(format!(
            "invalid repository name ({rest}), cannot specify 64-byte hexadecimal strings"
        )));
    }
    if let Ok(repository_only) = DockerReference::parse_repository(rest) {
        return Err(Error::InvalidReference(format!(
            "docker-daemon: reference {} has neither a tag nor a digest",
            repository_only.familiar_string()
        )));
    }
    let reference = DockerReference::parse(rest)?;
    // Short-name normalization turns `sha256:tag` into
    // `docker.io/library/sha256:tag`; compare the familiar name so that only
    // the reserved `sha256` repository (including Docker Hub) is rejected.
    if reference.familiar_name() == "sha256" {
        return Err(Error::InvalidReference(format!(
            "Invalid docker-daemon: reference {rest}: The sha256 repository name is reserved for (non-shortened) digest references"
        )));
    }
    if reference.tag().is_some() && reference.digest().is_some() {
        return Err(Error::InvalidReference(
            "docker-daemon: references with both a tag and digest are currently not supported"
                .into(),
        ));
    }
    Ok(ReferenceSpec::DockerDaemon {
        id: None,
        reference: Some(reference),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn norm(s: &str) -> String {
        DockerReference::parse(s).unwrap().to_string()
    }

    #[test]
    fn docker_reference_normalization() {
        assert_eq!(norm("alpine"), "docker.io/library/alpine:latest");
        assert_eq!(norm("alpine:3.20"), "docker.io/library/alpine:3.20");
        assert_eq!(norm("foo/bar"), "docker.io/foo/bar:latest");
        assert_eq!(
            norm("docker.io/library/alpine:3.20"),
            "docker.io/library/alpine:3.20"
        );
        assert_eq!(norm("docker.io/alpine"), "docker.io/library/alpine:latest");
        assert_eq!(
            norm("index.docker.io/alpine"),
            "docker.io/library/alpine:latest"
        );
        assert_eq!(norm("localhost/foo"), "localhost/foo:latest");
        assert_eq!(norm("localhost:5000/foo"), "localhost:5000/foo:latest");
        assert_eq!(norm("example.com/team/app"), "example.com/team/app:latest");
        assert_eq!(
            norm("example.com:5000/team/app:v1.2"),
            "example.com:5000/team/app:v1.2"
        );
        assert_eq!(norm("library/alpine"), "docker.io/library/alpine:latest");
    }

    #[test]
    fn docker_reference_digest() {
        let d = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let r = DockerReference::parse(&format!("alpine@{d}")).unwrap();
        assert_eq!(r.to_string(), format!("docker.io/library/alpine@{d}"));
        assert_eq!(r.tag(), None);
        assert_eq!(r.digest().unwrap().to_string(), d);

        let both = DockerReference::parse(&format!("alpine:3.20@{d}")).unwrap();
        assert_eq!(
            both.to_string(),
            format!("docker.io/library/alpine:3.20@{d}")
        );
        assert_eq!(both.tag(), Some("3.20"));
    }

    #[test]
    fn docker_reference_rejects_bad_names() {
        assert!(DockerReference::parse("").is_err());
        assert!(DockerReference::parse("Alpine").is_err());
        assert!(DockerReference::parse("alpine:").is_err());
        assert!(DockerReference::parse("alpine:bad tag").is_err());
        assert!(DockerReference::parse("alpine@sha256:abc").is_err());
        assert!(DockerReference::parse("foo//bar").is_err());
    }

    #[test]
    fn repository_only() {
        let r = DockerReference::parse_repository("alpine").unwrap();
        assert_eq!(r.to_string(), "docker.io/library/alpine");
        let r = DockerReference::parse_repository("localhost:5000/foo").unwrap();
        assert_eq!(r.to_string(), "localhost:5000/foo");
        assert!(DockerReference::parse_repository("alpine:latest").is_err());
        assert!(DockerReference::parse_repository("localhost:5000/foo:tag").is_err());
        let d = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert!(DockerReference::parse_repository(&format!("alpine@{d}")).is_err());
    }

    #[test]
    fn parse_local_transports() {
        let r = ImageReference::parse("dir:/tmp/img").unwrap();
        assert_eq!(r.transport(), Transport::Dir);
        assert_eq!(
            r.spec(),
            &ReferenceSpec::Dir {
                path: PathBuf::from("/tmp/img")
            }
        );
        assert_eq!(r.to_string(), "dir:/tmp/img");

        let r = ImageReference::parse("oci:/tmp/layout:latest").unwrap();
        assert_eq!(r.transport(), Transport::Oci);
        assert_eq!(
            r.spec(),
            &ReferenceSpec::Oci {
                path: PathBuf::from("/tmp/layout"),
                tag: Some("latest".into()),
                index: None,
            }
        );
        assert_eq!(r.canonical_string(), "oci:/tmp/layout:latest");

        let r = ImageReference::parse("oci:/tmp/layout").unwrap();
        assert_eq!(
            r.spec(),
            &ReferenceSpec::Oci {
                path: PathBuf::from("/tmp/layout"),
                tag: None,
                index: None,
            }
        );
        let r = ImageReference::parse("oci:/tmp/layout:@2").unwrap();
        assert_eq!(
            r.spec(),
            &ReferenceSpec::Oci {
                path: PathBuf::from("/tmp/layout"),
                tag: None,
                index: Some(2),
            }
        );

        let r = ImageReference::parse("oci-archive:/tmp/layout.tar:mytag").unwrap();
        assert_eq!(r.transport(), Transport::OciArchive);
        assert_eq!(
            r.spec(),
            &ReferenceSpec::OciArchive {
                path: PathBuf::from("/tmp/layout.tar"),
                tag: Some("mytag".into()),
            }
        );
    }

    #[test]
    fn parse_docker_archive() {
        let r = ImageReference::parse("docker-archive:/tmp/a.tar").unwrap();
        assert_eq!(
            r.spec(),
            &ReferenceSpec::DockerArchive {
                path: PathBuf::from("/tmp/a.tar"),
                reference: None,
                index: None,
            }
        );
        let r = ImageReference::parse("docker-archive:/tmp/a.tar:myrepo/myimg:v1").unwrap();
        let expected = DockerReference::parse("myrepo/myimg:v1").unwrap();
        assert_eq!(
            r.spec(),
            &ReferenceSpec::DockerArchive {
                path: PathBuf::from("/tmp/a.tar"),
                reference: Some(expected),
                index: None,
            }
        );
        let r = ImageReference::parse("docker-archive:/tmp/a.tar:@1").unwrap();
        assert_eq!(
            r.spec(),
            &ReferenceSpec::DockerArchive {
                path: PathBuf::from("/tmp/a.tar"),
                reference: None,
                index: Some(1),
            }
        );
        let d = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        assert!(ImageReference::parse(&format!("docker-archive:/tmp/a.tar:alpine@{d}")).is_err());
    }

    #[test]
    fn parse_docker_and_unsupported_transports() {
        let r = ImageReference::parse("docker://alpine").unwrap();
        assert_eq!(r.transport(), Transport::Docker);
        assert_eq!(
            r.docker_reference().unwrap().to_string(),
            "docker.io/library/alpine:latest"
        );
        assert_eq!(r.to_string(), "docker://alpine");
        assert_eq!(
            r.canonical_string(),
            "docker://docker.io/library/alpine:latest"
        );
        assert!(ImageReference::parse("docker:alpine").is_err());

        let r = ImageReference::parse("containers-storage:localhost/foo:latest").unwrap();
        assert_eq!(r.ensure_supported().unwrap_err().exit_code(), 1);
        let r = ImageReference::parse("docker-daemon:alpine:latest").unwrap();
        assert_eq!(r.canonical_string(), "docker-daemon:alpine:latest");
        assert!(r.ensure_supported().is_ok());
        let r = ImageReference::parse("sif:/tmp/foo.sif").unwrap();
        assert_eq!(r.canonical_string(), "sif:/tmp/foo.sif");
        assert!(r.ensure_supported().is_ok());
        assert!(ImageReference::parse("unknown:foo").is_err());
        assert!(ImageReference::parse("/tmp/no-transport").is_err());
    }

    #[test]
    fn parse_docker_daemon_and_sif() {
        let id = "sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        let r = ImageReference::parse(&format!("docker-daemon:{id}")).unwrap();
        assert_eq!(
            r.spec(),
            &ReferenceSpec::DockerDaemon {
                id: Some(Digest::parse(id).unwrap()),
                reference: None,
            }
        );
        assert_eq!(r.canonical_string(), format!("docker-daemon:{id}"));

        let r = ImageReference::parse("docker-daemon:quay.io/org/img:tag").unwrap();
        assert!(matches!(
            r.spec(),
            ReferenceSpec::DockerDaemon {
                id: None,
                reference: Some(_)
            }
        ));
        assert_eq!(r.canonical_string(), "docker-daemon:quay.io/org/img:tag");
        assert!(ImageReference::parse("docker-daemon:alpine").is_err());
        assert!(ImageReference::parse("docker-daemon:alpine:tag@sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824").is_err());
        assert!(
            ImageReference::parse(&format!("docker-daemon:sha512:{}", "a".repeat(128))).is_err()
        );
        for reserved in [
            "docker-daemon:sha256:bad",
            "docker-daemon:sha256:1234",
            "docker-daemon:docker.io/library/sha256:tag",
        ] {
            let err = ImageReference::parse(reserved).unwrap_err();
            assert_eq!(err.exit_code(), 1);
            assert!(
                err.to_string().contains(
                    "The sha256 repository name is reserved for (non-shortened) digest references"
                ),
                "reference {reserved}: {err}"
            );
        }
        assert!(ImageReference::parse("docker-daemon:example.com/sha256:tag").is_ok());
        assert_eq!(
            ImageReference::parse("sif:/tmp/foo.sif").unwrap().spec(),
            &ReferenceSpec::Sif {
                path: PathBuf::from("/tmp/foo.sif")
            }
        );
        assert!(ImageReference::parse("sif:").is_err());
    }

    #[test]
    fn parse_tarball() {
        let r = ImageReference::parse("tarball:/tmp/a.tar:/tmp/b.tar.gz").unwrap();
        assert_eq!(
            r.spec(),
            &ReferenceSpec::Tarball {
                paths: vec!["/tmp/a.tar".into(), "/tmp/b.tar.gz".into()]
            }
        );
    }

    #[test]
    fn valid_oci_tag_names() {
        assert!(ImageReference::parse("oci:/tmp/x:latest").is_ok());
        assert!(ImageReference::parse("oci:/tmp/x:foo/bar").is_ok());
        assert!(ImageReference::parse("oci:/tmp/x:bad tag").is_err());
        assert!(ImageReference::parse("oci:/tmp/x:@-1").is_err());
    }
}
