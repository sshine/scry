//! `sif:` transport (Singularity Image Format), read-only.
//!
//! Matches containers/image's SIF importer: the primary system partition
//! (SquashFS) is extracted with `unsquashfs`, converted to an uncompressed
//! layer tar, and wrapped in a synthesized OCI image manifest/config. A SIF
//! `%environment` / `%runscript` definition file is injected as
//! `/podman/runscript` and used as the image command.
//!
//! `unsquashfs` is located via `$SCRY_UNSQUASHFS`, `$PATH`, common system
//! directories, and (as a last resort) Nix store `squashfs-tools` packages.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use async_trait::async_trait;

use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::manifest::{
    ContainerConfig, Descriptor, History, ImageConfig, ImageManifest, OCI_CONFIG_MEDIA_TYPE,
    OCI_LAYER_TAR_MEDIA_TYPE, RawManifest, RootFs,
};
use crate::reference::{ImageReference, ReferenceSpec};

use super::{ImageDestination, ImageSource, SystemContext};

const SIF_HEADER_SIZE: usize = 128;
const SIF_DESCRIPTOR_SIZE: usize = 585;
const SIF_MAGIC: &[u8; 10] = b"SIF_MAGIC\0";
const SIF_VERSION_1: &[u8; 3] = b"01\0";

const DATA_DEFFILE: i32 = 0x4001;
const DATA_PARTITION: i32 = 0x4004;
const PART_PRIMARY_SYSTEM: i32 = 2;
const FS_SQUASHFS: i32 = 1;

fn invalid(message: impl Into<String>) -> Error {
    Error::Other(format!("loading SIF file: {}", message.into()))
}

fn read_bytes_at(file: &mut File, offset: i64, size: usize) -> Result<Vec<u8>> {
    if offset < 0 {
        return Err(invalid("negative descriptor offset or size"));
    }
    file.seek(SeekFrom::Start(offset as u64))
        .map_err(|error| invalid(format!("seeking SIF file: {error}")))?;
    let mut data = vec![0u8; size];
    file.read_exact(&mut data)
        .map_err(|error| invalid(format!("reading SIF data: {error}")))?;
    Ok(data)
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| invalid("truncated SIF structure"))?;
    let array: [u8; 4] = slice
        .try_into()
        .map_err(|_| invalid("truncated SIF structure"))?;
    Ok(u32::from_le_bytes(array))
}

fn i32_at(bytes: &[u8], offset: usize) -> Result<i32> {
    Ok(u32_at(bytes, offset)? as i32)
}

fn i64_at(bytes: &[u8], offset: usize) -> Result<i64> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| invalid("truncated SIF structure"))?;
    let array: [u8; 8] = slice
        .try_into()
        .map_err(|_| invalid("truncated SIF structure"))?;
    Ok(i64::from_le_bytes(array))
}

fn arch_name(arch: &[u8]) -> &'static str {
    match arch {
        b"01\0" => "386",
        b"02\0" => "amd64",
        b"03\0" => "arm",
        b"04\0" => "arm64",
        b"05\0" => "ppc64",
        b"06\0" => "ppc64le",
        b"07\0" => "mips",
        b"08\0" => "mipsle",
        b"09\0" => "mips64",
        b"10\0" => "mips64le",
        b"11\0" => "s390x",
        b"12\0" => "riscv64",
        b"13\0" => "loong64",
        _ => "unknown",
    }
}

fn uuid_string(bytes: &[u8]) -> String {
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    if hex.len() != 32 {
        return String::new();
    }
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

#[derive(Debug, Clone)]
struct SifHeader {
    arch: String,
    id: String,
    modified_at: i64,
    descriptors_total: usize,
    descriptors_offset: i64,
}

fn parse_header(bytes: &[u8]) -> Result<SifHeader> {
    if bytes.len() < SIF_HEADER_SIZE {
        return Err(invalid(format!(
            "reading global header: short header ({} bytes)",
            bytes.len()
        )));
    }
    if &bytes[32..42] != SIF_MAGIC {
        return Err(invalid("invalid SIF magic"));
    }
    if &bytes[42..45] != SIF_VERSION_1 {
        return Err(invalid("incompatible SIF version"));
    }
    let arch = arch_name(&bytes[45..48]).to_string();
    let id = uuid_string(&bytes[48..64]);
    let modified_at = i64_at(bytes, 72)?;
    let descriptors_total = i64_at(bytes, 88)?;
    let descriptors_offset = i64_at(bytes, 96)?;
    if descriptors_total < 0 {
        return Err(invalid("negative descriptor count"));
    }
    Ok(SifHeader {
        arch,
        id,
        modified_at,
        descriptors_total: descriptors_total as usize,
        descriptors_offset,
    })
}

#[derive(Debug, Clone)]
struct SifDescriptor {
    data_type: i32,
    used: bool,
    offset: i64,
    size: i64,
    partition_type: i32,
    fs_type: i32,
}

fn parse_descriptor(bytes: &[u8]) -> Result<SifDescriptor> {
    if bytes.len() < SIF_DESCRIPTOR_SIZE {
        return Err(invalid("reading descriptors: truncated descriptor"));
    }
    let data_type = i32_at(bytes, 0)?;
    let used = bytes[4] != 0;
    let offset = i64_at(bytes, 17)?;
    let size = i64_at(bytes, 25)?;
    let fs_type = i32_at(bytes, 201)?;
    let partition_type = i32_at(bytes, 205)?;
    Ok(SifDescriptor {
        data_type,
        used,
        offset,
        size,
        partition_type,
        fs_type,
    })
}

fn read_descriptors(file: &mut File, header: &SifHeader) -> Result<Vec<SifDescriptor>> {
    let mut descriptors = Vec::with_capacity(header.descriptors_total);
    for index in 0..header.descriptors_total {
        let offset = header
            .descriptors_offset
            .checked_add((index * SIF_DESCRIPTOR_SIZE) as i64)
            .ok_or_else(|| invalid("descriptor offset overflow"))?;
        let bytes = read_bytes_at(file, offset, SIF_DESCRIPTOR_SIZE)?;
        descriptors.push(parse_descriptor(&bytes)?);
    }
    Ok(descriptors)
}

fn parse_def_file(bytes: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut environment = Vec::new();
    let mut runscript = Vec::new();
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Other,
        Environment,
        Runscript,
    }
    let mut state = State::Other;
    for line in String::from_utf8_lossy(bytes).lines() {
        let line = line.trim();
        if line == "%environment" {
            state = State::Environment;
        } else if line == "%runscript" {
            state = State::Runscript;
        } else if line.starts_with('%') {
            state = State::Other;
        } else if !line.is_empty() && !line.starts_with('#') {
            match state {
                State::Environment => environment.push(line.to_string()),
                State::Runscript => runscript.push(line.to_string()),
                State::Other => {}
            }
        }
    }
    (environment, runscript)
}

struct TempDirGuard {
    path: PathBuf,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn make_temp_dir() -> Result<TempDirGuard> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "scry-sif-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).map_err(|error| {
        Error::Other(format!(
            "creating temp directory {}: {error}",
            path.display()
        ))
    })?;
    Ok(TempDirGuard { path })
}

fn find_unsquashfs() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SCRY_UNSQUASHFS").filter(|value| !value.is_empty()) {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for directory in std::env::split_paths(&path_var) {
            let candidate = directory.join("unsquashfs");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    for candidate in [
        "/usr/bin/unsquashfs",
        "/usr/local/bin/unsquashfs",
        "/bin/unsquashfs",
    ] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }
    // Last-resort lookup for Nix environments where squashfs-tools is in the
    // store but not on PATH.
    if let Ok(entries) = std::fs::read_dir("/nix/store") {
        let mut candidates: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.contains("squashfs-tools"))
            })
            .map(|path| path.join("bin/unsquashfs"))
            .filter(|path| path.is_file())
            .collect();
        candidates.sort();
        if let Some(candidate) = candidates.into_iter().next() {
            return Some(candidate);
        }
    }
    None
}

fn format_unix_time(seconds: i64) -> String {
    let secs = seconds.max(0) as u64;
    let days = (secs / 86_400) as i64;
    let secs_of_day = secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn file_mode(metadata: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o7777
    }
    #[cfg(not(unix))]
    {
        if metadata.permissions().readonly() {
            0o444
        } else {
            0o644
        }
    }
}

fn hardlink_key(metadata: &std::fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() > 1 {
            return Some((metadata.dev(), metadata.ino()));
        }
    }
    let _ = metadata;
    None
}

fn file_mtime(metadata: &std::fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn append_tree_to_tar(
    builder: &mut tar::Builder<Vec<u8>>,
    root: &Path,
    dir: &Path,
    hardlinks: &mut HashMap<(u64, u64), String>,
) -> Result<()> {
    let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(dir)
        .map_err(|error| Error::Other(format!("reading {}: {error}", dir.display())))?
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|error| Error::Other(format!("reading {}: {error}", dir.display())))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .map_err(|error| Error::Other(format!("computing relative path: {error}")))?;
        let relative_string = relative.to_string_lossy().replace('\\', "/");
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|error| Error::Other(format!("stat {}: {error}", path.display())))?;
        let file_type = metadata.file_type();
        let mut header = tar::Header::new_gnu();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(file_mtime(&metadata));
        header.set_mode(file_mode(&metadata));
        if file_type.is_dir() {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            builder
                .append_data(&mut header, &relative_string, std::io::empty())
                .map_err(|error| {
                    Error::Other(format!("writing tar directory {relative_string}: {error}"))
                })?;
            append_tree_to_tar(builder, root, &path, hardlinks)?;
        } else if file_type.is_symlink() {
            let target = std::fs::read_link(&path)
                .map_err(|error| Error::Other(format!("readlink {}: {error}", path.display())))?;
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            builder
                .append_link(&mut header, &relative_string, target)
                .map_err(|error| {
                    Error::Other(format!("writing tar symlink {relative_string}: {error}"))
                })?;
        } else if file_type.is_file() {
            if let Some(key) = hardlink_key(&metadata) {
                if let Some(first) = hardlinks.get(&key) {
                    header.set_entry_type(tar::EntryType::Link);
                    header.set_size(0);
                    builder
                        .append_link(&mut header, &relative_string, first.as_str())
                        .map_err(|error| {
                            Error::Other(format!("writing tar hardlink {relative_string}: {error}"))
                        })?;
                    continue;
                }
                hardlinks.insert(key, relative_string.clone());
            }
            let data = std::fs::read(&path)
                .map_err(|error| Error::Other(format!("reading {}: {error}", path.display())))?;
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(data.len() as u64);
            builder
                .append_data(&mut header, &relative_string, &data[..])
                .map_err(|error| {
                    Error::Other(format!("writing tar file {relative_string}: {error}"))
                })?;
        }
    }
    Ok(())
}

fn build_rootfs_tar(rootfs: &Path) -> Result<Vec<u8>> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut hardlinks = HashMap::new();
    append_tree_to_tar(&mut builder, rootfs, rootfs, &mut hardlinks)?;
    builder
        .into_inner()
        .map_err(|error| Error::Other(format!("finishing rootfs tar: {error}")))
}

/// Source for `sif:<path>`.
pub struct SifSource {
    reference: ImageReference,
    manifest: RawManifest,
    blobs: HashMap<Digest, Vec<u8>>,
}

impl SifSource {
    /// Load a SIF file and convert its primary SquashFS partition into an OCI image.
    pub fn open(reference: ImageReference, path: &Path) -> Result<Self> {
        let mut file = File::open(path).map_err(|error| {
            invalid(format!(
                "open {}: {}",
                path.display(),
                if error.kind() == std::io::ErrorKind::NotFound {
                    "no such file or directory".to_string()
                } else {
                    error.to_string()
                }
            ))
        })?;
        let mut header_bytes = [0u8; SIF_HEADER_SIZE];
        file.read_exact(&mut header_bytes)
            .map_err(|error| invalid(format!("reading global header: {error}")))?;
        let header = parse_header(&header_bytes)?;
        let descriptors = read_descriptors(&mut file, &header)?;

        let def_file = descriptors
            .iter()
            .find(|descriptor| descriptor.used && descriptor.data_type == DATA_DEFFILE);
        let (environment, runscript) = match def_file {
            Some(descriptor) => {
                let data = read_bytes_at(&mut file, descriptor.offset, descriptor.size as usize)?;
                parse_def_file(&data)
            }
            None => (Vec::new(), Vec::new()),
        };
        let partition = descriptors
            .iter()
            .find(|descriptor| {
                descriptor.used
                    && descriptor.data_type == DATA_PARTITION
                    && descriptor.partition_type == PART_PRIMARY_SYSTEM
            })
            .ok_or_else(|| {
                invalid("looking up rootfs from SIF file: no primary system partition found")
            })?;
        if partition.fs_type != FS_SQUASHFS {
            return Err(invalid(format!(
                "converting rootfs from SquashFS to Tarball: unsupported SIF filesystem type {}",
                partition.fs_type
            )));
        }
        if partition.offset < 0 || partition.size < 0 {
            return Err(invalid("partition has negative offset or size"));
        }

        let temp = make_temp_dir()?;
        let squashfs_path = temp.path.join("rootfs.squashfs");
        let rootfs_dir = temp.path.join("rootfs");
        {
            file.seek(SeekFrom::Start(partition.offset as u64))
                .map_err(|error| invalid(format!("seeking SIF file: {error}")))?;
            let mut squashfs = File::create(&squashfs_path).map_err(|error| {
                Error::Other(format!(
                    "creating temporary squashfs file {}: {error}",
                    squashfs_path.display()
                ))
            })?;
            let copied = std::io::copy(
                &mut file.by_ref().take(partition.size as u64),
                &mut squashfs,
            )
            .map_err(|error| {
                Error::Other(format!("copying SIF partition to temporary file: {error}"))
            })?;
            if copied != partition.size as u64 {
                return Err(invalid(format!(
                    "truncated SIF partition: expected {} bytes, got {copied}",
                    partition.size
                )));
            }
        }

        let unsquashfs = find_unsquashfs().ok_or_else(|| {
            Error::Other(
                "converting rootfs from SquashFS to Tarball: converting image: unsquashfs: executable file not found in $PATH".into(),
            )
        })?;
        let output = Command::new(&unsquashfs)
            .arg("-no-xattrs")
            .arg("-d")
            .arg(&rootfs_dir)
            .arg("-f")
            .arg(&squashfs_path)
            .output()
            .map_err(|error| {
                Error::Other(format!(
                    "converting rootfs from SquashFS to Tarball: converting image: {error}"
                ))
            })?;
        if !output.status.success() {
            return Err(Error::Other(format!(
                "converting rootfs from SquashFS to Tarball: converting image: unsquashfs failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        let _ = std::fs::remove_file(&squashfs_path);

        let command = if environment.is_empty() && runscript.is_empty() {
            "bash".to_string()
        } else {
            let script = format!(
                "#!/bin/bash\n{}\n{}\n",
                environment.join("\n"),
                runscript.join("\n")
            );
            let script_path = rootfs_dir.join("podman").join("runscript");
            if let Some(parent) = script_path.parent() {
                std::fs::create_dir_all(parent).map_err(|error| {
                    Error::Other(format!("creating {}: {error}", parent.display()))
                })?;
            }
            std::fs::write(&script_path, script).map_err(|error| {
                Error::Other(format!("writing {}: {error}", script_path.display()))
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ =
                    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755));
            }
            "/podman/runscript".to_string()
        };

        let layer_bytes = build_rootfs_tar(&rootfs_dir)?;
        // The temporary directory is cleaned up automatically on return.
        drop(temp);

        let layer_digest = Digest::from_bytes(&layer_bytes);
        let created = format_unix_time(header.modified_at);
        let config = ImageConfig {
            created: Some(created.clone()),
            architecture: header.arch.clone(),
            os: "linux".to_string(),
            config: Some(ContainerConfig {
                cmd: Some(vec![command.clone()]),
                ..ContainerConfig::default()
            }),
            rootfs: Some(RootFs {
                fs_type: "layers".to_string(),
                diff_ids: vec![layer_digest.clone()],
            }),
            history: vec![
                History {
                    created: Some(created.clone()),
                    created_by: Some(format!(
                        "/bin/sh -c #(nop) ADD file:{} in /",
                        layer_digest.hex()
                    )),
                    comment: Some(format!("imported from SIF, uuid: {}", header.id)),
                    empty_layer: false,
                    ..History::default()
                },
                History {
                    created: Some(created),
                    created_by: Some("/bin/sh -c #(nop) CMD [\"bash\"]".to_string()),
                    empty_layer: true,
                    ..History::default()
                },
            ],
            ..ImageConfig::default()
        };
        let config_bytes = config.to_bytes()?;
        let config_digest = Digest::from_bytes(&config_bytes);
        let manifest = ImageManifest::new_oci(
            Descriptor::new(
                OCI_CONFIG_MEDIA_TYPE,
                config_digest.clone(),
                config_bytes.len() as i64,
            ),
            vec![Descriptor::new(
                OCI_LAYER_TAR_MEDIA_TYPE,
                layer_digest.clone(),
                layer_bytes.len() as i64,
            )],
        )
        .to_raw()?;

        let mut blobs = HashMap::new();
        blobs.insert(config_digest, config_bytes);
        blobs.insert(layer_digest, layer_bytes);
        Ok(Self {
            reference,
            manifest,
            blobs,
        })
    }
}

#[async_trait]
impl ImageSource for SifSource {
    fn reference(&self) -> &ImageReference {
        &self.reference
    }

    async fn manifest(&self) -> Result<RawManifest> {
        Ok(self.manifest.clone())
    }

    async fn manifest_instance(&self, _digest: &Digest) -> Result<RawManifest> {
        Err(Error::Unsupported(
            "manifest lists are not supported by the sif transport".into(),
        ))
    }

    async fn blob(&self, digest: &Digest) -> Result<Vec<u8>> {
        self.blobs.get(digest).cloned().ok_or_else(|| {
            Error::BlobNotFound(format!(
                "no blob with digest {:?} found",
                digest.to_string()
            ))
        })
    }
}

/// Open a `sif:` source.
pub fn open_source(
    reference: &ImageReference,
    spec: &ReferenceSpec,
    _sys: &SystemContext,
) -> Result<SifSource> {
    let ReferenceSpec::Sif { path } = spec else {
        return Err(Error::Other(
            "internal error: expected sif: reference".into(),
        ));
    };
    SifSource::open(reference.clone(), path)
}

/// `sif:` destinations are not supported.
pub fn open_destination(
    _reference: &ImageReference,
    _spec: &ReferenceSpec,
    _sys: &SystemContext,
) -> Result<Box<dyn ImageDestination>> {
    Err(Error::Unsupported(
        "\"sif:\" locations can only be read from, not written to".into(),
    ))
}
