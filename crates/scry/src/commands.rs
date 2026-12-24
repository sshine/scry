use std::io::{Read, Write};
use std::path::PathBuf;

use scry_core::auth::{self as core_auth, LoginOptions, LogoutOptions};
use scry_core::copy::{
    CopyOptions, CryptoOptions, MultiArchSelection, PlatformFilter, SigningOptions, copy_image,
};
use scry_core::manifest::{Platform, RawManifest, host_platform};
use scry_core::reference::{ImageReference, ReferenceSpec, Transport};
use scry_core::sync::{SyncEndpointOptions, SyncOptions};
use scry_core::transport::delete_image;

use crate::cli::{
    Cli, Command, CopyArgs, DeleteArgs, GenerateSigstoreKeyArgs, GlobalArgs, InspectArgs,
    LayersArgs, ListTagsArgs, LoginArgs, LogoutArgs, ManifestDigestArgs, StandaloneSignArgs,
    StandaloneVerifyArgs, SyncArgs, UntrustedSignatureDumpArgs,
};
use crate::context::{
    EndpointOptions, build_registry_client, map_auth_error, map_registry_error,
    open_destination_endpoint, open_source_endpoint,
};
use crate::error::{CliError, CliResult};
use crate::inspect::{inspect_output, json_pretty, pretty_config};
use crate::template;

pub async fn dispatch(global: GlobalArgs, command: Command) -> CliResult<()> {
    match command {
        Command::Copy(args) => copy_command(&global, args).await,
        Command::Delete(args) => delete_command(&global, args).await,
        Command::GenerateSigstoreKey(args) => generate_sigstore_key_command(args).await,
        Command::Inspect(args) => inspect_command(&global, args).await,
        Command::ListTags(args) => list_tags_command(&global, args).await,
        Command::Login(args) => login_command(&global, args).await,
        Command::Logout(args) => logout_command(&global, args).await,
        Command::ManifestDigest(args) => manifest_digest_command(args),
        Command::StandaloneSign(args) => standalone_sign_command(args).await,
        Command::StandaloneVerify(args) => standalone_verify_command(args).await,
        Command::Sync(args) => sync_command(&global, args).await,
        Command::Layers(args) => layers_command(&global, args).await,
        Command::UntrustedSignatureDump(args) => untrusted_signature_dump_command(args).await,
        Command::ExperimentalImageProxy(args) => {
            let _ = args;
            Err(CliError::new(
                "experimental-image-proxy is not supported in this build",
            ))
        }
    }
}

fn cli_err(error: scry_core::Error) -> CliError {
    CliError::with_exit(error.to_string(), error.exit_code() as u8)
}

fn prefixed_core_err(prefix: &str, error: scry_core::Error) -> CliError {
    CliError::with_exit(format!("{prefix}: {error}"), error.exit_code() as u8)
}

fn usage_err(command: &str, message: impl Into<String>) -> CliError {
    let mut cmd = Cli::command();
    if let Some(sub) = cmd.find_subcommand_mut(command) {
        let mut buf = Vec::new();
        let _ = sub.write_help(&mut buf);
        let _ = std::io::stderr().write_all(&buf);
    }
    CliError::new(message.into())
}

use clap::CommandFactory;

fn warn(message: &str) {
    eprintln!("WARN[0000] {message}");
}

fn deprecated_tls_verify_warning() {
    warn("'--tls-verify' is deprecated, instead use: --src-tls-verify, --dest-tls-verify");
}

fn apply_tls_verify_fallback(
    mut endpoint: EndpointOptions,
    command_tls_verify: Option<bool>,
    global: &GlobalArgs,
) -> EndpointOptions {
    if endpoint.tls_verify.is_none() {
        endpoint.tls_verify = command_tls_verify.or(global.deprecated_tls_verify);
    }
    endpoint
}

fn manifest_digest_command(args: ManifestDigestArgs) -> CliResult<()> {
    if args.arguments.len() != 1 {
        return Err(usage_err(
            "manifest-digest",
            "exactly one argument expected",
        ));
    }
    let path = args.arguments[0].clone();
    let bytes = std::fs::read(&path)
        .map_err(|e| CliError::new(format!("reading manifest from {}: {e}", path.display())))?;
    let digest = match RawManifest::new(bytes.clone(), None) {
        Ok(manifest) => manifest
            .digest()
            .map_err(|e| CliError::new(format!("computing digest: {e}")))?,
        Err(_) => scry_core::digest::Digest::from_bytes(&bytes),
    };
    println!("{digest}");
    Ok(())
}

fn platform_from_global(global: &GlobalArgs) -> Platform {
    let mut platform = host_platform();
    if let Some(os) = &global.override_os {
        platform.os = os.clone();
    }
    if let Some(arch) = &global.override_arch {
        platform.architecture = arch.clone();
    }
    if let Some(variant) = &global.override_variant {
        platform.variant = Some(variant.clone());
    }
    platform
}

async fn inspect_command(global: &GlobalArgs, args: InspectArgs) -> CliResult<()> {
    if args.arguments.len() != 1 {
        return Err(usage_err("inspect", "exactly one argument expected"));
    }
    let image_name = args.arguments[0].clone();
    if args.raw && args.format.is_some() {
        return Err(CliError::new("raw output does not support format option"));
    }
    let endpoint =
        apply_tls_verify_fallback(EndpointOptions::from_image(&args.image, None), None, global);
    let opened = open_source_endpoint(global, endpoint, &image_name, None, Some(&args.retry))?;
    let raw_manifest = opened
        .source
        .manifest()
        .await
        .map_err(|e| prefixed_core_err("retrieving manifest for image", e))?;

    if args.raw && !args.config {
        std::io::stdout()
            .write_all(&raw_manifest.bytes)
            .map_err(|e| CliError::new(format!("writing manifest to standard output: {e}")))?;
        return Ok(());
    }

    let is_schema1 = matches!(
        raw_manifest.kind(),
        scry_core::manifest::ManifestKind::DockerV1
            | scry_core::manifest::ManifestKind::DockerV1Signed
    );
    if is_schema1 {
        let mut repo_tags = Vec::new();
        if !args.no_tags
            && let Some(docker) = opened.reference.docker_reference()
            && matches!(opened.reference.transport(), Transport::Docker)
        {
            let (client, registry_ref) =
                build_registry_client(global, &opened.endpoint, docker, Some(&args.retry))?;
            if let Ok(mut tags) = client.list_tags(&registry_ref.repository).await {
                tags.sort();
                repo_tags = tags;
            }
        }
        let algorithm = match &args.manifest_digest {
            Some(name) => Some(
                scry_core::digest::Algorithm::parse(name)
                    .map_err(|e| prefixed_core_err("computing manifest digest", e))?,
            ),
            None => None,
        };
        let digest = raw_manifest
            .manifest_digest(algorithm)
            .map_err(|e| prefixed_core_err("computing manifest digest", e))?;
        let name = opened
            .reference
            .docker_reference()
            .map(|d| d.name())
            .unwrap_or_default();
        if args.config {
            if args.raw {
                return Ok(());
            }
            let config_bytes = crate::inspect::schema1_config_bytes(&raw_manifest.bytes)?;
            if let Some(format) = &args.format
                && !is_json_format(format)
            {
                let value = config_template_value(&config_bytes)?;
                print!("{}", template::render(format, &value)?);
                return Ok(());
            }
            print!("{}", pretty_config(&config_bytes)?);
            return Ok(());
        }
        let output = crate::inspect::inspect_schema1_output(
            &raw_manifest.bytes,
            digest.to_string(),
            name,
            repo_tags,
        )?;
        if let Some(format) = &args.format
            && !is_json_format(format)
        {
            let value = crate::inspect::inspect_template_value(&output)?;
            print!("{}", template::render(format, &value)?);
            return Ok(());
        }
        print!("{}", json_pretty(&output)?);
        return Ok(());
    }

    let platform = platform_from_global(global);
    let (instance_manifest, instance_digest_opt) = if raw_manifest.is_index() {
        let index = raw_manifest
            .as_index()
            .map_err(|e| prefixed_core_err("parsing manifest for image", e))?;
        let idx = index.select_instance(Some(&platform)).map_err(|e| {
            prefixed_core_err("parsing manifest for image: choosing image instance", e)
        })?;
        let descriptor = &index.manifests[idx];
        let manifest = opened
            .source
            .manifest_instance(&descriptor.digest)
            .await
            .map_err(|e| prefixed_core_err("parsing manifest for image", e))?;
        (manifest, Some(descriptor.digest.clone()))
    } else {
        (raw_manifest.clone(), None)
    };

    let config_descriptor = instance_manifest
        .config_descriptor()
        .map_err(|e| prefixed_core_err("parsing manifest for image", e))?;
    let config_bytes = opened
        .source
        .blob(&config_descriptor.digest)
        .await
        .map_err(|e| prefixed_core_err("reading configuration blob", e))?;

    if args.config && args.raw {
        std::io::stdout().write_all(&config_bytes).map_err(|e| {
            CliError::new(format!(
                "writing configuration blob to standard output: {e}"
            ))
        })?;
        return Ok(());
    }

    if args.config {
        if let Some(format) = &args.format
            && !is_json_format(format)
        {
            let value = config_template_value(&config_bytes)?;
            print!("{}", template::render(format, &value)?);
            return Ok(());
        }
        print!("{}", pretty_config(&config_bytes)?);
        return Ok(());
    }

    let algorithm = match &args.manifest_digest {
        Some(name) => Some(
            scry_core::digest::Algorithm::parse(name)
                .map_err(|e| prefixed_core_err("computing manifest digest", e))?,
        ),
        None => None,
    };
    let digest = raw_manifest
        .manifest_digest(algorithm)
        .map_err(|e| prefixed_core_err("computing manifest digest", e))?;

    let mut repo_tags = Vec::new();
    if !args.no_tags
        && matches!(opened.reference.transport(), Transport::Docker)
        && let Some(docker) = opened.reference.docker_reference()
    {
        let (client, registry_ref) =
            build_registry_client(global, &opened.endpoint, docker, Some(&args.retry))?;
        match client.list_tags(&registry_ref.repository).await {
            Ok(mut tags) => {
                tags.sort();
                repo_tags = tags;
            }
            Err(error) => {
                warn(&format!(
                    "Registry disallows tag list retrieval; skipping: {error}"
                ));
            }
        }
    }

    let name = opened
        .reference
        .docker_reference()
        .map(|d| d.name())
        .unwrap_or_default();
    let output = inspect_output(
        &instance_manifest.bytes,
        &config_bytes,
        digest.to_string(),
        name,
        String::new(),
        repo_tags,
    )?;

    if let Some(format) = &args.format
        && !is_json_format(format)
    {
        let value = crate::inspect::inspect_template_value(&output)?;
        print!("{}", template::render(format, &value)?);
        return Ok(());
    }
    print!("{}", json_pretty(&output)?);
    let _ = instance_digest_opt;
    Ok(())
}

fn is_json_format(format: &str) -> bool {
    format.trim().is_empty() || format.trim().eq_ignore_ascii_case("json")
}

fn config_template_value(config_bytes: &[u8]) -> CliResult<serde_json::Value> {
    let value: serde_json::Value = serde_json::from_slice(config_bytes)
        .map_err(|e| CliError::new(format!("reading configuration blob: {e}")))?;
    let mut out = serde_json::Map::new();
    if let Some(obj) = value.as_object() {
        for (key, new_key) in [
            ("created", "Created"),
            ("author", "Author"),
            ("architecture", "Architecture"),
            ("os", "OS"),
            ("os.version", "OSVersion"),
            ("os.features", "OSFeatures"),
            ("variant", "Variant"),
            ("config", "Config"),
            ("rootfs", "RootFS"),
            ("history", "History"),
        ] {
            if let Some(v) = obj.get(key) {
                let mapped = match new_key {
                    "RootFS" => map_rootfs(v),
                    "History" => map_history(v),
                    _ => v.clone(),
                };
                out.insert(new_key.to_string(), mapped);
            }
        }
    }
    Ok(serde_json::Value::Object(out))
}

fn map_rootfs(value: &serde_json::Value) -> serde_json::Value {
    let Some(obj) = value.as_object() else {
        return value.clone();
    };
    let mut out = serde_json::Map::new();
    if let Some(v) = obj.get("type") {
        out.insert("Type".into(), v.clone());
    }
    if let Some(v) = obj.get("diff_ids") {
        out.insert("DiffIDs".into(), v.clone());
    }
    serde_json::Value::Object(out)
}

fn map_history(value: &serde_json::Value) -> serde_json::Value {
    let Some(arr) = value.as_array() else {
        return value.clone();
    };
    let items = arr
        .iter()
        .map(|item| {
            let Some(obj) = item.as_object() else {
                return item.clone();
            };
            let mut out = serde_json::Map::new();
            for (key, new_key) in [
                ("created", "Created"),
                ("created_by", "CreatedBy"),
                ("author", "Author"),
                ("comment", "Comment"),
                ("empty_layer", "EmptyLayer"),
            ] {
                if let Some(v) = obj.get(key) {
                    out.insert(new_key.into(), v.clone());
                }
            }
            serde_json::Value::Object(out)
        })
        .collect::<Vec<_>>();
    serde_json::Value::Array(items)
}

async fn list_tags_command(global: &GlobalArgs, args: ListTagsArgs) -> CliResult<()> {
    if args.arguments.len() != 1 {
        return Err(usage_err(
            "list-tags",
            "exactly one non-option argument expected",
        ));
    }
    let source = args.arguments[0].clone();
    let reference = ImageReference::parse(&source)
        .map_err(|e| CliError::new(format!("invalid {source:?}: {e}")))?;
    let endpoint = EndpointOptions {
        authfile: args.authfile.clone(),
        cert_dir: args.cert_dir.clone(),
        creds: args.creds.clone(),
        username: args.username.clone(),
        password: args.password.clone(),
        registry_token: args.registry_token.clone(),
        no_creds: args.no_creds,
        tls_verify: args.tls_verify.or(global.deprecated_tls_verify),
        shared_blob_dir: None,
        daemon_host: None,
        preserve_digests: false,
        additional_tags: Vec::new(),
    };
    let (repository, tags) = match reference.spec() {
        ReferenceSpec::Docker(_) => {
            let raw = source.strip_prefix("docker://").unwrap_or(&source);
            let repo_only = scry_core::reference::DockerReference::parse_repository(raw)
                .map_err(|e| CliError::new(e.to_string()))?;
            let (client, registry_ref) =
                build_registry_client(global, &endpoint, &repo_only, Some(&args.retry))?;
            let mut tags = client
                .list_tags(&registry_ref.repository)
                .await
                .map_err(map_registry_error)?;
            tags.sort();
            (registry_ref.repository_name(), tags)
        }
        ReferenceSpec::DockerArchive { .. } => {
            let sys = crate::context::build_system_context(global, &endpoint, None);
            let src = scry_core::transport::open_source(&reference, &sys).map_err(cli_err)?;
            let tags = src.list_tags().await.map_err(cli_err)?;
            (String::new(), tags)
        }
        _ => {
            return Err(CliError::new(format!(
                "unsupported transport '{}' for tag listing. Only supported: docker, docker-archive",
                reference.transport()
            )));
        }
    };
    let output = ListTagsOutput {
        repository: if repository.is_empty() {
            None
        } else {
            Some(repository)
        },
        tags,
    };
    print!("{}", json_pretty(&output)?);
    Ok(())
}

#[derive(serde::Serialize)]
struct ListTagsOutput {
    #[serde(rename = "Repository", skip_serializing_if = "Option::is_none")]
    repository: Option<String>,
    #[serde(rename = "Tags")]
    tags: Vec<String>,
}

async fn delete_command(global: &GlobalArgs, args: DeleteArgs) -> CliResult<()> {
    if args.arguments.len() != 1 {
        return Err(usage_err("delete", "exactly one argument expected"));
    }
    let image_name = args.arguments[0].clone();
    let reference = ImageReference::parse(&image_name)
        .map_err(|e| CliError::new(format!("invalid source name {image_name}: {e}")))?;
    let endpoint =
        apply_tls_verify_fallback(EndpointOptions::from_image(&args.image, None), None, global);
    match reference.spec() {
        ReferenceSpec::Docker(docker) => {
            let (client, registry_ref) =
                build_registry_client(global, &endpoint, docker, Some(&args.retry))?;
            client
                .delete_image(&registry_ref)
                .await
                .map_err(map_registry_error)?;
            Ok(())
        }
        _ => {
            let sys = crate::context::build_system_context(global, &endpoint, None);
            delete_image(&reference, &sys).map_err(cli_err)
        }
    }
}

async fn copy_command(global: &GlobalArgs, args: CopyArgs) -> CliResult<()> {
    if args.arguments.len() != 2 {
        return Err(usage_err("copy", "exactly two arguments expected"));
    }
    if args.deprecated_tls_verify.is_some() {
        deprecated_tls_verify_warning();
    }
    let source_name = args.arguments[0].clone();
    let dest_name = args.arguments[1].clone();
    if args.all && args.multi_arch.is_some() {
        return Err(CliError::new(
            "cannot use --all and --multi-arch flags together",
        ));
    }
    if !args.encryption_key.is_empty() && !args.decryption_key.is_empty() {
        return Err(CliError::new(
            "--encryption-key and --decryption-key cannot be specified together",
        ));
    }
    if !args.encrypt_layer.is_empty() && args.encryption_key.is_empty() {
        return Err(CliError::new(
            "--encrypt-layer can only be used with --encryption-key",
        ));
    }
    if args.remove_signatures && args.remove_list_signatures {
        return Err(CliError::new(
            "only one of --remove-signatures and --remove-list-signatures can be specified",
        ));
    }
    if let Some(format) = &args.format
        && !matches!(format.as_str(), "oci" | "v2s1" | "v2s2")
    {
        return Err(CliError::new(format!(
            "unknown format {format:?}. Choose one of the supported formats: 'oci', 'v2s1', or 'v2s2'"
        )));
    }
    let multi_arch = parse_multi_arch(args.multi_arch.as_deref(), args.all)?;

    let source_endpoint = apply_tls_verify_fallback(
        EndpointOptions::from_src(&args.src, args.authfile.as_deref()),
        args.deprecated_tls_verify,
        global,
    );
    let mut dest_endpoint = apply_tls_verify_fallback(
        EndpointOptions::from_dest(&args.dest, args.authfile.as_deref()),
        args.deprecated_tls_verify,
        global,
    );
    dest_endpoint.preserve_digests = args.preserve_digests;
    for tag in &args.additional_tag {
        let reference = scry_core::reference::DockerReference::parse(tag)
            .map_err(|e| CliError::new(format!("parsing additional-tag '{tag}': {e}")))?;
        let last_component = tag.rsplit('/').next().unwrap_or(tag);
        if !last_component.contains(':') {
            return Err(CliError::new(format!(
                "additional-tag '{tag}' must be a tagged reference"
            )));
        }
        dest_endpoint.additional_tags.push(reference);
    }

    let src = open_source_endpoint(
        global,
        source_endpoint,
        &source_name,
        Some(&args.dest),
        Some(&args.retry),
    )?;
    crate::policy_check::verify_source_policy(global, &src).await?;
    let mut dst = open_destination_endpoint(
        global,
        dest_endpoint,
        &dest_name,
        Some(&args.dest),
        Some(&args.retry),
    )?;

    if dst.reference.transport() == Transport::Dir
        && (args.dest.dest_compress || args.dest.dest_decompress)
    {
        // handled via SystemContext
    }
    if dst.reference.transport() != Transport::Dir {
        if args.dest.dest_compress {
            warn("--dest-compress can only be used if the destination transport is 'dir'");
        }
        if args.dest.dest_decompress {
            warn("--dest-decompress can only be used if the destination transport is 'dir'");
        }
    }

    let (compression_format, force_compression_format) =
        crate::context::destination_compression_option(Some(&args.dest));
    let default_compression = dst.system_context.compression_algorithm;

    let options = CopyOptions {
        remove_signatures: args.remove_signatures,
        remove_list_signatures: args.remove_list_signatures,
        preserve_digests: args.preserve_digests,
        download_foreign_layers: args.download_foreign_layers,
        format: args.format.clone(),
        multi_arch,
        strip_removed_platforms: args.strip_removed_platforms,
        quiet: args.quiet,
        compression_format,
        compression_level: args.dest.dest_compress_level,
        force_compression_format,
        default_compression,
        crypto: CryptoOptions {
            encryption_keys: args.encryption_key.clone(),
            decrypt_keys: args.decryption_key.clone(),
            encrypt_layers: if args.encrypt_layer.is_empty() {
                if args.encryption_key.is_empty() {
                    None
                } else {
                    Some(Vec::new())
                }
            } else {
                Some(args.encrypt_layer.clone())
            },
        },
        signing: SigningOptions {
            sign_by: args.sign_by.clone(),
            sign_by_sq_fingerprint: args.sign_by_sq_fingerprint.clone(),
            sign_by_sigstore_private_key: args.sign_by_sigstore_private_key.clone(),
            sign_by_sigstore_param_file: args.sign_by_sigstore.clone(),
            sign_passphrase_file: args.sign_passphrase_file.clone(),
            sign_identity: args.sign_identity.clone(),
        },
        platform: platform_from_global(global),
    };

    let result = copy_image(src.source.as_ref(), dst.destination.as_mut(), &options)
        .await
        .map_err(cli_err)?;
    for message in &result.messages {
        println!("{message}");
    }
    if let Some(path) = &args.digestfile {
        std::fs::write(path, result.manifest_digest.to_string()).map_err(|e| {
            CliError::new(format!("writing digest to file {:?}: {e}", path.display()))
        })?;
    }
    Ok(())
}

fn parse_multi_arch(value: Option<&str>, all: bool) -> CliResult<MultiArchSelection> {
    if all {
        return Ok(MultiArchSelection::All);
    }
    let Some(value) = value else {
        return Ok(MultiArchSelection::System);
    };
    match value {
        "system" => Ok(MultiArchSelection::System),
        "all" => Ok(MultiArchSelection::All),
        "index-only" => Ok(MultiArchSelection::IndexOnly),
        other => {
            if !other.contains('/') {
                return Err(CliError::new(format!(
                    "unknown multi-arch option {other:?}. Choose one of the supported options: 'system', 'all', 'index-only', or a comma-separated platform list like 'linux/amd64,linux/arm64'"
                )));
            }
            let mut platforms = Vec::new();
            for platform in other.split(',') {
                let platform = platform.trim();
                let parts: Vec<&str> = platform.split('/').collect();
                if parts.len() < 2 || parts.len() > 3 {
                    return Err(CliError::new(format!(
                        "invalid platform format {platform:?} in --multi-arch, expected OS/Architecture (e.g., linux/amd64)"
                    )));
                }
                platforms.push(PlatformFilter {
                    os: parts[0].to_string(),
                    architecture: parts[1].to_string(),
                    variant: parts.get(2).map(|v| v.to_string()),
                });
            }
            Ok(MultiArchSelection::Platforms(platforms))
        }
    }
}

async fn login_command(global: &GlobalArgs, args: LoginArgs) -> CliResult<()> {
    if args.arguments.is_empty() {
        return Err(usage_err("login", "please provide a registry to log in to"));
    }
    if args.arguments.len() > 1 {
        return Err(usage_err(
            "login",
            "login accepts only one registry to log in to",
        ));
    }
    let registry = args.arguments[0].clone();
    let mut password = args.password.clone();
    if args.password_stdin {
        if password.is_some() {
            return Err(CliError::new(
                "--password and --password-stdin cannot be used together",
            ));
        }
        let mut buffer = String::new();
        std::io::stdin()
            .read_to_string(&mut buffer)
            .map_err(|e| CliError::new(format!("reading password from stdin: {e}")))?;
        password = Some(buffer.trim_end_matches(['\r', '\n']).to_string());
    }
    let options = LoginOptions {
        authfile: args.authfile.map(PathBuf::from),
        compat_auth_file: args.compat_auth_file.map(PathBuf::from),
        username: args.username,
        password,
        registry_token: None,
        tls_verify: args
            .tls_verify
            .or(global.deprecated_tls_verify)
            .unwrap_or(true),
        cert_dir: args.cert_dir.map(PathBuf::from),
        tls_details: global.tls_details.clone(),
        get_login: args.get_login,
        verbose: args.verbose,
        accept_repositories: true,
        write_back: true,
        timeout: global.command_timeout.map(|d| d.0),
        retry_times: 0,
        retry_delay: None,
        user_agent_prefix: global.user_agent_prefix.clone(),
    };
    let outcome = core_auth::login(&registry, &options)
        .await
        .map_err(map_auth_error)?;
    for message in outcome.messages() {
        println!("{message}");
    }
    Ok(())
}

async fn logout_command(global: &GlobalArgs, args: LogoutArgs) -> CliResult<()> {
    if args.arguments.len() > 1 {
        return Err(usage_err(
            "logout",
            "logout accepts only one registry to log out from",
        ));
    }
    if !args.all && args.arguments.is_empty() {
        return Err(usage_err(
            "logout",
            "please provide a registry to log out from",
        ));
    }
    let options = LogoutOptions {
        authfile: args.authfile.map(PathBuf::from),
        compat_auth_file: args.compat_auth_file.map(PathBuf::from),
        all: args.all,
        accept_repositories: true,
        tls_verify: args
            .tls_verify
            .or(global.deprecated_tls_verify)
            .unwrap_or(true),
    };
    let registry = args.arguments.first().map(String::as_str);
    let outcome = core_auth::logout(registry, &options).map_err(map_auth_error)?;
    println!("{}", outcome.message());
    let _ = global;
    Ok(())
}

async fn generate_sigstore_key_command(args: GenerateSigstoreKeyArgs) -> CliResult<()> {
    if !args.extra_arguments.is_empty() {
        return Err(usage_err("generate-sigstore-key", "no arguments expected"));
    }
    let Some(prefix) = args.output_prefix else {
        return Err(usage_err(
            "generate-sigstore-key",
            "--output-prefix must be specified",
        ));
    };
    let pub_key_path = format!("{prefix}.pub");
    let private_key_path = format!("{prefix}.private");
    for path in [&pub_key_path, &private_key_path] {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                return Err(CliError::new(format!(
                    "refusing to overwrite existing {:?}",
                    path
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(CliError::new(format!(
                    "checking existence of {:?}: {e}",
                    path
                )));
            }
        }
    }
    let passphrase = match &args.passphrase_file {
        Some(path) => read_passphrase_file(path)?,
        None => prompt_passphrase(&private_key_path)?,
    };
    let keys = scry_core::signing::sigstore::generate_key_pair(passphrase.as_bytes())
        .map_err(|e| CliError::new(format!("generating key pair: {e}")))?;
    std::fs::write(&private_key_path, &keys.private_key).map_err(|e| {
        CliError::new(format!(
            "writing private key to {:?}: {e}",
            private_key_path
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&private_key_path, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::write(&pub_key_path, &keys.public_key)
        .map_err(|e| CliError::new(format!("writing public key to {:?}: {e}", pub_key_path)))?;
    println!(
        "Key written to {:?} and {:?}",
        private_key_path, pub_key_path
    );
    Ok(())
}

fn read_passphrase_file(path: &std::path::Path) -> CliResult<String> {
    let bytes = std::fs::read(path).map_err(|e| {
        CliError::new(format!(
            "open {}: {}",
            path.display(),
            e.kind().to_string().to_lowercase()
        ))
    })?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(text.split('\n').next().unwrap_or("").to_string())
}

fn read_optional_passphrase(path: Option<&PathBuf>) -> CliResult<Option<String>> {
    match path {
        Some(path) => Ok(Some(read_passphrase_file(path)?)),
        None => Ok(None),
    }
}

fn prompt_passphrase(private_key_path: &str) -> CliResult<String> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return Err(CliError::new(format!(
            "cannot prompt for a passphrase for key {private_key_path}, standard input is not a TTY"
        )));
    }
    eprint!("Passphrase for key {private_key_path}: ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| CliError::new(format!("reading password: {e}")))?;
    eprintln!();
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

async fn standalone_sign_command(args: StandaloneSignArgs) -> CliResult<()> {
    if args.arguments.len() != 3 {
        return Err(usage_err(
            "standalone-sign",
            "exactly three arguments expected",
        ));
    }
    let manifest_path = PathBuf::from(&args.arguments[0]);
    let docker_reference = args.arguments[1].clone();
    let fingerprint = args.arguments[2].clone();
    let Some(output) = args.output else {
        return Err(usage_err("standalone-sign", "--output must be specified"));
    };
    let manifest = std::fs::read(&manifest_path)
        .map_err(|e| CliError::new(format!("reading {}: {e}", manifest_path.display())))?;
    let passphrase = read_optional_passphrase(args.passphrase_file.as_ref())?;
    let signature = scry_core::signing::gpg::sign_manifest(
        &manifest,
        &docker_reference,
        &fingerprint,
        passphrase.as_deref(),
    )
    .map_err(|e| CliError::new(format!("creating signature: {e}")))?;
    std::fs::write(&output, signature)
        .map_err(|e| CliError::new(format!("writing signature to {}: {e}", output.display())))?;
    Ok(())
}

async fn standalone_verify_command(args: StandaloneVerifyArgs) -> CliResult<()> {
    if args.arguments.len() != 4 {
        return Err(usage_err(
            "standalone-verify",
            "exactly four arguments expected",
        ));
    }
    let manifest_path = PathBuf::from(&args.arguments[0]);
    let docker_reference = args.arguments[1].clone();
    let fingerprints = args.arguments[2].clone();
    let signature_path = PathBuf::from(&args.arguments[3]);
    let expected_fingerprints: Vec<String> = fingerprints.split(',').map(str::to_string).collect();
    if args.public_key_file.is_none()
        && expected_fingerprints.len() == 1
        && expected_fingerprints[0] == "any"
    {
        return Err(CliError::new(
            "cannot use any fingerprint without a public key file",
        ));
    }
    let manifest = std::fs::read(&manifest_path).map_err(|e| {
        CliError::new(format!(
            "reading manifest from {}: {e}",
            manifest_path.display()
        ))
    })?;
    let signature = std::fs::read(&signature_path).map_err(|e| {
        CliError::new(format!(
            "reading signature from {}: {e}",
            signature_path.display()
        ))
    })?;
    let ring = match &args.public_key_file {
        Some(path) => {
            let pem = std::fs::read(path).map_err(|e| {
                CliError::new(format!("reading public keys from {}: {e}", path.display()))
            })?;
            scry_core::signing::gpg::KeyRing::from_bytes(&pem)
                .map_err(|e| CliError::new(format!("initializing GPG: {e}")))?
        }
        None => scry_core::signing::gpg::KeyRing::from_gnupg_home()
            .map_err(|e| CliError::new(format!("initializing GPG: {e}")))?,
    };
    let mut accepted = expected_fingerprints;
    if accepted.len() == 1 && accepted[0] == "any" {
        accepted = ring.public_fingerprints();
    }
    let (verified, verification_fingerprint) =
        scry_core::signing::gpg::verify_manifest_signature_with_keyring(
            &signature,
            &manifest,
            &docker_reference,
            &ring,
            &accepted,
        )
        .map_err(|e| CliError::new(format!("verifying signature: {e}")))?;
    println!(
        "Signature verified using fingerprint {}, digest {}",
        verification_fingerprint, verified.docker_manifest_digest
    );
    Ok(())
}

async fn untrusted_signature_dump_command(args: UntrustedSignatureDumpArgs) -> CliResult<()> {
    if args.arguments.len() != 1 {
        return Err(usage_err(
            "untrusted-signature-dump-without-verification",
            "exactly one argument expected",
        ));
    }
    let path = args.arguments[0].clone();
    let bytes = std::fs::read(&path).map_err(|e| {
        CliError::new(format!(
            "reading untrusted signature from {}: {e}",
            path.display()
        ))
    })?;
    let info = scry_core::signing::gpg::untrusted_signature_info(&bytes)
        .map_err(|e| CliError::new(format!("decoding untrusted signature: {e}")))?;
    let json = info
        .to_json_string_pretty()
        .map_err(|e| CliError::new(format!("decoding untrusted signature: {e}")))?;
    println!("{json}");
    Ok(())
}

async fn layers_command(global: &GlobalArgs, args: LayersArgs) -> CliResult<()> {
    eprintln!("DEPRECATED: skopeo layers is deprecated in favor of skopeo copy");
    if args.arguments.is_empty() {
        return Err(usage_err("layers", "at least one argument expected"));
    }
    let image_name = args.arguments[0].clone();
    let layers = &args.arguments[1..];
    let endpoint =
        apply_tls_verify_fallback(EndpointOptions::from_image(&args.image, None), None, global);
    let opened = open_source_endpoint(global, endpoint, &image_name, None, Some(&args.retry))?;
    let raw = opened.source.manifest().await.map_err(cli_err)?;
    let platform = platform_from_global(global);
    let manifest = if raw.is_index() {
        let index = raw.as_index().map_err(cli_err)?;
        let idx = index.select_instance(Some(&platform)).map_err(cli_err)?;
        opened
            .source
            .manifest_instance(&index.manifests[idx].digest)
            .await
            .map_err(cli_err)?
    } else {
        raw
    };
    let parsed = manifest.as_image_manifest().map_err(cli_err)?;
    let config_digest = parsed.config.digest.clone();

    let mut blob_digests: Vec<scry_core::digest::Digest> = Vec::new();
    if layers.is_empty() {
        let mut seen = std::collections::BTreeSet::new();
        for layer in &parsed.layers {
            if seen.insert(layer.digest.clone()) {
                blob_digests.push(layer.digest.clone());
            }
        }
        blob_digests.push(config_digest);
    } else {
        for item in layers {
            let text = if item.starts_with("sha256:") || item.contains(':') {
                item.clone()
            } else {
                format!("sha256:{item}")
            };
            blob_digests.push(scry_core::digest::Digest::parse(&text).map_err(cli_err)?);
        }
    }

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = PathBuf::from(format!("layers-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&dir)
        .map_err(|e| CliError::new(format!("creating temporary directory: {e}")))?;
    let mut uses_non_sha256 = false;
    for digest in &blob_digests {
        let bytes = opened.source.blob(digest).await.map_err(cli_err)?;
        digest.verify(&bytes).map_err(cli_err)?;
        let name = if digest.algorithm() == scry_core::digest::Algorithm::Sha256 {
            digest.hex().to_string()
        } else {
            uses_non_sha256 = true;
            format!("{}-{}", digest.algorithm(), digest.hex())
        };
        std::fs::write(dir.join(name), bytes)
            .map_err(|e| CliError::new(format!("writing layer blob: {e}")))?;
    }
    std::fs::write(dir.join("manifest.json"), &manifest.bytes)
        .map_err(|e| CliError::new(format!("writing manifest: {e}")))?;
    let version = if uses_non_sha256 {
        "Directory Transport Version: 1.2\n"
    } else {
        "Directory Transport Version: 1.1\n"
    };
    std::fs::write(dir.join("version"), version)
        .map_err(|e| CliError::new(format!("writing version: {e}")))?;
    Ok(())
}

async fn sync_command(global: &GlobalArgs, args: SyncArgs) -> CliResult<()> {
    if args.arguments.len() != 2 {
        return Err(usage_err("sync", "exactly two arguments expected"));
    }
    if args.deprecated_tls_verify.is_some() {
        deprecated_tls_verify_warning();
    }
    let source = args.arguments[0].clone();
    let destination = args.arguments[1].clone();

    if let Some(format) = &args.format
        && !matches!(format.as_str(), "oci" | "v2s1" | "v2s2")
    {
        return Err(CliError::new(format!(
            "unknown format {format:?}. Choose one of the supported formats: 'oci', 'v2s1', or 'v2s2'"
        )));
    }
    if args.remove_signatures && args.remove_list_signatures {
        return Err(CliError::new(
            "only one of --remove-signatures and --remove-list-signatures can be specified",
        ));
    }

    let src_endpoint = apply_tls_verify_fallback(
        EndpointOptions::from_src(&args.src, args.authfile.as_deref()),
        args.deprecated_tls_verify,
        global,
    );
    let dest_endpoint = apply_tls_verify_fallback(
        EndpointOptions::from_dest(&args.dest, args.authfile.as_deref()),
        args.deprecated_tls_verify,
        global,
    );
    let map_endpoint = |endpoint: &EndpointOptions| SyncEndpointOptions {
        authfile: endpoint.authfile.as_ref().map(PathBuf::from),
        compat_auth_file: None,
        cert_dir: endpoint.cert_dir.as_ref().map(PathBuf::from),
        creds: endpoint.creds.clone(),
        username: endpoint.username.clone(),
        password: endpoint.password.clone(),
        registry_token: endpoint.registry_token.clone(),
        no_creds: endpoint.no_creds,
        tls_verify: endpoint.tls_verify,
        shared_blob_dir: endpoint.shared_blob_dir.as_ref().map(PathBuf::from),
    };

    let options = SyncOptions {
        src_transport: args.src_transport.clone().unwrap_or_default(),
        dest_transport: args.dest_transport.clone().unwrap_or_default(),
        source,
        destination,
        src: map_endpoint(&src_endpoint),
        dest: map_endpoint(&dest_endpoint),
        scoped: args.scoped,
        append_suffix: args.append_suffix.clone(),
        all: args.all,
        dry_run: args.dry_run,
        keep_going: args.keep_going,
        digestfile: args.digestfile.clone(),
        format: args.format.clone(),
        preserve_digests: args.preserve_digests,
        remove_signatures: args.remove_signatures,
        remove_list_signatures: args.remove_list_signatures,
        download_foreign_layers: args.download_foreign_layers,
        // SyncArgs currently does not expose --strip-removed-platforms.
        strip_removed_platforms: false,
        dest_compress: args.dest.dest_compress,
        dest_decompress: args.dest.dest_decompress,
        dest_oci_accept_uncompressed_layers: args.dest.dest_oci_accept_uncompressed_layers,
        dest_compress_format: args.dest.dest_compress_format.clone(),
        dest_compress_level: args.dest.dest_compress_level,
        dest_force_compression_format: args.dest.dest_force_compress_format,
        override_os: global.override_os.clone(),
        override_arch: global.override_arch.clone(),
        override_variant: global.override_variant.clone(),
        platform: None,
        signing: SigningOptions {
            sign_by: args.sign_by.clone(),
            sign_by_sq_fingerprint: args.sign_by_sq_fingerprint.clone(),
            sign_by_sigstore_private_key: args.sign_by_sigstore_private_key.clone(),
            sign_by_sigstore_param_file: args.sign_by_sigstore.clone(),
            sign_passphrase_file: args.sign_passphrase_file.clone(),
            sign_identity: None,
        },
        crypto: CryptoOptions::default(),
        quiet: false,
        insecure_policy: global.insecure_policy,
        policy_path: global.policy.clone(),
        require_signed: global.require_signed,
        registries_conf: global.registries_conf.clone(),
        registries_conf_dir: None,
        registries_dir: global.registries_d.clone(),
        tls_details: global.tls_details.clone(),
        timeout: global.command_timeout.map(|d| d.0),
        retry_times: args.retry.retry_times.max(0) as u32,
        retry_delay: args.retry.retry_delay.map(|d| d.0),
        user_agent_prefix: global.user_agent_prefix.clone(),
    };

    // Progress and copy logs are written to stderr, matching skopeo sync's
    // slog output; main prints the final `Error: ...` line on failure.
    let result = scry_core::sync::sync_images_collect(&options)
        .await
        .map_err(cli_err)?;
    for message in &result.messages {
        eprintln!("{message}");
    }
    for error in &result.errors {
        if !result.messages.iter().any(|message| message == error) {
            eprintln!("{error}");
        }
    }
    if !result.errors.is_empty() {
        return Err(CliError::new(
            "sync failed due to previous reported error(s) for one or more images",
        ));
    }
    Ok(())
}
