use std::path::PathBuf;
use std::time::Duration;

use scry_core::auth::{
    AuthError, AuthFileOptions, Credentials, lookup_credentials, resolve_auth_paths,
};
use scry_core::compression::CompressionAlgorithm;
use scry_core::config::{ConfigOptions, load_registries_conf, load_registries_d};
use scry_core::reference::{DockerReference, ImageReference, ReferenceSpec, Transport};
use scry_core::registry::{ClientConfig, RegistryClient, RegistryError};
use scry_core::remote::{RemoteDestination, RemoteSource};
use scry_core::transport::{
    ImageDestination, ImageSource, SystemContext, open_destination, open_source,
};

use crate::cli::{DestImageArgs, GlobalArgs, ImageArgs, RetryArgs, SrcImageArgs};
use crate::error::{CliError, CliResult};

#[derive(Debug, Clone, Default)]
pub struct EndpointOptions {
    pub authfile: Option<String>,
    pub cert_dir: Option<String>,
    pub creds: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub registry_token: Option<String>,
    pub no_creds: bool,
    pub tls_verify: Option<bool>,
    pub shared_blob_dir: Option<String>,
    pub daemon_host: Option<String>,
    pub preserve_digests: bool,
    pub additional_tags: Vec<DockerReference>,
}

impl EndpointOptions {
    pub fn from_image(args: &ImageArgs, shared_authfile: Option<&str>) -> Self {
        Self {
            authfile: args.authfile.clone().or_else(|| shared_authfile.map(str::to_string)),
            cert_dir: args.cert_dir.clone(),
            creds: args.creds.clone(),
            username: args.username.clone(),
            password: args.password.clone(),
            registry_token: args.registry_token.clone(),
            no_creds: args.no_creds,
            tls_verify: args.tls_verify,
            shared_blob_dir: args.shared_blob_dir.clone(),
            daemon_host: args.daemon_host.clone(),
            preserve_digests: false,
            additional_tags: Vec::new(),
        }
    }

    pub fn from_src(args: &SrcImageArgs, shared_authfile: Option<&str>) -> Self {
        Self {
            authfile: args
                .src_authfile
                .clone()
                .or_else(|| shared_authfile.map(str::to_string)),
            cert_dir: args.src_cert_dir.clone(),
            creds: args.src_creds.clone().or_else(|| args.old_screds.clone()),
            username: args.src_username.clone(),
            password: args.src_password.clone(),
            registry_token: args.src_registry_token.clone(),
            no_creds: args.src_no_creds,
            tls_verify: args.src_tls_verify,
            shared_blob_dir: args.src_shared_blob_dir.clone(),
            daemon_host: args.src_daemon_host.clone(),
            preserve_digests: false,
            additional_tags: Vec::new(),
        }
    }

    pub fn from_dest(args: &DestImageArgs, shared_authfile: Option<&str>) -> Self {
        Self {
            authfile: args
                .dest_authfile
                .clone()
                .or_else(|| shared_authfile.map(str::to_string)),
            cert_dir: args.dest_cert_dir.clone(),
            creds: args.dest_creds.clone().or_else(|| args.old_dcreds.clone()),
            username: args.dest_username.clone(),
            password: args.dest_password.clone(),
            registry_token: args.dest_registry_token.clone(),
            no_creds: args.dest_no_creds,
            tls_verify: args.dest_tls_verify,
            shared_blob_dir: args.dest_shared_blob_dir.clone(),
            daemon_host: args.dest_daemon_host.clone(),
            preserve_digests: false,
            additional_tags: Vec::new(),
        }
    }

    pub fn validate(&self) -> CliResult<()> {
        if self.creds.is_some() && self.no_creds {
            return Err(CliError::new(
                "creds and no-creds cannot be specified at the same time",
            ));
        }
        if self.username.is_some() && self.no_creds {
            return Err(CliError::new(
                "username and no-creds cannot be specified at the same time",
            ));
        }
        if self.creds.is_some() && self.username.is_some() {
            return Err(CliError::new(
                "creds and username cannot be specified at the same time",
            ));
        }
        if self.username.is_some() != self.password.is_some() {
            if self.username.is_some() {
                return Err(CliError::new(
                    "password must be specified when username is specified",
                ));
            }
            return Err(CliError::new(
                "username must be specified when password is specified",
            ));
        }
        if let Some(creds) = &self.creds {
            parse_creds(creds)?;
        }
        Ok(())
    }

    pub fn explicit_credentials(&self) -> CliResult<Option<Credentials>> {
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

pub fn parse_creds(creds: &str) -> CliResult<(String, String)> {
    if creds.is_empty() {
        return Err(CliError::new("credentials can't be empty"));
    }
    let (username, password) = creds.split_once(':').unwrap_or((creds, ""));
    if username.is_empty() {
        return Err(CliError::new("username can't be empty"));
    }
    Ok((username.to_string(), password.to_string()))
}

pub fn build_system_context(
    global: &GlobalArgs,
    endpoint: &EndpointOptions,
    dest: Option<&DestImageArgs>,
) -> SystemContext {
    let mut sys = SystemContext::new();
    sys.override_arch = global.override_arch.clone();
    sys.override_os = global.override_os.clone();
    sys.override_variant = global.override_variant.clone();
    if let Some(dest) = dest {
        sys.dir_force_compress = dest.dest_compress;
        sys.dir_force_decompress = dest.dest_decompress;
        sys.oci_accept_uncompressed_layers = dest.dest_oci_accept_uncompressed_layers;
        if let Some(format) = &dest.dest_compress_format {
            match CompressionAlgorithm::parse(format) {
                Ok(alg) => sys.compression_algorithm = alg,
                Err(e) => eprintln!("WARN[0000] {e}"),
            }
        }
        sys.compression_level = dest.dest_compress_level;
    }
    if let Some(shared) = &endpoint.shared_blob_dir {
        sys.oci_shared_blob_dir = Some(PathBuf::from(shared));
    }
    sys.preserve_digests = endpoint.preserve_digests;
    sys.docker_archive_additional_tags = endpoint.additional_tags.clone();
    sys
}

pub fn destination_compression_option(
    dest: Option<&DestImageArgs>,
) -> (Option<CompressionAlgorithm>, bool) {
    let Some(dest) = dest else {
        return (None, false);
    };
    let algorithm = dest
        .dest_compress_format
        .as_deref()
        .and_then(|f| CompressionAlgorithm::parse(f).ok());
    (algorithm, dest.dest_force_compress_format)
}

fn resolved_credentials(
    endpoint: &EndpointOptions,
    registry_reference: &scry_core::registry::ImageReference,
) -> CliResult<Option<Credentials>> {
    if let Some(explicit) = endpoint.explicit_credentials()? {
        return Ok(Some(explicit));
    }
    let paths = resolve_auth_paths(&AuthFileOptions {
        authfile: endpoint.authfile.as_ref().map(PathBuf::from),
        compat_auth_file: None,
    })
    .map_err(map_auth_error)?;
    let key = registry_reference.credentials_key();
    match lookup_credentials(&paths, &key) {
        Ok(creds) => Ok(creds),
        Err(error) => Err(map_auth_error(error)),
    }
}

pub fn map_auth_error(error: AuthError) -> CliError {
    CliError::new(error.to_string())
}

pub fn map_registry_error(error: RegistryError) -> CliError {
    let exit = if error.is_not_found() { 2 } else { 1 };
    CliError::with_exit(error.to_string(), exit)
}

pub fn build_registry_client(
    global: &GlobalArgs,
    endpoint: &EndpointOptions,
    docker: &DockerReference,
    retry: Option<&RetryArgs>,
) -> CliResult<(RegistryClient, scry_core::registry::ImageReference)> {
    endpoint.validate()?;
    let registry_reference = scry_core::registry::ImageReference::from_parts(
        docker.registry(),
        docker.repository(),
        docker.tag().map(str::to_string),
        docker.digest().map(ToString::to_string),
    )
    .map_err(map_registry_error)?;
    let auth = resolved_credentials(endpoint, &registry_reference)?;
    let mut tls_verify = endpoint.tls_verify.unwrap_or(true);

    // registries.conf can mark a registry insecure unless the CLI explicitly
    // overrides it.
    if endpoint.tls_verify.is_none() {
        let config = load_registries_conf(&ConfigOptions {
            registries_conf: global.registries_conf.clone(),
            registries_conf_dir: None,
            registries_dir: global.registries_d.clone(),
            tls_details: global.tls_details.clone(),
        });
        if let Ok(config) = config
            && config.is_insecure(&registry_reference.repository_name())
        {
            tls_verify = false;
        }
    }

    let config = ClientConfig {
        auth,
        registry_token: endpoint.registry_token.clone(),
        tls_verify,
        cert_dir: endpoint.cert_dir.as_ref().map(PathBuf::from),
        tls_details: global.tls_details.clone(),
        timeout: global.command_timeout.map(|d| d.0),
        retry_times: retry.map(|r| r.retry_times.max(0) as u32).unwrap_or(0),
        retry_delay: retry.and_then(|r| r.retry_delay.map(|d| d.0)),
        user_agent_prefix: global.user_agent_prefix.clone(),
        extra_accept: Vec::new(),
    };
    let client = RegistryClient::new(&registry_reference.registry, config)
        .map_err(map_registry_error)?;
    Ok((client, registry_reference))
}

pub struct OpenedSource {
    pub reference: ImageReference,
    pub source: Box<dyn ImageSource>,
    pub endpoint: EndpointOptions,
    pub system_context: SystemContext,
}

pub fn open_source_endpoint(
    global: &GlobalArgs,
    endpoint: EndpointOptions,
    spec: &str,
    dest: Option<&DestImageArgs>,
    retry: Option<&RetryArgs>,
) -> CliResult<OpenedSource> {
    endpoint.validate()?;
    let reference = ImageReference::parse(spec)
        .map_err(|e| CliError::new(format!("invalid source name {spec}: {e}")))?;
    let system_context = build_system_context(global, &endpoint, dest);
    let source: Box<dyn ImageSource> = match reference.spec() {
        ReferenceSpec::Docker(docker) => {
            let (client, _) = build_registry_client(global, &endpoint, docker, retry)?;
            let registries_d = load_registries_d(&ConfigOptions {
                registries_conf: global.registries_conf.clone(),
                registries_conf_dir: None,
                registries_dir: global.registries_d.clone(),
                tls_details: global.tls_details.clone(),
            })
            .unwrap_or_default();
            Box::new(
                RemoteSource::new(reference.clone(), client)
                    .map_err(|e| CliError::new(e.to_string()))?
                    .with_registries_d(registries_d),
            )
        }
        _ => open_source(&reference, &system_context)
            .map_err(|e| CliError::with_exit(e.to_string(), e.exit_code() as u8))?,
    };
    Ok(OpenedSource {
        reference,
        source,
        endpoint,
        system_context,
    })
}

pub struct OpenedDestination {
    pub reference: ImageReference,
    pub destination: Box<dyn ImageDestination>,
    pub endpoint: EndpointOptions,
    pub system_context: SystemContext,
}

pub fn open_destination_endpoint(
    global: &GlobalArgs,
    endpoint: EndpointOptions,
    spec: &str,
    dest_args: Option<&DestImageArgs>,
    retry: Option<&RetryArgs>,
) -> CliResult<OpenedDestination> {
    endpoint.validate()?;
    let reference = ImageReference::parse(spec)
        .map_err(|e| CliError::new(format!("invalid destination name {spec}: {e}")))?;
    let system_context = build_system_context(global, &endpoint, dest_args);
    let destination: Box<dyn ImageDestination> = match reference.spec() {
        ReferenceSpec::Docker(docker) => {
            let (client, _) = build_registry_client(global, &endpoint, docker, retry)?;
            let registries_d = load_registries_d(&ConfigOptions {
                registries_conf: global.registries_conf.clone(),
                registries_conf_dir: None,
                registries_dir: global.registries_d.clone(),
                tls_details: global.tls_details.clone(),
            })
            .unwrap_or_default();
            Box::new(
                RemoteDestination::new(reference.clone(), client)
                    .map_err(|e| CliError::new(e.to_string()))?
                    .with_registries_d(registries_d),
            )
        }
        ReferenceSpec::Unsupported { transport, .. } if *transport == Transport::Docker => {
            return Err(CliError::new(format!(
                "invalid destination name {spec}"
            )));
        }
        _ => open_destination(&reference, &system_context)
            .map_err(|e| CliError::with_exit(e.to_string(), e.exit_code() as u8))?,
    };
    Ok(OpenedDestination {
        reference,
        destination,
        endpoint,
        system_context,
    })
}

pub fn timeout_duration(global: &GlobalArgs) -> Option<Duration> {
    global.command_timeout.map(|d| d.0)
}
