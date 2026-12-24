use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

use crate::duration::GoDuration;

#[derive(Debug, Parser)]
#[command(
    name = "scry",
    about = "Various operations with container images and container image registries",
    disable_version_flag = true,
    subcommand_required = false,
    arg_required_else_help = false
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalArgs,

    #[arg(short = 'v', long = "version", help = "Version for scry")]
    pub version: bool,

    /// Require HTTPS and verify certificates when accessing the registry (deprecated)
    #[arg(long = "tls-verify", hide = true, num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    pub deprecated_tls_verify: Option<bool>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Clone, Args)]
pub struct GlobalArgs {
    /// timeout for the command execution (e.g. 30s, 10m)
    #[arg(long = "command-timeout", value_name = "DURATION", global = true)]
    pub command_timeout: Option<GoDuration>,

    /// enable debug output
    #[arg(long = "debug", global = true)]
    pub debug: bool,

    /// run the tool without any policy check
    #[arg(long = "insecure-policy", global = true)]
    pub insecure_policy: bool,

    /// use ARCH instead of the architecture of the machine for choosing images
    #[arg(long = "override-arch", value_name = "ARCH", global = true)]
    pub override_arch: Option<String>,

    /// use OS instead of the running OS for choosing images
    #[arg(long = "override-os", value_name = "OS", global = true)]
    pub override_os: Option<String>,

    /// use VARIANT instead of the running architecture variant for choosing images
    #[arg(long = "override-variant", value_name = "VARIANT", global = true)]
    pub override_variant: Option<String>,

    /// Path to a trust policy file
    #[arg(long = "policy", value_name = "PATH", global = true)]
    pub policy: Option<PathBuf>,

    /// use registry configuration files in DIR (e.g. for container signature storage)
    #[arg(long = "registries.d", value_name = "DIR", global = true)]
    pub registries_d: Option<PathBuf>,

    /// require any pulled image to be signed
    #[arg(long = "require-signed", global = true)]
    pub require_signed: bool,

    /// path to a containers-tls-details.yaml(5) file
    #[arg(long = "tls-details", value_name = "PATH", global = true)]
    pub tls_details: Option<PathBuf>,

    /// directory used to store temporary files
    #[arg(long = "tmpdir", value_name = "DIR", global = true)]
    pub tmpdir: Option<PathBuf>,

    /// prefix to add to the user agent string
    #[arg(long = "user-agent-prefix", value_name = "PREFIX", global = true)]
    pub user_agent_prefix: Option<String>,

    /// path to the registries.conf file
    #[arg(long = "registries-conf", hide = true, value_name = "PATH", global = true)]
    pub registries_conf: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Copy an IMAGE-NAME from one location to another
    Copy(CopyArgs),

    /// Delete image IMAGE-NAME
    Delete(DeleteArgs),

    /// Generate a sigstore public/private key pair
    GenerateSigstoreKey(GenerateSigstoreKeyArgs),

    /// Inspect image IMAGE-NAME
    Inspect(InspectArgs),

    /// List tags in the transport/repository specified by the SOURCE-IMAGE
    ListTags(ListTagsArgs),

    /// Login to a container registry
    Login(LoginArgs),

    /// Logout of a container registry
    Logout(LogoutArgs),

    /// Compute a manifest digest of a file
    ManifestDigest(ManifestDigestArgs),

    /// Create a signature using local files
    StandaloneSign(StandaloneSignArgs),

    /// Verify a signature using local files
    StandaloneVerify(StandaloneVerifyArgs),

    /// Synchronize one or more images from one location to another
    Sync(SyncArgs),

    /// Get layers of IMAGE-NAME
    #[command(hide = true)]
    Layers(LayersArgs),

    /// Dump contents of a signature WITHOUT VERIFYING IT
    #[command(name = "untrusted-signature-dump-without-verification", hide = true)]
    UntrustedSignatureDump(UntrustedSignatureDumpArgs),

    /// Interactive proxy for fetching container images (EXPERIMENTAL)
    #[command(name = "experimental-image-proxy", hide = true)]
    ExperimentalImageProxy(ExperimentalImageProxyArgs),
}

#[derive(Debug, Args)]
pub struct SharedImageArgs {
    /// path of the registry credentials file. Default is ${XDG_RUNTIME_DIR}/containers/auth.json
    #[arg(long = "authfile", value_name = "string")]
    pub authfile: Option<String>,
}

#[derive(Debug, Clone, Args, Default)]
pub struct ImageArgs {
    /// path of the registry credentials file. Default is ${XDG_RUNTIME_DIR}/containers/auth.json
    #[arg(long = "authfile", value_name = "string")]
    pub authfile: Option<String>,

    /// use certificates at PATH (*.crt, *.cert, *.key) to connect to the registry or daemon
    #[arg(long = "cert-dir", value_name = "PATH")]
    pub cert_dir: Option<String>,

    /// Use USERNAME[:PASSWORD] for accessing the registry
    #[arg(long = "creds", value_name = "USERNAME[:PASSWORD]")]
    pub creds: Option<String>,

    /// Username for accessing the registry
    #[arg(long = "username", value_name = "string")]
    pub username: Option<String>,

    /// Password for accessing the registry
    #[arg(long = "password", value_name = "string")]
    pub password: Option<String>,

    /// Provide a Bearer token for accessing the registry
    #[arg(long = "registry-token", value_name = "string")]
    pub registry_token: Option<String>,

    /// Access the registry anonymously
    #[arg(long = "no-creds")]
    pub no_creds: bool,

    /// require HTTPS and verify certificates when talking to the container registry or daemon
    #[arg(long = "tls-verify", num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    pub tls_verify: Option<bool>,

    /// DIRECTORY to use to share blobs across OCI repositories
    #[arg(long = "shared-blob-dir", value_name = "DIRECTORY")]
    pub shared_blob_dir: Option<String>,

    /// use docker daemon host at HOST (docker-daemon: only)
    #[arg(long = "daemon-host", value_name = "HOST")]
    pub daemon_host: Option<String>,
}

#[derive(Debug, Clone, Args, Default)]
pub struct SrcImageArgs {
    /// path of the registry credentials file. Default is ${XDG_RUNTIME_DIR}/containers/auth.json
    #[arg(long = "src-authfile", value_name = "string")]
    pub src_authfile: Option<String>,

    /// use certificates at PATH (*.crt, *.cert, *.key) to connect to the registry or daemon
    #[arg(long = "src-cert-dir", value_name = "PATH")]
    pub src_cert_dir: Option<String>,

    /// Use USERNAME[:PASSWORD] for accessing the registry
    #[arg(long = "src-creds", value_name = "USERNAME[:PASSWORD]")]
    pub src_creds: Option<String>,

    /// Username for accessing the registry
    #[arg(long = "src-username", value_name = "string")]
    pub src_username: Option<String>,

    /// Password for accessing the registry
    #[arg(long = "src-password", value_name = "string")]
    pub src_password: Option<String>,

    /// Provide a Bearer token for accessing the registry
    #[arg(long = "src-registry-token", value_name = "string")]
    pub src_registry_token: Option<String>,

    /// Access the registry anonymously
    #[arg(long = "src-no-creds")]
    pub src_no_creds: bool,

    /// require HTTPS and verify certificates when talking to the container registry or daemon
    #[arg(long = "src-tls-verify", num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    pub src_tls_verify: Option<bool>,

    /// DIRECTORY to use to share blobs across OCI repositories
    #[arg(long = "src-shared-blob-dir", value_name = "DIRECTORY")]
    pub src_shared_blob_dir: Option<String>,

    /// use docker daemon host at HOST (docker-daemon: only)
    #[arg(long = "src-daemon-host", value_name = "HOST")]
    pub src_daemon_host: Option<String>,

    /// Deprecated old credential flag
    #[arg(long = "screds", hide = true)]
    pub old_screds: Option<String>,
}

#[derive(Debug, Clone, Args, Default)]
pub struct DestImageArgs {
    /// path of the registry credentials file. Default is ${XDG_RUNTIME_DIR}/containers/auth.json
    #[arg(long = "dest-authfile", value_name = "string")]
    pub dest_authfile: Option<String>,

    /// use certificates at PATH (*.crt, *.cert, *.key) to connect to the registry or daemon
    #[arg(long = "dest-cert-dir", value_name = "PATH")]
    pub dest_cert_dir: Option<String>,

    /// Use USERNAME[:PASSWORD] for accessing the registry
    #[arg(long = "dest-creds", value_name = "USERNAME[:PASSWORD]")]
    pub dest_creds: Option<String>,

    /// Username for accessing the registry
    #[arg(long = "dest-username", value_name = "string")]
    pub dest_username: Option<String>,

    /// Password for accessing the registry
    #[arg(long = "dest-password", value_name = "string")]
    pub dest_password: Option<String>,

    /// Provide a Bearer token for accessing the registry
    #[arg(long = "dest-registry-token", value_name = "string")]
    pub dest_registry_token: Option<String>,

    /// Access the registry anonymously
    #[arg(long = "dest-no-creds")]
    pub dest_no_creds: bool,

    /// require HTTPS and verify certificates when talking to the container registry or daemon
    #[arg(long = "dest-tls-verify", num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    pub dest_tls_verify: Option<bool>,

    /// DIRECTORY to use to share blobs across OCI repositories
    #[arg(long = "dest-shared-blob-dir", value_name = "DIRECTORY")]
    pub dest_shared_blob_dir: Option<String>,

    /// use docker daemon host at HOST (docker-daemon: only)
    #[arg(long = "dest-daemon-host", value_name = "HOST")]
    pub dest_daemon_host: Option<String>,

    /// Deprecated old credential flag
    #[arg(long = "dcreds", hide = true)]
    pub old_dcreds: Option<String>,

    /// Compress tarball image layers when saving to directory using the 'dir' transport. (default is same compression type as source)
    #[arg(long = "dest-compress")]
    pub dest_compress: bool,

    /// Decompress tarball image layers when saving to directory using the 'dir' transport. (default is same compression type as source)
    #[arg(long = "dest-decompress")]
    pub dest_decompress: bool,

    /// Allow uncompressed image layers when saving to an OCI image using the 'oci' transport. (default is to compress things that aren't compressed)
    #[arg(long = "dest-oci-accept-uncompressed-layers")]
    pub dest_oci_accept_uncompressed_layers: bool,

    /// FORMAT to use for the compression
    #[arg(long = "dest-compress-format", value_name = "FORMAT")]
    pub dest_compress_format: Option<String>,

    /// LEVEL to use for the compression
    #[arg(long = "dest-compress-level", value_name = "LEVEL")]
    pub dest_compress_level: Option<i32>,

    /// Precompute digests to prevent uploading layers already on the registry using the 'docker' transport.
    #[arg(long = "dest-precompute-digests")]
    pub dest_precompute_digests: bool,

    /// Force exclusive use of the compression algorithm set in --dest-compress-format
    #[arg(long = "dest-force-compress-format")]
    pub dest_force_compress_format: bool,
}

#[derive(Debug, Clone, Args, Default)]
pub struct RetryArgs {
    /// the number of times to possibly retry
    #[arg(long = "retry-times", value_name = "int", default_value_t = 0)]
    pub retry_times: i32,

    /// Fixed delay between retries. If not set, retry uses an exponential backoff delay.
    #[arg(long = "retry-delay", value_name = "duration")]
    pub retry_delay: Option<GoDuration>,
}

#[derive(Debug, Args)]
pub struct CopyArgs {
    /// path of the registry credentials file. Default is ${XDG_RUNTIME_DIR}/containers/auth.json
    #[arg(long = "authfile", value_name = "string")]
    pub authfile: Option<String>,

    #[command(flatten)]
    pub src: SrcImageArgs,
    #[command(flatten)]
    pub dest: DestImageArgs,
    #[command(flatten)]
    pub retry: RetryArgs,

    /// additional tags (supports docker-archive)
    #[arg(long = "additional-tag", value_name = "strings", value_delimiter = ',')]
    pub additional_tag: Vec<String>,

    /// Copy all images if SOURCE-IMAGE is a list
    #[arg(short = 'a', long = "all")]
    pub all: bool,

    /// *Experimental* key needed to decrypt the image
    #[arg(long = "decryption-key", value_name = "strings", value_delimiter = ',')]
    pub decryption_key: Vec<String>,

    /// Write the digest of the pushed image to the specified file
    #[arg(long = "digestfile", value_name = "string")]
    pub digestfile: Option<PathBuf>,

    /// Download nondistributable (foreign) layers
    #[arg(long = "download-foreign-layers")]
    pub download_foreign_layers: bool,

    /// *Experimental* the 0-indexed layer indices, with support for negative indexing (e.g. 0 is the first layer, -1 is the last layer)
    #[arg(long = "encrypt-layer", value_name = "ints", value_delimiter = ',')]
    pub encrypt_layer: Vec<i32>,

    /// *Experimental* key with the encryption protocol to use needed to encrypt the image (e.g. jwe:/path/to/key.pem)
    #[arg(long = "encryption-key", value_name = "strings", value_delimiter = ',')]
    pub encryption_key: Vec<String>,

    /// MANIFEST TYPE (oci, v2s1, or v2s2) to use in the destination (default is manifest type of source, with fallbacks)
    #[arg(short = 'f', long = "format", value_name = "string")]
    pub format: Option<String>,

    /// Maximum number of image layers to be copied (pulled/pushed) simultaneously. Not setting this field will fall back to containers/image defaults.
    #[arg(long = "image-parallel-copies", value_name = "uint")]
    pub image_parallel_copies: Option<u64>,

    /// How to handle multi-architecture images (system, all, index-only, or comma-separated platform list like linux/amd64,linux/arm64)
    #[arg(long = "multi-arch", value_name = "string")]
    pub multi_arch: Option<String>,

    /// Preserve digests of images and lists
    #[arg(long = "preserve-digests")]
    pub preserve_digests: bool,

    /// Suppress output information when copying images
    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,

    /// Do not copy manifest list signatures (preserves per-instance signatures)
    #[arg(long = "remove-list-signatures")]
    pub remove_list_signatures: bool,

    /// Do not copy signatures from source
    #[arg(long = "remove-signatures")]
    pub remove_signatures: bool,

    /// Sign the image using a GPG key with the specified FINGERPRINT
    #[arg(long = "sign-by", value_name = "FINGERPRINT")]
    pub sign_by: Option<String>,

    /// Sign the image using a sigstore parameter file at PATH
    #[arg(long = "sign-by-sigstore", value_name = "PATH")]
    pub sign_by_sigstore: Option<String>,

    /// Sign the image using a sigstore private key at PATH
    #[arg(long = "sign-by-sigstore-private-key", value_name = "PATH")]
    pub sign_by_sigstore_private_key: Option<String>,

    /// Sign the image using a Sequoia-PGP key with the specified FINGERPRINT
    #[arg(long = "sign-by-sq-fingerprint", value_name = "FINGERPRINT")]
    pub sign_by_sq_fingerprint: Option<String>,

    /// Identity of signed image, must be a fully specified docker reference. Defaults to the target docker reference.
    #[arg(long = "sign-identity", value_name = "string")]
    pub sign_identity: Option<String>,

    /// Read a passphrase for signing an image from PATH
    #[arg(long = "sign-passphrase-file", value_name = "PATH")]
    pub sign_passphrase_file: Option<String>,

    /// Strip removed platforms when copying specific platforms (requires signature removal)
    #[arg(long = "strip-removed-platforms")]
    pub strip_removed_platforms: bool,

    /// SOURCE-IMAGE DESTINATION-IMAGE
    #[arg(value_name = "SOURCE-IMAGE")]
    pub source: Option<String>,
    #[arg(value_name = "DESTINATION-IMAGE")]
    pub destination: Option<String>,
}

#[derive(Debug, Args)]
pub struct DeleteArgs {
    #[command(flatten)]
    pub image: ImageArgs,
    #[command(flatten)]
    pub retry: RetryArgs,

    #[arg(value_name = "IMAGE-NAME")]
    pub image_name: Option<String>,
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    #[command(flatten)]
    pub image: ImageArgs,
    #[command(flatten)]
    pub retry: RetryArgs,

    /// output configuration
    #[arg(long = "config")]
    pub config: bool,

    /// Format the output to a Go template
    #[arg(short = 'f', long = "format", value_name = "string")]
    pub format: Option<String>,

    /// Do not list the available tags from the repository in the output
    #[arg(short = 'n', long = "no-tags")]
    pub no_tags: bool,

    /// output raw manifest or configuration
    #[arg(long = "raw")]
    pub raw: bool,

    /// Algorithm to use for computing manifest digest (sha256, sha512); defaults to algorithm used in config digest
    #[arg(long = "manifest-digest", value_name = "algorithm")]
    pub manifest_digest: Option<String>,

    #[arg(value_name = "IMAGE-NAME")]
    pub image_name: Option<String>,
}

#[derive(Debug, Args)]
pub struct ListTagsArgs {
    #[arg(long = "authfile", value_name = "string")]
    pub authfile: Option<String>,

    /// use certificates at PATH (*.crt, *.cert, *.key) to connect to the registry or daemon
    #[arg(long = "cert-dir", value_name = "PATH")]
    pub cert_dir: Option<String>,

    /// Use USERNAME[:PASSWORD] for accessing the registry
    #[arg(long = "creds", value_name = "USERNAME[:PASSWORD]")]
    pub creds: Option<String>,

    /// Username for accessing the registry
    #[arg(long = "username", value_name = "string")]
    pub username: Option<String>,

    /// Password for accessing the registry
    #[arg(long = "password", value_name = "string")]
    pub password: Option<String>,

    /// Provide a Bearer token for accessing the registry
    #[arg(long = "registry-token", value_name = "string")]
    pub registry_token: Option<String>,

    /// Access the registry anonymously
    #[arg(long = "no-creds")]
    pub no_creds: bool,

    /// require HTTPS and verify certificates when talking to the container registry or daemon
    #[arg(long = "tls-verify", num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    pub tls_verify: Option<bool>,

    #[command(flatten)]
    pub retry: RetryArgs,

    #[arg(value_name = "SOURCE-IMAGE")]
    pub source_image: Option<String>,
}

#[derive(Debug, Args)]
pub struct LoginArgs {
    /// path of the authentication file. Use REGISTRY_AUTH_FILE environment variable to override
    #[arg(long = "authfile", value_name = "string")]
    pub authfile: Option<String>,

    /// use certificates at the specified path to access the registry
    #[arg(long = "cert-dir", value_name = "string")]
    pub cert_dir: Option<String>,

    /// path of a Docker-compatible config file to update instead
    #[arg(long = "compat-auth-file", value_name = "string")]
    pub compat_auth_file: Option<String>,

    /// Return the current login user for the registry
    #[arg(long = "get-login")]
    pub get_login: bool,

    /// Password for registry
    #[arg(short = 'p', long = "password", value_name = "string")]
    pub password: Option<String>,

    /// Take the password from stdin
    #[arg(long = "password-stdin")]
    pub password_stdin: bool,

    /// Username for registry
    #[arg(short = 'u', long = "username", value_name = "string")]
    pub username: Option<String>,

    /// require HTTPS and verify certificates when accessing the registry
    #[arg(long = "tls-verify", num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    pub tls_verify: Option<bool>,

    /// Write more detailed information to stdout
    #[arg(short = 'v', long = "verbose")]
    pub verbose: bool,

    #[arg(value_name = "REGISTRY")]
    pub registry: Option<String>,
}

#[derive(Debug, Args)]
pub struct LogoutArgs {
    /// Remove the cached credentials for all registries in the auth file
    #[arg(short = 'a', long = "all")]
    pub all: bool,

    /// path of the authentication file. Use REGISTRY_AUTH_FILE environment variable to override
    #[arg(long = "authfile", value_name = "string")]
    pub authfile: Option<String>,

    /// path of a Docker-compatible config file to update instead
    #[arg(long = "compat-auth-file", value_name = "string")]
    pub compat_auth_file: Option<String>,

    /// require HTTPS and verify certificates when accessing the registry
    #[arg(long = "tls-verify", num_args = 0..=1, default_missing_value = "true", value_name = "BOOL")]
    pub tls_verify: Option<bool>,

    #[arg(value_name = "REGISTRY")]
    pub registry: Option<String>,
}

#[derive(Debug, Args)]
pub struct ManifestDigestArgs {
    #[arg(value_name = "MANIFEST-FILE")]
    pub manifest_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct StandaloneSignArgs {
    /// output the signature to SIGNATURE
    #[arg(short = 'o', long = "output", value_name = "SIGNATURE")]
    pub output: Option<PathBuf>,

    /// file that contains a passphrase for the --sign-by key
    #[arg(long = "passphrase-file", value_name = "string")]
    pub passphrase_file: Option<PathBuf>,

    #[arg(value_name = "MANIFEST")]
    pub manifest: Option<PathBuf>,
    #[arg(value_name = "DOCKER-REFERENCE")]
    pub docker_reference: Option<String>,
    #[arg(value_name = "KEY-FINGERPRINT")]
    pub key_fingerprint: Option<String>,
}

#[derive(Debug, Args)]
pub struct StandaloneVerifyArgs {
    /// File containing public keys. If not specified, will use local GPG keys.
    #[arg(long = "public-key-file", value_name = "string")]
    pub public_key_file: Option<PathBuf>,

    #[arg(value_name = "MANIFEST")]
    pub manifest: Option<PathBuf>,
    #[arg(value_name = "DOCKER-REFERENCE")]
    pub docker_reference: Option<String>,
    #[arg(value_name = "KEY-FINGERPRINTS")]
    pub key_fingerprints: Option<String>,
    #[arg(value_name = "SIGNATURE")]
    pub signature: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct GenerateSigstoreKeyArgs {
    /// Write the keys to PREFIX.pub and PREFIX.private
    #[arg(long = "output-prefix", value_name = "PREFIX")]
    pub output_prefix: Option<String>,

    /// Read a passphrase for the private key from PATH
    #[arg(long = "passphrase-file", value_name = "PATH")]
    pub passphrase_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct SyncArgs {
    /// path of the registry credentials file. Default is ${XDG_RUNTIME_DIR}/containers/auth.json
    #[arg(long = "authfile", value_name = "string")]
    pub authfile: Option<String>,

    #[command(flatten)]
    pub src: SrcImageArgs,
    #[command(flatten)]
    pub dest: DestImageArgs,
    #[command(flatten)]
    pub retry: RetryArgs,

    /// Copy all images if SOURCE-IMAGE is a list
    #[arg(short = 'a', long = "all")]
    pub all: bool,

    /// String to append to DESTINATION tags
    #[arg(long = "append-suffix", value_name = "string", default_value_t = String::new())]
    pub append_suffix: String,

    /// DESTINATION transport type
    #[arg(short = 'd', long = "dest", value_name = "string")]
    pub dest_transport: Option<String>,

    /// Write the digests and Image References of the resulting images to the specified file, separated by newlines
    #[arg(long = "digestfile", value_name = "string")]
    pub digestfile: Option<PathBuf>,

    /// Download nondistributable (foreign) layers
    #[arg(long = "download-foreign-layers")]
    pub download_foreign_layers: bool,

    /// Run without actually copying data
    #[arg(long = "dry-run")]
    pub dry_run: bool,

    /// MANIFEST TYPE (oci, v2s1, or v2s2) to use in the destination (default is manifest type of source, with fallbacks)
    #[arg(short = 'f', long = "format", value_name = "string")]
    pub format: Option<String>,

    /// Do not abort the sync if any image copy fails
    #[arg(long = "keep-going")]
    pub keep_going: bool,

    /// Preserve digests of images and lists
    #[arg(long = "preserve-digests")]
    pub preserve_digests: bool,

    /// Do not copy manifest list signatures (preserves per-instance signatures)
    #[arg(long = "remove-list-signatures")]
    pub remove_list_signatures: bool,

    /// Do not copy signatures from source
    #[arg(long = "remove-signatures")]
    pub remove_signatures: bool,

    /// Images at DESTINATION are prefix using the full source image path as scope
    #[arg(long = "scoped")]
    pub scoped: bool,

    /// Sign the image using a GPG key with the specified FINGERPRINT
    #[arg(long = "sign-by", value_name = "FINGERPRINT")]
    pub sign_by: Option<String>,

    /// Sign the image using a sigstore parameter file at PATH
    #[arg(long = "sign-by-sigstore", value_name = "PATH")]
    pub sign_by_sigstore: Option<String>,

    /// Sign the image using a sigstore private key at PATH
    #[arg(long = "sign-by-sigstore-private-key", value_name = "PATH")]
    pub sign_by_sigstore_private_key: Option<String>,

    /// Sign the image using a Sequoia-PGP key with the specified FINGERPRINT
    #[arg(long = "sign-by-sq-fingerprint", value_name = "FINGERPRINT")]
    pub sign_by_sq_fingerprint: Option<String>,

    /// Read a passphrase for signing an image from PATH
    #[arg(long = "sign-passphrase-file", value_name = "PATH")]
    pub sign_passphrase_file: Option<String>,

    /// SOURCE transport type
    #[arg(short = 's', long = "src", value_name = "string")]
    pub src_transport: Option<String>,

    #[arg(value_name = "SOURCE")]
    pub source: Option<String>,
    #[arg(value_name = "DESTINATION")]
    pub destination: Option<String>,
}

#[derive(Debug, Args)]
pub struct LayersArgs {
    #[command(flatten)]
    pub image: ImageArgs,
    #[command(flatten)]
    pub retry: RetryArgs,

    #[arg(value_name = "IMAGE-NAME")]
    pub image_name: Option<String>,
    #[arg(value_name = "LAYER")]
    pub layers: Vec<String>,
}

#[derive(Debug, Args)]
pub struct UntrustedSignatureDumpArgs {
    #[arg(value_name = "SIGNATURE")]
    pub signature: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ExperimentalImageProxyArgs {
    #[command(flatten)]
    pub image: ImageArgs,

    /// Serve on opened socket pair (default 0/stdin)
    #[arg(long = "sockfd", value_name = "int", default_value_t = 0)]
    pub sockfd: i32,
}
