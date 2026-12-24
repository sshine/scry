use scry_core::policy::{ImageInfo, Policy, PolicyContext};
use scry_core::reference::ReferenceSpec;
use scry_core::signing::ImageSignature;

use crate::cli::GlobalArgs;
use crate::context::OpenedSource;
use crate::error::{CliError, CliResult};

pub fn load_policy(global: &GlobalArgs) -> CliResult<Policy> {
    if global.insecure_policy {
        return Ok(Policy::insecure());
    }
    let path = match &global.policy {
        Some(path) => Some(path.to_str().ok_or_else(|| {
            CliError::new(format!("policy path {} is not valid UTF-8", path.display()))
        })?),
        None => None,
    };
    Policy::load_default(path).map_err(|e| CliError::new(format!("loading trust policy: {e}")))
}

pub async fn verify_source_policy(global: &GlobalArgs, source: &OpenedSource) -> CliResult<()> {
    let policy = load_policy(global)?;
    let manifest = source
        .source
        .manifest()
        .await
        .map_err(|e| CliError::with_exit(e.to_string(), e.exit_code() as u8))?;
    let raw_signatures = source
        .source
        .signatures(None)
        .await
        .unwrap_or_default();
    let signatures: Vec<ImageSignature> = raw_signatures
        .into_iter()
        .map(|blob| {
            ImageSignature::from_blob(&blob).unwrap_or(ImageSignature::SimpleSigning(blob))
        })
        .collect();

    let mut info = match source.reference.spec() {
        ReferenceSpec::Docker(docker) => {
            let reference = docker
                .name_with_tag()
                .unwrap_or_else(|| docker.name());
            ImageInfo::docker(&reference, manifest.bytes.clone())
                .map_err(|e| CliError::new(format!("Source image rejected: {e}")))?
        }
        ReferenceSpec::Dir { path } => {
            ImageInfo::dir(&path.to_string_lossy(), manifest.bytes.clone())
                .map_err(|e| CliError::new(format!("Source image rejected: {e}")))?
        }
        ReferenceSpec::Oci { path, .. } => {
            ImageInfo::oci(&path.to_string_lossy(), manifest.bytes.clone())
                .map_err(|e| CliError::new(format!("Source image rejected: {e}")))?
        }
        ReferenceSpec::OciArchive { path, .. } => ImageInfo::new(
            "oci-archive",
            path.to_string_lossy().to_string(),
            Vec::new(),
            None,
            manifest.bytes.clone(),
        ),
        ReferenceSpec::DockerArchive { path, .. } => ImageInfo::new(
            "docker-archive",
            path.to_string_lossy().to_string(),
            Vec::new(),
            source
                .reference
                .docker_reference()
                .map(|d| d.to_string()),
            manifest.bytes.clone(),
        ),
        _ => ImageInfo::new(
            source.reference.transport().as_str(),
            source.reference.original().to_string(),
            Vec::new(),
            source
                .reference
                .docker_reference()
                .map(|d| d.to_string()),
            manifest.bytes.clone(),
        ),
    };
    info = info.with_signatures(signatures);
    let mut context = PolicyContext::new(policy);
    context.require_signature_verification(global.require_signed);
    context.verify_image(&info).map_err(|e| {
        let message = e.to_string();
        if message.starts_with("Source image rejected: ") {
            CliError::new(message)
        } else {
            CliError::new(format!("Source image rejected: {message}"))
        }
    })?;
    Ok(())
}
