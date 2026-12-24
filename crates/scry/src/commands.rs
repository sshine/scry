use crate::cli::{Cli, Command, GlobalArgs};
use crate::error::{CliError, CliResult};

pub async fn dispatch(global: GlobalArgs, command: Command) -> CliResult<()> {
    match command {
        Command::Copy(_)
        | Command::Delete(_)
        | Command::GenerateSigstoreKey(_)
        | Command::Inspect(_)
        | Command::ListTags(_)
        | Command::Login(_)
        | Command::Logout(_)
        | Command::ManifestDigest(_)
        | Command::StandaloneSign(_)
        | Command::StandaloneVerify(_)
        | Command::Sync(_)
        | Command::Layers(_)
        | Command::UntrustedSignatureDump(_)
        | Command::ExperimentalImageProxy(_) => {
            let _ = global;
            Err(CliError::new("command not yet wired"))
        }
    }
}

#[allow(dead_code)]
fn _assert_cli(_: &Cli) {}
