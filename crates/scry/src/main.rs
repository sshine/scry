mod cli;
mod commands;
mod context;
mod duration;
mod error;
mod inspect;
mod policy_check;
mod template;

use clap::{CommandFactory, Parser};
use error::{CliError, CliResult, EXIT_GENERIC};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[tokio::main]
async fn main() {
    let code = match run().await {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("Error: {err}");
            err.exit_code
        }
    };
    std::process::exit(i32::from(code));
}

async fn run() -> CliResult<()> {
    let cli = match cli::Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            use clap::error::ErrorKind;
            match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    let text = err.to_string();
                    print!("{text}");
                    return Ok(());
                }
                _ => {
                    let text = err.to_string();
                    let first = text
                        .lines()
                        .find(|line| !line.trim().is_empty())
                        .unwrap_or("invalid arguments")
                        .trim_start_matches("error: ")
                        .to_string();
                    return Err(CliError::new(first));
                }
            }
        }
    };

    if cli.version {
        println!("scry version {VERSION}");
        return Ok(());
    }

    if cli.global.insecure_policy && cli.global.require_signed {
        return Err(CliError::new(
            "--insecure-policy and --require-signed are mutually exclusive",
        ));
    }

    if cli.global.deprecated_tls_verify.is_some() {
        eprintln!(
            "WARN[0000] '--tls-verify' is deprecated, please set this on the specific subcommand"
        );
    }

    let Some(command) = cli.command else {
        return Err(CliError::new(
            "missing command 'scry COMMAND'\nTry 'scry --help' for more information",
        ));
    };

    commands::dispatch(cli.global, command).await
}

pub fn usage_error(command: &str, message: impl Into<String>) -> CliError {
    let mut cmd = cli::Cli::command();
    if let Some(sub) = cmd.find_subcommand_mut(command) {
        let _ = sub.print_help();
    }
    CliError::new(message.into())
}

pub fn generic_error(message: impl Into<String>) -> CliError {
    CliError::with_exit(message, EXIT_GENERIC)
}
