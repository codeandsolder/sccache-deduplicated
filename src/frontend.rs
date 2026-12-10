//! Shared executable startup policy. Compiler commands and peer administration
//! use different parsers, but report errors and exit consistently.

use anyhow::{Error, Result};
use std::fmt::Write as _;

/// Render one error chain, without repeating the outer error as a cause.
pub(crate) fn error_message(name: &str, prefix: &str, error: &Error) -> String {
    let mut message = format!("{name}: {prefix}{error}\n");
    for cause in error.chain().skip(1) {
        let _ = writeln!(message, "{name}: caused by: {cause}");
    }
    message
}

/// Delegate command-line syntax errors to clap; other parsing failures exit 1.
pub fn parse_or_exit<T>(name: &str, result: Result<T>) -> T {
    match result {
        Ok(command) => command,
        Err(error) => match error.downcast::<clap::Error>() {
            Ok(error) => error.exit(),
            Err(error) => {
                print!("{}", error_message(name, "", &error));
                std::process::exit(1);
            }
        },
    }
}

/// Preserve a successful command's exit status or report a runtime failure.
pub fn exit_command(name: &str, result: Result<i32>) -> ! {
    std::process::exit(match result {
        Ok(status) => status,
        Err(error) => {
            eprint!("{}", error_message(name, "error: ", &error));
            2
        }
    })
}

/// Exit only when an internal executable mode handled the invocation.
#[cfg(target_os = "linux")]
pub(crate) fn exit_requested(name: &str, result: Option<Result<i32>>, failure: i32) {
    if let Some(result) = result {
        std::process::exit(match result {
            Ok(status) => status,
            Err(error) => {
                eprintln!("{name}: {error:#}");
                failure
            }
        });
    }
}

/// Apply common timestamp formatting and initialize the chosen logger.
///
/// # Errors
/// A logger was already installed.
pub fn initialize_logging(mut builder: env_logger::Builder) -> Result<(), log::SetLoggerError> {
    if std::env::var("SCCACHE_LOG_MILLIS").is_ok() {
        builder.format_timestamp_millis();
    }
    builder.try_init()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn diagnostic_prefixes_and_cause_order_are_stable() {
        let error = anyhow::anyhow!("leaf").context("middle").context("outer");
        assert_eq!(
            error_message("sccache peer", "", &error),
            "sccache peer: outer\nsccache peer: caused by: middle\nsccache peer: caused by: leaf\n"
        );
        assert_eq!(
            error_message("sccache", "error: ", &error),
            "sccache: error: outer\nsccache: caused by: middle\nsccache: caused by: leaf\n"
        );
    }
}
