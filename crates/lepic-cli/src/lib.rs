// SPDX-License-Identifier: Apache-2.0
//! The `lepic` command-line wallet as a library, so tests run whole commands in-process against
//! a mock node and a mock relay.
//!
//! [`run`] parses the arguments, resolves the settings once, installs logging for the command
//! only, runs the command on its own Tokio runtime, prints its report and returns the exit code.
//! The environment, standard streams, node, relay and interrupt signal reach it through [`Host`]
//! and [`Console`], so the crate keeps no global state.
//!
//! The crate's `README.md` describes its parts; `docs/cli.md` is the user guide.

// The unit tests of serve reuse the integration tests' support, which names this crate.
#[cfg(test)]
extern crate self as lepic_cli;

pub mod amount;
#[cfg(unix)]
mod api;
mod api_clients;
pub mod app_config;
pub mod cli;
mod commands;
pub mod exit;
pub mod hint;
pub mod host;
pub mod output;
pub mod profile;
pub mod progress;
mod qr;
mod recipient;
pub mod secret;
#[cfg(unix)]
mod service;
pub mod settings;
pub mod settings_file;
mod shell;
pub mod stores;
#[cfg(unix)]
mod through_serve;
pub mod vault;

use std::ffi::OsString;
use std::io::Write;

use clap::Parser as _;
use clap::error::ErrorKind as ClapErrorKind;
use lepic_telemetry::{CliConfig, CliTelemetry, LogFilter};
use rand::SeedableRng as _;
use rand::rngs::{StdRng, SysRng};
use zeroize::Zeroizing;

pub use crate::host::{Host, ProcessHost};

use crate::cli::{Cli, Command};
use crate::exit::{CliError, ErrorKind};
use crate::output::{render, render_error};
use crate::secret::SecretInput;
use crate::settings::{Env, OutputFormat, Settings, output_format};

/// The process's standard streams and environment, as one command sees them.
pub struct Console {
    pub env: Env,
    pub secrets: SecretInput,
    pub stdout: Box<dyn Write + Send>,
    pub stderr: Box<dyn Write + Send>,
    /// Colour in log lines on stderr.
    pub ansi: bool,
    /// Whether stdout is a terminal, where `--qr` draws its code.
    pub stdout_terminal: bool,
}

/// Runs one command and returns its exit code (see [`exit::ErrorKind`]).
pub fn run<H: Host>(
    host: &H,
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
    console: &mut Console,
) -> u8 {
    run_with(host, args, console, false)
}

/// Runs one command as [`run`] does. With `interactive`, when standard input and output are a
/// terminal, a line without a command opens the shell.
pub fn run_with<H: Host>(
    host: &H,
    args: impl IntoIterator<Item = impl Into<OsString> + Clone>,
    console: &mut Console,
    interactive: bool,
) -> u8 {
    randomize_crypto_context();
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(error) if interactive && needs_command(&error) => match shell_line(&args) {
            Some(cli) => cli,
            None => {
                let (text, code) = usage_text(&error);
                let _ = console.stderr.write_all(text.as_bytes());
                return code;
            }
        },
        Err(error) if json_requested(&args, &console.env) && !is_informational(&error) => {
            let message = usage_message(&error);
            return report_error(
                console,
                OutputFormat::Json,
                &CliError::Arguments(message),
                None,
            );
        }
        Err(error) => {
            let (text, code) = usage_text(&error);
            let stream = if code == 0 {
                &mut console.stdout
            } else {
                &mut console.stderr
            };
            let _ = stream.write_all(text.as_bytes());
            return code;
        }
    };
    let format = output_format(&cli.global, &console.env);
    let settings = match Settings::resolve(&cli.global, &console.env) {
        Ok(settings) => settings.on_host_network(host.network()),
        Err(error) => return report_error(console, format, &error.into(), None),
    };
    for key in &settings.retired {
        let _ = writeln!(console.stderr, "note: {key} is retired and has no effect");
    }
    if matches!(cli.command, Command::Shell) {
        if !interactive {
            return report_error(
                console,
                settings.output,
                &CliError::Arguments(
                    "the shell needs a terminal on standard input and output".to_owned(),
                ),
                Some(&settings),
            );
        }
        return shell::session::run(host, &cli.global, &settings, console);
    }
    let (text, qr, exit) = match execute(host, cli, &settings, console) {
        Ok(done) => done,
        Err(error) => return report_error(console, settings.output, &error, Some(&settings)),
    };
    let written = console
        .stdout
        .write_all(text.as_bytes())
        .and_then(|()| console.stdout.flush());
    match written {
        Ok(()) => {
            if let Some(payload) = qr {
                qr::print_after(console, settings.output, &payload);
            }
            exit
        }
        Err(source) => report_error(
            console,
            settings.output,
            &CliError::Io {
                what: "write the command output",
                source,
            },
            Some(&settings),
        ),
    }
}

/// Whether the command line, or failing that the environment, asks for JSON output. It reads
/// the raw arguments, since it runs when they did not parse: the last `--output` before a bare
/// `--` counts.
fn json_requested(args: &[OsString], env: &Env) -> bool {
    let mut value: Option<String> = None;
    let mut iter = args.iter().skip(1).map(|arg| arg.to_string_lossy());
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if let Some(given) = arg.strip_prefix("--output=") {
            value = Some(given.to_owned());
        } else if arg == "--output" {
            value = iter.next().map(std::borrow::Cow::into_owned);
        }
    }
    let value = value.or_else(|| env.get("LEPIC_OUTPUT").map(str::to_owned));
    value.is_some_and(|value| {
        <crate::cli::OutputArg as clap::ValueEnum>::from_str(&value, false)
            .is_ok_and(|parsed| matches!(parsed, crate::cli::OutputArg::Json))
    })
}

fn is_informational(error: &clap::Error) -> bool {
    matches!(
        error.kind(),
        ClapErrorKind::DisplayHelp | ClapErrorKind::DisplayVersion
    )
}

/// The first paragraph of clap's message, without its `error: ` prefix: the usage lines and
/// the pointer to `--help` that follow are for a terminal.
fn usage_message(error: &clap::Error) -> String {
    if error.kind() == ClapErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        return missing_subcommand_message(error);
    }
    let plain = error.render().to_string();
    let first = plain.split("\n\n").next().unwrap_or_default();
    let first = first.trim();
    first.strip_prefix("error: ").unwrap_or(first).to_owned()
}

/// The message for a command group given without a subcommand: it names the group and lists
/// its subcommands. The group's path is read from the usage line of clap's help, which has
/// already skipped the global options and their values.
fn missing_subcommand_message(error: &clap::Error) -> String {
    use clap::CommandFactory as _;
    let help = error.render().to_string();
    let path: Vec<String> = help
        .lines()
        .find_map(|line| line.strip_prefix("Usage: "))
        .map(|usage| {
            usage
                .split_whitespace()
                .take_while(|word| !word.starts_with(['[', '<']))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let mut command = Cli::command();
    for name in path.iter().skip(1) {
        match command.find_subcommand(name) {
            Some(found) => command = found.clone(),
            None => break,
        }
    }
    let names: Vec<&str> = command
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
        .map(clap::Command::get_name)
        .collect();
    format!(
        "`{}` needs a subcommand: {}",
        path.join(" "),
        names.join(", ")
    )
}

/// Whether clap refused the line only because it names no command.
fn needs_command(error: &clap::Error) -> bool {
    matches!(
        error.kind(),
        ClapErrorKind::DisplayHelpOnMissingArgumentOrSubcommand | ClapErrorKind::MissingSubcommand
    )
}

/// The line with `shell` after its flags, when that parses: `lepic --output json` opens the
/// shell with JSON output.
fn shell_line(args: &[OsString]) -> Option<Cli> {
    let mut with_shell = args.to_vec();
    with_shell.push("shell".into());
    Cli::try_parse_from(&with_shell)
        .ok()
        .filter(|cli| matches!(cli.command, Command::Shell))
}

/// What a command line that does not parse prints, and the exit code: help and version on
/// standard output with 0, anything else on standard error with the usage code.
fn usage_text(error: &clap::Error) -> (String, u8) {
    let informational = matches!(
        error.kind(),
        ClapErrorKind::DisplayHelp | ClapErrorKind::DisplayVersion
    );
    let code = if informational {
        0
    } else {
        ErrorKind::Usage.exit_code()
    };
    (error.render().to_string(), code)
}

/// Blinds the secp256k1 context before anything uses it. Nothing in the process does crypto
/// before the first `run`, so later calls, which only tests make, find it already created.
/// Without OS randomness it stays unblinded, which changes no result; a command that needs
/// randomness then fails on its own.
fn randomize_crypto_context() {
    if let Ok(mut rng) = StdRng::try_from_rng(&mut SysRng) {
        lepic_wallet::randomize_crypto_context(&mut rng);
    }
}

pub(crate) fn report_error(
    console: &mut Console,
    format: OutputFormat,
    error: &CliError,
    settings: Option<&Settings>,
) -> u8 {
    let hint = match format {
        OutputFormat::Human => hint::hint(error, settings),
        OutputFormat::Json => None,
    };
    let text = render_error(error, format, hint.as_deref());
    let stream = match format {
        OutputFormat::Json => &mut console.stdout,
        OutputFormat::Human => &mut console.stderr,
    };
    let _ = stream.write_all(text.as_bytes());
    let _ = stream.flush();
    error.kind().exit_code()
}

/// The exit code of a command that produced a report. Only `mailbox probe` and a slate no
/// mailbox took can end non-zero with one: the report says which step failed or why it
/// was not taken, and the exit code lets a script branch on it. `lepic serve` answers the
/// probe with 200 and `passed: false`, and a payment with `delivery.undelivered`.
fn exit_of(report: &output::Report) -> u8 {
    match report {
        output::Report::MailboxProbe(probe) if !probe.passed => ErrorKind::Transport.exit_code(),
        output::Report::Send(send) if !send.delivered && !send.repeated => {
            ErrorKind::NotDelivered.exit_code()
        }
        output::Report::InvoicePay(paid) if paid.delivered == Some(false) => {
            ErrorKind::NotDelivered.exit_code()
        }
        output::Report::ContactSlate(slate) if slate.action == "not_delivered" => {
            ErrorKind::NotDelivered.exit_code()
        }
        _ => 0,
    }
}

/// What a command leaves to print: its rendered report, the payload of a QR code to draw, and
/// its exit code.
type Executed = (Zeroizing<String>, Option<Zeroizing<String>>, u8);

fn execute<H: Host>(
    host: &H,
    cli: Cli,
    settings: &Settings,
    console: &mut Console,
) -> Result<Executed, CliError> {
    let command = recipient::resolve(cli.command)?;
    // `--qr` keeps the report to draw from; in JSON there is no code to draw.
    let qr = qr::requested(&command) && settings.output == OutputFormat::Human;
    let payload = |report: &output::Report| {
        qr.then(|| qr::payload(report).map(|text| Zeroizing::new(text.to_owned())))
            .flatten()
    };
    let telemetry = CliTelemetry::new(CliConfig {
        filter: LogFilter::parse(&settings.log_filter)?,
        console: settings.log_format,
        ansi: console.ansi,
        file: None,
    })?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(CliError::io("start the async runtime"))?;
    tracing::dispatcher::with_default(telemetry.dispatch(), || {
        runtime.block_on(async {
            // While `lepic serve` holds the wallet, a command with a route runs there.
            #[cfg(unix)]
            if qr {
                if let Some(report) = through_serve::run_report(&command, settings).await? {
                    return Ok((render(&report, settings.output), payload(&report), 0));
                }
            } else if let Some(text) = through_serve::run(&command, settings).await? {
                return Ok((text, None, 0));
            }
            let report = commands::execute(host, command, settings, console).await?;
            let exit = exit_of(&report);
            Ok((render(&report, settings.output), payload(&report), exit))
        })
    })
}
