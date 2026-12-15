//! bpf_explorer: documentation of BPF program types, read from the Linux
//! sources of the kernel ref asked for.
//!
//! ```sh
//! bpf_explorer doc ls                             # the program types
//! bpf_explorer doc ls --type lsm                  # the LSM hooks
//! bpf_explorer doc lsm file_open --ref v6.12      # one hook, its types
//! bpf_explorer doc lsm file_open -o md -f file_open.md
//! bpf_explorer doc ls --type tp_btf 'sched_*'     # tracepoints
//! bpf_explorer doc tp_btf sched_switch --arch arm64
//! bpf_explorer graph openat -o svg -f openat.svg  # the hooks on its path
//! bpf_explorer completions install                # TAB in bash or zsh
//! ```
//!
//! # Map
//!
//! - [`cli`]: every flag and command, and nothing else
//! - [`commands`]: what each command does, returning [`model`] data
//! - [`completion`]: TAB in bash and zsh, the kernel's names from the cache
//! - [`github`]: the kernel files and tree, from the GitHub API, cached
//! - [`kernel`]: the C sources, parsed: [`kernel::lsm`] hooks and their docs,
//!   [`kernel::tracepoint`] trace headers, [`kernel::c`] type definitions,
//!   [`kernel::includes`] where `#include`s lead, [`kernel::calls`] the
//!   functions of a file and the calls they make
//! - [`render`]: the data for humans and as Markdown
//! - [`output`]: every byte printed, see there for which stream gets what
//! - [`error`]: the errors, their exit codes and hints
//! - [`logging`]: `-v`, `BPF_EXPLORER_LOG`

use clap::Parser;
use std::process::ExitCode;

mod cli;
mod commands;
mod completion;
mod error;
mod github;
mod kernel;
mod logging;
mod model;
mod output;
mod render;

/// The binary name, as hints spell commands.
pub const BIN: &str = env!("CARGO_BIN_NAME");

fn main() -> ExitCode {
    let cli = cli::Cli::parse();
    // on TAB: the candidates, nothing else, no logs
    if let cli::Command::Completions(cli::CompletionsCommand::Complete { index, words }) =
        cli.command
    {
        completion::complete(index, words);
        return ExitCode::SUCCESS;
    }
    logging::init(cli.verbose);

    match commands::run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::debug!(?err, "failed");
            output::report(&err);
            ExitCode::from(err.exit_code())
        }
    }
}
