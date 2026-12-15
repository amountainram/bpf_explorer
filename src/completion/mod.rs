//! Shell completion, for bash and zsh: the scripts the shells load
//! (`bpf_explorer completions script|install`) call `bpf_explorer
//! completions complete` on TAB, which prints the candidates.
//!
//! clap_complete's engine knows the commands, flags and values from the
//! [`Cli`](crate::cli::Cli) definition; [`completers`] adds the names only
//! the kernel sources know (hooks, tracepoints, syscalls), read from the
//! cache: a TAB never waits for GitHub.
//!
//! What `complete` prints on stdout, a line each, and nothing else:
//! - `value\tdescription`, a candidate, the description optional;
//! - `#message`, for the user: zsh shows it under the prompt.

use crate::cli::Cli;
use clap::CommandFactory;
pub use scripts::{Shell, install, script};
use std::{
    cell::RefCell,
    ffi::OsString,
    io::{self, Write},
};

pub mod completers;
mod scripts;

thread_local! {
    static SCOPE: RefCell<Scope> = RefCell::new(Scope::default());
    static MESSAGES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// What the line being completed says about where to look: the completers
/// only get the value they complete.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    /// `--ref`/`--tag`, else `BPF_EXPLORER_REF`, else master.
    pub git_ref: String,
    /// `--arch`, else `BPF_EXPLORER_ARCH`, else this machine's; the
    /// kernel's name.
    pub arch: String,
    /// `drift <TYPE>`: the type, whose names complete NAME.
    pub drift_type: Option<String>,
}

impl Scope {
    /// Scans `words` for the ref and the arch, leniently: the line is being
    /// typed.
    pub fn scan(words: &[OsString]) -> Self {
        let words: Vec<_> = words.iter().map(|word| word.to_string_lossy()).collect();
        let mut git_ref = None;
        let mut arch = None;
        let drift_type = words
            .iter()
            .position(|word| word == "drift")
            .and_then(|at| words[at + 1..].iter().find(|word| !word.starts_with('-')))
            .map(|word| word.to_string());
        for (index, word) in words.iter().enumerate() {
            let next = || words.get(index + 1).map(|next| next.to_string());
            match word.split_once('=') {
                Some(("--ref" | "--tag", value)) => git_ref = Some(value.to_owned()),
                Some(("--arch", value)) => arch = Some(value.to_owned()),
                _ => match word.as_ref() {
                    "--ref" | "--tag" | "-r" | "-t" => git_ref = next(),
                    "--arch" => arch = next(),
                    _ => {}
                },
            }
        }
        let git_ref = git_ref
            .filter(|value| !value.is_empty())
            .or_else(|| std::env::var("BPF_EXPLORER_REF").ok())
            .unwrap_or_else(|| "master".to_owned());
        let arch = arch
            .filter(|value| !value.is_empty())
            .or_else(|| std::env::var("BPF_EXPLORER_ARCH").ok())
            .unwrap_or_else(|| crate::cli::host_arch().to_owned());
        Self {
            git_ref,
            arch: crate::cli::kernel_arch(&arch),
            drift_type,
        }
    }

    /// The scope of the line being completed.
    pub fn current() -> Self {
        SCOPE.with(|scope| scope.borrow().clone())
    }

    fn set(self) {
        SCOPE.with(|scope| *scope.borrow_mut() = self);
    }
}

/// Tells the user `message`, along with the candidates.
pub fn message(message: impl Into<String>) {
    MESSAGES.with(|messages| messages.borrow_mut().push(message.into()));
}

/// The lines to print for `words`, the word at `index` being completed.
pub fn lines(index: usize, words: Vec<OsString>) -> Vec<String> {
    Scope::scan(&words).set();
    MESSAGES.with(|messages| messages.borrow_mut().clear());

    let current = words
        .get(index)
        .map(|word| word.to_string_lossy().into_owned())
        .unwrap_or_default();
    let current_dir = std::env::current_dir().ok();
    let candidates =
        clap_complete::engine::complete(&mut Cli::command(), words, index, current_dir.as_deref())
            .unwrap_or_default();
    // flags once a `-` is typed, or when there's nothing else: no values,
    // nor a message saying why
    let flags_only = candidates
        .iter()
        .all(|candidate| candidate.get_value().to_string_lossy().starts_with('-'));
    let told = MESSAGES.with(|messages| !messages.borrow().is_empty());
    let flags = current.starts_with('-') || (flags_only && !told);

    let mut lines: Vec<String> = candidates
        .into_iter()
        .filter(|candidate| !candidate.is_hide_set())
        .filter(|candidate| flags || !candidate.get_value().to_string_lossy().starts_with('-'))
        .filter_map(|candidate| {
            let value = candidate.get_value().to_str()?.to_owned();
            // of a command's names, the engine keeps the first in alphabetical
            // order, e.g. the alias `ls` of `list`: the name if it matches
            let value = match candidate
                .get_id()
                .and_then(|id| id.strip_prefix("command::"))
            {
                Some(name) if name.starts_with(&current) => name.to_owned(),
                _ => value,
            };
            // one line each
            if value.is_empty() || value.contains(['\t', '\n']) {
                return None;
            }
            let help = candidate
                .get_help()
                .map(|help| help.to_string())
                .and_then(|help| help.lines().next().map(str::to_owned))
                .filter(|help| !help.is_empty());
            Some(match help {
                Some(help) => format!("{value}\t{help}"),
                None => value,
            })
        })
        .collect();
    MESSAGES.with(|messages| {
        lines.extend(
            messages
                .borrow_mut()
                .drain(..)
                .map(|message| format!("#{}", message.replace('\n', " "))),
        )
    });
    lines
}

/// Prints the candidates for `words`, the word at `index` being completed.
pub fn complete(index: usize, words: Vec<OsString>) {
    let mut text = lines(index, words).join("\n");
    text.push('\n');
    let _ = io::stdout().lock().write_all(text.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<OsString> {
        line.split(' ').map(OsString::from).collect()
    }

    /// The values completing the last word of `line`.
    pub(super) fn values(line: &str) -> Vec<String> {
        let words = words(line);
        lines(words.len() - 1, words)
            .into_iter()
            .filter(|line| !line.starts_with('#'))
            .map(|line| line.split('\t').next().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn scans_the_scope() {
        let scope = Scope::scan(&words("bpf_explorer -t v6.12 --arch=aarch64 doc lsm "));
        assert_eq!(
            (scope.git_ref.as_str(), scope.arch.as_str()),
            ("v6.12", "arm64")
        );
        let scope = Scope::scan(&words("bpf_explorer --ref=v6.1 doc lsm "));
        assert_eq!(scope.git_ref, "v6.1");
        // being typed: no value yet
        let scope = Scope::scan(&words("bpf_explorer --ref"));
        assert_eq!(
            scope.git_ref,
            std::env::var("BPF_EXPLORER_REF").unwrap_or_else(|_| "master".to_owned())
        );
    }

    #[test]
    fn completes_commands() {
        let commands = values("bpf_explorer ");
        for command in ["doc", "graph", "drift", "completions"] {
            assert!(
                commands.contains(&command.to_owned()),
                "{command}: {commands:?}"
            );
        }
        assert_eq!(
            values("bpf_explorer doc "),
            [
                "list",
                "lsm",
                "tp_btf",
                "fn",
                "struct_ops",
                "prog",
                "avail",
                "help"
            ]
        );
        assert_eq!(values("bpf_explorer doc l"), ["list", "lsm"]);
        assert!(
            !values("bpf_explorer completions ").contains(&"complete".to_owned()),
            "hidden"
        );
    }

    #[test]
    fn completes_flags_and_their_values() {
        assert_eq!(
            values("bpf_explorer doc ls --type "),
            ["lsm", "tp_btf", "fn", "struct_ops", "prog"]
        );
        assert_eq!(values("bpf_explorer doc ls --type=t"), ["--type=tp_btf"]);
        assert!(values("bpf_explorer doc ls --t").contains(&"--type".to_owned()));
        assert_eq!(
            values("bpf_explorer -o "),
            ["human", "markdown", "json", "svg", "mermaid"]
        );
        assert!(values("bpf_explorer --arch ar").contains(&"arm64".to_owned()));
    }
}
