//! The errors: what went wrong, the exit code it means, and what to do about
//! it (a hint). Reported once, at exit, see [`crate::output::report`].

use crate::BIN;
use std::{fmt, io, path::PathBuf};

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// What a name was looked for among.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Lsm,
    TpBtf,
}

impl Kind {
    /// `LSM hook`
    fn noun(self) -> &'static str {
        match self {
            Self::Lsm => "LSM hook",
            Self::TpBtf => "tracepoint",
        }
    }

    /// The `doc` subcommand.
    fn command(self) -> &'static str {
        match self {
            Self::Lsm => "lsm",
            Self::TpBtf => "tp_btf",
        }
    }
}

#[derive(Debug)]
pub enum Error {
    /// No hook or tracepoint of that name at the ref: the closest names.
    HookNotFound {
        kind: Kind,
        name: String,
        git_ref: String,
        suggestions: Vec<String>,
    },
    /// No hook matches the pattern of `doc ls --type lsm`.
    NoMatch {
        kind: Kind,
        pattern: String,
        git_ref: String,
        docs: bool,
    },
    /// No syscall or function of that name found at the ref.
    FunctionNotFound {
        name: String,
        git_ref: String,
        hint: String,
    },
    /// `graph --hook`: no hook matching on the path.
    NotOnPath {
        pattern: String,
        name: String,
        git_ref: String,
        functions: usize,
    },
    /// Finding where a function is defined needs GitHub code search, which
    /// needs a token.
    SearchNeedsToken { name: String },
    /// A valid flag where it means nothing.
    Usage(String),
    /// No `arch/<arch>/` in the tree: the arches there are.
    UnknownArch { arch: String, known: Vec<String> },
    /// `completions` without a shell, and `$SHELL` is neither bash nor zsh.
    UnsupportedShell(String),
    /// No home directory to install the completion script in.
    NoHome,
    /// The completion script could not be written.
    Install { path: PathBuf, source: io::Error },
    /// Not in the cache, and the source is offline (completing).
    NotCached(String),
    /// Too many files to fetch without a token.
    NeedsToken { files: usize },
    /// GitHub knows no such branch, tag or commit.
    RefNotFound(String),
    /// The file is not in the tree at the ref.
    FileNotFound {
        path: String,
        git_ref: String,
        hint: Option<&'static str>,
    },
    RateLimited {
        /// Unix time the limit resets at.
        reset: Option<u64>,
        authenticated: bool,
    },
    /// GitHub answered with an unexpected status.
    Http {
        url: String,
        status: u16,
        message: String,
    },
    /// GitHub could not be reached.
    Network {
        url: String,
        source: Box<ureq::Error>,
    },
    /// The kernel source is not laid out as expected.
    Parse { path: String, what: String },
    Output {
        path: Option<PathBuf>,
        source: io::Error,
    },
}

impl Error {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::HookNotFound { .. }
            | Self::NoMatch { .. }
            | Self::RefNotFound(_)
            | Self::FileNotFound { .. }
            | Self::FunctionNotFound { .. }
            | Self::NotOnPath { .. } => 3,
            Self::RateLimited { .. }
            | Self::NeedsToken { .. }
            | Self::SearchNeedsToken { .. }
            | Self::Http { .. }
            | Self::Network { .. } => 4,
            Self::UnknownArch { .. } | Self::Usage(_) | Self::UnsupportedShell(_) => 2,
            Self::Parse { .. }
            | Self::Output { .. }
            | Self::NotCached(_)
            | Self::NoHome
            | Self::Install { .. } => 1,
        }
    }

    /// What to do about it.
    pub fn hint(&self) -> Option<String> {
        match self {
            Self::HookNotFound {
                kind,
                suggestions,
                git_ref,
                ..
            } => Some(if suggestions.is_empty() {
                format!(
                    "list them with `{BIN} doc ls --type {} --ref {git_ref}`",
                    kind.command()
                )
            } else {
                format!("did you mean {}?", suggestions.join(", "))
            }),
            Self::NoMatch { docs: false, .. } => {
                Some("add --docs to search the documentation too".to_owned())
            }
            Self::NoMatch { docs: true, .. } => None,
            Self::FunctionNotFound { hint, .. } => Some(hint.clone()),
            Self::NotOnPath { .. } => Some(
                "only direct calls are followed: not function pointers (f_op->open, \
                 sock->ops->connect), not the --exclude dirs, at most --depth calls deep; \
                 see the whole path without --hook"
                    .to_owned(),
            ),
            Self::SearchNeedsToken { .. } => Some(
                "log in with `gh auth login`, or set GITHUB_TOKEN: GitHub code search, which \
                 finds the file, needs a token; once found, it is cached"
                    .to_owned(),
            ),
            Self::Usage(_) => None,
            Self::UnknownArch { known, .. } => {
                Some(format!("pass --arch one of {}", known.join(", ")))
            }
            Self::NeedsToken { .. } => Some(
                "log in with `gh auth login`, or set GITHUB_TOKEN: many files come in a few \
                 GraphQL queries, which need a token"
                    .to_owned(),
            ),
            Self::RefNotFound(_) => Some(
                "pass a tag (v6.12), a branch (master) or a commit of torvalds/linux".to_owned(),
            ),
            Self::FileNotFound { hint, .. } => hint.map(str::to_owned),
            Self::RateLimited {
                authenticated: false,
                ..
            } => Some(
                "log in with `gh auth login`, or set GITHUB_TOKEN, for 5000 requests an hour; \
                 files already fetched are cached"
                    .to_owned(),
            ),
            Self::RateLimited { .. } => Some("files already fetched are cached".to_owned()),
            Self::Network { .. } => Some("check the connection, or raise --timeout".to_owned()),
            Self::Http { status: 401, .. } => Some(
                "check GITHUB_TOKEN and GH_TOKEN, else the GitHub CLI's login: `gh auth status`"
                    .to_owned(),
            ),
            Self::Parse { .. } => Some(format!(
                "the kernel source changed in a way {BIN} does not know yet; try another --ref"
            )),
            Self::UnsupportedShell(_) => Some("pass the shell: bash or zsh".to_owned()),
            Self::Http { .. }
            | Self::Output { .. }
            | Self::NotCached(_)
            | Self::NoHome
            | Self::Install { .. } => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HookNotFound {
                kind,
                name,
                git_ref,
                ..
            } => write!(f, "no {} named \"{name}\" at {git_ref}", kind.noun()),
            Self::NoMatch {
                kind,
                pattern,
                git_ref,
                ..
            } => write!(f, "no {} matches \"{pattern}\" at {git_ref}", kind.noun()),
            Self::UnknownArch { arch, .. } => {
                write!(f, "no arch \"{arch}\" in the kernel tree")
            }
            Self::NotOnPath {
                pattern,
                name,
                git_ref,
                functions,
            } => write!(
                f,
                "no hook matching \"{pattern}\" on the path of {name} at {git_ref} \
                 ({functions} functions read)"
            ),
            Self::FunctionNotFound { name, git_ref, .. } => {
                write!(f, "no syscall or function \"{name}\" found at {git_ref}")
            }
            Self::SearchNeedsToken { name } => {
                write!(
                    f,
                    "finding where \"{name}\" is defined needs a GitHub token"
                )
            }
            Self::Usage(message) => f.write_str(message),
            Self::NotCached(what) => write!(f, "{what} is not cached"),
            Self::UnsupportedShell(shell) if shell.is_empty() => {
                f.write_str("no $SHELL to complete for")
            }
            Self::UnsupportedShell(shell) => write!(f, "no completion for the shell {shell}"),
            Self::NoHome => f.write_str("no home directory"),
            Self::Install { path, .. } => write!(f, "cannot write {}", path.display()),
            Self::NeedsToken { files } => write!(
                f,
                "{files} kernel files to fetch: too many for anonymous GitHub requests"
            ),
            Self::RefNotFound(git_ref) => {
                write!(
                    f,
                    "no branch, tag or commit \"{git_ref}\" in torvalds/linux"
                )
            }
            Self::FileNotFound { path, git_ref, .. } => write!(f, "no {path} at {git_ref}"),
            Self::RateLimited { reset, .. } => {
                write!(f, "GitHub API rate limit exceeded")?;
                if let Some(reset) = reset {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or_default();
                    let minutes = reset.saturating_sub(now).div_ceil(60);
                    write!(f, ", it resets in {minutes} min")?;
                }
                Ok(())
            }
            Self::Http {
                url,
                status,
                message,
            } => {
                write!(f, "GitHub answered {status} to {url}")?;
                if !message.is_empty() {
                    write!(f, ": {message}")?;
                }
                Ok(())
            }
            Self::Network { url, .. } => write!(f, "cannot reach {url}"),
            Self::Parse { path, what } => write!(f, "cannot read {path}: {what}"),
            Self::Output {
                path: Some(path), ..
            } => write!(f, "cannot write {}", path.display()),
            Self::Output { path: None, .. } => write!(f, "cannot write to stdout"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Network { source, .. } => Some(source.as_ref()),
            Self::Output { source, .. } | Self::Install { source, .. } => Some(source),
            _ => None,
        }
    }
}
