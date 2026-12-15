//! What only the kernel sources know: the completers of the args, set with
//! `add = ArgValueCompleter::new(..)` in [`crate::cli`].
//!
//! They read the cache of the ref on the line ([`Source::offline`]), however
//! old, and never GitHub: a TAB can't hang. What is not cached yet leaves no
//! candidate, and a message saying which command caches it.

use super::{Scope, message};
use crate::{
    BIN,
    commands::{self, Names},
    error::{Error, Result},
    github::{self, Source},
};
use clap_complete::CompletionCandidate;
use std::ffi::OsStr;

/// The candidates of `found` starting with `current`.
fn candidates(found: Names, current: &OsStr) -> Vec<CompletionCandidate> {
    let current = current.to_string_lossy();
    found
        .into_iter()
        .filter(|(value, _)| value.starts_with(current.as_ref()))
        .map(|(value, help)| {
            let help = (!help.is_empty()).then(|| help.into());
            CompletionCandidate::new(value).help(help)
        })
        .collect()
}

/// The names `list` finds in the cache of the scope's ref; if not cached,
/// none, and a message naming the `command` that caches them.
fn cached(what: &str, command: &str, list: impl FnOnce(&Source, &Scope) -> Result<Names>) -> Names {
    let scope = Scope::current();
    let source = Source::offline(&scope.git_ref);
    match list(&source, &scope) {
        Ok(names) => names,
        Err(Error::NotCached(_) | Error::NeedsToken { .. }) => {
            message(format!(
                "no {what} cached for {}: `{BIN} {command} --ref {}` caches them",
                scope.git_ref, scope.git_ref
            ));
            Vec::new()
        }
        Err(err) => {
            message(format!("✗ {err}"));
            Vec::new()
        }
    }
}

/// The LSM hooks, with their summaries.
pub fn hooks(current: &OsStr) -> Vec<CompletionCandidate> {
    let found = cached("LSM hooks", "doc ls --type lsm", |source, _| {
        commands::hook_names(source)
    });
    candidates(found, current)
}

/// The tracepoints of the arch, with their summaries.
pub fn tracepoints(current: &OsStr) -> Vec<CompletionCandidate> {
    let found = cached("tracepoints", "doc ls --type tp_btf", |source, scope| {
        commands::tracepoint_names(source, &scope.arch)
    });
    candidates(found, current)
}

/// The syscalls, with their arguments.
pub fn syscalls(current: &OsStr) -> Vec<CompletionCandidate> {
    let found = cached("syscalls", "graph openat", |source, _| {
        commands::syscall_names(source)
    });
    candidates(found, current)
}

/// The struct_ops types, with their summaries.
pub fn struct_ops(current: &OsStr) -> Vec<CompletionCandidate> {
    let found = cached(
        "struct_ops types",
        "doc ls --type struct_ops",
        |source, _| commands::struct_ops_names(source),
    );
    candidates(found, current)
}

/// The program types, and the SEC() names, with what they are.
pub fn progs(current: &OsStr) -> Vec<CompletionCandidate> {
    let found = cached("program types", "doc ls --type prog", |source, _| {
        commands::prog_names(source)
    });
    candidates(found, current)
}

/// `drift <TYPE> <NAME>`: the names of the type on the line.
pub fn drift_names(current: &OsStr) -> Vec<CompletionCandidate> {
    match Scope::current().drift_type.as_deref() {
        Some("lsm") => hooks(current),
        Some("tp_btf" | "tp-btf") => tracepoints(current),
        Some("fn") => syscalls(current),
        Some("struct_ops" | "struct-ops") => struct_ops(current),
        Some("prog") => progs(current),
        _ => Vec::new(),
    }
}

/// The refs cached, the last used first, and master.
pub fn refs(current: &OsStr) -> Vec<CompletionCandidate> {
    let mut found: Names = github::cached_refs()
        .into_iter()
        .map(|git_ref| (git_ref, "cached".to_owned()))
        .collect();
    if !found.iter().any(|(git_ref, _)| git_ref == "master") {
        found.push(("master".to_owned(), "the default".to_owned()));
    }
    candidates(found, current)
}

/// The kernel's arches, this machine's first.
pub fn arches(current: &OsStr) -> Vec<CompletionCandidate> {
    const ARCHES: &[&str] = &[
        "x86",
        "arm64",
        "arm",
        "riscv",
        "powerpc",
        "s390",
        "loongarch",
        "mips",
        "sparc",
        "alpha",
        "arc",
        "csky",
        "hexagon",
        "m68k",
        "microblaze",
        "nios2",
        "openrisc",
        "parisc",
        "sh",
        "um",
        "xtensa",
    ];
    let host = crate::cli::host_arch();
    let mut found: Names = vec![(host.to_owned(), "this machine".to_owned())];
    found.extend(
        ARCHES
            .iter()
            .filter(|&&arch| arch != host)
            .map(|arch| ((*arch).to_owned(), String::new())),
    );
    candidates(found, current)
}
