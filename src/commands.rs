//! What each command does: read the kernel sources, return the data.
//!
//! `doc` has one module per kind of attach point (`lsm`, `tp_btf`, `func`,
//! `struct_ops`, `prog`), each with its `list`, `describe` and `avail_row`;
//! [`list`], [`describe`] and `avail` dispatch to them.

mod avail;
mod drift;
mod func;
mod graph;
mod lsm;
mod prog;
mod struct_ops;
mod tp_btf;
mod types;

use crate::{
    cli::{Cli, Command, CompletionsCommand, DocCommand, DocListArgs, ListArgs, ProgType},
    completion,
    error::{Error, Result},
    github::Source,
    kernel::c,
    model::*,
    output::{self, Output},
};

pub fn run(cli: Cli) -> Result<()> {
    let output = Output::new(cli.output, cli.quiet, cli.file, cli.no_pager);
    let source = Source::new(&cli.git_ref, cli.timeout, cli.refresh, output.quiet());
    let arch = crate::cli::kernel_arch(&cli.arch);
    match cli.command {
        Command::Doc(DocCommand::List(DocListArgs { ty: None, filter })) => {
            output.data(&program_types(filter.pattern.as_deref()))
        }
        Command::Doc(DocCommand::List(DocListArgs {
            ty: Some(ty),
            filter,
        })) => output.data(&list(ty, &source, &arch, &filter, &output)?),
        Command::Doc(DocCommand::Avail(args)) => output.data(&avail::avail(
            &args,
            &arch,
            |git_ref| Source::new(git_ref, cli.timeout, cli.refresh, output.quiet()),
            &output,
        )?),
        Command::Doc(doc) => {
            let (ty, name) = doc.target().expect("a doc command naming an attach point");
            output.data(&describe(ty, &source, &arch, name, &output)?)
        }
        Command::Graph(args) => output.data(&graph::graph(&source, &arch, &args, &output)?),
        Command::Drift(args) => output.data(&drift::drift(
            &args,
            &arch,
            |git_ref| Source::new(git_ref, cli.timeout, cli.refresh, output.quiet()),
            &output,
        )?),
        Command::Completions(command) => completions(command, &output),
    }
}

/// `doc ls --type <ty>`
fn list(
    ty: ProgType,
    source: &Source,
    arch: &str,
    args: &ListArgs,
    output: &Output,
) -> Result<Listing> {
    if args.docs && matches!(ty, ProgType::Fn | ProgType::StructOps) {
        return Err(Error::Usage(format!(
            "--docs: the {}s are listed by name only",
            ty.noun()
        )));
    }
    Ok(match ty {
        ProgType::Lsm => Listing::Lsm(lsm::list(source, args, output)?),
        ProgType::TpBtf => Listing::TpBtf(tp_btf::list(source, arch, args, output)?),
        ProgType::Fn => Listing::Fn(func::list(source, args, output)?),
        ProgType::StructOps => Listing::StructOps(struct_ops::list(source, arch, args, output)?),
        ProgType::Prog => Listing::Prog(prog::list(source, args, output)?),
    })
}

/// `doc <ty> <name>`
fn describe(
    ty: ProgType,
    source: &Source,
    arch: &str,
    name: &str,
    output: &Output,
) -> Result<Described> {
    Ok(match ty {
        ProgType::Lsm => Described::Lsm(Box::new(lsm::describe(source, arch, name)?)),
        ProgType::TpBtf => {
            Described::TpBtf(Box::new(tp_btf::describe(source, arch, name, output)?))
        }
        ProgType::Fn => Described::Fn(Box::new(func::describe(source, arch, name, output)?)),
        ProgType::StructOps => {
            Described::StructOps(Box::new(struct_ops::describe(source, arch, name, output)?))
        }
        ProgType::Prog => Described::Prog(Box::new(prog::describe(source, arch, name, output)?)),
    })
}

/// The TOCTOU section of a hook or tracepoint.
fn toctou(name: &str, args: &[c::Arg], lsm: bool) -> Toctou {
    let user = crate::kernel::toctou::user_args(name, args);
    Toctou {
        verdict: crate::kernel::toctou::verdict(&user, lsm),
        user_memory: user
            .into_iter()
            .map(|arg| UserMemory {
                arg: arg.name,
                why: arg.why,
            })
            .collect(),
    }
}

/// The code running each kind of program at the ref, for [`skips`].
fn skip_sources(source: &Source) -> Result<crate::kernel::skips::Sources> {
    let mut texts = source.fetch_all(&crate::kernel::skips::FILES).into_iter();
    let mut next = || texts.next().expect("one result per file");
    Ok(crate::kernel::skips::Sources::new([
        next()?,
        next()?,
        next()?,
        next()?,
    ]))
}

/// Whether the kernel may skip the programs run by `runners`.
fn skips(source: &Source, runners: &[crate::kernel::skips::Runner]) -> Result<Vec<SkipDoc>> {
    if runners.is_empty() {
        return Ok(Vec::new());
    }
    let sources = skip_sources(source)?;
    Ok(runners
        .iter()
        .map(|&runner| skip_doc(source, sources.skip(runner)))
        .collect())
}

fn skip_doc(source: &Source, skip: crate::kernel::skips::Skip) -> SkipDoc {
    SkipDoc {
        sections: skip.runner.sections(),
        skipped: skip.skipped,
        when: skip.when,
        counter: skip.counter,
        defined: skip.at.map(|(path, line)| Location {
            path: path.to_owned(),
            line,
            url: source.blob_url(path, Some(line)),
        }),
    }
}

/// What the completers offer, read from the cache only (`source` offline):
/// a name and its description.
pub type Names = Vec<(String, String)>;

/// An output that prints nothing: for the completers.
fn silent() -> Output {
    Output::new(crate::cli::Format::Human, true, None, true)
}

/// The LSM hooks, with their summaries.
pub fn hook_names(source: &Source) -> Result<Names> {
    Ok(lsm::list(source, &ListArgs::default(), &silent())?
        .hooks
        .into_iter()
        .map(|hook| (hook.name, hook.summary.unwrap_or_default()))
        .collect())
}

/// The tracepoints of `arch`, with their summaries.
pub fn tracepoint_names(source: &Source, arch: &str) -> Result<Names> {
    Ok(tp_btf::list(source, arch, &ListArgs::default(), &silent())?
        .tracepoints
        .into_iter()
        .map(|tp| (tp.name, tp.summary.unwrap_or_default()))
        .collect())
}

/// The syscalls, with their arguments.
pub fn syscall_names(source: &Source) -> Result<Names> {
    let text = source.fetch(graph::SYSCALLS_H)?.unwrap_or_default();
    Ok(crate::kernel::calls::syscalls(&text))
}

/// The struct_ops types, with their summaries.
pub fn struct_ops_names(source: &Source) -> Result<Names> {
    struct_ops::names(source)
}

/// The program types and the SEC() names, with what they are.
pub fn prog_names(source: &Source) -> Result<Names> {
    prog::names(source)
}

/// `completions script|install`; `complete` runs before anything else, see
/// `main`.
fn completions(command: CompletionsCommand, output: &Output) -> Result<()> {
    let shell = |shell: Option<completion::Shell>| match shell {
        Some(shell) => Ok(shell),
        None => completion::Shell::detect(),
    };
    match command {
        CompletionsCommand::Script { shell: name } => output.text(completion::script(shell(name)?)),
        CompletionsCommand::Install { shell: name } => {
            let (path, next) = completion::install(shell(name)?)?;
            output::success(
                output.quiet(),
                format_args!("installed {}: {next}", path.display()),
            );
            Ok(())
        }
        CompletionsCommand::Complete { index, words } => {
            completion::complete(index, words);
            Ok(())
        }
    }
}

/// What `doc` documents: those matching `pattern` (name, program type,
/// summary) if any.
fn program_types(pattern: Option<&str>) -> ProgramTypes {
    let mut types = all_program_types();
    if let Some(pattern) = pattern.map(str::to_lowercase) {
        types.types.retain(|ty| {
            [ty.name, ty.program_type, ty.summary]
                .iter()
                .any(|text| text.to_lowercase().contains(&pattern))
        });
    }
    types
}

fn all_program_types() -> ProgramTypes {
    ProgramTypes {
        types: vec![
            ProgramType {
                name: "lsm",
                program_type: "BPF_PROG_TYPE_LSM",
                attach_types: vec!["BPF_LSM_MAC", "BPF_LSM_CGROUP"],
                sections: vec!["lsm/<hook>", "lsm.s/<hook>", "lsm_cgroup/<hook>"],
                summary: "Linux Security Module hooks: allow or deny security operations, audit them",
                docs: LSM_DOCS,
            },
            ProgramType {
                name: "tp_btf",
                program_type: "BPF_PROG_TYPE_TRACING",
                attach_types: vec!["BPF_TRACE_RAW_TP"],
                sections: vec!["tp_btf/<tracepoint>", "tp_btf.s/<tracepoint>"],
                summary: "Tracepoints, with their arguments typed by BTF",
                docs: TRACING_DOCS,
            },
            ProgramType {
                name: "fn",
                program_type: "BPF_PROG_TYPE_TRACING, BPF_PROG_TYPE_KPROBE",
                attach_types: vec!["BPF_TRACE_FENTRY", "BPF_TRACE_FEXIT", "BPF_MODIFY_RETURN"],
                sections: vec![
                    "fentry/<fn>",
                    "fexit/<fn>",
                    "fmod_ret/<fn>",
                    "kprobe/<fn>",
                    "kretprobe/<fn>",
                ],
                summary: "Kernel functions: which attach points the kernel takes there, and why",
                docs: TRACING_DOCS,
            },
            ProgramType {
                name: "struct_ops",
                program_type: "BPF_PROG_TYPE_STRUCT_OPS",
                attach_types: vec![],
                sections: vec!["struct_ops/<op>", "struct_ops.s/<op>", ".struct_ops.link"],
                summary: "Kernel ops structs BPF implements: TCP congestion control, sched_ext...",
                docs: STRUCT_OPS_DOCS,
            },
            ProgramType {
                name: "prog",
                program_type: "every BPF_PROG_TYPE_*",
                attach_types: vec![],
                sections: vec!["every SEC() of libbpf"],
                summary: "Every program type of the ref: context, SEC() names, return values",
                docs: PROGRAM_TYPES_DOCS,
            },
        ],
    }
}

/// What `doc ... ls` filters on: a case-insensitive substring, or a glob
/// (`*`, `?`) when it has one.
pub(crate) struct Pattern {
    lower: String,
    glob: bool,
}

impl Pattern {
    pub(crate) fn new(pattern: &str) -> Self {
        Self {
            lower: pattern.to_lowercase(),
            glob: pattern.contains(['*', '?']),
        }
    }

    /// A glob matches the whole name, a substring any part of it.
    pub(crate) fn matches_name(&self, name: &str) -> bool {
        let name = name.to_lowercase();
        if self.glob {
            let pattern: Vec<char> = self.lower.chars().collect();
            let name: Vec<char> = name.chars().collect();
            glob(&pattern, &name)
        } else {
            name.contains(&self.lower)
        }
    }

    /// In prose, a glob matches any part of it.
    pub(crate) fn matches_text(&self, text: &str) -> bool {
        let text = text.to_lowercase();
        if self.glob {
            let pattern: Vec<char> = format!("*{}*", self.lower).chars().collect();
            let text: Vec<char> = text.chars().collect();
            glob(&pattern, &text)
        } else {
            text.contains(&self.lower)
        }
    }
}

/// `*` any run, `?` any one character: iterative, with one backtrack point.
fn glob(pattern: &[char], text: &[char]) -> bool {
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&c) if c == '?' || c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    p = sp + 1;
                    t = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
}

/// The first sentence of a paragraph, on one line.
pub(crate) fn first_sentence(paragraph: &str) -> String {
    let text = c::squash(paragraph);
    match text.find(". ") {
        Some(end) => text[..=end].to_owned(),
        None => text,
    }
}

/// Fails unless the tree has an `arch/<arch>/`: the arches it has are the
/// choices.
pub(crate) fn check_arch(arch: &str, tree: &[crate::github::TreeFile]) -> Result<()> {
    let prefix = format!("arch/{arch}/");
    if tree.iter().any(|file| file.path.starts_with(&prefix)) {
        return Ok(());
    }
    let mut known: Vec<String> = tree
        .iter()
        .filter_map(|file| file.path.strip_prefix("arch/")?.split_once('/'))
        .map(|(arch, _)| arch.to_owned())
        .collect();
    known.sort();
    known.dedup();
    Err(Error::UnknownArch {
        arch: arch.to_owned(),
        known,
    })
}

/// `head` and the comma-separated `args`, wrapped under the first argument
/// past `width` columns, kernel style.
pub(crate) fn wrap_call(head: &str, args: &[String], tail: &str, width: usize) -> String {
    let indent = head.chars().count();
    let mut out = head.to_owned();
    let mut column = indent;
    for (i, arg) in args.iter().enumerate() {
        let piece = if i + 1 == args.len() {
            format!("{arg}{tail}")
        } else {
            format!("{arg},")
        };
        let len = piece.chars().count();
        if i > 0 {
            if column + 1 + len > width {
                out.push('\n');
                out.push_str(&" ".repeat(indent));
                column = indent;
            } else {
                out.push(' ');
                column += 1;
            }
        }
        out.push_str(&piece);
        column += len;
    }
    if args.is_empty() {
        out.push_str(tail);
    }
    out
}

/// The names closest to `wanted`: containing it, or a few edits away.
pub(crate) fn suggest<'a>(wanted: &str, names: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut scored: Vec<(usize, &str)> = names
        .filter_map(|name| {
            let distance = levenshtein(wanted, name);
            let close = distance <= 2.max(wanted.len() / 4);
            let contains = wanted.len() >= 3 && name.contains(wanted);
            (close || contains).then_some((if close { distance } else { 100 }, name))
        })
        .collect();
    scored.sort();
    scored
        .into_iter()
        .take(5)
        .map(|(_, name)| name.to_owned())
        .collect()
}

fn levenshtein(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut prev = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != *cb);
            let next = (row[j + 1] + 1).min(row[j] + 1).min(prev + cost);
            prev = row[j + 1];
            row[j + 1] = next;
        }
    }
    row[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        let p = Pattern::new("FILE");
        assert!(p.matches_name("file_open") && p.matches_name("bprm_creds_from_file"));
        assert!(!p.matches_name("inode_create"));
        let p = Pattern::new("inode_*xattr");
        assert!(p.matches_name("inode_setxattr") && p.matches_name("inode_post_removexattr"));
        assert!(!p.matches_name("inode_setxattr_extra") && !p.matches_name("my_inode_setxattr"));
        let p = Pattern::new("file_?pen");
        assert!(p.matches_name("file_open") && !p.matches_name("file_opens"));
        assert!(Pattern::new("mount*flags").matches_text("Check the mount flags."));
    }

    #[test]
    fn wrapped_calls() {
        let args: Vec<String> = ["capget", "const struct task_struct *target"]
            .into_iter()
            .chain([
                "kernel_cap_t *effective",
                "kernel_cap_t *inheritable",
                "int ret",
            ])
            .map(str::to_owned)
            .collect();
        assert_eq!(
            wrap_call("int BPF_PROG(", &args, ")", 80),
            "int BPF_PROG(capget, const struct task_struct *target, kernel_cap_t *effective,\n\
             \x20            kernel_cap_t *inheritable, int ret)"
        );
        assert_eq!(wrap_call("f(", &[], ")", 80), "f()");
    }

    #[test]
    fn suggestions() {
        let names = [
            "file_open",
            "file_permission",
            "inode_permission",
            "task_free",
        ];
        assert_eq!(suggest("file_opn", names.into_iter()), ["file_open"]);
        assert_eq!(
            suggest("permission", names.into_iter()),
            ["file_permission", "inode_permission"]
        );
        assert!(suggest("zzz", names.into_iter()).is_empty());
    }
}
