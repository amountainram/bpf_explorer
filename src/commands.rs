//! What each command does: read the kernel sources, return the data.

mod avail;
mod graph;
mod tp_btf;
mod types;

use crate::{
    cli::{Cli, Command, CompletionsCommand, DocCommand, DocListArgs, ListArgs, ProgType},
    completion,
    error::Kind,
    error::{Error, Result},
    github::Source,
    kernel::{
        c,
        lsm::{self, BpfLsm, Doc, Hook},
    },
    model::*,
    output::{self, Output},
};
use std::collections::HashMap;

pub fn run(cli: Cli) -> Result<()> {
    let output = Output::new(cli.output, cli.quiet, cli.file, cli.no_pager);
    let source = Source::new(&cli.git_ref, cli.timeout, cli.refresh, output.quiet());
    let arch = crate::cli::kernel_arch(&cli.arch);
    match cli.command {
        Command::Doc(DocCommand::List(DocListArgs { ty: None, filter })) => {
            output.data(&program_types(filter.pattern.as_deref()))
        }
        Command::Doc(DocCommand::List(DocListArgs {
            ty: Some(ProgType::Lsm),
            filter,
        })) => output.data(&list_hooks(&source, &filter, &output)?),
        Command::Doc(DocCommand::List(DocListArgs {
            ty: Some(ProgType::TpBtf),
            filter,
        })) => output.data(&tp_btf::list(&source, &arch, &filter, &output)?),
        Command::Doc(DocCommand::Avail(args)) => output.data(&avail::avail(
            &args,
            &arch,
            |git_ref| Source::new(git_ref, cli.timeout, cli.refresh, output.quiet()),
            &output,
        )?),
        Command::Doc(DocCommand::Lsm(args)) => {
            output.data(&describe_hook(&source, &arch, &args.name)?)
        }
        Command::Doc(DocCommand::TpBtf(args)) => {
            output.data(&tp_btf::describe(&source, &arch, &args.name, &output)?)
        }
        Command::Graph(args) => output.data(&graph::graph(&source, &arch, &args, &output)?),
        Command::Completions(command) => completions(command, &output),
    }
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

/// What the completers offer, read from the cache only (`source` offline):
/// a name and its description.
pub type Names = Vec<(String, String)>;

/// The LSM hooks, with their summaries.
pub fn hook_names(source: &Source) -> Result<Names> {
    let quiet = Output::new(crate::cli::Format::Human, true, None, true);
    Ok(list_hooks(source, &ListArgs::default(), &quiet)?
        .hooks
        .into_iter()
        .map(|hook| (hook.name, hook.summary.unwrap_or_default()))
        .collect())
}

/// The tracepoints of `arch`, with their summaries.
pub fn tracepoint_names(source: &Source, arch: &str) -> Result<Names> {
    let quiet = Output::new(crate::cli::Format::Human, true, None, true);
    Ok(tp_btf::list(source, arch, &ListArgs::default(), &quiet)?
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

/// The program types documented: those matching `pattern` (name, program
/// type, summary) if any.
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
        ],
    }
}

/// The LSM sources of a ref, parsed.
struct Lsm {
    hooks: Vec<Hook>,
    /// `lsm_hooks.h` and `lsm_hook_defs.h`: where type lookups start.
    headers: Vec<(String, String)>,
    docs: HashMap<String, Doc>,
    /// `None` before the BPF LSM (v5.7).
    bpf: Option<BpfLsm>,
}

impl Lsm {
    fn load(source: &Source) -> Result<Self> {
        let mut files = source
            .fetch_all(&[lsm::DEFS, lsm::SECURITY_C, lsm::HOOKS_H, lsm::BPF_LSM_C])
            .into_iter();
        let mut next = || files.next().expect("one result per file");
        let (defs, security_c, hooks_h, bpf_lsm_c) = (next()?, next()?, next()?, next()?);

        let defs = defs.ok_or_else(|| Error::FileNotFound {
            path: lsm::DEFS.to_owned(),
            git_ref: source.git_ref().to_owned(),
            hint: Some("lsm_hook_defs.h, and the BPF LSM, came in v5.7: try a later --ref"),
        })?;
        let hooks = lsm::parse_defs(&defs);
        if hooks.is_empty() {
            return Err(Error::Parse {
                path: lsm::DEFS.to_owned(),
                what: "no LSM_HOOK() in it".to_owned(),
            });
        }
        // the old comments first: the kernel-doc of security.c wins
        let mut docs = hooks_h
            .as_deref()
            .map(|text| lsm::parse_legacy(text, &hooks))
            .unwrap_or_default();
        docs.extend(
            security_c
                .as_deref()
                .map(lsm::parse_kernel_doc)
                .unwrap_or_default(),
        );
        tracing::debug!(hooks = hooks.len(), docs = docs.len(), "parsed");
        // where the hooks are used: the header including their definitions,
        // and security.c, which calls them; with what they include
        let headers = hooks_h
            .into_iter()
            .map(|text| (lsm::HOOKS_H.to_owned(), text))
            .chain([(lsm::DEFS.to_owned(), defs)])
            .chain(
                security_c
                    .clone()
                    .map(|text| (lsm::SECURITY_C.to_owned(), text)),
            )
            .collect();
        Ok(Self {
            hooks,
            headers,
            docs,
            bpf: bpf_lsm_c.as_deref().map(BpfLsm::parse),
        })
    }

    fn status(&self, hook: &str) -> BpfStatus {
        let Some(bpf) = &self.bpf else {
            return BpfStatus::Unavailable;
        };
        if bpf.in_set("bpf_lsm_disabled_hooks", hook) == Some(true) {
            BpfStatus::Disabled
        } else if bpf.in_set("sleepable_lsm_hooks", hook) == Some(true) {
            BpfStatus::Sleepable
        } else {
            BpfStatus::Attachable
        }
    }
}

fn list_hooks(source: &Source, args: &ListArgs, output: &Output) -> Result<HookList> {
    let lsm = Lsm::load(source)?;
    let pattern = args.pattern.as_deref().map(Pattern::new);
    let hooks: Vec<HookEntry> = lsm
        .hooks
        .iter()
        .filter(|hook| {
            let Some(pattern) = &pattern else {
                return true;
            };
            pattern.matches_name(&hook.name)
                || args.docs
                    && lsm.docs.get(&hook.name).is_some_and(|doc| {
                        doc.summary
                            .iter()
                            .chain(&doc.description)
                            .chain(doc.returns.iter())
                            .chain(doc.params.iter().map(|(_, text)| text))
                            .any(|text| pattern.matches_text(text))
                    })
        })
        .map(|hook| {
            let doc = lsm.docs.get(&hook.name);
            HookEntry {
                name: hook.name.clone(),
                prototype: hook.prototype(),
                summary: doc.and_then(|doc| {
                    doc.summary
                        .clone()
                        .or_else(|| doc.description.first().map(|p| first_sentence(p)))
                }),
                bpf: lsm.status(&hook.name),
            }
        })
        .collect();
    let total = lsm.hooks.len();
    match &args.pattern {
        Some(pattern) if hooks.is_empty() => {
            return Err(Error::NoMatch {
                kind: Kind::Lsm,
                pattern: pattern.clone(),
                git_ref: source.git_ref().to_owned(),
                docs: args.docs,
            });
        }
        Some(pattern) => crate::output::status(
            output.quiet(),
            format_args!("{} of {total} hooks match \"{pattern}\"", hooks.len()),
        ),
        None => crate::output::status(
            output.quiet(),
            format_args!("{total} hooks at {}", source.git_ref()),
        ),
    }
    Ok(HookList {
        git_ref: source.git_ref().to_owned(),
        pattern: args.pattern.clone(),
        total,
        hooks,
    })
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

/// `file_open` from `lsm/file_open`, `lsm.s/file_open`, `security_file_open`
/// or `bpf_lsm_file_open`.
fn hook_name(name: &str) -> &str {
    let name = name.trim();
    let name = name.rsplit('/').next().unwrap_or(name);
    name.strip_prefix("security_")
        .or_else(|| name.strip_prefix("bpf_lsm_"))
        .unwrap_or(name)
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

fn describe_hook(source: &Source, arch: &str, name: &str) -> Result<HookDoc> {
    let lsm = Lsm::load(source)?;
    let wanted = hook_name(name);
    let Some(hook) = lsm.hooks.iter().find(|hook| hook.name == wanted) else {
        return Err(Error::HookNotFound {
            kind: Kind::Lsm,
            name: name.to_owned(),
            git_ref: source.git_ref().to_owned(),
            suggestions: suggest(wanted, lsm.hooks.iter().map(|h| h.name.as_str())),
        });
    };
    let doc = lsm.docs.get(&hook.name);

    // parameters: by name, else by position when the counts agree
    let positional = doc.is_some_and(|doc| doc.params.len() == hook.args.len());
    let args = hook
        .args
        .iter()
        .enumerate()
        .map(|(i, arg)| {
            let description = doc.and_then(|doc| {
                doc.params
                    .iter()
                    .find(|(name, _)| *name == arg.name)
                    .or_else(|| positional.then(|| &doc.params[i]))
                    .map(|(_, text)| text.clone())
                    .filter(|text| !text.is_empty())
            });
            ArgDoc {
                name: arg.name.clone(),
                ty: arg.ty.clone(),
                description,
            }
        })
        .collect();

    let types = types::resolve(
        source,
        arch,
        lsm.headers.clone(),
        &c::named_types(&hook.args),
    );

    Ok(HookDoc {
        name: hook.name.clone(),
        git_ref: source.git_ref().to_owned(),
        prototype: hook.prototype(),
        returns_type: hook.ret.clone(),
        default: hook.default.clone(),
        args,
        config: (!hook.config.is_empty()).then(|| hook.config.join(" && ")),
        defined: Location {
            path: lsm::DEFS.to_owned(),
            line: hook.line,
            url: source.blob_url(lsm::DEFS, Some(hook.line)),
        },
        doc: doc.map(|doc| HookText {
            summary: doc.summary.clone(),
            description: doc.description.clone(),
            returns: doc.returns.clone(),
            function: doc.function.clone(),
            group: doc.group.clone(),
            location: Location {
                path: doc.path.to_owned(),
                line: doc.line,
                url: source.blob_url(doc.path, Some(doc.line)),
            },
        }),
        bpf: bpf_doc(&lsm, hook),
        toctou: toctou(&hook.name, &hook.args, true),
        types,
        references: vec![
            Link {
                title: "BPF_PROG_TYPE_LSM on docs.ebpf.io",
                url: LSM_DOCS.to_owned(),
            },
            Link {
                title: "LSM BPF programs in the kernel documentation",
                url: LSM_KERNEL_DOCS.to_owned(),
            },
            Link {
                title: "kernel/bpf/bpf_lsm.c",
                url: source.blob_url(lsm::BPF_LSM_C, None),
            },
        ],
    })
}

fn bpf_doc(lsm: &Lsm, hook: &Hook) -> BpfDoc {
    let status = lsm.status(&hook.name);
    let bpf = lsm.bpf.as_ref();
    let sleepable = bpf.and_then(|bpf| bpf.in_set("sleepable_lsm_hooks", &hook.name));
    let trusted_args = bpf
        .and_then(|bpf| bpf.in_set("untrusted_lsm_hooks", &hook.name))
        .map(|untrusted| !untrusted);
    let is_void = hook.ret == "void";
    let is_bool = bpf.and_then(|bpf| bpf.in_set("bool_lsm_hooks", &hook.name)) == Some(true);
    let enforced = bpf.is_some_and(|bpf| bpf.retval_range);

    let return_values = if is_void {
        "ignored: the hook returns void (return 0)".to_owned()
    } else if is_bool {
        "0 or 1, as the hook returns a boolean (enforced by the verifier)".to_owned()
    } else if enforced {
        "0 to allow, a negative errno (e.g. -EPERM) to deny (enforced by the verifier)".to_owned()
    } else {
        "0 to allow, a negative errno (e.g. -EPERM) to deny".to_owned()
    };

    let mut sections = Vec::new();
    if !matches!(status, BpfStatus::Disabled | BpfStatus::Unavailable) {
        sections.push(format!("lsm/{}", hook.name));
        if sleepable == Some(true) {
            sections.push(format!("lsm.s/{}", hook.name));
        }
    }

    let program = sections.first().map(|section| {
        let mut args: Vec<String> = std::iter::once(hook.name.clone())
            .chain(hook.args.iter().map(lsm::Arg::declaration))
            .collect();
        let body = if is_void {
            "\treturn 0;\n".to_owned()
        } else {
            // the trampoline passes the verdict so far as a last argument
            args.push("int ret".to_owned());
            "\t/* ret: what the previous BPF LSM program returned, 0 if none */\n\
             \tif (ret != 0)\n\t\treturn ret;\n\n\treturn 0;\n"
                .to_owned()
        };
        format!(
            "SEC(\"{section}\")\n{}\n{{\n{body}}}",
            wrap_call("int BPF_PROG(", &args, ")", 80)
        )
    });

    BpfDoc {
        status,
        program_type: "BPF_PROG_TYPE_LSM",
        attach_type: "BPF_LSM_MAC",
        sections,
        sleepable,
        trusted_args,
        return_values,
        program,
    }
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
    fn hook_names() {
        for name in [
            "file_open",
            "lsm/file_open",
            "lsm.s/file_open",
            "security_file_open",
            "bpf_lsm_file_open",
        ] {
            assert_eq!(hook_name(name), "file_open");
        }
    }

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
