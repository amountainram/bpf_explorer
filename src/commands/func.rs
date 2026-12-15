//! `doc fn`: a kernel function as an attach point. Which of fentry, fexit,
//! fmod_ret, kprobe (and their sleepable forms) the kernel takes there, from
//! what the sources say of it: how it is defined (inline, `notrace`,
//! `noinstr`, `__init`), the markers of its file (`ALLOW_ERROR_INJECTION`,
//! `NOKPROBE_SYMBOL`) and the verifier's deny lists (`kernel/bpf/verifier.c`).
//!
//! What the sources cannot say: whether the compiler inlined a static
//! function, and whether a symbol made it into the BTF of the running
//! kernel. The doc says so where it matters.

use super::{Pattern, graph, toctou, types};
use crate::{
    BIN,
    cli::ListArgs,
    error::{Error, Kind, Result},
    github::Source,
    kernel::{
        c::{self, Arg, is_ident},
        calls::{self, FnDef},
        progs,
    },
    model::*,
    output::{self, Output},
};
use std::collections::BTreeMap;

/// What the verifier refuses, by function name (`btf_sets` of verifier.c).
#[derive(Default)]
struct Verifier {
    sets: BTreeMap<String, Vec<String>>,
}

impl Verifier {
    fn load(source: &Source) -> Result<Self> {
        Ok(Self {
            sets: source
                .fetch(progs::VERIFIER_C)?
                .as_deref()
                .map(progs::btf_sets)
                .unwrap_or_default(),
        })
    }

    fn in_set(&self, set: &str, name: &str) -> bool {
        self.sets
            .get(set)
            .is_some_and(|names| names.iter().any(|known| known == name))
    }
}

/// The marker `marker(name, ...)` in a file: its arguments after the name.
fn marker(text: &str, marker: &str, name: &str) -> Option<Vec<String>> {
    let wanted = format!("{marker}(");
    let mask = c::code_mask(text);
    for (at, _) in text.match_indices(&wanted) {
        if !mask[at] || text[..at].chars().next_back().is_some_and(is_ident) {
            continue;
        }
        let Some(args) = c::paren_body(text, at + wanted.len() - 1) else {
            continue;
        };
        let args: Vec<String> = c::split_top_level(args)
            .into_iter()
            .map(c::squash)
            .collect();
        if args.first().is_some_and(|first| first == name) {
            return Some(args[1..].to_vec());
        }
    }
    None
}

/// What a function's definition and file say of it.
struct Facts<'a> {
    name: &'a str,
    def: &'a FnDef,
    /// `ALLOW_ERROR_INJECTION(name, TYPE)`: the type.
    error_injection: Option<String>,
    nokprobe: bool,
    syscall: bool,
}

impl Facts<'_> {
    fn has(&self, attribute: &str) -> bool {
        self.def.attributes.iter().any(|known| known == attribute)
    }

    /// No symbol to attach to: inline.
    fn inline(&self) -> bool {
        self.def.is_inline || self.has("__always_inline")
    }

    /// Why ftrace (so fentry, fexit, fmod_ret) cannot attach, if it cannot.
    fn no_ftrace(&self, verifier: &Verifier) -> Option<String> {
        if self.inline() {
            return Some("inline: no symbol, the body is copied into its callers".to_owned());
        }
        if self.has("notrace") {
            return Some("notrace: ftrace does not patch it".to_owned());
        }
        if self.has("noinstr") {
            return Some("noinstr: never instrumented".to_owned());
        }
        if self.has("__init") || self.has("__exit") {
            return Some("__init: freed after boot".to_owned());
        }
        if verifier.in_set("btf_id_deny", self.name) {
            return Some("in the verifier's btf_id_deny".to_owned());
        }
        None
    }

    /// Why kprobes cannot attach, if they cannot.
    fn no_kprobe(&self) -> Option<String> {
        if self.inline() {
            return Some("inline: no symbol".to_owned());
        }
        if self.nokprobe {
            return Some("NOKPROBE_SYMBOL: blacklisted for kprobes".to_owned());
        }
        if self.has("noinstr") || self.has("__kprobes") {
            return Some("noinstr: in a section kprobes refuse".to_owned());
        }
        if self.has("__init") || self.has("__exit") {
            return Some("__init: freed after boot".to_owned());
        }
        None
    }

    /// The caveat on what the sources cannot tell.
    fn caveat(&self) -> Option<&'static str> {
        (self.def.is_static && !self.inline())
            .then_some("static: the compiler may still have inlined it")
    }

    /// Each attach point, and whether the kernel takes it.
    fn attach(&self, verifier: &Verifier) -> Vec<AttachPoint> {
        let name = self.name;
        let mut points = Vec::new();
        let mut push = |section: String, reason: Result<String, String>| {
            let (allowed, why) = match reason {
                Ok(why) => (true, why),
                Err(why) => (false, why),
            };
            points.push(AttachPoint {
                section,
                allowed,
                why,
            });
        };
        let caveat = |why: &str| match self.caveat() {
            Some(caveat) => format!("{why}; {caveat}"),
            None => why.to_owned(),
        };
        let ftrace = self.no_ftrace(verifier);
        let injectable = self.error_injection.is_some();
        let security = name.starts_with("security_");

        // fentry, fexit
        match &ftrace {
            Some(why) => {
                push(format!("fentry/{name}"), Err(why.clone()));
                push(format!("fexit/{name}"), Err(why.clone()));
            }
            None => {
                push(format!("fentry/{name}"), Ok(caveat("traceable")));
                if verifier.in_set("noreturn_deny", name) {
                    push(
                        format!("fexit/{name}"),
                        Err("noreturn: in the verifier's noreturn_deny".to_owned()),
                    );
                } else {
                    push(format!("fexit/{name}"), Ok(caveat("traceable")));
                }
            }
        }
        // fmod_ret: error-injectable or an LSM hook's caller
        let fmod_ret = match (&ftrace, injectable, security) {
            (Some(why), _, _) => Err(why.clone()),
            (None, _, _) if verifier.in_set("noreturn_deny", name) => {
                Err("noreturn: in the verifier's noreturn_deny".to_owned())
            }
            (None, true, _) => Ok(format!(
                "ALLOW_ERROR_INJECTION({name}, {})",
                self.error_injection.as_deref().unwrap_or("?")
            )),
            (None, false, true) => Ok(format!(
                "security_*: the verifier lets fmod_ret replace an LSM call; prefer lsm/{}",
                name.trim_start_matches("security_")
            )),
            (None, false, false) => {
                Err("not ALLOW_ERROR_INJECTION, nor a security_* function".to_owned())
            }
        };
        push(format!("fmod_ret/{name}"), fmod_ret);
        // sleepable: error-injectable, and not in the non-sleepable list
        let sleepable = match (&ftrace, injectable) {
            (Some(why), _) => Err(why.clone()),
            (None, false) => Err("sleepable only on ALLOW_ERROR_INJECTION functions".to_owned()),
            (None, true) if verifier.in_set("btf_non_sleepable_error_inject", name) => {
                Err("in the verifier's btf_non_sleepable_error_inject".to_owned())
            }
            (None, true) => Ok("ALLOW_ERROR_INJECTION: may sleep".to_owned()),
        };
        push(format!("fentry.s/{name}"), sleepable.clone());
        push(format!("fexit.s/{name}"), sleepable);
        // kprobes
        match self.no_kprobe() {
            Some(why) => {
                push(format!("kprobe/{name}"), Err(why.clone()));
                push(format!("kretprobe/{name}"), Err(why));
            }
            None => {
                let override_return = if injectable {
                    "; bpf_override_return works: ALLOW_ERROR_INJECTION"
                } else {
                    ""
                };
                push(
                    format!("kprobe/{name}"),
                    Ok(caveat(&format!("probeable{override_return}"))),
                );
                push(format!("kretprobe/{name}"), Ok(caveat("probeable")));
            }
        }
        points
    }
}

/// The parameters of a definition: of `int f(int a)` or of
/// `SYSCALL_DEFINE2(name, int, a, char __user *, b)`.
fn parameters(def: &FnDef) -> Vec<Arg> {
    let header = &def.header;
    if let Some(rest) = header.strip_prefix("SYSCALL_DEFINE")
        && let Some(open) = rest.find('(')
        && let Some(body) = c::paren_body(rest, open)
    {
        let parts: Vec<String> = c::split_top_level(body)
            .into_iter()
            .map(c::squash)
            .collect();
        return parts[1..]
            .chunks(2)
            .filter_map(|pair| match pair {
                [ty, name] => Some(Arg {
                    ty: ty.clone(),
                    name: name.clone(),
                }),
                _ => None,
            })
            .collect();
    }
    let Some(at) = header
        .match_indices(&def.name)
        .map(|(at, _)| at + def.name.len())
        .find(|&end| header[end..].trim_start().starts_with('('))
    else {
        return Vec::new();
    };
    let open = at + header[at..].find('(').unwrap_or(0);
    c::paren_body(header, open)
        .map(Arg::parse_list)
        .unwrap_or_default()
}

fn kind(def: &FnDef, syscall: bool) -> &'static str {
    if syscall {
        "syscall"
    } else if def.is_inline {
        "inline"
    } else if def.is_static {
        "static"
    } else {
        "function"
    }
}

/// The comment above the definition, its markers dropped.
fn comment(text: &str, line: usize) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    // the definition may start a line or two above its name: `static int\nf(`
    let index = (line.saturating_sub(3)..line).rev().find(|&i| {
        i > 0
            && lines
                .get(i - 1)
                .is_some_and(|l| l.trim_end().ends_with("*/"))
    })?;
    c::comment_above(&lines, index)
}

pub(super) fn describe(
    source: &Source,
    arch: &str,
    name: &str,
    output: &Output,
) -> Result<FunctionDoc> {
    let found = graph::locate(source, arch, name)?;
    let verifier = Verifier::load(source)?;
    // a syscall: its symbol is the arch's wrapper, `__x64_sys_openat`
    let symbol = match &found.syscall {
        Some(syscall) => {
            let wrapper_h = format!("arch/{arch}/include/asm/syscall_wrapper.h");
            let prefix = source
                .fetch(&wrapper_h)?
                .as_deref()
                .and_then(calls::wrapper_prefix)
                .unwrap_or_default();
            format!("{prefix}sys_{syscall}")
        }
        None => found.def.name.clone(),
    };
    output::status(
        output.quiet(),
        format_args!("{} at {}:{}", found.def.name, found.path, found.def.line),
    );
    let facts = Facts {
        name: &symbol,
        def: &found.def,
        // SYSCALL_DEFINE makes every syscall error-injectable (ERRNO)
        error_injection: if found.syscall.is_some() {
            Some("ERRNO".to_owned())
        } else {
            marker(&found.text, "ALLOW_ERROR_INJECTION", &found.def.name)
                .and_then(|args| args.into_iter().next())
        },
        nokprobe: marker(&found.text, "NOKPROBE_SYMBOL", &found.def.name).is_some(),
        syscall: found.syscall.is_some(),
    };
    let mut attach = facts.attach(&verifier);
    if let Some(syscall) = &found.syscall {
        attach.insert(
            0,
            AttachPoint {
                section: format!("ksyscall/{syscall}"),
                allowed: true,
                why: "a kprobe on the wrapper, with the syscall's own arguments".to_owned(),
            },
        );
        attach.push(AttachPoint {
            section: format!("tp/syscalls/sys_enter_{syscall}"),
            allowed: true,
            why: "CONFIG_FTRACE_SYSCALLS; and tp_btf/sys_enter for every syscall".to_owned(),
        });
    }

    let skips = {
        use crate::kernel::skips::Runner;
        let allowed = |prefix: &str| {
            attach
                .iter()
                .any(|point| point.allowed && point.section.starts_with(prefix))
        };
        let mut runners = Vec::new();
        if allowed("fentry/") {
            runners.push(Runner::Trampoline);
        }
        if allowed("fentry.s/") {
            runners.push(Runner::TrampolineSleepable);
        }
        if allowed("kprobe/") || allowed("ksyscall/") {
            runners.extend([Runner::TraceCall, Runner::Kretprobe]);
        }
        super::skips(source, &runners)?
    };
    let args = parameters(&found.def);
    let start = vec![(found.path.clone(), found.text.clone())];
    let types = types::resolve(source, arch, start, &c::named_types(&args));
    let mut toctou = toctou(&found.def.name, &args, false);
    if facts.syscall {
        toctou.verdict = format!(
            "{} (fentry on {symbol} gets struct pt_regs *: the arguments are its registers)",
            toctou.verdict
        );
    }
    let prototype = if facts.syscall {
        format!(
            "long sys_{}({})",
            found.syscall.as_deref().unwrap_or_default(),
            c::arg_list(&args)
        )
    } else {
        found.def.header.clone()
    };

    Ok(FunctionDoc {
        name: symbol.clone(),
        git_ref: source.git_ref().to_owned(),
        arch: arch.to_owned(),
        prototype,
        kind: kind(&found.def, facts.syscall),
        attributes: found
            .def
            .attributes
            .iter()
            .filter(|word| !matches!(word.as_str(), "static" | "inline"))
            .cloned()
            .collect(),
        defined: Location {
            path: found.path.clone(),
            line: found.def.line,
            url: source.blob_url(&found.path, Some(found.def.line)),
        },
        comment: comment(&found.text, found.def.line),
        args: args
            .iter()
            .map(|arg| ArgDoc {
                name: arg.name.clone(),
                ty: arg.ty.clone(),
                description: None,
            })
            .collect(),
        error_injection: facts.error_injection.clone(),
        attach,
        skips,
        toctou,
        types,
        references: vec![
            Link {
                title: "fentry/fexit on docs.ebpf.io",
                url: TRACING_DOCS.to_owned(),
            },
            Link {
                title: "kprobes on docs.ebpf.io",
                url: format!("{PROGRAM_TYPES_DOCS}BPF_PROG_TYPE_KPROBE/"),
            },
            Link {
                title: "the verifier's deny lists (kernel/bpf/verifier.c)",
                url: source.blob_url(progs::VERIFIER_C, None),
            },
        ],
    })
}

/// The literal part of a glob, the longest run: what code search looks for.
fn search_word(pattern: &str) -> String {
    pattern
        .split(['*', '?', '['])
        .max_by_key(|part| part.len())
        .unwrap_or_default()
        .trim_matches('_')
        .to_owned()
}

/// How many files `doc ls --type fn` reads.
const LIST_FILES: usize = 30;

/// `fs/xattr.c:vfs_*`: the path, and the glob of the names.
fn path_and_glob(pattern: &str) -> Option<(&str, &str)> {
    if !pattern.contains('/') && !pattern.ends_with(".c") && !pattern.ends_with(".h") {
        return None;
    }
    Some(match pattern.split_once(':') {
        Some((path, glob)) if !glob.is_empty() => (path.trim_end_matches('/'), glob),
        Some((path, _)) => (path.trim_end_matches('/'), "*"),
        None => (pattern.trim_end_matches('/'), "*"),
    })
}

/// The files to read: those of a path (a file, or the `.c` files of a
/// directory), else those code search finds for the literal of a glob.
fn files_for(source: &Source, pattern: &str) -> Result<(Vec<String>, String)> {
    let tree = source.tree()?;
    let kernel = |path: &str| {
        !super::tp_btf::NOT_KERNEL
            .iter()
            .any(|dir| path.starts_with(dir))
    };
    if let Some((path, glob)) = path_and_glob(pattern) {
        let files: Vec<String> = tree
            .iter()
            .map(|file| file.path.as_str())
            .filter(|file| {
                *file == path
                    || file
                        .strip_prefix(path)
                        .and_then(|rest| rest.strip_prefix('/'))
                        .is_some_and(|name| name.ends_with(".c") && !name.contains('/'))
            })
            .take(LIST_FILES)
            .map(str::to_owned)
            .collect();
        if files.is_empty() {
            return Err(Error::FileNotFound {
                path: path.to_owned(),
                git_ref: source.git_ref().to_owned(),
                hint: Some("give a file (fs/xattr.c) or a directory of .c files (fs/notify)"),
            });
        }
        return Ok((files, glob.to_owned()));
    }
    let word = search_word(pattern);
    if word.len() < 3 {
        return Err(Error::Usage(format!(
            "`{pattern}`: code search needs at least 3 letters to look for; or give a file \
             or directory: `fs/xattr.c:{pattern}`"
        )));
    }
    let glob = if pattern.contains(['*', '?', '[']) {
        pattern.to_owned()
    } else {
        format!("*{pattern}*")
    };
    let exists: std::collections::HashSet<&str> =
        tree.iter().map(|file| file.path.as_str()).collect();
    let files = source
        .search_code(&format!("\"{word}\" language:C"), pattern)?
        .into_iter()
        .filter(|path| path.ends_with(".c") && exists.contains(path.as_str()) && kernel(path))
        .take(LIST_FILES)
        .collect();
    Ok((files, glob))
}

pub(super) fn list(source: &Source, args: &ListArgs, output: &Output) -> Result<FunctionList> {
    let Some(pattern) = args.pattern.as_deref() else {
        return Err(Error::Usage(format!(
            "`doc ls --type fn` needs a PATTERN: a file or directory, and a glob \
             (`{BIN} doc ls --type fn 'fs/xattr.c:vfs_*'`), or a name GitHub code search \
             finds (`{BIN} doc ls --type fn vfs_getxattr`)"
        )));
    };
    let (paths, glob) = files_for(source, pattern)?;
    let glob = Pattern::new(&glob);
    let verifier = Verifier::load(source)?;
    let texts = source.fetch_many(&paths)?;
    let mut functions = Vec::new();
    for (path, text) in paths.iter().zip(&texts) {
        let Some(text) = text else { continue };
        for def in calls::definitions(text) {
            if def.stub || !glob.matches_name(&def.name) {
                continue;
            }
            let facts = Facts {
                name: &def.name,
                def: &def,
                error_injection: marker(text, "ALLOW_ERROR_INJECTION", &def.name)
                    .and_then(|args| args.into_iter().next()),
                nokprobe: marker(text, "NOKPROBE_SYMBOL", &def.name).is_some(),
                syscall: false,
            };
            let attach = facts
                .attach(&verifier)
                .into_iter()
                .filter(|point| point.allowed)
                .map(|point| {
                    point
                        .section
                        .split('/')
                        .next()
                        .unwrap_or_default()
                        .to_owned()
                })
                .collect();
            functions.push(FunctionEntry {
                name: def.name.clone(),
                kind: kind(&def, false),
                defined: Location {
                    path: path.clone(),
                    line: def.line,
                    url: source.blob_url(path, Some(def.line)),
                },
                attach,
            });
        }
    }
    functions.sort_by(|a, b| a.name.cmp(&b.name));
    functions.dedup_by(|a, b| a.name == b.name);
    if functions.is_empty() {
        return Err(Error::NoMatch {
            kind: Kind::Fn,
            pattern: pattern.to_owned(),
            git_ref: source.git_ref().to_owned(),
            docs: false,
        });
    }
    output::status(
        output.quiet(),
        format_args!("{} functions in {} files", functions.len(), paths.len()),
    );
    Ok(FunctionList {
        git_ref: source.git_ref().to_owned(),
        pattern: pattern.to_owned(),
        files: paths.len(),
        functions,
    })
}

/// `doc avail`: the function at this ref. Code search finds the file on
/// master; the file is read at each ref.
pub(super) fn avail_row(
    source: &Source,
    name: &str,
    arch: &str,
    _output: &Output,
    row: &mut AvailRow,
) -> Result<()> {
    let found = match graph::locate(source, arch, name) {
        Ok(found) => found,
        Err(Error::FunctionNotFound { .. }) => {
            row.note = Some(
                "not defined in the files code search finds on master: it may be elsewhere \
                 at this ref"
                    .to_owned(),
            );
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    let verifier = Verifier::load(source)?;
    let facts = Facts {
        name: &found.def.name,
        def: &found.def,
        error_injection: marker(&found.text, "ALLOW_ERROR_INJECTION", &found.def.name)
            .and_then(|args| args.into_iter().next())
            .or_else(|| found.syscall.as_ref().map(|_| "ERRNO".to_owned())),
        nokprobe: marker(&found.text, "NOKPROBE_SYMBOL", &found.def.name).is_some(),
        syscall: found.syscall.is_some(),
    };
    row.available = true;
    row.prototype = Some(found.def.header.clone());
    row.bpf = Some(
        facts
            .attach(&verifier)
            .into_iter()
            .filter(|point| point.allowed)
            .map(|point| {
                point
                    .section
                    .split('/')
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect::<Vec<_>>()
            .join(" "),
    );
    row.defined = Some(Location {
        path: found.path.clone(),
        line: found.def.line,
        url: source.blob_url(&found.path, Some(found.def.line)),
    });
    row.note = facts.caveat().map(str::to_owned);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "\
static noinline int should_fail_alloc(gfp_t gfp)
{
\treturn 0;
}
ALLOW_ERROR_INJECTION(should_fail_alloc, ERRNO);

notrace int traced_not(int a)
{
\treturn a;
}

int security_file_open(struct file *file)
{
\treturn call_int_hook(file_open, file);
}

static int may_open(const struct path *path, int acc_mode)
{
\treturn 0;
}
NOKPROBE_SYMBOL(may_open);

SYSCALL_DEFINE3(open, const char __user *, filename, int, flags, umode_t, mode)
{
\treturn do_sys_open(AT_FDCWD, filename, flags, mode);
}
";

    fn facts<'a>(defs: &'a [FnDef], name: &'a str) -> Facts<'a> {
        let def = defs.iter().find(|def| def.name == name).unwrap();
        Facts {
            name,
            def,
            error_injection: marker(FILE, "ALLOW_ERROR_INJECTION", name)
                .and_then(|args| args.into_iter().next()),
            nokprobe: marker(FILE, "NOKPROBE_SYMBOL", name).is_some(),
            syscall: false,
        }
    }

    fn allowed(facts: &Facts, verifier: &Verifier) -> Vec<String> {
        facts
            .attach(verifier)
            .into_iter()
            .filter(|point| point.allowed)
            .map(|point| point.section)
            .collect()
    }

    #[test]
    fn attach_points() {
        let defs = calls::definitions(FILE);
        let verifier = Verifier::default();
        assert_eq!(
            allowed(&facts(&defs, "should_fail_alloc"), &verifier),
            [
                "fentry/should_fail_alloc",
                "fexit/should_fail_alloc",
                "fmod_ret/should_fail_alloc",
                "fentry.s/should_fail_alloc",
                "fexit.s/should_fail_alloc",
                "kprobe/should_fail_alloc",
                "kretprobe/should_fail_alloc"
            ]
        );
        assert_eq!(
            allowed(&facts(&defs, "traced_not"), &verifier),
            ["kprobe/traced_not", "kretprobe/traced_not"]
        );
        assert_eq!(
            allowed(&facts(&defs, "security_file_open"), &verifier),
            [
                "fentry/security_file_open",
                "fexit/security_file_open",
                "fmod_ret/security_file_open",
                "kprobe/security_file_open",
                "kretprobe/security_file_open"
            ]
        );
        assert_eq!(
            allowed(&facts(&defs, "may_open"), &verifier),
            ["fentry/may_open", "fexit/may_open"]
        );
        let deny = Verifier {
            sets: BTreeMap::from([("btf_id_deny".to_owned(), vec!["may_open".to_owned()])]),
        };
        assert!(allowed(&facts(&defs, "may_open"), &deny).is_empty());
    }

    #[test]
    fn params() {
        let defs = calls::definitions(FILE);
        let open = defs.iter().find(|def| def.name == "sys_open").unwrap();
        assert_eq!(
            c::arg_list(&parameters(open)),
            "const char __user *filename, int flags, umode_t mode"
        );
        let may_open = defs.iter().find(|def| def.name == "may_open").unwrap();
        assert_eq!(
            c::arg_list(&parameters(may_open)),
            "const struct path *path, int acc_mode"
        );
        assert_eq!(search_word("vfs_*"), "vfs");
        assert_eq!(search_word("*_xattr*"), "xattr");
        assert_eq!(
            path_and_glob("fs/xattr.c:vfs_*"),
            Some(("fs/xattr.c", "vfs_*"))
        );
        assert_eq!(path_and_glob("fs/notify/"), Some(("fs/notify", "*")));
        assert_eq!(path_and_glob("vfs_*"), None);
    }
}
