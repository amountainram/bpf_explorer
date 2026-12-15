//! `graph`: the calls from a syscall (or any function) down to the BPF hooks
//! on the way, read from the sources of the ref.
//!
//! The calls are followed level by level. A called function is looked for
//! where the compiler would find it: the caller's own file (static
//! functions), then the headers it includes, two levels deep (inline
//! functions), then the `.c` files that may define it: those of the caller's
//! directory, and those named after a header declaring it
//! (`security.h` -> `security/security.c`, `fsnotify.h` ->
//! `fs/notify/fsnotify.c`) or in a directory named so (`fs.h` -> `fs/*.c`).
//!
//! The hooks: a `call_int_hook(file_open, ...)` (or any `*hook*(name, ...)`
//! naming an LSM hook) is `lsm/file_open`; a `trace_<x>(...)` of a
//! tracepoint of the tree is `tp_btf/<x>`; a `BPF_CGROUP_RUN_*(...)` is the
//! cgroup program of its attach type (`cgroup/connect4`); a syscall has its
//! entry and exit attach points. In `security/`, only the `security_*` calls are followed:
//! the rest is the LSM framework.
//!
//! Function pointers (`f->f_op->open(...)`) are not followed: what they
//! point to is decided at run time.

use super::{lsm::Lsm, tp_btf::NOT_KERNEL, tp_btf::Tracepoints};
use crate::{
    cli::GraphArgs,
    error::{Error, Result},
    github::Source,
    kernel::{
        calls::{self, FnDef},
        includes, progs, toctou,
    },
    model::*,
    output::{self, Output},
};
use std::collections::{HashMap, HashSet};

pub(super) const SYSCALLS_H: &str = "include/linux/syscalls.h";
/// How many levels of `#include` make the headers a file sees.
const INCLUDE_DEPTH: usize = 2;
/// How deep to look for the declaration of a function found nowhere else.
const DECLARATION_DEPTH: usize = 4;
/// How many directories named after a header to look into.
const NAMED_DIRS: usize = 2;

/// A source file, its functions indexed.
struct File {
    text: String,
    /// The functions, the first definition of each name.
    defs: HashMap<String, FnDef>,
    /// The stubs of disabled options, used only when nothing else is found.
    stubs: HashMap<String, FnDef>,
    /// The names declared as functions: prototypes.
    declared: HashSet<String>,
}

impl File {
    fn new(text: String) -> Self {
        let mut defs = HashMap::new();
        let mut stubs = HashMap::new();
        for def in calls::definitions(&text) {
            let map = if def.stub { &mut stubs } else { &mut defs };
            map.entry(def.name.clone()).or_insert(def);
        }
        let declared = calls::declared(&text);
        Self {
            text,
            defs,
            stubs,
            declared,
        }
    }
}

/// A function read, and what it calls.
struct Node {
    path: String,
    def: FnDef,
    /// By offset in the body.
    steps: Vec<(usize, Step)>,
    attach: Vec<String>,
}

enum Step {
    Call(usize),
    Hook(HookPoint),
    /// `getname`, `copy_from_user`: user memory copied in.
    Copy(String),
}

/// Where a function may be.
struct Tree {
    exists: HashSet<String>,
    /// Directory to its `.c` files.
    by_dir: HashMap<String, Vec<String>>,
    /// `security` to `security/security.c`.
    by_stem: HashMap<String, Vec<String>>,
    /// `notify` to `fs/notify`, shallowest first.
    dirs_named: HashMap<String, Vec<String>>,
}

impl Tree {
    fn new(paths: Vec<String>, arch: &str) -> Self {
        let mut by_dir: HashMap<String, Vec<String>> = HashMap::new();
        let mut by_stem: HashMap<String, Vec<String>> = HashMap::new();
        let mut dirs_named: HashMap<String, Vec<String>> = HashMap::new();
        let other_arch = |path: &str| {
            path.strip_prefix("arch/")
                .is_some_and(|rest| !rest.starts_with(&format!("{arch}/")))
        };
        for path in &paths {
            if !path.ends_with(".c")
                || NOT_KERNEL.iter().any(|dir| path.starts_with(dir))
                || other_arch(path)
            {
                continue;
            }
            let (dir, file) = path.rsplit_once('/').unwrap_or(("", path));
            let stem = file.trim_end_matches(".c");
            by_stem
                .entry(stem.to_owned())
                .or_default()
                .push(path.clone());
            let files = by_dir.entry(dir.to_owned()).or_default();
            if files.is_empty() {
                let last = dir.rsplit('/').next().unwrap_or(dir);
                dirs_named
                    .entry(last.to_owned())
                    .or_default()
                    .push(dir.to_owned());
            }
            files.push(path.clone());
        }
        for dirs in dirs_named.values_mut() {
            dirs.sort_by_key(|dir| (dir.matches('/').count(), dir.starts_with("drivers/")));
        }
        Self {
            exists: paths.into_iter().collect(),
            by_dir,
            by_stem,
            dirs_named,
        }
    }
}

/// The names of the arguments of a hook that are user memory.
fn user_memory(hook: &str, args: &[crate::kernel::c::Arg]) -> Vec<String> {
    toctou::user_args(hook, args)
        .into_iter()
        .map(|arg| arg.name)
        .collect()
}

/// What the LSM hooks, tracepoints and cgroup hooks are, by name.
struct Hooks {
    /// LSM hook to its attach point.
    lsm: HashMap<String, HookPoint>,
    /// Tracepoint (`sched_switch`) to its attach point.
    tracepoints: HashMap<String, HookPoint>,
    /// `BPF_CGROUP_RUN_PROG_INET4_CONNECT` to `BPF_CGROUP_INET4_CONNECT`.
    cgroup_macros: HashMap<String, String>,
    /// The cgroup attach types of the ref (`BPF_CGROUP_INET4_CONNECT`), and
    /// their `SEC()` names (`cgroup/connect4`).
    cgroup_sections: CgroupSections,
}

/// The cgroup attach types, and their `SEC()` names.
type CgroupSections = Vec<(String, Option<String>)>;

/// The cgroup attach types and their libbpf sections; the
/// `BPF_CGROUP_RUN_*` macros naming them. Empty before cgroup BPF.
fn cgroup_hooks(source: &Source) -> Result<(HashMap<String, String>, CgroupSections)> {
    let mut files = source
        .fetch_all(&[progs::BPF_CGROUP_H, progs::LIBBPF_C, progs::UAPI_BPF_H])
        .into_iter();
    let mut next = || files.next().expect("one result per file");
    let (header, libbpf_c, uapi) = (next()?, next()?, next()?);
    let (Some(header), Some(uapi)) = (header, uapi) else {
        return Ok((HashMap::new(), Vec::new()));
    };
    let sections = libbpf_c
        .as_deref()
        .map(progs::parse_sections)
        .unwrap_or_default();
    let types: Vec<(String, Option<String>)> = progs::enum_values(&uapi, "bpf_attach_type")
        .into_iter()
        .map(|value| value.split('=').next().unwrap_or(&value).to_owned())
        .filter(|ty| ty.starts_with("BPF_CGROUP_"))
        .map(|ty| {
            let section = sections
                .iter()
                .filter(|sec| sec.attach_type.as_deref() == Some(ty.as_str()))
                .min_by_key(|sec| (sec.target, sec.comment.is_some()))
                .map(progs::SecDef::section);
            (ty, section)
        })
        .collect();
    let known: Vec<String> = types.iter().map(|(ty, _)| ty.clone()).collect();
    Ok((progs::cgroup_macros(&header, &known), types))
}

impl Hooks {
    fn load(source: &Source, arch: &str, output: &Output) -> Result<Self> {
        let lsm = Lsm::load(source)?;
        let in_set = |set: &str, hook: &str| {
            lsm.bpf
                .as_ref()
                .and_then(|bpf| bpf.in_set(set, hook))
                .unwrap_or(false)
        };
        let lsm = lsm
            .hooks
            .iter()
            .map(|hook| {
                let disabled = in_set("bpf_lsm_disabled_hooks", &hook.name);
                let point = HookPoint {
                    section: format!("lsm/{}", hook.name),
                    kind: "lsm",
                    can_deny: hook.ret != "void" && !disabled,
                    sleepable: in_set("sleepable_lsm_hooks", &hook.name)
                        .then(|| format!("lsm.s/{}", hook.name)),
                    note: disabled.then(|| "not attachable by BPF".to_owned()),
                    user_memory: user_memory(&hook.name, &hook.args),
                    skipped: None,
                };
                (hook.name.clone(), point)
            })
            .collect();
        let tracepoints = Tracepoints::load(source, arch, output)?
            .list
            .into_iter()
            .map(|tp| {
                let note = match (&tp.system, tp.event) {
                    (Some(system), true) => format!("also tp/{system}/{}", tp.name),
                    _ => "no tp/ event".to_owned(),
                };
                let point = HookPoint {
                    section: format!("tp_btf/{}", tp.name),
                    kind: "tp_btf",
                    can_deny: false,
                    sleepable: tp.faultable.then(|| format!("tp_btf.s/{}", tp.name)),
                    note: Some(note),
                    user_memory: user_memory(&tp.name, &tp.args),
                    skipped: None,
                };
                (tp.name, point)
            })
            .collect();
        let (cgroup_macros, cgroup_sections) = cgroup_hooks(source)?;
        Ok(Self {
            lsm,
            tracepoints,
            cgroup_macros,
            cgroup_sections,
        })
    }

    /// The cgroup hook a `BPF_CGROUP_RUN_*` call runs.
    fn cgroup(&self, name: &str, args: &[String]) -> Option<HookPoint> {
        let known: Vec<String> = self
            .cgroup_sections
            .iter()
            .map(|(ty, _)| ty.clone())
            .collect();
        let ty = progs::cgroup_attach_type(&self.cgroup_macros, &known, name, args)?;
        let section = self
            .cgroup_sections
            .iter()
            .find(|(known, _)| *known == ty)
            .and_then(|(_, section)| section.clone());
        let rewrites = [
            "CONNECT",
            "BIND",
            "SENDMSG",
            "RECVMSG",
            "GETPEERNAME",
            "GETSOCKNAME",
        ]
        .iter()
        .any(|word| ty.contains(word))
            && !ty.contains("POST_BIND");
        let mut notes = vec![format!("cgroup: {ty}")];
        if rewrites {
            notes.push("may rewrite the address".to_owned());
        }
        if ty.contains("SOCKOPT") {
            notes.push("may rewrite the option value".to_owned());
        }
        Some(HookPoint {
            section: section.unwrap_or_else(|| ty.clone()),
            kind: "cgroup",
            can_deny: progs::cgroup_can_deny(&ty),
            sleepable: None,
            note: Some(notes.join("; ")),
            user_memory: Vec::new(),
            skipped: None,
        })
    }

    /// The hook a call runs, if it is one.
    fn of(&self, call: &calls::Call) -> Option<HookPoint> {
        if let Some(tracepoint) = call.name.strip_prefix("trace_") {
            return self.tracepoints.get(tracepoint).cloned();
        }
        if call.name.contains("hook") {
            return call.args.iter().find_map(|arg| self.lsm.get(arg)).cloned();
        }
        None
    }
}

struct Graph<'a> {
    source: &'a Source,
    arch: &'a str,
    tree: Tree,
    files: HashMap<String, Option<File>>,
    /// The files each file includes, resolved.
    includes: HashMap<String, Vec<String>>,
    nodes: Vec<Node>,
    /// `(path, name)` to node.
    index: HashMap<(String, String), usize>,
    exclude: Vec<String>,
    unresolved: HashSet<String>,
    truncated: bool,
}

impl Graph<'_> {
    /// Reads the files not read yet.
    fn load(&mut self, paths: impl IntoIterator<Item = String>) -> Result<()> {
        let mut wanted: Vec<String> = paths
            .into_iter()
            .filter(|path| !self.files.contains_key(path))
            .collect();
        wanted.sort();
        wanted.dedup();
        if wanted.is_empty() {
            return Ok(());
        }
        let texts = self.source.fetch_many(&wanted)?;
        for (path, text) in wanted.into_iter().zip(texts) {
            self.files.insert(path, text.map(File::new));
        }
        Ok(())
    }

    fn file(&self, path: &str) -> Option<&File> {
        self.files.get(path).and_then(Option::as_ref)
    }

    /// The files `path` includes, among those of the tree.
    fn direct_includes(&mut self, path: &str) -> Vec<String> {
        if let Some(found) = self.includes.get(path) {
            return found.clone();
        }
        let Some(file) = self.file(path) else {
            return Vec::new();
        };
        let found: Vec<String> = includes::includes(&file.text, path, self.arch, &[])
            .into_iter()
            .filter_map(|candidates| {
                candidates
                    .into_iter()
                    .find(|candidate| self.tree.exists.contains(candidate))
            })
            .collect();
        self.includes.insert(path.to_owned(), found.clone());
        found
    }

    /// Reads the headers each of `paths` sees, `depth` levels deep.
    fn load_includes(&mut self, paths: &[String], depth: usize) -> Result<()> {
        let mut level: Vec<String> = paths.to_vec();
        for _ in 0..depth {
            let next: Vec<String> = level
                .iter()
                .flat_map(|path| self.direct_includes(path))
                .collect();
            self.load(next.iter().cloned())?;
            level = next;
        }
        Ok(())
    }

    /// The headers `path` sees, `depth` levels deep, nearest first.
    fn visible(&mut self, path: &str, depth: usize) -> Vec<String> {
        let mut seen = vec![path.to_owned()];
        let mut level = vec![path.to_owned()];
        for _ in 0..depth {
            let mut next = Vec::new();
            for file in &level {
                for header in self.direct_includes(file) {
                    if !seen.contains(&header) {
                        seen.push(header.clone());
                        next.push(header);
                    }
                }
            }
            level = next;
        }
        seen
    }

    /// `name` in `files`, in order.
    fn find_in(&self, files: &[String], name: &str, stubs: bool) -> Option<(String, FnDef)> {
        files.iter().find_map(|path| {
            let file = self.file(path)?;
            let map = if stubs { &file.stubs } else { &file.defs };
            map.get(name).map(|def| (path.clone(), def.clone()))
        })
    }

    /// The `.c` files that may define `name`, called from `path`: by the
    /// headers declaring it, `depth` levels of includes deep.
    fn candidates(&mut self, name: &str, path: &str, depth: usize) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        let dir = path.rsplit_once('/').map_or("", |(dir, _)| dir);
        if path.ends_with(".c")
            && let Some(files) = self.tree.by_dir.get(dir)
        {
            found.extend(files.iter().cloned());
        }
        let declares = |graph: &Self, header: &String| {
            header.ends_with(".h")
                && graph
                    .file(header)
                    .is_some_and(|file| file.declared.contains(name))
        };
        let mut headers: Vec<String> = self
            .visible(path, depth)
            .into_iter()
            .filter(|header| declares(self, header))
            .collect();
        // declared deeper than the headers followed: any header read
        if headers.is_empty() {
            headers = self
                .files
                .keys()
                .filter(|header| declares(self, header))
                .cloned()
                .collect();
            headers.sort();
        }
        for header in headers {
            let stem = header
                .rsplit('/')
                .next()
                .unwrap_or(&header)
                .trim_end_matches(".h");
            if let Some(files) = self.tree.by_stem.get(stem) {
                found.extend(files.iter().cloned());
            }
            for dir in self
                .tree
                .dirs_named
                .get(stem)
                .into_iter()
                .flatten()
                .take(NAMED_DIRS)
            {
                found.extend(self.tree.by_dir[dir].iter().cloned());
            }
        }
        let mut seen = HashSet::new();
        found.retain(|file| !self.excluded(file) && seen.insert(file.clone()));
        found
    }

    fn excluded(&self, path: &str) -> bool {
        self.exclude
            .iter()
            .any(|prefix| path.starts_with(prefix.as_str()))
    }

    fn node(&mut self, path: String, def: FnDef) -> usize {
        let key = (path.clone(), def.name.clone());
        if let Some(&id) = self.index.get(&key) {
            return id;
        }
        let attach = if def.is_inline {
            Vec::new()
        } else {
            vec![
                format!("fentry/{}", def.name),
                format!("fexit/{}", def.name),
            ]
        };
        self.nodes.push(Node {
            path,
            def,
            steps: Vec::new(),
            attach,
        });
        self.index.insert(key, self.nodes.len() - 1);
        self.nodes.len() - 1
    }

    /// Resolves the calls still unresolved, by the `.c` files of the headers
    /// declaring them, `depth` levels deep: read before.
    fn resolve_elsewhere(
        &mut self,
        pending: &[(usize, usize, String)],
        resolved: &mut [Option<(String, FnDef)>],
        depth: usize,
    ) {
        for (i, (caller, _, name)) in pending.iter().enumerate() {
            if resolved[i].is_none() {
                let path = self.nodes[*caller].path.clone();
                let candidates = self.candidates(name, &path, depth);
                resolved[i] = self.find_in(&candidates, name, false);
            }
        }
    }

    /// Follows the calls from `root`, level by level.
    fn explore(&mut self, root: usize, hooks: &Hooks, args: &GraphArgs) -> Result<()> {
        let mut frontier = vec![root];
        for depth in 0..args.depth {
            if frontier.is_empty() {
                break;
            }
            let mut paths: Vec<String> = frontier
                .iter()
                .map(|&id| self.nodes[id].path.clone())
                .collect();
            paths.sort();
            paths.dedup();
            self.load_includes(&paths, INCLUDE_DEPTH)?;

            // the calls of the level, and its hooks
            let mut pending: Vec<(usize, usize, String)> = Vec::new();
            for &id in &frontier {
                let node = &self.nodes[id];
                let file = self.file(&node.path).expect("read before");
                let body = &file.text[node.def.body.clone()];
                let in_security = node.path.starts_with("security/");
                let mut seen = HashSet::new();
                let mut found_hooks = Vec::new();
                for (offset, copy) in toctou::class_copies(body) {
                    found_hooks.push((offset, Step::Copy(copy)));
                }
                for (offset, name, call_args) in progs::cgroup_runs(body) {
                    if let Some(hook) = hooks.cgroup(&name, &call_args) {
                        found_hooks.push((offset, Step::Hook(hook)));
                    }
                }
                for call in calls::calls(body) {
                    if let Some(hook) = hooks.of(&call) {
                        found_hooks.push((call.offset, Step::Hook(hook)));
                        continue;
                    }
                    if toctou::USER_COPIES.contains(&call.name.as_str()) {
                        found_hooks.push((call.offset, Step::Copy(call.name)));
                        continue;
                    }
                    if call.name == node.def.name
                        || (in_security && !call.name.starts_with("security_"))
                        || (!args.teardown && is_teardown(&call.name))
                        || !seen.insert(call.name.clone())
                    {
                        continue;
                    }
                    pending.push((id, call.offset, call.name));
                }
                self.nodes[id].steps.extend(found_hooks);
            }

            // where they are defined: the caller's file and headers first
            let mut resolved: Vec<Option<(String, FnDef)>> = Vec::with_capacity(pending.len());
            let mut elsewhere = Vec::new();
            for (caller, _, name) in &pending {
                let path = self.nodes[*caller].path.clone();
                let visible = self.visible(&path, INCLUDE_DEPTH);
                let found = self.find_in(&visible, name, false);
                if found.is_none() {
                    elsewhere.extend(self.candidates(name, &path, INCLUDE_DEPTH));
                }
                resolved.push(found);
            }
            self.load(elsewhere)?;
            self.resolve_elsewhere(&pending, &mut resolved, INCLUDE_DEPTH);
            // declared deeper: `security.h` through `bpf_lsm.h`, `lsm_hooks.h`
            let mut deeper: Vec<String> = pending
                .iter()
                .zip(&resolved)
                .filter(|(_, found)| found.is_none())
                .map(|((caller, _, _), _)| self.nodes[*caller].path.clone())
                .collect();
            deeper.sort();
            deeper.dedup();
            if !deeper.is_empty() {
                self.load_includes(&deeper, DECLARATION_DEPTH)?;
                let mut elsewhere = Vec::new();
                for ((caller, _, name), found) in pending.iter().zip(&resolved) {
                    if found.is_none() {
                        let path = self.nodes[*caller].path.clone();
                        elsewhere.extend(self.candidates(name, &path, DECLARATION_DEPTH));
                    }
                }
                self.load(elsewhere)?;
                self.resolve_elsewhere(&pending, &mut resolved, DECLARATION_DEPTH);
            }
            // else the stub of a disabled option, if that is all there is
            for (i, (caller, _, name)) in pending.iter().enumerate() {
                if resolved[i].is_none() {
                    let path = self.nodes[*caller].path.clone();
                    let visible = self.visible(&path, INCLUDE_DEPTH);
                    resolved[i] = self.find_in(&visible, name, true);
                }
            }

            let mut next = Vec::new();
            for ((caller, offset, name), found) in pending.into_iter().zip(resolved) {
                tracing::trace!(
                    %name,
                    caller = %self.nodes[caller].def.name,
                    found = ?found.as_ref().map(|(path, def)| (path, def.line, def.stub)),
                    "call"
                );
                let Some((path, def)) = found else {
                    self.unresolved.insert(name);
                    continue;
                };
                if self.excluded(&path) {
                    continue;
                }
                let known = self.index.contains_key(&(path.clone(), def.name.clone()));
                if !known && self.nodes.len() >= args.max_functions {
                    self.truncated = true;
                    continue;
                }
                let child = self.node(path, def);
                if !known {
                    next.push(child);
                }
                self.nodes[caller].steps.push((offset, Step::Call(child)));
            }
            for &id in &frontier {
                self.nodes[id].steps.sort_by_key(|(offset, _)| *offset);
            }
            tracing::debug!(
                depth,
                functions = self.nodes.len(),
                next = next.len(),
                "level"
            );
            frontier = next;
        }
        Ok(())
    }
}

/// Whether `name` drops a reference or frees: `path_put`, `dput`, `fput`,
/// `putname`, `kfree`, `security_file_free`, `*_release`, `*_destroy`.
fn is_teardown(name: &str) -> bool {
    name.split('_').any(|word| {
        matches!(
            word,
            "put" | "free" | "release" | "destroy" | "drop" | "cleanup"
        ) || word.starts_with("put")
            || word.starts_with("kfree")
            || (word.ends_with("put") && word.len() <= 6 && !matches!(word, "input" | "output"))
    })
}

/// The syscall or function to start from: its node.
fn find_root(graph: &mut Graph, name: &str) -> Result<(usize, bool)> {
    let source = graph.source;
    let git_ref = source.git_ref().to_owned();
    graph.load([SYSCALLS_H.to_owned()])?;
    let arity = graph
        .file(SYSCALLS_H)
        .and_then(|file| calls::syscall_arity(&file.text, name));
    let (query, wanted) = match arity {
        Some(0) => (
            format!("\"SYSCALL_DEFINE0({name})\""),
            format!("sys_{name}"),
        ),
        Some(n) => (
            format!("\"SYSCALL_DEFINE{n}({name},\""),
            format!("sys_{name}"),
        ),
        // an exported function names its file; else any file using it
        None => (
            format!("\"EXPORT_SYMBOL\" \"{name}\" language:C"),
            name.to_owned(),
        ),
    };
    let mut queries = vec![query];
    if arity.is_none() {
        queries.push(format!("\"{name}\" language:C"));
    }
    for query in queries {
        let paths: Vec<String> = source
            .search_code(&query, name)?
            .into_iter()
            .filter(|path| {
                (path.ends_with(".c") || path.ends_with(".h"))
                    && !NOT_KERNEL.iter().any(|dir| path.starts_with(dir))
                    && graph.tree.exists.contains(path)
            })
            .collect();
        graph.load(paths.iter().cloned())?;
        if let Some((path, def)) = graph.find_in(&paths, &wanted, false) {
            return Ok((graph.node(path, def), arity.is_some()));
        }
    }
    Err(Error::FunctionNotFound {
        name: name.to_owned(),
        hint: if arity.is_some() {
            format!(
                "sys_{name} is declared in {SYSCALLS_H}, but GitHub code search, which searches \
                 master, found no SYSCALL_DEFINE of it at {git_ref}"
            )
        } else {
            format!(
                "not a syscall of {SYSCALLS_H} at {git_ref}, nor a function GitHub code search \
                 finds the definition of"
            )
        },
        git_ref,
    })
}

/// The syscall name in `ksyscall/openat`, `sys_openat`, `__x64_sys_openat`.
fn wanted_name(name: &str) -> &str {
    let name = name.rsplit('/').next().unwrap_or(name);
    match name.find("sys_") {
        // `__x64_sys_openat`, not `__sys_bpf`
        Some(at) if at == 0 || (at > 3 && name.starts_with("__") && name[..at].ends_with('_')) => {
            &name[at + 4..]
        }
        _ => name,
    }
}

impl<'a> Graph<'a> {
    fn new(source: &'a Source, arch: &'a str, exclude: &[String]) -> Result<Self> {
        let tree = source.tree()?;
        super::check_arch(arch, &tree)?;
        Ok(Graph {
            source,
            arch,
            tree: Tree::new(tree.into_iter().map(|file| file.path).collect(), arch),
            files: HashMap::new(),
            includes: HashMap::new(),
            nodes: Vec::new(),
            index: HashMap::new(),
            exclude: exclude
                .iter()
                .map(|prefix| prefix.trim().trim_start_matches('/').to_owned())
                .filter(|prefix| !prefix.is_empty())
                .collect(),
            unresolved: HashSet::new(),
            truncated: false,
        })
    }

    /// The node of the syscall or function `wanted` names, and whether it
    /// is a syscall, and the name it goes by.
    fn root<'n>(&mut self, wanted: &'n str) -> Result<(usize, bool, &'n str)> {
        let name = wanted_name(wanted);
        let (root, syscall) = find_root(self, name).or_else(|err| match err {
            // `do_filp_open`, not a syscall named `filp_open`
            Error::FunctionNotFound { .. } if name != wanted => find_root(self, wanted),
            err => Err(err),
        })?;
        Ok((root, syscall, if syscall { name } else { wanted }))
    }
}

/// A function, or syscall, found in the sources: for `doc fn`.
pub(super) struct Located {
    pub(super) path: String,
    pub(super) def: FnDef,
    /// The text of its file.
    pub(super) text: String,
    /// The syscall it defines: `openat`.
    pub(super) syscall: Option<String>,
}

/// Where `name` (a function, a syscall, `fentry/name`) is defined.
pub(super) fn locate(source: &Source, arch: &str, name: &str) -> Result<Located> {
    let name = name.rsplit('/').next().unwrap_or(name);
    let mut graph = Graph::new(source, arch, &[])?;
    let (root, syscall, name) = graph.root(name)?;
    let node = graph.nodes.swap_remove(root);
    let text = graph
        .files
        .remove(&node.path)
        .flatten()
        .map(|file| file.text)
        .unwrap_or_default();
    Ok(Located {
        path: node.path,
        def: node.def,
        text,
        syscall: syscall.then(|| name.to_owned()),
    })
}

pub fn graph(source: &Source, arch: &str, args: &GraphArgs, output: &Output) -> Result<CallGraph> {
    let mut graph = Graph::new(source, arch, &args.exclude)?;
    let hooks = Hooks::load(source, arch, output)?;
    let (root, syscall, name) = graph.root(&args.name)?;
    root_hooks(&mut graph, root, syscall.then_some(name), &hooks)?;
    output::status(
        output.quiet(),
        format_args!(
            "following the calls of {} ({}:{})",
            graph.nodes[root].def.name, graph.nodes[root].path, graph.nodes[root].def.line
        ),
    );
    graph.explore(root, &hooks, args)?;
    mark_skipped(&mut graph)?;
    let read = graph.nodes.len();
    output::status(
        output.quiet(),
        format_args!(
            "{read} functions read in {} files{}",
            graph.files.values().flatten().count(),
            if graph.truncated {
                ", stopped at --max-functions"
            } else {
                ""
            }
        ),
    );
    let graph = prune(graph, root, name, syscall, arch, args);
    if let Some(pattern) = &args.hook
        && !graph
            .nodes
            .iter()
            .flat_map(|node| &node.steps)
            .any(|step| matches!(step, GraphStep::Hook(_)))
    {
        return Err(Error::NotOnPath {
            pattern: pattern.clone(),
            name: graph.name,
            git_ref: graph.git_ref,
            functions: graph.stats.functions,
        });
    }
    Ok(graph)
}

/// Marks the hooks whose programs the kernel may skip, by how their kind
/// is run at the ref (`kernel/skips.rs`).
fn mark_skipped(graph: &mut Graph) -> Result<()> {
    use crate::kernel::skips::Runner;
    let sources = super::skip_sources(graph.source)?;
    let mut rules: HashMap<&'static str, Option<String>> = HashMap::new();
    for node in &mut graph.nodes {
        for (_, step) in &mut node.steps {
            let Step::Hook(hook) = step else { continue };
            let rule = rules.entry(hook.kind).or_insert_with(|| {
                let runner = Runner::of_kind(hook.kind)?;
                let skip = sources.skip(runner);
                skip.skipped.then(|| {
                    match runner {
                        Runner::TraceCall => {
                            "may be skipped: another BPF program running on the CPU"
                        }
                        Runner::Kretprobe => "may miss returns: more threads in it than maxactive",
                        _ => "may be skipped: if it fires again from inside itself",
                    }
                    .to_owned()
                })
            });
            hook.skipped = rule.clone();
        }
    }
    Ok(())
}

/// The attach points of the root itself, as hooks before and after its
/// body, in the order they run: for a syscall, those of every syscall
/// (`tp_btf/sys_enter`), of this one (`tp/syscalls/sys_enter_openat`) and of
/// its wrapper (`ksyscall/openat`, `fentry/__x64_sys_openat`).
fn root_hooks(graph: &mut Graph, root: usize, syscall: Option<&str>, hooks: &Hooks) -> Result<()> {
    let point = |section: String, kind: &'static str, can_deny: bool, note: &str| HookPoint {
        section,
        kind,
        can_deny,
        sleepable: None,
        note: (!note.is_empty()).then(|| note.to_owned()),
        user_memory: Vec::new(),
        skipped: None,
    };
    // what the syscall, or function, is handed in user memory: every hook
    // seeing its arguments sees those pointers
    let user = graph.nodes[root].def.user_params.clone();
    let with_user = |mut hook: HookPoint| {
        hook.user_memory = user.clone();
        hook
    };
    let mut before = Vec::new();
    let mut after = Vec::new();
    if let Some(name) = syscall {
        let wrapper_h = format!("arch/{}/include/asm/syscall_wrapper.h", graph.arch);
        graph.load([wrapper_h.clone()])?;
        let wrapper = graph.file(&wrapper_h);
        let prefix = wrapper
            .and_then(|file| calls::wrapper_prefix(&file.text))
            .unwrap_or_default();
        let injectable = wrapper.is_some_and(|file| file.text.contains("ALLOW_ERROR_INJECTION"));
        let symbol = format!("{prefix}sys_{name}");
        if let Some(enter) = hooks.tracepoints.get("sys_enter") {
            before.push(with_user(enter.clone()));
        }
        before.extend([
            with_user(point(
                format!("tp/syscalls/sys_enter_{name}"),
                "tp",
                false,
                "CONFIG_FTRACE_SYSCALLS",
            )),
            with_user(point(
                format!("ksyscall/{name}"),
                "ksyscall",
                false,
                "kprobe, the arguments",
            )),
            with_user(point(
                format!("fentry/{symbol}"),
                "fentry",
                false,
                "struct pt_regs *",
            )),
        ]);
        if injectable {
            before.push(with_user(point(
                format!("fmod_ret/{symbol}"),
                "fmod_ret",
                true,
                "returns an error, the body skipped",
            )));
        }
        after.extend([
            with_user(point(
                format!("fexit/{symbol}"),
                "fexit",
                false,
                "and the return value",
            )),
            point(
                format!("kretsyscall/{name}"),
                "kretsyscall",
                false,
                "the return value",
            ),
            point(
                format!("tp/syscalls/sys_exit_{name}"),
                "tp",
                false,
                "CONFIG_FTRACE_SYSCALLS",
            ),
        ]);
        if let Some(exit) = hooks.tracepoints.get("sys_exit") {
            after.push(exit.clone());
        }
        graph.nodes[root].attach = before
            .iter()
            .chain(&after)
            .filter(|hook| !hook.section.starts_with("tp"))
            .map(|hook| hook.section.clone())
            .collect();
    } else {
        // fentry/fexit, if not inline
        let node = &graph.nodes[root];
        if let [entry, exit] = node.attach.as_slice() {
            before.push(point(entry.clone(), "fentry", false, ""));
            after.push(point(exit.clone(), "fexit", false, "and the return value"));
        }
    }
    let node = &mut graph.nodes[root];
    // the steps are sorted by offset, stably: all before at 0, after past the body
    for hook in before {
        node.steps.push((0, Step::Hook(hook)));
    }
    let end = node.def.body.len() + 1;
    for hook in after {
        node.steps.push((end, Step::Hook(hook)));
    }
    Ok(())
}

/// Only the functions leading to a hook, renumbered from the root.
fn prune(
    graph: Graph,
    root: usize,
    name: &str,
    syscall: bool,
    arch: &str,
    args: &GraphArgs,
) -> CallGraph {
    let count = graph.nodes.len();
    // --hook: only the hooks matching, by section or bare name
    let wanted = args.hook.as_deref().map(super::Pattern::new);
    let wanted_hook = |hook: &HookPoint| {
        wanted.as_ref().is_none_or(|pattern| {
            let bare = hook.section.rsplit('/').next().unwrap_or(&hook.section);
            pattern.matches_name(&hook.section) || pattern.matches_name(bare)
        })
    };
    let mut keep = vec![false; count];
    loop {
        let mut changed = false;
        for (id, node) in graph.nodes.iter().enumerate() {
            if keep[id] {
                continue;
            }
            let leads = node.steps.iter().any(|(_, step)| match step {
                Step::Hook(hook) => wanted_hook(hook),
                Step::Copy(_) => wanted.is_none(),
                Step::Call(callee) => keep[*callee],
            });
            if leads {
                keep[id] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    keep[root] = true;

    // breadth first from the root: the order of the output
    let mut order = vec![root];
    let mut new_id: HashMap<usize, usize> = HashMap::from([(root, 0)]);
    let mut i = 0;
    while i < order.len() {
        for (_, step) in &graph.nodes[order[i]].steps {
            if let Step::Call(callee) = step
                && keep[*callee]
                && !new_id.contains_key(callee)
            {
                new_id.insert(*callee, order.len());
                order.push(*callee);
            }
        }
        i += 1;
    }

    let source = graph.source;
    let nodes = order
        .iter()
        .map(|&id| {
            let node = &graph.nodes[id];
            let kind = if id == root && syscall {
                "syscall"
            } else if node.def.is_inline {
                "inline"
            } else if node.def.is_static {
                "static"
            } else {
                "function"
            };
            GraphNode {
                name: node.def.name.clone(),
                location: Location {
                    path: node.path.clone(),
                    line: node.def.line,
                    url: source.blob_url(&node.path, Some(node.def.line)),
                },
                kind,
                user_params: node.def.user_params.clone(),
                attach: node.attach.clone(),
                steps: node
                    .steps
                    .iter()
                    .filter_map(|(_, step)| match step {
                        Step::Hook(hook) => {
                            wanted_hook(hook).then(|| GraphStep::Hook(hook.clone()))
                        }
                        Step::Copy(function) => Some(GraphStep::UserCopy {
                            function: function.clone(),
                        }),
                        Step::Call(callee) => {
                            new_id.get(callee).map(|&node| GraphStep::Call { node })
                        }
                    })
                    .collect(),
            }
        })
        .collect();
    CallGraph {
        name: name.to_owned(),
        syscall,
        git_ref: source.git_ref().to_owned(),
        arch: arch.to_owned(),
        nodes,
        excluded: graph.exclude.clone(),
        stats: GraphStats {
            functions: count,
            files: graph.files.values().flatten().count(),
            unresolved: graph.unresolved.len(),
            truncated: graph.truncated,
            max_depth: args.depth,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(wanted_name("openat"), "openat");
        assert_eq!(wanted_name("sys_openat"), "openat");
        assert_eq!(wanted_name("__x64_sys_openat"), "openat");
        assert_eq!(wanted_name("ksyscall/openat"), "openat");
        assert_eq!(wanted_name("do_sys_openat2"), "do_sys_openat2");
        assert_eq!(wanted_name("__sys_bpf"), "__sys_bpf");
    }

    #[test]
    fn teardown() {
        for name in [
            "path_put",
            "dput",
            "mntput",
            "fput",
            "putname",
            "put_cred",
            "kfree",
            "kfree_rcu",
            "security_file_free",
            "sock_release",
            "inode_free_by_rcu",
        ] {
            assert!(is_teardown(name), "{name}");
        }
        for name in [
            "do_filp_open",
            "security_inode_killpriv",
            "input_event",
            "output_x",
            "may_open",
            "fsnotify_open_perm",
        ] {
            assert!(!is_teardown(name), "{name}");
        }
    }
}
