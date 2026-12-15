//! What the commands print: plain data, rendered by [`crate::render`] or
//! serialized as JSON.

use serde::Serialize;

pub const LSM_DOCS: &str = "https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_LSM/";
pub const LSM_KERNEL_DOCS: &str = "https://docs.kernel.org/bpf/prog_lsm.html";
pub const TRACING_DOCS: &str = "https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_TRACING/";
pub const TRACEPOINTS_KERNEL_DOCS: &str = "https://docs.kernel.org/trace/tracepoints.html";

/// `doc list`
#[derive(Debug, Serialize)]
pub struct ProgramTypes {
    pub types: Vec<ProgramType>,
}

#[derive(Debug, Serialize)]
pub struct ProgramType {
    /// The command: `doc lsm`.
    pub name: &'static str,
    pub program_type: &'static str,
    pub attach_types: Vec<&'static str>,
    pub sections: Vec<&'static str>,
    pub summary: &'static str,
    pub docs: &'static str,
}

/// A file and line of the kernel sources.
#[derive(Debug, Clone, Serialize)]
pub struct Location {
    pub path: String,
    pub line: usize,
    pub url: String,
}

/// `doc lsm ls`
#[derive(Debug, Serialize)]
pub struct HookList {
    pub git_ref: String,
    /// The pattern the hooks match, if any.
    pub pattern: Option<String>,
    /// The hooks at the ref, matching or not.
    pub total: usize,
    pub hooks: Vec<HookEntry>,
}

#[derive(Debug, Serialize)]
pub struct HookEntry {
    pub name: String,
    pub prototype: String,
    pub summary: Option<String>,
    pub bpf: BpfStatus,
}

/// Whether a BPF LSM program can attach to the hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BpfStatus {
    /// `lsm/`
    Attachable,
    /// `lsm/` and `lsm.s/`
    Sleepable,
    /// In `bpf_lsm_disabled_hooks`: the verifier refuses it.
    Disabled,
    /// No BPF LSM at this ref (before v5.7).
    Unavailable,
}

impl BpfStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Attachable => "yes",
            Self::Sleepable => "sleepable",
            Self::Disabled => "disabled",
            Self::Unavailable => "unavailable",
        }
    }
}

/// `doc lsm <hook>`
#[derive(Debug, Serialize)]
pub struct HookDoc {
    pub name: String,
    pub git_ref: String,
    pub prototype: String,
    pub returns_type: String,
    /// What the hook returns with no LSM attached.
    pub default: String,
    pub args: Vec<ArgDoc>,
    /// The kernel configuration the hook needs.
    pub config: Option<String>,
    pub defined: Location,
    pub doc: Option<HookText>,
    pub bpf: BpfDoc,
    pub toctou: Toctou,
    pub types: Vec<TypeDoc>,
    pub references: Vec<Link>,
}

#[derive(Debug, Serialize)]
pub struct ArgDoc {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub description: Option<String>,
}

/// The hook's kernel documentation.
#[derive(Debug, Serialize)]
pub struct HookText {
    pub summary: Option<String>,
    /// Paragraphs, with kernel-doc markup (`@arg`, `%CONST`, `&struct x`).
    pub description: Vec<String>,
    pub returns: Option<String>,
    /// The documented function, e.g. `security_file_open`.
    pub function: Option<String>,
    pub group: Option<String>,
    pub location: Location,
}

#[derive(Debug, Serialize)]
pub struct BpfDoc {
    pub status: BpfStatus,
    pub program_type: &'static str,
    pub attach_type: &'static str,
    /// `SEC()` names to attach with.
    pub sections: Vec<String>,
    /// `None` when the ref does not say.
    pub sleepable: Option<bool>,
    /// Whether pointer arguments are trusted (kfuncs with KF_TRUSTED_ARGS
    /// take them), `None` when the ref does not say.
    pub trusted_args: Option<bool>,
    pub return_values: String,
    /// A program skeleton, in libbpf style.
    pub program: Option<String>,
}

/// A type of the arguments, and its definition.
#[derive(Debug, Serialize)]
pub struct TypeDoc {
    pub name: String,
    pub location: Option<Location>,
    pub definition: Option<String>,
    /// Why there is no definition: where it was looked for, or what failed.
    pub note: Option<String>,
}

/// `doc tp_btf ls`
#[derive(Debug, Serialize)]
pub struct TracepointList {
    pub git_ref: String,
    pub arch: String,
    pub pattern: Option<String>,
    /// The tracepoints at the ref, matching or not.
    pub total: usize,
    /// The trace headers they were found in.
    pub headers: usize,
    pub tracepoints: Vec<TracepointEntry>,
}

#[derive(Debug, Serialize)]
pub struct TracepointEntry {
    pub name: String,
    pub system: Option<String>,
    /// In tracefs too.
    pub event: bool,
    pub faultable: bool,
    pub path: String,
    pub summary: Option<String>,
}

/// `doc tp_btf <tracepoint>`
#[derive(Debug, Serialize)]
pub struct TracepointDoc {
    pub name: String,
    pub git_ref: String,
    pub arch: String,
    /// `void trace_sched_switch(bool preempt, ...)`: what the kernel calls.
    pub prototype: String,
    /// The macro declaring it.
    pub declared_by: String,
    /// `<system>/<name>` in tracefs, `None` for a bare tracepoint.
    pub event: Option<String>,
    pub class: Option<String>,
    pub args: Vec<ArgDoc>,
    pub config: Option<String>,
    pub defined: Location,
    /// The same name declared elsewhere too (another arch, config).
    pub also_defined: Vec<Location>,
    pub comment: Option<String>,
    /// `TP_STRUCT__entry`: the record of the event, what `tp/` programs read.
    pub record: Option<String>,
    /// `TP_printk`: how tracefs prints the record.
    pub format: Option<String>,
    pub bpf: TracingDoc,
    pub toctou: Toctou,
    pub types: Vec<TypeDoc>,
    pub references: Vec<Link>,
}

#[derive(Debug, Serialize)]
pub struct TracingDoc {
    pub program_type: &'static str,
    pub attach_type: &'static str,
    pub sections: Vec<String>,
    /// Faultable tracepoints take sleepable programs.
    pub sleepable: bool,
    /// The other program types that attach there, and what they get.
    pub alternatives: Vec<String>,
    pub return_values: &'static str,
    pub program: String,
}

/// `doc avail`: an LSM hook or tracepoint across kernel refs (and arches).
#[derive(Debug, Serialize)]
pub struct Availability {
    pub name: String,
    /// `lsm` or `tp_btf`
    pub kind: &'static str,
    /// A row per ref, and arch for tracepoints, in the order asked.
    pub rows: Vec<AvailRow>,
    /// From a ref to the next: added, removed, prototype or BPF status changed.
    pub changes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct AvailRow {
    pub git_ref: String,
    /// For tracepoints: arch headers declare some.
    pub arch: Option<String>,
    pub available: bool,
    /// LSM: yes, sleepable, disabled (by the verifier), unavailable (no BPF
    /// LSM); tracepoints: tp_btf, or tp_btf.s when faultable.
    pub bpf: Option<String>,
    pub prototype: Option<String>,
    pub defined: Option<Location>,
    /// The config it needs, its tracefs event, or why it is not there.
    pub note: Option<String>,
}

/// Whether what a program reads at the hook is what the kernel acts on.
#[derive(Debug, Serialize)]
pub struct Toctou {
    /// The arguments that are, or may be, user memory: their bytes can
    /// change between the program's read and the kernel's copy.
    pub user_memory: Vec<UserMemory>,
    pub verdict: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserMemory {
    pub arg: String,
    pub why: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Link {
    pub title: &'static str,
    pub url: String,
}

/// `graph`: the calls from a syscall, or a function, down to the BPF hooks
/// on the way. Only the calls leading to a hook are kept.
#[derive(Debug, Serialize)]
pub struct CallGraph {
    /// The syscall (`openat`) or function asked for.
    pub name: String,
    pub syscall: bool,
    pub git_ref: String,
    pub arch: String,
    /// The functions: the first is the root, the others in the order found.
    pub nodes: Vec<GraphNode>,
    /// The directories not followed into.
    pub excluded: Vec<String>,
    pub stats: GraphStats,
}

/// A function on the way to a hook.
#[derive(Debug, Serialize)]
pub struct GraphNode {
    pub name: String,
    pub location: Location,
    /// `syscall`, `function`, `static` or `inline`.
    pub kind: &'static str,
    /// Its parameters pointing to user memory: what `fentry`/`fexit`
    /// programs there read can race with the kernel's copy (TOCTOU).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub user_params: Vec<String>,
    /// The attach points of the function itself: `fentry/do_filp_open`, and
    /// for the syscall `ksyscall/openat`.
    pub attach: Vec<String>,
    /// What it calls, and the hooks it runs, in the order of its code.
    pub steps: Vec<GraphStep>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum GraphStep {
    /// A call of `nodes[node]`.
    Call {
        node: usize,
    },
    Hook(HookPoint),
    /// A call copying user memory into the kernel (`getname`,
    /// `copy_from_user`): hooks past it see the kernel's copy.
    UserCopy {
        function: String,
    },
}

/// A BPF attach point on the way.
#[derive(Debug, Clone, Serialize)]
pub struct HookPoint {
    /// `lsm/file_open`, `tp_btf/sys_enter`, `tp/syscalls/sys_enter_openat`
    pub section: String,
    /// `lsm`, `tp_btf` or `tp`
    pub kind: &'static str,
    /// A BPF program there can make the call fail (an LSM hook returning
    /// `int`); else it observes.
    pub can_deny: bool,
    /// `tp_btf.s/...`, `lsm.s/...`: the sleepable section, if any.
    pub sleepable: Option<String>,
    /// e.g. "event sched/sched_switch", "not attachable by BPF"
    pub note: Option<String>,
    /// The arguments a program there gets that are user memory: reading
    /// them races with the kernel's copy (TOCTOU).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub user_memory: Vec<String>,
}

/// How much was read to draw the graph.
#[derive(Debug, Serialize)]
pub struct GraphStats {
    /// Functions read, those not leading to a hook included.
    pub functions: usize,
    pub files: usize,
    /// Called names not found as functions: macros, function pointers,
    /// functions of files not looked into.
    pub unresolved: usize,
    /// Whether --max-functions stopped the search.
    pub truncated: bool,
    pub max_depth: usize,
}
