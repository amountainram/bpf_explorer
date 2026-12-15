//! When the kernel skips a BPF program without running it, and counts a
//! miss: read from the code that runs each kind of program, at the ref.
//!
//! - kprobes, `tp/` and uprobes run through `trace_call_bpf`: skipped when
//!   another of them already runs on the CPU (the per-CPU `bpf_prog_active`).
//! - `raw_tp`/`tp_btf` run through `__bpf_trace_run`, and fentry, fexit,
//!   fmod_ret (and LSM programs before v6.2) through the trampoline's
//!   `__bpf_prog_enter*`: skipped when the same program already runs on
//!   the CPU, if those functions guard against recursion at the ref.
//! - kretprobes take a free instance per call in flight: when the function
//!   has more callers inside it than instances (`maxactive`), the returns of
//!   the others are missed. This one is load: many threads in the function.
//! - LSM programs since v6.2 (`bpf_prog_check_recur`), and the programs the
//!   kernel runs directly (cgroup, XDP, tc, socket, netfilter...), are never
//!   skipped.

use super::calls::{self, FnDef};

pub const BPF_TRACE_C: &str = "kernel/trace/bpf_trace.c";
pub const TRAMPOLINE_C: &str = "kernel/bpf/trampoline.c";
pub const BPF_VERIFIER_H: &str = "include/linux/bpf_verifier.h";
pub const KPROBES_C: &str = "kernel/kprobes.c";
/// The files read, in the order [`Sources::new`] takes them.
pub const FILES: [&str; 4] = [BPF_TRACE_C, TRAMPOLINE_C, BPF_VERIFIER_H, KPROBES_C];

/// How a kind of program is run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runner {
    /// `lsm/`
    Lsm,
    /// `lsm.s/`
    LsmSleepable,
    /// `lsm_cgroup/`
    LsmCgroup,
    /// `fentry/`, `fexit/`, `fmod_ret/`
    Trampoline,
    /// `fentry.s/`, `fexit.s/`, `fmod_ret.s/`
    TrampolineSleepable,
    /// `tp_btf/`, `raw_tp/`
    RawTp,
    /// `kprobe/`, `ksyscall/`, `tp/`, `uprobe/`
    TraceCall,
    /// `kretprobe/`, `kretsyscall/`
    Kretprobe,
    /// `struct_ops/`
    StructOps,
    /// cgroup, XDP, tc, socket, netfilter, syscall programs
    Direct,
}

impl Runner {
    /// The runner of a hook kind of `graph` (`lsm`, `tp_btf`, `fentry`...).
    pub fn of_kind(kind: &str) -> Option<Self> {
        Some(match kind {
            "lsm" => Self::Lsm,
            "tp_btf" | "raw_tp" => Self::RawTp,
            "tp" | "ksyscall" | "kprobe" | "uprobe" => Self::TraceCall,
            "kretsyscall" | "kretprobe" => Self::Kretprobe,
            "fentry" | "fexit" | "fmod_ret" => Self::Trampoline,
            "cgroup" => Self::Direct,
            _ => return None,
        })
    }

    /// The runners of a program type (`BPF_PROG_TYPE_XDP`), `[]` when it
    /// depends on what it attaches to.
    pub fn of_prog_type(prog_type: &str) -> Vec<Self> {
        match prog_type.trim_start_matches("BPF_PROG_TYPE_") {
            "LSM" => vec![Self::Lsm, Self::LsmSleepable, Self::LsmCgroup],
            "TRACING" => vec![Self::Trampoline, Self::TrampolineSleepable, Self::RawTp],
            "KPROBE" => vec![Self::TraceCall, Self::Kretprobe],
            "TRACEPOINT" => vec![Self::TraceCall],
            "RAW_TRACEPOINT" | "RAW_TRACEPOINT_WRITABLE" => vec![Self::RawTp],
            "STRUCT_OPS" => vec![Self::StructOps],
            // replaces another program's function; perf_event runs from the
            // perf overflow handler
            "EXT" | "PERF_EVENT" => Vec::new(),
            _ => vec![Self::Direct],
        }
    }

    /// The sections it runs.
    pub fn sections(self) -> &'static str {
        match self {
            Self::Lsm => "lsm/",
            Self::LsmSleepable => "lsm.s/",
            Self::LsmCgroup => "lsm_cgroup/",
            Self::Trampoline => "fentry/ fexit/ fmod_ret/",
            Self::TrampolineSleepable => "fentry.s/ fexit.s/ fmod_ret.s/",
            Self::RawTp => "tp_btf/ raw_tp/",
            Self::TraceCall => "kprobe/ tp/ uprobe/",
            Self::Kretprobe => "kretprobe/",
            Self::StructOps => "struct_ops/",
            Self::Direct => "all of its sections",
        }
    }
}

/// Whether, and when, a kind of program is skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skip {
    pub runner: Runner,
    pub skipped: bool,
    /// When, or why never.
    pub when: String,
    /// Where to see the misses on a running system.
    pub counter: Option<&'static str>,
    /// The code deciding it: path and line.
    pub at: Option<(&'static str, usize)>,
}

/// A file, its functions.
struct File {
    path: &'static str,
    text: String,
    defs: Vec<FnDef>,
}

impl File {
    fn new(path: &'static str, text: Option<String>) -> Option<Self> {
        let text = text?;
        Some(Self {
            path,
            defs: calls::definitions(&text),
            text,
        })
    }

    fn function(&self, name: &str) -> Option<&FnDef> {
        self.defs.iter().find(|def| def.name == name && !def.stub)
    }

    /// The line of the first of `words` in the body of `function`.
    fn find_in(&self, function: &str, words: &[&str]) -> Option<usize> {
        let def = self.function(function)?;
        let body = &self.text[def.body.clone()];
        let at = words.iter().filter_map(|word| body.find(word)).min()?;
        Some(self.text[..def.body.start + at].matches('\n').count() + 1)
    }
}

/// What the recursion guards look like.
const GUARDS: [&str; 4] = [
    "misses_counter",
    "prog->active",
    "recursion_context",
    "bpf_prog_active",
];

const RECURSION_MISSES: &str = "bpftool prog show: recursion_misses";
const KPROBE_PROFILE: &str = "/sys/kernel/tracing/kprobe_profile: missed (or bpftool link: missed)";

/// The sources of the runners at a ref.
pub struct Sources {
    bpf_trace: Option<File>,
    trampoline: Option<File>,
    verifier_h: Option<File>,
    kprobes: Option<File>,
}

impl Sources {
    /// From the texts of [`FILES`], in order.
    pub fn new(texts: [Option<String>; 4]) -> Self {
        let [bpf_trace, trampoline, verifier_h, kprobes] = texts;
        Self {
            bpf_trace: File::new(BPF_TRACE_C, bpf_trace),
            trampoline: File::new(TRAMPOLINE_C, trampoline),
            verifier_h: File::new(BPF_VERIFIER_H, verifier_h),
            kprobes: File::new(KPROBES_C, kprobes),
        }
    }

    /// Whether `bpf_prog_check_recur` exempts the program type `ty`, and
    /// where it says so; `None` before it (v6.2).
    fn exempt(&self, ty: &str) -> Option<(bool, usize)> {
        let file = self.verifier_h.as_ref()?;
        let def = file.function("bpf_prog_check_recur")?;
        let body = &file.text[def.body.clone()];
        let case = format!("case {ty}:");
        let Some(at) = body.find(&case) else {
            return Some((false, def.line));
        };
        // the next `return` after the case: `return false;` exempts it
        let exempt = body[at..]
            .find("return")
            .is_some_and(|ret| body[at + ret..].starts_with("return false"));
        let line = file.text[..def.body.start + at].matches('\n').count() + 1;
        Some((exempt, line))
    }

    /// The trampoline's enter function, guarded or not.
    fn trampoline(&self, runner: Runner, sleepable: bool) -> Skip {
        let names: &[&str] = if sleepable {
            &[
                "__bpf_prog_enter_sleepable_recur",
                "__bpf_prog_enter_sleepable",
            ]
        } else {
            &["__bpf_prog_enter_recur", "__bpf_prog_enter"]
        };
        let Some(file) = &self.trampoline else {
            return unknown(runner, TRAMPOLINE_C);
        };
        let Some(name) = names.iter().find(|name| file.function(name).is_some()) else {
            return unknown(runner, TRAMPOLINE_C);
        };
        match file.find_in(name, &GUARDS) {
            Some(line) => Skip {
                runner,
                skipped: true,
                when: "when this program is already running on the CPU: it fired again \
                       from inside itself, or from a program it triggered"
                    .to_owned(),
                counter: Some(RECURSION_MISSES),
                at: Some((file.path, line)),
            },
            None => Skip {
                runner,
                skipped: false,
                when: format!("never: {name} has no recursion guard at this ref"),
                counter: None,
                at: file.function(name).map(|def| (file.path, def.line)),
            },
        }
    }

    pub fn skip(&self, runner: Runner) -> Skip {
        match runner {
            Runner::Lsm | Runner::LsmSleepable => {
                match self.exempt("BPF_PROG_TYPE_LSM") {
                    Some((true, line)) => Skip {
                        runner,
                        skipped: false,
                        when: "never: bpf_prog_check_recur exempts LSM programs from the \
                               recursion guard"
                            .to_owned(),
                        counter: None,
                        at: Some((BPF_VERIFIER_H, line)),
                    },
                    // before v6.2, LSM programs went through the trampoline's
                    // guarded enter, as fentry
                    _ => {
                        let mut skip = self.trampoline(runner, runner == Runner::LsmSleepable);
                        if skip.skipped {
                            skip.when = format!(
                                "{} (no LSM exemption at this ref: it came in v6.2)",
                                skip.when
                            );
                        }
                        skip
                    }
                }
            }
            Runner::LsmCgroup => {
                let Some(file) = &self.trampoline else {
                    return unknown(runner, TRAMPOLINE_C);
                };
                let name = "__bpf_prog_enter_lsm_cgroup";
                match (file.function(name), file.find_in(name, &GUARDS)) {
                    (None, _) => Skip {
                        runner,
                        skipped: false,
                        when: "no lsm_cgroup at this ref (it came in v6.0)".to_owned(),
                        counter: None,
                        at: None,
                    },
                    (Some(_), Some(line)) => Skip {
                        runner,
                        skipped: true,
                        when: "when this program is already running on the CPU".to_owned(),
                        counter: Some(RECURSION_MISSES),
                        at: Some((file.path, line)),
                    },
                    (Some(def), None) => Skip {
                        runner,
                        skipped: false,
                        when: format!("never: {name} has no recursion guard"),
                        counter: None,
                        at: Some((file.path, def.line)),
                    },
                }
            }
            Runner::Trampoline => self.trampoline(runner, false),
            Runner::TrampolineSleepable => self.trampoline(runner, true),
            Runner::RawTp => {
                let Some(file) = &self.bpf_trace else {
                    return unknown(runner, BPF_TRACE_C);
                };
                match file.find_in("__bpf_trace_run", &GUARDS) {
                    Some(line) => Skip {
                        runner,
                        skipped: true,
                        when: "when this program is already running on the CPU: the \
                               tracepoint fired from inside it"
                            .to_owned(),
                        counter: Some(RECURSION_MISSES),
                        at: Some((file.path, line)),
                    },
                    None => Skip {
                        runner,
                        skipped: false,
                        when: "never: __bpf_trace_run has no recursion guard at this ref"
                            .to_owned(),
                        counter: None,
                        at: file
                            .function("__bpf_trace_run")
                            .map(|def| (file.path, def.line)),
                    },
                }
            }
            Runner::TraceCall => {
                let Some(file) = &self.bpf_trace else {
                    return unknown(runner, BPF_TRACE_C);
                };
                let counted = file
                    .find_in("trace_call_bpf", &["misses_counter"])
                    .is_some();
                match file.find_in("trace_call_bpf", &["bpf_prog_active"]) {
                    Some(line) => Skip {
                        runner,
                        skipped: true,
                        when: "when another kprobe, tp/ or perf_event BPF program is already \
                               running on the CPU (the per-CPU bpf_prog_active): a kprobe in \
                               code a BPF program calls, a tracepoint fired from one"
                            .to_owned(),
                        counter: Some(if counted {
                            "bpftool prog show: recursion_misses; kprobes also in \
                             /sys/kernel/tracing/kprobe_profile"
                        } else {
                            "not counted for the program at this ref; kprobes in \
                             /sys/kernel/tracing/kprobe_profile"
                        }),
                        at: Some((file.path, line)),
                    },
                    None => unknown(runner, BPF_TRACE_C),
                }
            }
            Runner::Kretprobe => {
                let Some(file) = &self.kprobes else {
                    return unknown(runner, KPROBES_C);
                };
                let Some(line) = file.find_in("pre_handler_kretprobe", &["nmissed"]) else {
                    return unknown(runner, KPROBES_C);
                };
                let default = file
                    .function("register_kretprobe")
                    .and_then(|def| {
                        let body = &file.text[def.body.clone()];
                        let at = body.find("maxactive = ")? + "maxactive = ".len();
                        let expr = body[at..body[at..].find(';')? + at].trim();
                        // `max_t(unsigned int, 10, 2*num_possible_cpus())`
                        Some(
                            expr.replace("max_t(unsigned int, ", "max(")
                                .replace("num_possible_cpus()", "CPUs"),
                        )
                    })
                    .unwrap_or_else(|| "?".to_owned());
                let mut skip = Skip {
                    runner,
                    skipped: true,
                    when: format!(
                        "when more threads are inside the function at once than its \
                         instances (maxactive, default {default}): the returns of the \
                         others are missed; and as kprobe/ for the entry"
                    ),
                    counter: Some(KPROBE_PROFILE),
                    at: Some((file.path, line)),
                };
                // the entry is a kprobe: the bpf_prog_active rule applies too
                if !self.skip(Runner::TraceCall).skipped {
                    skip.when = skip.when.replace("; and as kprobe/ for the entry", "");
                }
                skip
            }
            Runner::StructOps => match self.exempt("BPF_PROG_TYPE_STRUCT_OPS") {
                Some((false, line)) => Skip {
                    runner,
                    skipped: true,
                    when: "only when the JIT gives the program a private stack (deep \
                           stacks): then when it is already running on the CPU; else never"
                        .to_owned(),
                    counter: Some(RECURSION_MISSES),
                    at: Some((BPF_VERIFIER_H, line)),
                },
                Some((true, line)) => Skip {
                    runner,
                    skipped: false,
                    when: "never: bpf_prog_check_recur exempts struct_ops".to_owned(),
                    counter: None,
                    at: Some((BPF_VERIFIER_H, line)),
                },
                None => Skip {
                    runner,
                    skipped: false,
                    when: "never: the kernel calls the op directly".to_owned(),
                    counter: None,
                    at: None,
                },
            },
            Runner::Direct => Skip {
                runner,
                skipped: false,
                when: "never: the kernel runs it directly, with no recursion guard".to_owned(),
                counter: None,
                at: None,
            },
        }
    }
}

/// When the code deciding it is not where expected.
fn unknown(runner: Runner, path: &'static str) -> Skip {
    Skip {
        runner,
        skipped: false,
        when: format!("unknown: {path} is not laid out as expected at this ref"),
        counter: None,
        at: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRACE: &str = "\
unsigned int trace_call_bpf(struct trace_event_call *call, void *ctx)
{
\tif (unlikely(__this_cpu_inc_return(bpf_prog_active) != 1)) {
\t\tbpf_prog_inc_misses_counters(rcu_dereference(call->prog_array));
\t\tgoto out;
\t}
\treturn ret;
}

static void __bpf_trace_run(struct bpf_link *link, u64 *args)
{
\trun(prog);
}
";

    const TRAMPOLINE: &str = "\
static u64 notrace __bpf_prog_enter_recur(struct bpf_prog *prog, struct bpf_tramp_run_ctx *run_ctx)
{
\tif (unlikely(!bpf_prog_get_recursion_context(prog))) {
\t\tbpf_prog_inc_misses_counter(prog);
\t\treturn 0;
\t}
\treturn 1;
}

static u64 notrace __bpf_prog_enter(struct bpf_prog *prog, struct bpf_tramp_run_ctx *run_ctx)
{
\treturn 1;
}
";

    const VERIFIER_H: &str = "\
static inline bool bpf_prog_check_recur(const struct bpf_prog *prog)
{
\tswitch (resolve_prog_type(prog)) {
\tcase BPF_PROG_TYPE_TRACING:
\t\treturn prog->expected_attach_type != BPF_TRACE_ITER;
\tcase BPF_PROG_TYPE_STRUCT_OPS:
\t\treturn prog->aux->jits_use_priv_stack;
\tcase BPF_PROG_TYPE_LSM:
\tcase BPF_PROG_TYPE_SYSCALL:
\t\treturn false;
\tdefault:
\t\treturn true;
\t}
}
";

    const KPROBES: &str = "\
static int pre_handler_kretprobe(struct kprobe *p, struct pt_regs *regs)
{
\tri = objpool_pop(&rph->pool);
\tif (!ri) {
\t\trp->nmissed++;
\t\treturn 0;
\t}
\treturn 0;
}

int register_kretprobe(struct kretprobe *rp)
{
\tif (rp->maxactive <= 0)
\t\trp->maxactive = max_t(unsigned int, 10, 2*num_possible_cpus());
\treturn 0;
}
";

    fn sources(verifier_h: Option<&str>) -> Sources {
        Sources::new([
            Some(TRACE.to_owned()),
            Some(TRAMPOLINE.to_owned()),
            verifier_h.map(str::to_owned),
            Some(KPROBES.to_owned()),
        ])
    }

    #[test]
    fn now() {
        let sources = sources(Some(VERIFIER_H));
        let lsm = sources.skip(Runner::Lsm);
        assert!(!lsm.skipped && lsm.when.starts_with("never: bpf_prog_check_recur"));
        assert_eq!(lsm.at, Some((BPF_VERIFIER_H, 8)));
        let fentry = sources.skip(Runner::Trampoline);
        assert!(fentry.skipped);
        assert_eq!(fentry.at, Some((TRAMPOLINE_C, 3)));
        let kprobe = sources.skip(Runner::TraceCall);
        assert!(kprobe.skipped && kprobe.counter.unwrap().starts_with("bpftool"));
        assert_eq!(kprobe.at, Some((BPF_TRACE_C, 3)));
        assert!(!sources.skip(Runner::RawTp).skipped);
        let kretprobe = sources.skip(Runner::Kretprobe);
        assert!(kretprobe.skipped);
        assert!(
            kretprobe.when.contains("default max(10, 2*CPUs)"),
            "{}",
            kretprobe.when
        );
        assert!(sources.skip(Runner::StructOps).skipped);
        assert!(!sources.skip(Runner::Direct).skipped);
    }

    #[test]
    fn before_the_lsm_exemption() {
        let lsm = sources(None).skip(Runner::Lsm);
        assert!(lsm.skipped && lsm.when.contains("v6.2"), "{}", lsm.when);
        assert!(!sources(None).skip(Runner::StructOps).skipped);
    }

    #[test]
    fn runners() {
        assert_eq!(Runner::of_kind("tp_btf"), Some(Runner::RawTp));
        assert_eq!(Runner::of_kind("kretsyscall"), Some(Runner::Kretprobe));
        assert_eq!(Runner::of_prog_type("BPF_PROG_TYPE_XDP"), [Runner::Direct]);
        assert!(Runner::of_prog_type("BPF_PROG_TYPE_EXT").is_empty());
    }
}
