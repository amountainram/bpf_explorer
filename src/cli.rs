//! The command line: every flag and command, and nothing else.

use crate::completion::{Shell, completers};
use clap::{Args, Parser, Subcommand, ValueEnum, ValueHint};
use clap_complete::ArgValueCompleter;
use std::{ffi::OsString, path::PathBuf};

const EXIT_CODES: &str = "\
Exit codes:
  0  done
  1  error (cache, file, unexpected kernel source layout)
  2  invalid usage
  3  not found (no such hook, function, program type, kernel ref or file at that ref)
  4  GitHub unreachable, rate limited, a token needed or unexpected response";

const ENV_HELP: &str = "\
Environment:
  BPF_EXPLORER_REF    the kernel ref, as --ref
  BPF_EXPLORER_ARCH   the kernel arch, as --arch
  GITHUB_TOKEN        a GitHub token: 5000 requests an hour instead of 60
  GH_TOKEN            the same; without either, the token of `gh` if logged in
  BPF_EXPLORER_LOG    log filter, as -v (e.g. debug)
  BPF_EXPLORER_PAGER  the pager, else PAGER, else less
  NO_COLOR            no colours";

/// Documentation of BPF program types, read from the Linux sources.
#[derive(Debug, Parser)]
#[command(
    name = crate::BIN,
    version,
    propagate_version = true,
    next_help_heading = "Global options",
    after_help = format!("{EXIT_CODES}\n\n{ENV_HELP}")
)]
pub struct Cli {
    /// Logs on stderr: -v info, -vv debug, -vvv trace (or BPF_EXPLORER_LOG=FILTER)
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    pub verbose: u8,

    /// No status lines on stderr
    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// The kernel ref to read: a tag (v6.12), a branch or a commit
    #[arg(
        short = 'r',
        long = "ref",
        visible_alias = "tag",
        visible_short_alias = 't',
        value_name = "REF",
        env = "BPF_EXPLORER_REF",
        default_value = "master",
        global = true,
        add = ArgValueCompleter::new(completers::refs)
    )]
    pub git_ref: String,

    /// The kernel arch: which arch/<ARCH>/ headers count (asm/ includes,
    /// arch tracepoints). Rust or kernel names: x86_64 or x86, aarch64 or arm64
    #[arg(
        long,
        value_name = "ARCH",
        env = "BPF_EXPLORER_ARCH",
        default_value = host_arch(),
        global = true,
        add = ArgValueCompleter::new(completers::arches)
    )]
    pub arch: String,

    /// Output format of the data
    #[arg(
        short,
        long,
        value_name = "FORMAT",
        default_value = "human",
        global = true
    )]
    pub output: Format,

    /// Write the data to this file instead of stdout
    #[arg(
        short = 'f',
        long = "file",
        value_name = "PATH",
        value_hint = ValueHint::FilePath,
        global = true
    )]
    pub file: Option<PathBuf>,

    /// Print directly, without a pager
    #[arg(long, global = true)]
    pub no_pager: bool,

    /// Fetch the kernel sources again, ignoring the cache
    #[arg(long, global = true)]
    pub refresh: bool,

    /// Seconds to wait for GitHub
    #[arg(long, value_name = "SECS", default_value_t = 30, global = true)]
    pub timeout: u64,

    #[command(subcommand)]
    pub command: Command,
}

/// The kernel's name of an arch: its directory under `arch/`.
pub fn kernel_arch(arch: &str) -> String {
    match arch {
        "x86_64" | "i386" | "i686" | "x86" | "amd64" => "x86",
        "aarch64" | "arm64" => "arm64",
        "riscv64" | "riscv32" | "riscv" => "riscv",
        "powerpc64" | "powerpc" | "ppc64" | "ppc64le" | "ppc" => "powerpc",
        "s390x" | "s390" => "s390",
        "loongarch64" | "loongarch" => "loongarch",
        "mips" | "mips64" | "mipsel" | "mips64el" => "mips",
        "sparc64" | "sparc" => "sparc",
        other => other,
    }
    .to_owned()
}

/// The arch of this machine, as the kernel names it.
pub fn host_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" | "x86" => "x86",
        "aarch64" => "arm64",
        "riscv64" | "riscv32" => "riscv",
        "powerpc64" | "powerpc" => "powerpc",
        "s390x" => "s390",
        "loongarch64" => "loongarch",
        "mips" | "mips64" => "mips",
        "sparc64" => "sparc",
        "arm" => "arm",
        other => other,
    }
}

/// How the data is printed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// For humans: aligned fields, colours on a terminal
    Human,
    /// Markdown, e.g. for a wiki page
    #[value(alias = "md")]
    Markdown,
    /// JSON
    Json,
    /// SVG, a picture (graph only)
    Svg,
    /// Mermaid, a flowchart to render (graph only)
    Mermaid,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Documentation of BPF program types and their attach points
    #[command(subcommand, after_help = EXIT_CODES)]
    Doc(DocCommand),

    /// The path a syscall takes in the kernel, in the order it runs, and the
    /// BPF hooks on the way (LSM hooks, tracepoints, its attach points), read
    /// from the sources: in the terminal, or drawn with -o svg, -o mermaid, -o md
    #[command(after_help = GRAPH_HELP)]
    Graph(GraphArgs),

    /// How the documentation and behavior of an attach point drift across
    /// kernel refs: what changed in its doc from each ref to the next,
    /// sorted into behavior, documentation, types, location and presence
    #[command(after_help = DRIFT_HELP)]
    Drift(DriftArgs),

    /// Shell completion, for bash and zsh
    #[command(subcommand)]
    Completions(CompletionsCommand),
}

const DRIFT_HELP: &str = "\
Examples:
  bpf_explorer drift lsm file_open                         # the LTS kernels and master
  bpf_explorer drift lsm bpf_token_create --refs v6.8..v6.12
  bpf_explorer drift fn vfs_unlink --refs v5.10..v6.6,master --only behavior
  bpf_explorer drift struct_ops sched_ext_ops --refs v6.12..master -o json
  bpf_explorer drift prog sk_lookup --refs v5.9,v6.1,master

The whole doc of the attach point (`doc <TYPE> <NAME>`) is built at each ref
and compared with the previous ref's, field by field. Line numbers, URLs and
the generated program skeletons are left out. The classes:

  behavior       what a program sees or can do: prototype, arguments, BPF
                 status, sections, sleepable, attach allowed, skips, record
  documentation  the kernel-doc and comments
  types          the definitions of the structs it is handed
  location       the file it is declared in
  presence       not there at a ref, or there again

A range (v6.1..v6.6) is every release between the two, -rc tags left out;
v6.1.. runs to the last release. Each ref is read once, then cached.
Tracepoints read ~600 headers per ref the first time: keep their ranges short.

Exit codes:
  0  done, whether it drifted or not
  2  usage (a range starting at something not a release)
  3  the type or name is nowhere in the refs
  4  GitHub unreachable, rate limited, or a token needed";

const GRAPH_HELP: &str = "\
Examples:
  bpf_explorer graph openat
  bpf_explorer graph openat -o svg -f openat.svg
  bpf_explorer graph execve -o md -f execve.md     # Mermaid, renders on GitHub
  bpf_explorer graph do_filp_open --depth 8        # from any kernel function
  bpf_explorer graph execve --hook bprm_check      # is the hook on the path? how?

Two columns: the kernel's path down the left, the hooks each function runs
on the right. Only the functions running hooks have a box; those in between
are named on the arrows (\"via a -> b\"), and a function called again shows
the hooks it runs again. Function pointers (f_op->open) are not followed.

Finding the syscall's file needs GitHub code search, so a token
(`gh auth login` or GITHUB_TOKEN); it is cached.

Exit codes:
  0  done
  1  error (cache, file, unexpected kernel source layout)
  2  invalid usage
  3  not found (no such syscall or function, kernel ref or file at that ref;
     with --hook, no matching hook on the path)
  4  GitHub unreachable, rate limited, a token needed or unexpected response";

#[derive(Debug, Args)]
pub struct GraphArgs {
    /// The syscall, e.g. openat (also sys_openat, __x64_sys_openat), or a
    /// kernel function, e.g. do_filp_open
    #[arg(value_name = "SYSCALL", add = ArgValueCompleter::new(completers::syscalls))]
    pub name: String,

    /// How many calls deep to follow
    #[arg(long, value_name = "N", default_value_t = 12)]
    pub depth: usize,

    /// How many functions to read at most
    #[arg(long, value_name = "N", default_value_t = 2000)]
    pub max_functions: usize,

    /// Path prefixes not followed into, comma-separated ('' for none): the
    /// kernel's infrastructure, whose hooks (allocations, locks, scheduling,
    /// audit) would drown the syscall's own
    #[arg(
        long,
        value_name = "PATHS",
        value_delimiter = ',',
        default_value = "mm/,lib/,arch/,drivers/,block/,init/,kernel/locking/,kernel/rcu/,\
                         kernel/sched/,kernel/time/,kernel/irq/,kernel/trace/,kernel/printk/,\
                         kernel/events/,kernel/audit,kernel/workqueue"
    )]
    pub exclude: Vec<String>,

    /// Only the paths to the hooks matching PATTERN: a substring or a glob of
    /// the section or the name (lsm/file_open, file_open, 'writeback_*').
    /// Exits 3 when none is on the path
    #[arg(long, value_name = "PATTERN")]
    pub hook: Option<String>,

    /// Follow the calls that drop references and free too (path_put,
    /// put_cred, kfree, *_release, *_destroy): mostly error and cleanup
    /// paths, with the hooks of writeback and freeing
    #[arg(long)]
    pub teardown: bool,
}

#[derive(Debug, Subcommand)]
pub enum DocCommand {
    /// The program types documented; with --type, the attach points of one
    /// (LSM hooks, tracepoints), all or those matching a pattern
    #[command(visible_alias = "ls", after_help = LIST_HELP)]
    List(DocListArgs),

    /// BPF_PROG_TYPE_LSM: an LSM hook, its arguments, types and a program
    #[command(after_help = LSM_HELP)]
    Lsm(LsmArgs),

    /// BPF_PROG_TYPE_TRACING (tp_btf): a tracepoint, found in the trace
    /// headers of the tree, its arguments, record, types and a program
    #[command(name = "tp_btf", visible_alias = "tp-btf", after_help = TP_BTF_HELP)]
    TpBtf(TpBtfArgs),

    /// A kernel function as an attach point: which of fentry, fexit,
    /// fmod_ret, kprobe (and sleepable) the kernel takes there, and why
    #[command(name = "fn", after_help = FN_HELP)]
    Fn(FnArgs),

    /// BPF_PROG_TYPE_STRUCT_OPS: a kernel ops struct BPF can implement
    /// (tcp_congestion_ops, sched_ext_ops...), its ops and a program
    #[command(name = "struct_ops", visible_alias = "struct-ops", after_help = STRUCT_OPS_HELP)]
    StructOps(StructOpsArgs),

    /// Any program type, by name (xdp, cgroup_sock_addr) or by a SEC() name
    /// (cgroup/connect4): its context, sections, return values, where it runs
    #[command(after_help = PROG_HELP)]
    Prog(ProgArgs),

    /// Whether an attach point is there at each kernel ref (and arch, for
    /// tracepoints), its prototype and BPF status, and what changed between refs
    #[command(after_help = AVAIL_HELP)]
    Avail(AvailArgs),
}

const LIST_HELP: &str = "\
Examples:
  bpf_explorer doc ls                            # what can be listed
  bpf_explorer doc ls --type lsm                 # the LSM hooks
  bpf_explorer doc ls --type lsm 'inode_*xattr'
  bpf_explorer doc ls --type tp_btf sched -d     # in their docs too
  bpf_explorer doc ls --type prog cgroup         # every program type of the ref
  bpf_explorer doc ls --type struct_ops
  bpf_explorer doc ls --type fn 'fs/xattr.c:vfs_*'  # the functions of a file
  bpf_explorer doc ls --type fn fs/notify        # of a directory's .c files";

const AVAIL_HELP: &str = "\
Examples:
  bpf_explorer doc avail --type lsm file_open
  bpf_explorer doc avail --type lsm bpf_token_create --refs v6.6,v6.9,master
  bpf_explorer doc avail --type tp_btf kvm_exit --arches x86,arm64 -o json
  bpf_explorer doc avail --type prog netfilter
  bpf_explorer doc avail --type struct_ops sched_ext_ops
  bpf_explorer doc avail --type fn vfs_unlink

Tracepoints read every trace header of each ref: a GitHub token, and a while
the first time; it is cached after.

Exit codes:
  0  done, whether it is there or not (see `available`)
  2  invalid usage
  4  GitHub unreachable, rate limited, a token needed or unexpected response";

const LSM_HELP: &str = "\
Examples:
  bpf_explorer doc lsm file_open --ref v6.12
  bpf_explorer doc lsm file_open -o md -f file_open.md

To list the hooks: bpf_explorer doc ls --type lsm";

const TP_BTF_HELP: &str = "\
Examples:
  bpf_explorer doc tp_btf sched_switch --arch arm64

To list the tracepoints: bpf_explorer doc ls --type tp_btf";

const FN_HELP: &str = "\
Examples:
  bpf_explorer doc fn vfs_unlink
  bpf_explorer doc fn security_file_open           # fmod_ret: security_* functions
  bpf_explorer doc fn openat                       # a syscall: its SYSCALL_DEFINE

What the kernel says of the function: inline (no symbol to attach to),
notrace or noinstr (no ftrace: no fentry), ALLOW_ERROR_INJECTION (fmod_ret,
sleepable fentry), NOKPROBE_SYMBOL (no kprobe), and the verifier's deny
lists. A static function may still be inlined by the compiler: the BTF of
the running kernel decides (bpftool btf dump file /sys/kernel/btf/vmlinux).

Finding the function needs GitHub code search, so a token, and it searches
master: at another ref, the file found there is read at that ref.";

const STRUCT_OPS_HELP: &str = "\
Examples:
  bpf_explorer doc struct_ops tcp_congestion_ops
  bpf_explorer doc struct_ops sched_ext_ops --ref v6.12

To list them: bpf_explorer doc ls --type struct_ops";

const PROG_HELP: &str = "\
Examples:
  bpf_explorer doc prog xdp
  bpf_explorer doc prog cgroup/connect4            # the type of a SEC() name
  bpf_explorer doc prog kprobe/vfs_unlink          # and where to read on its target
  bpf_explorer doc prog BPF_PROG_TYPE_SK_LOOKUP --ref v6.1

The program types come from include/linux/bpf_types.h, their SEC() names
from libbpf's section_defs[] (tools/lib/bpf/libbpf.c), at the ref.

To list them: bpf_explorer doc ls --type prog";

/// What `doc` documents: the attach points of a program type, or the
/// program types themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProgType {
    /// BPF_PROG_TYPE_LSM: the LSM hooks
    Lsm,
    /// BPF_PROG_TYPE_TRACING: the tracepoints, typed by BTF
    #[value(name = "tp_btf", alias = "tp-btf")]
    TpBtf,
    /// fentry, fexit, fmod_ret, kprobe: kernel functions
    #[value(name = "fn")]
    Fn,
    /// BPF_PROG_TYPE_STRUCT_OPS: the kernel ops structs BPF implements
    #[value(name = "struct_ops", alias = "struct-ops")]
    StructOps,
    /// Every program type, and its SEC() names
    Prog,
}

impl ProgType {
    /// `LSM hook`
    pub fn noun(self) -> &'static str {
        match self {
            Self::Lsm => "LSM hook",
            Self::TpBtf => "tracepoint",
            Self::Fn => "kernel function",
            Self::StructOps => "struct_ops type",
            Self::Prog => "program type",
        }
    }

    /// The `doc` subcommand, and the `--type` value.
    pub fn command(self) -> &'static str {
        match self {
            Self::Lsm => "lsm",
            Self::TpBtf => "tp_btf",
            Self::Fn => "fn",
            Self::StructOps => "struct_ops",
            Self::Prog => "prog",
        }
    }

    /// Whether the arch changes the answer: tracepoints are declared in
    /// arch headers too.
    pub fn per_arch(self) -> bool {
        self == Self::TpBtf
    }
}

#[derive(Debug, Args)]
pub struct DocListArgs {
    /// List the attach points of this program type
    #[arg(long = "type", value_name = "TYPE")]
    pub ty: Option<ProgType>,

    #[command(flatten)]
    pub filter: ListArgs,
}

/// The LTS kernels still maintained, and master.
pub const DEFAULT_REFS: &str = "v5.10,v5.15,v6.1,v6.6,v6.12,master";

#[derive(Debug, Args)]
pub struct AvailArgs {
    /// The attach point: a hook (file_open), a tracepoint (sched_switch), a
    /// function, a struct_ops type or a program type
    #[arg(value_name = "NAME")]
    pub name: String,

    /// Its program type
    #[arg(long = "type", value_name = "TYPE")]
    pub ty: ProgType,

    /// The kernel refs to look at, comma-separated, oldest first
    #[arg(
        long,
        value_name = "REFS",
        value_delimiter = ',',
        default_value = DEFAULT_REFS,
        add = ArgValueCompleter::new(completers::refs)
    )]
    pub refs: Vec<String>,

    /// For tracepoints: the arches to look at, comma-separated [default:
    /// --arch]
    #[arg(
        long,
        value_name = "ARCHES",
        value_delimiter = ',',
        add = ArgValueCompleter::new(completers::arches)
    )]
    pub arches: Option<Vec<String>>,
}

#[derive(Debug, Args)]
pub struct LsmArgs {
    /// The hook, e.g. file_open (also lsm/file_open, security_file_open)
    #[arg(value_name = "HOOK", add = ArgValueCompleter::new(completers::hooks))]
    pub name: String,
}

#[derive(Debug, Args)]
pub struct TpBtfArgs {
    /// The tracepoint, e.g. sched_switch (also tp_btf/sched_switch,
    /// btf_trace_sched_switch, sched/sched_switch)
    #[arg(value_name = "TRACEPOINT", add = ArgValueCompleter::new(completers::tracepoints))]
    pub name: String,
}

/// What `drift` sorts a change into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DriftClass {
    /// What a program sees or can do
    Behavior,
    /// The kernel-doc and comments
    #[value(alias = "docs")]
    Documentation,
    /// The definitions of the structs it is handed
    Types,
    /// The file it is declared in
    Location,
    /// Not there at a ref, or there again
    Presence,
}

impl DriftClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Behavior => "behavior",
            Self::Documentation => "documentation",
            Self::Types => "types",
            Self::Location => "location",
            Self::Presence => "presence",
        }
    }
}

#[derive(Debug, Args)]
pub struct DriftArgs {
    /// The kind of attach point
    #[arg(value_name = "TYPE")]
    pub ty: ProgType,

    /// Its name, as `doc <TYPE>` takes it
    #[arg(value_name = "NAME", add = ArgValueCompleter::new(completers::drift_names))]
    pub name: String,

    /// The kernel refs, oldest first: comma-separated refs and ranges of
    /// releases (v6.1..v6.6, v6.1..)
    #[arg(
        long,
        value_name = "REFS",
        value_delimiter = ',',
        default_value = DEFAULT_REFS,
        add = ArgValueCompleter::new(completers::refs)
    )]
    pub refs: Vec<String>,

    /// Only these classes of change, comma-separated
    #[arg(long, value_name = "CLASSES", value_delimiter = ',')]
    pub only: Vec<DriftClass>,
}

#[derive(Debug, Args)]
pub struct FnArgs {
    /// The function, e.g. vfs_unlink (also fentry/vfs_unlink), or a
    /// syscall (openat, sys_openat)
    #[arg(value_name = "FUNCTION", add = ArgValueCompleter::new(completers::syscalls))]
    pub name: String,
}

#[derive(Debug, Args)]
pub struct StructOpsArgs {
    /// The struct, e.g. tcp_congestion_ops (also struct tcp_congestion_ops),
    /// or one of its ops: tcp_congestion_ops.ssthresh
    #[arg(value_name = "STRUCT", add = ArgValueCompleter::new(completers::struct_ops))]
    pub name: String,
}

#[derive(Debug, Args)]
pub struct ProgArgs {
    /// The program type (xdp, BPF_PROG_TYPE_XDP) or a SEC() name
    /// (cgroup/connect4, tc/ingress, kprobe/vfs_unlink)
    #[arg(value_name = "TYPE|SECTION", add = ArgValueCompleter::new(completers::progs))]
    pub name: String,
}

impl DocCommand {
    /// The program type and name of `doc <type> <name>`.
    pub fn target(&self) -> Option<(ProgType, &str)> {
        Some(match self {
            Self::Lsm(args) => (ProgType::Lsm, &args.name),
            Self::TpBtf(args) => (ProgType::TpBtf, &args.name),
            Self::Fn(args) => (ProgType::Fn, &args.name),
            Self::StructOps(args) => (ProgType::StructOps, &args.name),
            Self::Prog(args) => (ProgType::Prog, &args.name),
            Self::List(_) | Self::Avail(_) => return None,
        })
    }
}

#[derive(Debug, Default, Args)]
pub struct ListArgs {
    /// Only the names containing PATTERN (case-insensitive), or matching it
    /// as a glob with * and ?, e.g. 'inode_*xattr'. For --type fn: a file
    /// or directory and a glob ('fs/xattr.c:vfs_*'), or a whole function
    /// name GitHub code search finds
    #[arg(value_name = "PATTERN")]
    pub pattern: Option<String>,

    /// Match PATTERN against the documentation too (hooks: summary,
    /// description, parameters; tracepoints: comment, system, header;
    /// program types: summary, where they run)
    #[arg(short, long, requires = "pattern")]
    pub docs: bool,
}

#[derive(Debug, Subcommand)]
pub enum CompletionsCommand {
    /// Print the completion script [default: $SHELL's], for
    /// `source <(bpf_explorer completions script zsh)` in the shell's rc file
    Script { shell: Option<Shell> },

    /// Install the completion script where the shell loads it from
    /// [default: $SHELL's]
    Install { shell: Option<Shell> },

    /// What the scripts call on TAB: the candidates for the word at `index`
    /// of `words`
    #[command(hide = true)]
    Complete {
        #[arg(long)]
        index: usize,
        #[arg(last = true, allow_hyphen_values = true)]
        words: Vec<OsString>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn arches() {
        assert_eq!(kernel_arch("x86_64"), "x86");
        assert_eq!(kernel_arch("aarch64"), "arm64");
        assert_eq!(kernel_arch("arm64"), "arm64");
        assert_eq!(kernel_arch("m68k"), "m68k");
        #[cfg(target_arch = "x86_64")]
        assert_eq!(Cli::try_parse_from(["x", "doc", "ls"]).unwrap().arch, "x86");
    }

    #[test]
    fn graph() {
        let cli = Cli::try_parse_from(["x", "graph", "openat", "-o", "svg"]).unwrap();
        assert_eq!(cli.output, Format::Svg);
        let Command::Graph(args) = cli.command else {
            panic!("not graph");
        };
        assert_eq!(args.name, "openat");
        assert!(args.exclude.contains(&"mm/".to_owned()) && !args.teardown);
        let cli = Cli::try_parse_from(["x", "graph", "openat", "--exclude", ""]).unwrap();
        let Command::Graph(args) = cli.command else {
            panic!("not graph");
        };
        assert!(args.exclude.iter().all(String::is_empty));
    }

    #[test]
    fn doc() {
        let parse = |args: &[&str]| match Cli::try_parse_from(args).unwrap().command {
            Command::Doc(doc) => doc,
            other => panic!("{other:?}"),
        };
        assert!(matches!(
            parse(&["x", "doc", "ls"]),
            DocCommand::List(DocListArgs { ty: None, .. })
        ));
        assert!(matches!(
            parse(&["x", "doc", "ls", "--type=tp-btf", "sched", "-d"]),
            DocCommand::List(DocListArgs {
                ty: Some(ProgType::TpBtf),
                filter: ListArgs { pattern: Some(p), docs: true },
            }) if p == "sched"
        ));
        assert!(matches!(
            parse(&["x", "doc", "lsm", "file_open"]),
            DocCommand::Lsm(LsmArgs { name }) if name == "file_open"
        ));
        assert!(Cli::try_parse_from(["x", "doc", "lsm"]).is_err());
        let doc = parse(&["x", "doc", "struct-ops", "tcp_congestion_ops"]);
        assert_eq!(
            doc.target(),
            Some((ProgType::StructOps, "tcp_congestion_ops"))
        );
        assert_eq!(
            parse(&["x", "doc", "fn", "do_unlinkat"]).target(),
            Some((ProgType::Fn, "do_unlinkat"))
        );
        assert!(matches!(
            parse(&["x", "doc", "ls", "--type", "prog"]),
            DocCommand::List(DocListArgs {
                ty: Some(ProgType::Prog),
                ..
            })
        ));
        assert!(Cli::try_parse_from(["x", "doc", "ls", "-d"]).is_err());
    }
}
